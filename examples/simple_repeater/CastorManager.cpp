// CastorManager.cpp — see CastorManager.h.

#include "CastorManager.h"
#include <Utils.h>
#include <Identity.h>
#include "KeyedChannel.h"
#include "CliUtil.h"
#include "PersistUtil.h"
#include "BuildEpoch.h"

// Persisted record. Fixed size, little-endian integers written explicitly.
//   magic[4] version[1] mode[1] psk_len[1] psk[32] last_seq[4] count[1]
//   v2: broad[1]
//   count x (kind[1] key[4] minutes_left[2] hits[4] v2: flags[1])
//   crc16[2] over everything before it
// Version 1 files (v0.1 to v0.3) load with broad off and no entry flags.
#define CASTOR_REC_ENTRY_V1 11
#define CASTOR_REC_HEAD_V1  44
#define CASTOR_REC_ENTRY 12
#define CASTOR_REC_HEAD  45
#define CASTOR_REC_MAX   (CASTOR_REC_HEAD + CASTOR_MAX_ENTRIES * CASTOR_REC_ENTRY + 2)
#define CASTOR_SAVE_DELAY_MS   3000UL
#define CASTOR_COUNTDOWN_SAVE_MS (60UL * 60UL * 1000UL)   // persist countdown hourly
#define CASTOR_REQUEST_RETRY_MS  (15UL * 60UL * 1000UL)
#define CASTOR_REQUEST_CHECK_MS  (60UL * 60UL * 1000UL)
#define CASTOR_REPLY_LIMIT_MS    (5UL * 60UL * 1000UL)
#define CASTOR_CACHE_MAGIC       "CSPK"
#define CASTOR_CACHE_VERSION     1
#define CASTOR_CACHE_HEAD        6
#define CASTOR_CACHE_MAX         (CASTOR_CACHE_HEAD + CASTOR_MAX_SNAPSHOT + 2)

static bool castorVerify(void* ctx, const uint8_t* sig, const uint8_t* msg, int msg_len) {
  (void)ctx;
  mesh::Identity pub(CASTOR_PUBLISHER_KEY);
  return pub.verify(sig, msg, msg_len);
}

static void castorSha(uint8_t* out, size_t out_len, const uint8_t* msg, int msg_len) {
  mesh::Utils::sha256(out, out_len, msg, msg_len);
}

static void put32(uint8_t* d, uint32_t v) { d[0] = v; d[1] = v >> 8; d[2] = v >> 16; d[3] = v >> 24; }
static uint32_t get32(const uint8_t* s) {
  return (uint32_t)s[0] | ((uint32_t)s[1] << 8) | ((uint32_t)s[2] << 16) | ((uint32_t)s[3] << 24);
}

CastorManager::CastorManager()
    : _fs(NULL), _mode(CASTOR_MODE_WATCH), _broad(false), _psk_len(0), _chan_hash(0), _last_tick_ms(0),
      _dirty(false), _dirty_since(0), _last_save_ms(0), _rx_ok(0), _rx_bad_sig(0), _rx_replay(0),
      _rx_format(0), _last_snapshot_ms(0), _cached_len(0), _cache_dirty(false),
      _allow_same_seq_cache(false),
      _next_request_ms(0), _pending_reply_ms(0), _last_reply_ms(0),
      _requests_sent(0), _replies_sent(0), _peer_received(0),
      _send_ctx(NULL), _send(NULL), _clock(NULL), _jitter(NULL), _neighbours(NULL), _event_next(0) {
  memset(_psk, 0, sizeof(_psk));
  memset(_cached, 0, sizeof(_cached));
  memset(_events, 0, sizeof(_events));
}

void CastorManager::wire(void* ctx, CastorSendFn send, CastorClockFn clock, CastorJitterFn jitter,
                         CastorNeighbourFn neighbours) {
  _neighbours = neighbours;
  _send_ctx = ctx;
  _send = send;
  _clock = clock;
  _jitter = jitter;
}

void CastorManager::begin(FILESYSTEM* fs) {
  _fs = fs;
  load();
  _last_tick_ms = millis();
  _last_save_ms = millis();
  if (_psk_len) _next_request_ms = millis() + 3000UL;
}

// ---------------------------------------------------------------- channel

bool CastorManager::isCastorChannel(const mesh::GroupChannel& channel) const {
  return _psk_len > 0 && memcmp(channel.secret, _psk, _psk_len) == 0;
}

int CastorManager::appendChannelByHash(const uint8_t* hash, mesh::GroupChannel channels[],
                                       int max_matches, int n) const {
  if (_mode == CASTOR_MODE_OFF) return 0;
  int added = 0;
  if (_psk_len > 0) added += appendKeyedChannel(hash, _psk, _chan_hash, channels, max_matches, n);
  // Name blocks need sender names, so Castor reads Public itself (well-known
  // key) whenever it holds a name block. Other channels come from the
  // operator's filter channel store, offered first by MyMesh.
  if (_list.count > 0) {
    static uint8_t pub_psk[PUB_KEY_SIZE];
    static uint8_t pub_hash = 0;
    static bool pub_ready = false;
    if (!pub_ready) {
      uint8_t len = 0;
      parseChannelSpec(MESHCORE_PUBLIC_PSK_HEX, pub_psk, &len, &pub_hash);
      pub_ready = true;
    }
    added += appendKeyedChannel(hash, pub_psk, pub_hash, channels, max_matches, n + added);
  }
  return added;
}

bool CastorManager::onGroupData(mesh::Packet* packet, uint8_t type, const mesh::GroupChannel& channel,
                                const uint8_t* data, size_t len, bool operator_forward) {
  (void)packet;
  if (_mode == CASTOR_MODE_OFF) return false;

  // Castor control packets use GRP_DATA = data_type(2) + len(1) + blob.
  if (type == PAYLOAD_TYPE_GRP_DATA && isCastorChannel(channel)) {
    if (len < 3) { _rx_format++; return false; }
    uint16_t dt = (uint16_t)data[0] | ((uint16_t)data[1] << 8);
    size_t blen = data[2];
    // Decrypted group payloads are padded to the 16-byte cipher block, so len
    // may exceed the declared length. Only a short payload is malformed.
    if (blen + 3 > len) { _rx_format++; return false; }
    if (dt == CASTOR_REQUEST_TYPE) {
      if (CastorPeer::wantsReply(data + 3, blen, _cached_len != 0, _list.last_seq) &&
          (!_last_reply_ms || millis() - _last_reply_ms >= CASTOR_REPLY_LIMIT_MS) &&
          !_pending_reply_ms) {
        _pending_reply_ms = millis() + (_jitter ? _jitter(_send_ctx) : 3000UL);
      }
      return false;
    }
    if (dt != CASTOR_DATA_TYPE && dt != CASTOR_CACHED_TYPE) { _rx_format++; return false; }
    if (blen > sizeof(_cached) || blen < CASTOR_HEADER_LEN + CASTOR_SIG_LEN) {
      _rx_format++; return false;
    }
    uint32_t seq = get32(data + 4);
    uint32_t age_minutes = 0;
    uint32_t now = _clock ? _clock(_send_ctx) : 0;
    // The transport type is not signed. Age both live and peer packets so a
    // channel holder cannot replay an old packet as a fresh publisher send.
    if ((uint64_t)now + 86400 < meshclock::buildEpoch() ||
        !CastorPeer::ageMinutes(seq, now, &age_minutes)) return false;
    CastorResult r = _list.apply(data + 3, blen, castorVerify, NULL, age_minutes);
    // Upgrading from v0.2 leaves a parsed list but no signed packet to offer.
    // A peer may refill that cache with the same sequence after verification.
    if (r == CASTOR_ERR_REPLAY && dt == CASTOR_CACHED_TYPE && _allow_same_seq_cache &&
        !_cached_len &&
        seq == _list.last_seq) {
      CastorList refreshed;
      r = refreshed.apply(data + 3, blen, castorVerify, NULL, age_minutes);
      if (r == CASTOR_OK) _list = refreshed;
    }
    if (r == CASTOR_OK) {
      _rx_ok++;
      if (dt == CASTOR_CACHED_TYPE) _peer_received++;
      _last_snapshot_ms = millis();
      memcpy(_cached, data + 3, blen);
      _cached_len = (uint8_t)blen;
      _allow_same_seq_cache = false;
      _cache_dirty = true;
      _pending_reply_ms = 0;
      _next_request_ms = millis() + CASTOR_REQUEST_CHECK_MS;
      markDirty();
    }
    else if (r == CASTOR_ERR_SIG) _rx_bad_sig++;
    else if (r == CASTOR_ERR_REPLAY) _rx_replay++;
    else _rx_format++;
    if (dt == CASTOR_CACHED_TYPE && r == CASTOR_ERR_REPLAY && seq == _list.last_seq)
      _pending_reply_ms = 0;
    return false;   // live snapshots flood; peer responses remain zero-hop
  }

  // Name blocks: decrypted group text on any channel this repeater holds.
  if (type != PAYLOAD_TYPE_GRP_TXT || _list.count == 0) return false;
  char sender[48], text[8];
  bool has_text = false, has_sender = false;
  parseGroupText(data, len, sender, sizeof(sender), text, sizeof(text), &has_text, &has_sender);
  if (!has_sender) return false;
  int i = _list.matchName(sender, castorSha);
  if (i < 0) return false;
  _list.e[i].hits++;
  bool drop = (_mode == CASTOR_MODE_ON) && !operator_forward;
  record(CASTOR_KIND_NAME, operator_forward ? CASTOR_OUT_KEPT : (drop ? CASTOR_OUT_DROP : CASTOR_OUT_WATCH),
         NULL, sender);
  return drop;
}

bool CastorManager::checkForward(const mesh::Packet* packet, bool operator_forward) {
  if (_mode == CASTOR_MODE_OFF || _list.count == 0 || !packet->isRouteFlood()) return true;
  // Castor's own snapshots are never blocked, or a bad entry could cut off
  // the update that removes it.
  if (_psk_len > 0 && packet->getPayloadType() == PAYLOAD_TYPE_GRP_DATA &&
      packet->payload_len > 0 && packet->payload[0] == _chan_hash) return true;
  uint8_t hsize = packet->getPathHashSize();
  uint8_t how = CASTOR_HOP_NONE;
  int i = _list.matchFirstHop(packet->path, hsize, packet->getPathHashCount(),
                              _neighbours, _send_ctx, _broad, &how);
  if (i < 0) return true;
  _list.e[i].hits++;
  uint8_t hop[3] = {0, 0, 0};
  memcpy(hop, packet->path, hsize < 3 ? hsize : 3);
  bool blocks = CastorList::hopBlocks(how);
  bool drop = (_mode == CASTOR_MODE_ON) && blocks && !operator_forward;
  uint8_t out = !blocks ? CASTOR_OUT_PARTIAL
              : operator_forward ? CASTOR_OUT_KEPT : (drop ? CASTOR_OUT_DROP : CASTOR_OUT_WATCH);
  record(CASTOR_KIND_RPT, out, hop, NULL, how, hsize);
  return !drop;
}

void CastorManager::record(uint8_t kind, uint8_t outcome, const uint8_t* hop, const char* name,
                           uint8_t how, uint8_t hsize) {
  CastorEvent& ev = _events[_event_next];
  _event_next = (_event_next + 1) % CASTOR_LAST_EVENTS;
  memset(&ev, 0, sizeof(ev));
  ev.at_ms = millis();
  ev.kind = kind;
  ev.outcome = outcome;
  ev.how = how;
  ev.hsize = hsize;
  if (hop) memcpy(ev.hop, hop, 3);
  if (name) { strncpy(ev.name, name, sizeof(ev.name) - 1); }
}

// ---------------------------------------------------------------- loop

void CastorManager::loop() {
  uint32_t now = millis();
  uint32_t elapsed = now - _last_tick_ms;
  if (elapsed >= 60000UL) {
    uint16_t minutes = (uint16_t)(elapsed / 60000UL);
    _last_tick_ms += (uint32_t)minutes * 60000UL;
    if (_list.tick(minutes)) markDirty();   // something expired: save soon
  }
  // countdown progress is saved hourly so a reboot loses at most an hour
  if (!_dirty && _list.count > 0 && now - _last_save_ms >= CASTOR_COUNTDOWN_SAVE_MS) markDirty();
  if (_dirty && now - _dirty_since >= CASTOR_SAVE_DELAY_MS) {
    if (save() && (!_cache_dirty || saveCache())) {
      _dirty = false; _cache_dirty = false; _last_save_ms = now;
    }
    else _dirty_since = now;   // retry after another delay
  }
  if (_mode == CASTOR_MODE_OFF || !_psk_len || !_send) return;
  if (_pending_reply_ms && (int32_t)(now - _pending_reply_ms) >= 0) {
    if (_cached_len && _send(_send_ctx, _psk, _chan_hash, CASTOR_CACHED_TYPE, _cached, _cached_len)) {
      _replies_sent++;
      _last_reply_ms = now;
      _pending_reply_ms = 0;
    } else _pending_reply_ms = now + 5000UL;
  }
  if (_next_request_ms && (int32_t)(now - _next_request_ms) >= 0) {
    uint8_t request[4];
    put32(request, _cached_len ? _list.last_seq : 0);
    if (_send(_send_ctx, _psk, _chan_hash, CASTOR_REQUEST_TYPE, request, sizeof(request))) {
      _requests_sent++;
      _next_request_ms = now + (_cached_len ? CASTOR_REQUEST_CHECK_MS : CASTOR_REQUEST_RETRY_MS);
    } else _next_request_ms = now + 5000UL;
  }
}

void CastorManager::markDirty() {
  if (!_dirty) { _dirty = true; _dirty_since = millis(); }
}

// ---------------------------------------------------------------- persistence

static size_t castorEncode(uint8_t* b, uint8_t mode, bool broad, uint8_t psk_len, const uint8_t* psk,
                           const CastorList& list) {
  memset(b, 0, CASTOR_REC_MAX);
  memcpy(b, CASTOR_FILE_MAGIC, 4);
  b[4] = CASTOR_FILE_VERSION;
  b[5] = mode;
  b[6] = psk_len;
  memcpy(b + 7, psk, 32);
  put32(b + 39, list.last_seq);
  b[43] = list.count;
  b[44] = broad ? 1 : 0;
  uint8_t* q = b + CASTOR_REC_HEAD;
  for (uint8_t i = 0; i < list.count; i++, q += CASTOR_REC_ENTRY) {
    q[0] = list.e[i].kind;
    memcpy(q + 1, list.e[i].key, 4);
    putU16le(q + 5, list.e[i].minutes_left);
    put32(q + 7, list.e[i].hits);
    q[11] = list.e[i].flags;
  }
  size_t n = (size_t)(q - b);
  putU16le(q, crc16_ccitt(b, n));
  return n + 2;
}

static bool castorValidate(const uint8_t* b, size_t len) {
  if (len < CASTOR_REC_HEAD_V1 + 2) return false;
  if (memcmp(b, CASTOR_FILE_MAGIC, 4) != 0) return false;
  if (b[4] != 1 && b[4] != CASTOR_FILE_VERSION) return false;
  if (b[5] > CASTOR_MODE_ON) return false;
  if (b[6] != 0 && b[6] != 16 && b[6] != 32) return false;
  if (b[43] > CASTOR_MAX_ENTRIES) return false;
  bool v1 = b[4] == 1;
  size_t n = (v1 ? CASTOR_REC_HEAD_V1 : CASTOR_REC_HEAD) +
             (size_t)b[43] * (v1 ? CASTOR_REC_ENTRY_V1 : CASTOR_REC_ENTRY);
  if (len != n + 2) return false;
  return getU16le(b + n) == crc16_ccitt(b, n);
}

struct CastorSaveCtx { const uint8_t* buf; size_t len; };

static bool castorWriteFn(File& f, void* ctx) {
  CastorSaveCtx* c = (CastorSaveCtx*)ctx;
  return f.write(c->buf, c->len) == c->len;
}

static bool castorFileOk(File& f, void* ctx) {
  (void)ctx;
  uint8_t b[CASTOR_REC_MAX + 1];
  size_t n = f.read(b, sizeof(b));
  return castorValidate(b, n);
}

bool CastorManager::save() {
  if (!_fs) return false;
  uint8_t b[CASTOR_REC_MAX];
  CastorSaveCtx ctx = { b, castorEncode(b, _mode, _broad, _psk_len, _psk, _list) };
  return saveStaged(_fs, CASTOR_FILE, castorWriteFn, &ctx, castorFileOk, NULL, castorFileOk, NULL);
}

void CastorManager::load() {
  if (!_fs) return;
  char path[64];
  PersistLoadSource src = chooseConfigToLoad(_fs, CASTOR_FILE, castorFileOk, NULL, path, sizeof(path));
  if (src == PERSIST_LOAD_NONE) return;   // defaults: watch mode, no channel, empty list
  File f = fsOpenRead(_fs, path);
  if (!f) return;
  uint8_t b[CASTOR_REC_MAX + 1];
  size_t n = f.read(b, sizeof(b));
  f.close();
  if (!castorValidate(b, n)) return;
  _mode = b[5];
  _psk_len = b[6];
  memcpy(_psk, b + 7, 32);
  if (_psk_len) mesh::Utils::sha256(&_chan_hash, 1, _psk, _psk_len);
  _list.clear();
  _list.last_seq = get32(b + 39);
  _list.count = b[43];
  bool v1 = b[4] == 1;
  _broad = !v1 && b[44] == 1;
  const uint8_t* q = b + (v1 ? CASTOR_REC_HEAD_V1 : CASTOR_REC_HEAD);
  const size_t esz = v1 ? CASTOR_REC_ENTRY_V1 : CASTOR_REC_ENTRY;
  for (uint8_t i = 0; i < _list.count; i++, q += esz) {
    _list.e[i].kind = q[0];
    memcpy(_list.e[i].key, q + 1, 4);
    _list.e[i].minutes_left = getU16le(q + 5);
    _list.e[i].hits = get32(q + 7);
    _list.e[i].flags = v1 ? 0 : q[11];
  }
  if (src == PERSIST_LOAD_RECOVERED || v1) markDirty();   // rewrite v1 as v2
  loadCache();
}

static bool castorCacheOkBytes(const uint8_t* b, size_t n) {
  if (n < CASTOR_CACHE_HEAD + 2 || n != (size_t)CASTOR_CACHE_HEAD + b[5] + 2 ||
      b[5] > CASTOR_MAX_SNAPSHOT || memcmp(b, CASTOR_CACHE_MAGIC, 4) != 0 ||
      b[4] != CASTOR_CACHE_VERSION) return false;
  return getU16le(b + n - 2) == crc16_ccitt(b, n - 2);
}

static bool castorCacheOk(File& f, void* ctx) {
  (void)ctx;
  uint8_t b[CASTOR_CACHE_MAX + 1];
  return castorCacheOkBytes(b, f.read(b, sizeof(b)));
}

bool CastorManager::saveCache() {
  if (!_fs) return false;
  uint8_t b[CASTOR_CACHE_MAX];
  memcpy(b, CASTOR_CACHE_MAGIC, 4);
  b[4] = CASTOR_CACHE_VERSION;
  b[5] = _cached_len;
  memcpy(b + CASTOR_CACHE_HEAD, _cached, _cached_len);
  size_t n = CASTOR_CACHE_HEAD + _cached_len;
  putU16le(b + n, crc16_ccitt(b, n));
  CastorSaveCtx ctx = { b, n + 2 };
  return saveStaged(_fs, CASTOR_CACHE_FILE, castorWriteFn, &ctx,
                    castorCacheOk, NULL, castorCacheOk, NULL);
}

void CastorManager::loadCache() {
  if (!_fs) return;
  char path[64];
  PersistLoadSource src = chooseConfigToLoad(_fs, CASTOR_CACHE_FILE, castorCacheOk,
                                               NULL, path, sizeof(path));
  if (src == PERSIST_LOAD_NONE) { _allow_same_seq_cache = true; return; }
  File f = fsOpenRead(_fs, path);
  if (!f) return;
  uint8_t b[CASTOR_CACHE_MAX + 1];
  size_t n = f.read(b, sizeof(b));
  f.close();
  if (!castorCacheOkBytes(b, n)) return;
  if (b[5] == 0) return;
  CastorList verified;
  if (verified.apply(b + CASTOR_CACHE_HEAD, b[5], castorVerify, NULL) != CASTOR_OK ||
      verified.last_seq != _list.last_seq) return;
  _cached_len = b[5];
  memcpy(_cached, b + CASTOR_CACHE_HEAD, _cached_len);
  if (src == PERSIST_LOAD_RECOVERED) { _cache_dirty = true; markDirty(); }
}

// ---------------------------------------------------------------- CLI

static const char* outcomeName(uint8_t o) {
  switch (o) {
    case CASTOR_OUT_DROP: return "drop";
    case CASTOR_OUT_KEPT: return "kept";
    case CASTOR_OUT_PARTIAL: return "log";
    default: return "watch";
  }
}

// How a repeater block matched, e.g. "3b", "1b-strict", "2b-broad", "1b-nomatch".
static const char* hopName(uint8_t how) {
  switch (how) {
    case CASTOR_HOP_STRICT: return "strict";
    case CASTOR_HOP_BROAD: return "broad";
    case CASTOR_HOP_PARTIAL: return "nomatch";
    default: return "";
  }
}

static const char* modeName(uint8_t m) {
  return m == CASTOR_MODE_ON ? "on" : (m == CASTOR_MODE_WATCH ? "watch" : "off");
}

void CastorManager::handleCLI(const char* sub, char* reply) {
  if (*sub == 0 || strcmp(sub, "status") == 0) {
    uint8_t names = 0, rpts = 0;
    for (uint8_t i = 0; i < _list.count; i++) (_list.e[i].kind == CASTOR_KIND_NAME ? names : rpts)++;
    uint32_t ago = _last_snapshot_ms ? (millis() - _last_snapshot_ms) / 60000UL : 0;
    sprintf(reply, "castor %s%s, chan %s, %u names, %u rptrs, seq %lu, last %s%lum ago, rx ok %lu sig %lu old %lu bad %lu",
            modeName(_mode), _broad ? " broad" : "", _psk_len ? "set" : "none", names, rpts, (unsigned long)_list.last_seq,
            _last_snapshot_ms ? "" : "never/", (unsigned long)ago, (unsigned long)_rx_ok,
            (unsigned long)_rx_bad_sig, (unsigned long)_rx_replay, (unsigned long)_rx_format);
  } else if (strcmp(sub, "on") == 0 || strcmp(sub, "off") == 0 || strcmp(sub, "watch") == 0) {
    _mode = sub[1] == 'n' ? CASTOR_MODE_ON : (sub[0] == 'w' ? CASTOR_MODE_WATCH : CASTOR_MODE_OFF);
    if (_mode == CASTOR_MODE_OFF) _pending_reply_ms = 0;
    markDirty();
    sprintf(reply, "OK - castor %s", modeName(_mode));
  } else if (strcmp(sub, "broad on") == 0 || strcmp(sub, "broad off") == 0) {
    _broad = sub[7] == 'n';
    markDirty();
    sprintf(reply, "OK - castor broad %s", _broad ? "on" : "off");
  } else if (strcmp(sub, "broad") == 0) {
    sprintf(reply, "castor broad %s", _broad ? "on" : "off");
  } else if (memcmp(sub, "key ", 4) == 0) {
    uint8_t secret[PUB_KEY_SIZE], len = 0, hash = 0;
    const char* spec = sub + 4;
    while (*spec == ' ') spec++;
    if (spec[0] == '#' || !parseChannelSpec(spec, secret, &len, &hash)) {
      strcpy(reply, "Err - key must be 32 or 64 hex digits");
      return;
    }
    memcpy(_psk, secret, 32);
    _psk_len = len;
    _chan_hash = hash;
    markDirty();
    _next_request_ms = millis() + 3000UL;
    strcpy(reply, "OK - castor channel set");
  } else if (strcmp(sub, "list") == 0) {
    char* p = reply;
    p += sprintf(p, "%u:", _list.count);
    for (uint8_t i = 0; i < _list.count && (p - reply) < 130; i++) {
      const CastorEntry& x = _list.e[i];
      if (x.kind == CASTOR_KIND_NAME)
        p += sprintf(p, " n%02x%02x%02x%02x", x.key[0], x.key[1], x.key[2], x.key[3]);
      else
        p += sprintf(p, " r%02X%02X%02X%s", x.key[0], x.key[1], x.key[2],
                     (x.flags & CASTOR_FLAG_BROAD) ? "b" : "");
      p += sprintf(p, "/%uh/%lu", (unsigned)((x.minutes_left + 59) / 60), (unsigned long)x.hits);
    }
  } else if (strcmp(sub, "last") == 0) {
    char* p = reply;
    p += sprintf(p, "last:");
    for (uint8_t k = 0; k < CASTOR_LAST_EVENTS && (p - reply) < 110; k++) {
      const CastorEvent& ev = _events[(_event_next + CASTOR_LAST_EVENTS - 1 - k) % CASTOR_LAST_EVENTS];
      if (ev.kind == 0) continue;
      uint32_t m = (millis() - ev.at_ms) / 60000UL;
      if (ev.kind == CASTOR_KIND_NAME)
        p += sprintf(p, " [%lum %s %.20s]", (unsigned long)m, outcomeName(ev.outcome), ev.name);
      else if (ev.hsize >= 3)
        p += sprintf(p, " [%lum %s 3b %02X%02X%02X]", (unsigned long)m, outcomeName(ev.outcome),
                     ev.hop[0], ev.hop[1], ev.hop[2]);
      else if (ev.hsize == 2)
        p += sprintf(p, " [%lum %s 2b-%s %02X%02X]", (unsigned long)m, outcomeName(ev.outcome),
                     hopName(ev.how), ev.hop[0], ev.hop[1]);
      else
        p += sprintf(p, " [%lum %s 1b-%s %02X]", (unsigned long)m, outcomeName(ev.outcome),
                     hopName(ev.how), ev.hop[0]);
    }
  } else if (strcmp(sub, "clear") == 0) {
    uint32_t seq = _list.last_seq;
    _list.clear();
    _list.last_seq = seq;   // keep replay protection
    _cached_len = 0;        // a cleared list must not be offered to new peers
    _pending_reply_ms = 0;
    _allow_same_seq_cache = false;
    _cache_dirty = true;
    markDirty();
    strcpy(reply, "OK - castor list cleared (next snapshot restores it)");
  } else if (strcmp(sub, "sync") == 0) {
    if (!_psk_len || _mode == CASTOR_MODE_OFF) {
      strcpy(reply, "Err - castor channel/mode unavailable");
    } else {
      _next_request_ms = millis() + 1UL;
      strcpy(reply, "OK - peer request queued");
    }
  } else if (strcmp(sub, "peer") == 0) {
    uint32_t clock_now = _clock ? _clock(_send_ctx) : 0;
    snprintf(reply, CLI_REPLY_MAX, "peer cache %s clock %s ask %lu served %lu got %lu",
             _cached_len ? "yes" : "no",
             clock_now >= 1700000000UL && (uint64_t)clock_now + 86400 >= meshclock::buildEpoch()
                 ? "yes" : "no",
             (unsigned long)_requests_sent,
             (unsigned long)_replies_sent, (unsigned long)_peer_received);
  } else {
    strcpy(reply, "castor [status|on|off|watch|broad on|broad off|key <hex>|list|last|clear|sync|peer]");
  }
}
