// CastorCore.h — Castor shared blocklist: pure logic (no filesystem, radio or
// clock dependencies), so it is host-testable. CastorManager wraps it with
// persistence, the channel and the CLI.
//
// Castor makes no decisions. The publisher publishes a signed snapshot of the complete
// active blocklist; a repeater verifies it, replaces its list with it, counts
// each entry down, and applies it. See CASTOR.md.
//
// Snapshot wire format (GRP_DATA payload, data_type CASTOR_DATA_TYPE):
//   [0]      format version: CASTOR_WIRE_V2 (current) or CASTOR_WIRE_V1
//   [1..4]   sequence, u32 little-endian (the publisher uses unix seconds); must be
//            strictly greater than the last accepted sequence
//   [5]      page: high nibble = index, low nibble = total (v1: 0x01 only)
//   [6]      name count N
//   [7]      repeater count R
//   N x 5 B  name entry: 4 B name hash, 1 B hours remaining
//   R x 4 B  repeater entry: 3 B repeater id, 1 B hours remaining.
//            v2 only: bit 7 of the hours byte is the broad flag (the publisher
//            allows this entry to match 1- and 2-byte hops it cannot confirm,
//            on repeaters whose operator also ran `castor broad on`), and
//            hours are bits 0-6 (max 127). v1 uses all 8 bits for hours.
//   64 B     Ed25519 signature by the publisher over every byte before it

#ifndef _CASTOR_CORE_H
#define _CASTOR_CORE_H

#include <stdint.h>
#include <stddef.h>
#include <string.h>

#define CASTOR_DATA_TYPE      0xFFFF   // MeshCore developer data_type namespace
#define CASTOR_REQUEST_TYPE   0xFFFE   // ask peers for a newer signed snapshot
#define CASTOR_CACHED_TYPE    0xFFFD   // peer replay of the publisher's original signature
#define CASTOR_WIRE_V1        0xC1
#define CASTOR_WIRE_V2        0xC2
#define CASTOR_WIRE_VERSION   CASTOR_WIRE_V2
#define CASTOR_HEADER_LEN     8
#define CASTOR_SIG_LEN        64
#define CASTOR_PUBKEY_LEN     32
#define CASTOR_NAME_ENTRY     5
#define CASTOR_RPT_ENTRY      4
#define CASTOR_FLAG_BROAD     0x01   // CastorEntry.flags
#define CASTOR_V2_BROAD_BIT   0x80   // in a v2 repeater entry's hours byte
#define CASTOR_MAX_ENTRIES    24
#define CASTOR_NAME_HASH_LEN  4
#define CASTOR_RPT_ID_LEN     3

enum CastorKind : uint8_t { CASTOR_KIND_NAME = 1, CASTOR_KIND_RPT = 2 };
// How a repeater entry matched a packet's first hop.
enum CastorHop : uint8_t {
  CASTOR_HOP_NONE = 0,
  CASTOR_HOP_FULL,      // 3-byte hop equals the listed id
  CASTOR_HOP_STRICT,    // 1/2-byte single-hop packet; the only neighbour with
                        // that prefix is the listed repeater
  CASTOR_HOP_BROAD,     // 1/2-byte prefix match on a broad entry, broad enabled
  CASTOR_HOP_PARTIAL,   // 1/2-byte prefix match that cannot be confirmed: log only
};

enum CastorMode : uint8_t { CASTOR_MODE_OFF = 0, CASTOR_MODE_WATCH = 1, CASTOR_MODE_ON = 2 };

enum CastorResult {
  CASTOR_OK = 0,
  CASTOR_ERR_FORMAT,     // wrong type/version/length/page
  CASTOR_ERR_SIG,        // signature does not verify
  CASTOR_ERR_REPLAY,     // sequence not newer than the last accepted one
  CASTOR_ERR_FULL,       // more entries than this build stores
};

struct CastorEntry {
  uint8_t  kind;          // CastorKind
  uint8_t  key[4];        // name hash (4 B) or repeater id (3 B + 0)
  uint8_t  flags;         // repeater entries: CASTOR_FLAG_*
  uint16_t minutes_left;  // 0 = expired
  uint32_t hits;          // matches since installed (RAM + persisted)
};

// verify(sig, msg, msg_len) -> true if `sig` is the publisher's signature over msg.
typedef bool (*CastorVerifyFn)(void* ctx, const uint8_t* sig, const uint8_t* msg, int msg_len);
// sha256 truncated: out[out_len] = SHA-256(msg)[0..out_len)
// Neighbour lookup for 1/2-byte hops: how many known neighbour repeaters have
// ids starting with prefix[0..len)? If exactly one, its first 3 id bytes are
// written to id_out.
typedef int (*CastorNeighbourFn)(void* ctx, const uint8_t* prefix, uint8_t len, uint8_t id_out[3]);
typedef void (*CastorHashFn)(uint8_t* out, size_t out_len, const uint8_t* msg, int msg_len);

struct CastorPeer {
  static bool wantsReply(const uint8_t* request, size_t len, bool have_cache, uint32_t our_seq) {
    if (len != 4 || !have_cache) return false;
    uint32_t their_seq = (uint32_t)request[0] | ((uint32_t)request[1] << 8) |
                         ((uint32_t)request[2] << 16) | ((uint32_t)request[3] << 24);
    return our_seq > their_seq;
  }

  // Replayed packets must not extend signed relative lifetimes. Require a
  // plausible clock and tolerate only five minutes of forward clock skew.
  static bool ageMinutes(uint32_t signed_seq, uint32_t now, uint32_t* age) {
    if (now < 1700000000UL || (uint64_t)now + 300 < signed_seq) return false;
    *age = now > signed_seq ? (now - signed_seq) / 60UL : 0;
    return true;
  }
};

struct CastorList {
  uint32_t    last_seq;
  uint8_t     count;
  CastorEntry e[CASTOR_MAX_ENTRIES];

  void clear() { last_seq = 0; count = 0; memset(e, 0, sizeof(e)); }
  CastorList() { clear(); }

  // Verify and install a snapshot. On any error the list is unchanged.
  CastorResult apply(const uint8_t* p, size_t len, CastorVerifyFn verify, void* vctx,
                     uint32_t age_minutes = 0) {
    if (len < CASTOR_HEADER_LEN + CASTOR_SIG_LEN) return CASTOR_ERR_FORMAT;
    if (p[0] != CASTOR_WIRE_V1 && p[0] != CASTOR_WIRE_V2) return CASTOR_ERR_FORMAT;
    if (p[5] != 0x01) return CASTOR_ERR_FORMAT;   // single page only
    const bool v2 = p[0] == CASTOR_WIRE_V2;
    uint8_t n = p[6], r = p[7];
    size_t body = CASTOR_HEADER_LEN + (size_t)n * CASTOR_NAME_ENTRY + (size_t)r * CASTOR_RPT_ENTRY;
    if (len != body + CASTOR_SIG_LEN) return CASTOR_ERR_FORMAT;
    if ((size_t)n + r > CASTOR_MAX_ENTRIES) return CASTOR_ERR_FULL;
    if (!verify(vctx, p + body, p, (int)body)) return CASTOR_ERR_SIG;
    uint32_t seq = (uint32_t)p[1] | ((uint32_t)p[2] << 8) | ((uint32_t)p[3] << 16) | ((uint32_t)p[4] << 24);
    if (seq <= last_seq) return CASTOR_ERR_REPLAY;

    CastorList next;
    next.last_seq = seq;
    const uint8_t* q = p + CASTOR_HEADER_LEN;
    for (uint8_t i = 0; i < n; i++, q += CASTOR_NAME_ENTRY) {
      CastorEntry& x = next.e[next.count++];
      x.kind = CASTOR_KIND_NAME;
      memcpy(x.key, q, 4);
      uint32_t ttl = (uint32_t)q[4] * 60;
      x.minutes_left = age_minutes >= ttl ? 0 : (uint16_t)(ttl - age_minutes);
      x.hits = carryHits(x);
    }
    for (uint8_t i = 0; i < r; i++, q += CASTOR_RPT_ENTRY) {
      CastorEntry& x = next.e[next.count++];
      x.kind = CASTOR_KIND_RPT;
      memcpy(x.key, q, 3);
      x.key[3] = 0;
      x.flags = (v2 && (q[3] & CASTOR_V2_BROAD_BIT)) ? CASTOR_FLAG_BROAD : 0;
      uint32_t ttl = (uint32_t)(v2 ? (q[3] & 0x7F) : q[3]) * 60;
      x.minutes_left = age_minutes >= ttl ? 0 : (uint16_t)(ttl - age_minutes);
      x.hits = carryHits(x);
    }
    next.compact();
    *this = next;
    return CASTOR_OK;
  }

  // Count every entry down by `minutes`; drop the ones that reach zero.
  // Returns true if anything expired.
  bool tick(uint16_t minutes) {
    bool expired = false;
    for (uint8_t i = 0; i < count; i++) {
      if (e[i].minutes_left <= minutes) { e[i].minutes_left = 0; expired = true; }
      else e[i].minutes_left -= minutes;
    }
    if (expired) compact();
    return expired;
  }

  // Index of the name entry matching `sender`, or -1.
  int matchName(const char* sender, CastorHashFn hash) const {
    if (!sender || !hasKind(CASTOR_KIND_NAME)) return -1;
    uint8_t h[CASTOR_NAME_HASH_LEN];
    nameHash(sender, hash, h);
    for (uint8_t i = 0; i < count; i++)
      if (e[i].kind == CASTOR_KIND_NAME && memcmp(e[i].key, h, 4) == 0) return i;
    return -1;
  }

  // Index of the repeater entry matching the first hop of a flood path, or -1;
  // *how says why (CastorHop). Path hashes are 1, 2 or 3 bytes, chosen by the
  // sender. A 3-byte hop must equal the listed id. A 1- or 2-byte hop is a
  // prefix shared by many repeaters, so a prefix match is only:
  //   STRICT  if the packet has exactly one hop (it came straight from that
  //           repeater to us) and our only neighbour with that prefix is the
  //           listed repeater;
  //   BROAD   otherwise, if the entry is broad-eligible and broad_ok (the
  //           operator enabled it);
  //   PARTIAL otherwise: recorded, never dropped.
  // Short prefixes are only ever compared with short hops, never the reverse.
  int matchFirstHop(const uint8_t* path, uint8_t hash_size, uint8_t hop_count,
                    CastorNeighbourFn nb, void* nctx, bool broad_ok, uint8_t* how) const {
    *how = CASTOR_HOP_NONE;
    if (hop_count == 0 || hash_size == 0 || !hasKind(CASTOR_KIND_RPT)) return -1;
    if (hash_size >= CASTOR_RPT_ID_LEN) {
      for (uint8_t i = 0; i < count; i++)
        if (e[i].kind == CASTOR_KIND_RPT && memcmp(e[i].key, path, CASTOR_RPT_ID_LEN) == 0) {
          *how = CASTOR_HOP_FULL;
          return i;
        }
      return -1;
    }
    uint8_t resolved[3];
    bool have_resolved = false;
    bool looked_up = false;
    int found = -1;
    for (uint8_t i = 0; i < count; i++) {
      if (e[i].kind != CASTOR_KIND_RPT || memcmp(e[i].key, path, hash_size) != 0) continue;
      if (!looked_up) {
        looked_up = true;
        have_resolved = hop_count == 1 && nb && nb(nctx, path, hash_size, resolved) == 1;
      }
      if (have_resolved && memcmp(e[i].key, resolved, CASTOR_RPT_ID_LEN) == 0) {
        *how = CASTOR_HOP_STRICT;
        return i;
      }
      if (broad_ok && (e[i].flags & CASTOR_FLAG_BROAD)) {
        if (*how != CASTOR_HOP_BROAD) { *how = CASTOR_HOP_BROAD; found = i; }
      } else if (found < 0) {
        *how = CASTOR_HOP_PARTIAL;
        found = i;
      }
    }
    return found;
  }

  static bool hopBlocks(uint8_t how) {
    return how == CASTOR_HOP_FULL || how == CASTOR_HOP_STRICT || how == CASTOR_HOP_BROAD;
  }

  // Normalized name hash: trim ASCII whitespace, ASCII-lowercase (other bytes,
  // including emoji, are kept as-is), then the first 4 bytes of SHA-256.
  // The publisher must use exactly the same rule.
  static void nameHash(const char* name, CastorHashFn hash, uint8_t out[CASTOR_NAME_HASH_LEN]) {
    const char* s = name;
    while (*s == ' ' || *s == '\t') s++;
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == ' ' || s[n - 1] == '\t')) n--;
    uint8_t buf[64];
    if (n > sizeof(buf)) n = sizeof(buf);
    for (size_t i = 0; i < n; i++) {
      uint8_t c = (uint8_t)s[i];
      buf[i] = (c >= 'A' && c <= 'Z') ? (uint8_t)(c + 32) : c;
    }
    hash(out, CASTOR_NAME_HASH_LEN, buf, (int)n);
  }

private:
  bool hasKind(uint8_t k) const {
    for (uint8_t i = 0; i < count; i++) if (e[i].kind == k) return true;
    return false;
  }
  uint32_t carryHits(const CastorEntry& x) const {
    for (uint8_t i = 0; i < count; i++)
      if (e[i].kind == x.kind && memcmp(e[i].key, x.key, 4) == 0) return e[i].hits;
    return 0;
  }
  void compact() {
    uint8_t w = 0;
    for (uint8_t i = 0; i < count; i++) if (e[i].minutes_left > 0) e[w++] = e[i];
    for (uint8_t i = w; i < count; i++) memset(&e[i], 0, sizeof(e[i]));
    count = w;
  }
};

#endif // _CASTOR_CORE_H
