// CastorManager.h — Castor shared blocklist for the simple_repeater firmware.
//
// Listens on one PSK channel (set by the operator with `castor key <hex>`) for
// signed blocklist snapshots from the publisher (GRP_DATA, data_type CASTOR_DATA_TYPE),
// verifies them against the built-in publisher key, persists the list, counts
// entries down, and applies them:
//   - name blocks:     decrypted group text whose sender matches
//   - repeater blocks: flood packets whose first hop matches. 3-byte hops must
//     equal the id; 1/2-byte hops are confirmed through the neighbour table
//     (strict) or, for broad entries with `castor broad on`, by prefix (broad)
// Modes: off (ignore), watch (count/log only; default), on (drop).
// The operator's own filter runs first; Castor makes no decisions of its own.
// All Castor code lives in CastorCore.h + this file pair, plus hook lines in
// MyMesh.h/MyMesh.cpp. See CASTOR.md.

#ifndef _CASTOR_MANAGER_H
#define _CASTOR_MANAGER_H

#include <Arduino.h>
#include <Mesh.h>
#include <helpers/IdentityStore.h>   // FILESYSTEM typedef
#include "CastorCore.h"

#define CASTOR_FILE         "/castor"
#define CASTOR_CACHE_FILE   "/castor_pkt"
#define CASTOR_FILE_MAGIC   "CSTR"
#define CASTOR_FILE_VERSION 2
#define CASTOR_LAST_EVENTS  4
#define CASTOR_MAX_SNAPSHOT (CASTOR_HEADER_LEN + CASTOR_MAX_ENTRIES * CASTOR_NAME_ENTRY + CASTOR_SIG_LEN)

typedef bool (*CastorSendFn)(void* ctx, const uint8_t* secret, uint8_t hash,
                             uint16_t data_type, const uint8_t* data, uint8_t len);
typedef uint32_t (*CastorClockFn)(void* ctx);
typedef uint32_t (*CastorJitterFn)(void* ctx);

// The list publisher's public key (Ed25519). The matching private key never leaves
// the publisher. Changing it requires a new firmware build for every Castor repeater.
static const uint8_t CASTOR_PUBLISHER_KEY[CASTOR_PUBKEY_LEN] = {
  0xB3, 0xE5, 0x97, 0x16, 0x62, 0xDA, 0x51, 0xDC, 0xC6, 0xD1, 0x98, 0x34, 0xA8, 0x07, 0x24, 0xBF,
  0x33, 0x09, 0x82, 0x34, 0xCF, 0x97, 0xCD, 0x06, 0x7A, 0xF9, 0xA0, 0xE4, 0xC5, 0xAE, 0x90, 0x02,
};

// What happened to a matching packet (shown by `castor last`).
enum CastorOutcome : uint8_t {
  CASTOR_OUT_WATCH = 0,   // watch mode: would have dropped, forwarded
  CASTOR_OUT_DROP,        // on mode: dropped
  CASTOR_OUT_KEPT,        // operator's own forward rule won: forwarded
  CASTOR_OUT_PARTIAL,     // 1/2-byte first hop that could not be confirmed: never dropped
};

struct CastorEvent {
  uint32_t at_ms;
  uint8_t  kind;        // CastorKind of the entry that matched
  uint8_t  outcome;     // CastorOutcome
  uint8_t  how;         // CastorHop (repeater blocks)
  uint8_t  hsize;       // path hash size of the packet (repeater blocks)
  uint8_t  hop[3];      // first hop of the packet (repeater blocks)
  char     name[24];    // sender as seen (name blocks)
};

class CastorManager {
public:
  CastorManager();

  void begin(FILESYSTEM* fs);
  void loop();
  void wire(void* ctx, CastorSendFn send, CastorClockFn clock, CastorJitterFn jitter,
            CastorNeighbourFn neighbours);

  uint8_t mode() const { return _mode; }
  bool hasChannel() const { return _psk_len > 0; }
  bool active() const { return _mode != CASTOR_MODE_OFF && _list.count > 0; }

  // MyMesh::searchChannelsByHash merge, same contract as FleetManager.
  int appendChannelByHash(const uint8_t* hash, mesh::GroupChannel channels[], int max_matches, int n) const;

  // Any decrypted group packet. Returns true if the packet must not be
  // retransmitted (name block in "on" mode). Snapshots on the Castor channel
  // are consumed here. `operator_forward`: the operator's own filter has an
  // explicit forward rule for this packet, which always wins over Castor.
  bool onGroupData(mesh::Packet* packet, uint8_t type, const mesh::GroupChannel& channel,
                   const uint8_t* data, size_t len, bool operator_forward);

  // allowPacketForward hook. Returns false to drop (repeater block, "on" mode,
  // a full, strict or broad first-hop match, no operator forward rule).
  bool checkForward(const mesh::Packet* packet, bool operator_forward);

  // "castor ..." CLI. `reply` is the repeater's CLI reply buffer (>= 160 B).
  void handleCLI(const char* sub, char* reply);

private:
  FILESYSTEM* _fs;
  uint8_t     _mode;
  bool        _broad;       // operator allows broad 1/2-byte matching
  uint8_t     _psk_len;
  uint8_t     _psk[32];
  uint8_t     _chan_hash;
  CastorList  _list;
  uint32_t    _last_tick_ms;
  bool        _dirty;
  uint32_t    _dirty_since;
  uint32_t    _last_save_ms;
  uint32_t    _rx_ok, _rx_bad_sig, _rx_replay, _rx_format;
  uint32_t    _last_snapshot_ms;
  uint8_t     _cached[CASTOR_MAX_SNAPSHOT];
  uint8_t     _cached_len;
  bool        _cache_dirty;
  bool        _allow_same_seq_cache;
  uint32_t    _next_request_ms;
  uint32_t    _pending_reply_ms;
  uint32_t    _last_reply_ms;
  uint32_t    _requests_sent, _replies_sent, _peer_received;
  void*       _send_ctx;
  CastorSendFn _send;
  CastorClockFn _clock;
  CastorJitterFn _jitter;
  CastorNeighbourFn _neighbours;
  CastorEvent _events[CASTOR_LAST_EVENTS];
  uint8_t     _event_next;

  bool isCastorChannel(const mesh::GroupChannel& channel) const;
  void record(uint8_t kind, uint8_t outcome, const uint8_t* hop, const char* name,
              uint8_t how = 0, uint8_t hsize = 0);
  void markDirty();
  bool save();
  void load();
  bool saveCache();
  void loadCache();
};

#endif // _CASTOR_MANAGER_H
