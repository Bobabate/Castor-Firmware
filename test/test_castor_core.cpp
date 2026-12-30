// Host checks for signed-snapshot acceptance and peer age correction.
#include "../examples/simple_repeater/CastorCore.h"
#include <assert.h>
#include <string.h>

static bool verify(void*, const uint8_t* sig, const uint8_t*, int) { return sig[0] == 0xA5; }
static void put32(uint8_t* p, uint32_t v) {
  p[0] = v; p[1] = v >> 8; p[2] = v >> 16; p[3] = v >> 24;
}

// ---- v2 repeater entries and 1/2/3-byte first-hop matching
struct Nb { uint8_t ids[4][3]; int n; };
static int nbLookup(void* ctx, const uint8_t* prefix, uint8_t len, uint8_t out[3]) {
  Nb* nb = (Nb*)ctx;
  int c = 0;
  for (int i = 0; i < nb->n; i++)
    if (memcmp(nb->ids[i], prefix, len) == 0) { if (++c == 1) memcpy(out, nb->ids[i], 3); }
  return c;
}

static int matchTests() {
  // v2 snapshot: no names, two repeaters: 6C0027 (strict only), 1D8763 (broad)
  uint8_t pkt[CASTOR_HEADER_LEN + 2 * CASTOR_RPT_ENTRY + CASTOR_SIG_LEN] = {};
  pkt[0] = CASTOR_WIRE_V2;
  put32(pkt + 1, 1798600000UL);
  pkt[5] = 0x01; pkt[6] = 0; pkt[7] = 2;
  uint8_t* q = pkt + CASTOR_HEADER_LEN;
  q[0] = 0x6C; q[1] = 0x00; q[2] = 0x27; q[3] = 24;
  q[4] = 0x1D; q[5] = 0x87; q[6] = 0x63; q[7] = CASTOR_V2_BROAD_BIT | 24;
  pkt[CASTOR_HEADER_LEN + 2 * CASTOR_RPT_ENTRY] = 0xA5;
  CastorList l;
  assert(l.apply(pkt, sizeof(pkt), verify, nullptr) == CASTOR_OK);
  assert(l.count == 2 && l.e[0].flags == 0 && l.e[1].flags == CASTOR_FLAG_BROAD);
  assert(l.e[1].minutes_left == 24 * 60);

  Nb only = {{{0x6C, 0x00, 0x27}}, 1};
  Nb clash = {{{0x6C, 0x00, 0x27}, {0x6C, 0x55, 0x55}}, 2};
  Nb other = {{{0x6C, 0x99, 0x99}}, 1};
  uint8_t how;
  uint8_t p3[3] = {0x6C, 0x00, 0x27}, p3x[3] = {0x6C, 0x00, 0x28};
  // 3-byte: exact only
  assert(l.matchFirstHop(p3, 3, 4, nbLookup, &other, false, &how) == 0 && how == CASTOR_HOP_FULL);
  assert(l.matchFirstHop(p3x, 3, 1, nbLookup, &only, true, &how) == -1 && how == CASTOR_HOP_NONE);
  // 1-byte, single hop, sole neighbour with prefix is the listed one: strict
  assert(l.matchFirstHop(p3, 1, 1, nbLookup, &only, false, &how) == 0 && how == CASTOR_HOP_STRICT);
  assert(l.matchFirstHop(p3, 2, 1, nbLookup, &only, false, &how) == 0 && how == CASTOR_HOP_STRICT);
  // two neighbours share the byte: cannot confirm, log only
  assert(l.matchFirstHop(p3, 1, 1, nbLookup, &clash, false, &how) == 0 && how == CASTOR_HOP_PARTIAL);
  // but 2 bytes separate them: strict
  assert(l.matchFirstHop(p3, 2, 1, nbLookup, &clash, false, &how) == 0 && how == CASTOR_HOP_STRICT);
  // the only 6C neighbour is someone else: log only
  assert(l.matchFirstHop(p3, 1, 1, nbLookup, &other, true, &how) == 0 && how == CASTOR_HOP_PARTIAL);
  // more than one hop: cannot confirm
  assert(l.matchFirstHop(p3, 1, 3, nbLookup, &only, false, &how) == 0 && how == CASTOR_HOP_PARTIAL);
  // no neighbour table
  assert(l.matchFirstHop(p3, 1, 1, nullptr, nullptr, false, &how) == 0 && how == CASTOR_HOP_PARTIAL);
  // broad entry: needs operator opt-in
  uint8_t b1[1] = {0x1D};
  assert(l.matchFirstHop(b1, 1, 5, nbLookup, &other, false, &how) == 1 && how == CASTOR_HOP_PARTIAL);
  assert(l.matchFirstHop(b1, 1, 5, nbLookup, &other, true, &how) == 1 && how == CASTOR_HOP_BROAD);
  // strict-only entry never goes broad
  assert(l.matchFirstHop(p3, 1, 5, nbLookup, &other, true, &how) == 0 && how == CASTOR_HOP_PARTIAL);
  // unrelated prefix
  uint8_t z[1] = {0x42};
  assert(l.matchFirstHop(z, 1, 1, nbLookup, &only, true, &how) == -1);
  // zero hops (sent by the repeater itself) never match
  assert(l.matchFirstHop(p3, 3, 0, nbLookup, &only, true, &how) == -1);
  assert(CastorList::hopBlocks(CASTOR_HOP_FULL) && CastorList::hopBlocks(CASTOR_HOP_STRICT) &&
         CastorList::hopBlocks(CASTOR_HOP_BROAD) && !CastorList::hopBlocks(CASTOR_HOP_PARTIAL));
  // v1 snapshots still accepted (4-byte repeater entries, no flags)
  // v1: the top bit is hours, not a flag
  uint8_t v1[CASTOR_HEADER_LEN + CASTOR_RPT_ENTRY + CASTOR_SIG_LEN] = {};
  v1[0] = CASTOR_WIRE_V1; put32(v1 + 1, 1798600001UL); v1[5] = 1; v1[7] = 1;
  v1[8] = 0x6C; v1[9] = 0x00; v1[10] = 0x27; v1[11] = 168;
  v1[CASTOR_HEADER_LEN + CASTOR_RPT_ENTRY] = 0xA5;
  assert(l.apply(v1, sizeof(v1), verify, nullptr) == CASTOR_OK);
  assert(l.count == 1 && l.e[0].flags == 0 && l.e[0].minutes_left == 168 * 60);
  return 0;
}

int main() {
  uint8_t pkt[CASTOR_HEADER_LEN + CASTOR_NAME_ENTRY + CASTOR_SIG_LEN] = {};
  pkt[0] = CASTOR_WIRE_V1;
  put32(pkt + 1, 1798575186UL);
  pkt[5] = 0x01;
  pkt[6] = 1;
  pkt[8] = 0x11; pkt[9] = 0x22; pkt[10] = 0x33; pkt[11] = 0x44;
  pkt[12] = 48;
  pkt[13] = 0xA5;

  CastorList first, late;
  assert(first.apply(pkt, sizeof(pkt), verify, nullptr) == CASTOR_OK);
  assert(first.count == 1 && first.e[0].minutes_left == 2880);
  assert(first.apply(pkt, sizeof(pkt), verify, nullptr) == CASTOR_ERR_REPLAY);
  assert(late.apply(pkt, sizeof(pkt), verify, nullptr, 120) == CASTOR_OK);
  assert(late.e[0].minutes_left == 2760);
  CastorList expired;
  assert(expired.apply(pkt, sizeof(pkt), verify, nullptr, 3000) == CASTOR_OK);
  assert(expired.count == 0 && expired.last_seq == 1798575186UL);
  pkt[13] = 0;
  assert(late.apply(pkt, sizeof(pkt), verify, nullptr, 120) == CASTOR_ERR_SIG);
  assert(late.e[0].minutes_left == 2760);
  uint8_t request[4];
  put32(request, 0);
  assert(CastorPeer::wantsReply(request, 4, true, first.last_seq));
  assert(!CastorPeer::wantsReply(request, 4, false, first.last_seq));
  put32(request, first.last_seq);
  assert(!CastorPeer::wantsReply(request, 4, true, first.last_seq));
  uint32_t age = 999;
  assert(!CastorPeer::ageMinutes(first.last_seq, 0, &age));
  assert(!CastorPeer::ageMinutes(first.last_seq, first.last_seq - 301, &age));
  assert(CastorPeer::ageMinutes(first.last_seq, first.last_seq + 3660, &age));
  assert(age == 61);
  // The same signed bytes can move A -> B -> C without a second publisher send.
  pkt[13] = 0xA5;
  CastorList second, third;
  put32(request, second.last_seq);
  assert(CastorPeer::wantsReply(request, 4, true, first.last_seq));
  assert(second.apply(pkt, sizeof(pkt), verify, nullptr, 61) == CASTOR_OK);
  put32(request, third.last_seq);
  assert(CastorPeer::wantsReply(request, 4, true, second.last_seq));
  assert(third.apply(pkt, sizeof(pkt), verify, nullptr, 62) == CASTOR_OK);
  assert(third.last_seq == first.last_seq);
  assert(third.e[0].minutes_left == first.e[0].minutes_left - 62);
  return matchTests();
}
