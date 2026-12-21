/* SPDX-License-Identifier: BSD-3-Clause */
#include "turn_udp_pending.h"
#include "ns_turn_atomic.h"
#include "turn_pending_source.h"

/* Fixed storage across all listener threads. Collisions share a budget. */
#define UDP_PENDING_BUCKETS 16384u
static turn_atomic_u32 sources[UDP_PENDING_BUCKETS];
static turn_atomic_u32 pending;

static bool reserve_one(turn_atomic_u32 *counter, uint32_t limit) {
  for (;;) {
    const uint32_t count = turn_atomic_load_u32(counter);
    if (count >= limit) {
      return false;
    }
    if (turn_atomic_cas_u32(counter, count, count + 1)) {
      return true;
    }
  }
}

uint32_t turn_udp_pending_reserve(const ioa_addr *src, uint32_t global_limit, uint32_t source_limit) {
  const uint32_t index = turn_pending_src_tag(src) % UDP_PENDING_BUCKETS;
  if (!reserve_one(&sources[index], source_limit)) {
    return 0;
  }
  if (!reserve_one(&pending, global_limit)) {
    turn_atomic_fetch_add_u32(&sources[index], UINT32_MAX);
    return 0;
  }
  return index + 1;
}

void turn_udp_pending_release(uint32_t *slot) {
  if (*slot) {
    turn_atomic_fetch_add_u32(&sources[*slot - 1], UINT32_MAX);
    turn_atomic_fetch_add_u32(&pending, UINT32_MAX);
    *slot = 0;
  }
}

uint32_t turn_udp_pending_count(void) { return turn_atomic_load_u32(&pending); }
