/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef TURN_PENDING_SOURCE_H_
#define TURN_PENDING_SOURCE_H_

#include "ns_turn_ioaddr.h"
#include <stdint.h>
#include <string.h>

static inline uint32_t turn_pending_mix_ipv4(uint32_t h) {
  h ^= h >> 16;
  h *= 0x7feb352du;
  h ^= h >> 15;
  h *= 0x846ca68bu;
  h ^= h >> 16;
  return h;
}

/* Hash IPv4 fully; IPv6 by /64 so one network cannot rotate host IDs either.
 * IPv4-mapped (::ffff:a.b.c.d) is keyed as IPv4 because its leading /64 is
 * all zeros; a /64 hash would share one tag across every dual-stack IPv4 client. */
static inline uint32_t turn_pending_src_tag(const ioa_addr *src) {
  uint32_t h = 0;
  if (!src) {
    return 1u;
  }
  if (src->ss.sa_family == AF_INET6) {
    const uint8_t *b = (const uint8_t *)&src->s6.sin6_addr;
    const uint8_t v4mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
    if (memcmp(b, v4mapped, sizeof(v4mapped)) == 0) {
      uint32_t v4 = 0;
      memcpy(&v4, b + 12, sizeof(v4));
      h = turn_pending_mix_ipv4(v4);
    } else {
      h = 2166136261u;
      for (int i = 0; i < 8; i++) {
        h ^= b[i];
        h *= 16777619u;
      }
    }
  } else {
    h = turn_pending_mix_ipv4((uint32_t)src->s4.sin_addr.s_addr);
  }
  return h ? h : 1u;
}

#endif
