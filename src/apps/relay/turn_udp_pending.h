/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef TURN_UDP_PENDING_H_
#define TURN_UDP_PENDING_H_

#include "ns_turn_ioaddr.h"
#include <stdint.h>

/* A nonzero slot has a single owner. Move it with the socket on handoff.
 * Release clears it so promotion followed by close is safe. */
uint32_t turn_udp_pending_reserve(const ioa_addr *src, uint32_t global_limit, uint32_t source_limit);
void turn_udp_pending_release(uint32_t *slot);
uint32_t turn_udp_pending_count(void);

#endif
