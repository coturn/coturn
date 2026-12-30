// SPDX-License-Identifier: BSD-3-Clause
#include "turn_filter_shared.h"
#include <linux/bpf.h>

#include <bpf/bpf_helpers.h>

const volatile __u8 turn_deny_ports[8192];
const volatile __u8 turn_dtls;
const volatile __u8 turn_legacy;
const volatile __u8 turn_observe;

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, TURN_FILTER_REASON_COUNT);
  __type(key, __u32);
  __type(value, __u64);
} turn_counts SEC(".maps");

static __always_inline __u32 turn_classify(struct __sk_buff *skb) {
  /* Linux UDP socket filters receive the UDP header, including on IPv6. */
  __u8 header[12] = {0};
  if (bpf_skb_load_bytes(skb, 0, header, sizeof(header)) < 0) {
    return TURN_FILTER_SHORT_PACKET;
  }
  const __u32 reason = turn_classify_header(header, skb->len, turn_deny_ports, turn_dtls);
  if (reason != TURN_FILTER_STUN) {
    return reason;
  }
  __u8 cookie[4] = {0};
  if (bpf_skb_load_bytes(skb, sizeof(header), cookie, sizeof(cookie)) < 0) {
    return TURN_FILTER_INVALID_STUN;
  }
  return turn_classify_cookie(cookie, turn_legacy);
}

SEC("socket")
int turn_filter(struct __sk_buff *skb) {
  const __u32 reason = turn_classify(skb);
  __u64 *count = bpf_map_lookup_elem(&turn_counts, &reason);
  if (count) {
    ++*count;
  }
  return reason < TURN_FILTER_SOURCE_PORT || turn_observe ? -1 : 0;
}

char turn_license[] SEC("license") = "Dual BSD/GPL";
