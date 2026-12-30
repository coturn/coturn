// SPDX-License-Identifier: BSD-3-Clause
#pragma once

#include <stdbool.h>
#include <stdint.h>

typedef struct {
  bool enabled;
  bool observe_only;
  uint64_t attached_sockets;
  uint64_t load_errors;
  uint64_t attach_errors;
  uint64_t read_errors;
  uint64_t stun;
  uint64_t channel_data;
  uint64_t dtls;
  uint64_t source_port;
  uint64_t short_packet;
  uint64_t invalid_stun;
  uint64_t invalid_channel_data;
  uint64_t unknown_protocol;
} turn_ebpf_stats;

void turn_ebpf_init(void);
void turn_ebpf_attach(int fd);
void turn_ebpf_forget(int fd);
void turn_ebpf_ready(void);
void turn_ebpf_shutdown(void);
bool turn_ebpf_snapshot(turn_ebpf_stats *stats);
