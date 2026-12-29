// SPDX-License-Identifier: BSD-3-Clause
#include "turn_ebpf.h"
#include "mainrelay.h"
#include "ns_turn_utils.h"
#include "turn_filter.skel.h"
#include "turn_filter_shared.h"
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <pthread.h>
#include <sys/socket.h>

/* Scrapes can overlap listener replacement and shutdown. */
static pthread_mutex_t turn_filter_lock = PTHREAD_MUTEX_INITIALIZER;
static struct turn_filter_bpf *turn_skel;
static int *turn_listeners;
static turn_ebpf_stats turn_stats;
static int turn_cpus;
static uint64_t *turn_values;

static void turn_filter_cleanup(void) {
  const int unused = 0;
  while (turn_stats.attached_sockets) {
    int fd = turn_listeners[--turn_stats.attached_sockets];
    if (setsockopt(fd, SOL_SOCKET, SO_DETACH_BPF, &unused, sizeof(unused)) < 0) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "eBPF: rollback failed at SO_DETACH_BPF: %s. Exiting\n", strerror(errno));
      exit(1);
    }
  }
  free(turn_listeners);
  turn_listeners = NULL;
  free(turn_values);
  turn_values = NULL;
  turn_filter_bpf__destroy(turn_skel);
  turn_skel = NULL;
  turn_stats.enabled = false;
}

static void turn_filter_failure(const char *operation, int error) {
  TURN_LOG_FUNC(turn_params.ebpf_required ? TURN_LOG_LEVEL_ERROR : TURN_LOG_LEVEL_WARNING,
                "eBPF: runtime initialization failed at %s: %s. %s\n", operation, strerror(error),
                turn_params.ebpf_required ? "Filter required, exiting" : "Continuing without filtering");
  turn_filter_cleanup();
  if (turn_params.ebpf_required) {
    exit(1);
  }
}

void turn_ebpf_init(void) {
  if (!turn_params.ebpf_filter) {
    return;
  }
  pthread_mutex_lock(&turn_filter_lock);
  turn_stats.observe_only = turn_params.ebpf_observe_only;
  turn_skel = turn_filter_bpf__open();
  if (!turn_skel) {
    ++turn_stats.load_errors;
    turn_filter_failure("program open", errno ? errno : EIO);
  } else {
    turn_skel->rodata->turn_observe = turn_stats.observe_only;
    turn_skel->rodata->turn_dtls = turn_params.dtls;
    turn_skel->rodata->turn_legacy = turn_params.rfc3489_compatibility;
    memcpy(turn_skel->rodata->turn_deny_ports, turn_params.ebpf_deny_source_ports,
           sizeof(turn_skel->rodata->turn_deny_ports));
    int error = turn_filter_bpf__load(turn_skel);
    if (error) {
      ++turn_stats.load_errors;
      turn_filter_failure("kernel program load", -error);
    } else {
      turn_cpus = libbpf_num_possible_cpus();
      if (turn_cpus > 0) {
        turn_values = turn_calloc(turn_cpus, sizeof(*turn_values));
      } else {
        TURN_LOG_FUNC(TURN_LOG_LEVEL_WARNING, "eBPF: per-CPU counters unavailable at CPU discovery: %s\n",
                      strerror(turn_cpus < 0 ? -turn_cpus : ENODEV));
      }
    }
  }
  pthread_mutex_unlock(&turn_filter_lock);
}

void turn_ebpf_attach(int fd) {
  pthread_mutex_lock(&turn_filter_lock);
  if (turn_skel) {
    const int prog = bpf_program__fd(turn_skel->progs.turn_filter);
    if (setsockopt(fd, SOL_SOCKET, SO_ATTACH_BPF, &prog, sizeof(prog)) < 0) {
      ++turn_stats.attach_errors;
      turn_filter_failure("SO_ATTACH_BPF", errno);
    } else {
      turn_listeners = turn_realloc(turn_listeners, (turn_stats.attached_sockets + 1) * sizeof(*turn_listeners));
      turn_listeners[turn_stats.attached_sockets++] = fd;
      turn_stats.enabled = true;
    }
  }
  pthread_mutex_unlock(&turn_filter_lock);
}

void turn_ebpf_forget(int fd) {
  pthread_mutex_lock(&turn_filter_lock);
  for (size_t i = 0; i < turn_stats.attached_sockets; ++i) {
    if (turn_listeners[i] == fd) {
      turn_listeners[i] = turn_listeners[--turn_stats.attached_sockets];
      break;
    }
  }
  pthread_mutex_unlock(&turn_filter_lock);
}

void turn_ebpf_ready(void) {
  pthread_mutex_lock(&turn_filter_lock);
  if (turn_skel) {
    if (!turn_stats.attached_sockets) {
      ++turn_stats.attach_errors;
      turn_filter_failure("UDP listener discovery", ENODEV);
    } else {
      TURN_LOG_FUNC(
          TURN_LOG_LEVEL_INFO, "eBPF: runtime initialized successfully, attached to %llu UDP listener sockets (%s)\n",
          (unsigned long long)turn_stats.attached_sockets, turn_stats.observe_only ? "observe-only" : "enforcing");
    }
  }
  pthread_mutex_unlock(&turn_filter_lock);
}

void turn_ebpf_shutdown(void) {
  pthread_mutex_lock(&turn_filter_lock);
  turn_filter_cleanup();
  pthread_mutex_unlock(&turn_filter_lock);
}

bool turn_ebpf_snapshot(turn_ebpf_stats *stats) {
  pthread_mutex_lock(&turn_filter_lock);
  *stats = turn_stats;
  bool ok = turn_stats.enabled;
  if (ok) {
    uint64_t *totals[] = {&stats->stun,
                          &stats->channel_data,
                          &stats->dtls,
                          &stats->source_port,
                          &stats->short_packet,
                          &stats->invalid_stun,
                          &stats->invalid_channel_data,
                          &stats->unknown_protocol};
    const int map = bpf_map__fd(turn_skel->maps.turn_counts);
    for (uint32_t key = 0; key < TURN_FILTER_REASON_COUNT; ++key) {
      if (!turn_values || bpf_map_lookup_elem(map, &key, turn_values) < 0) {
        ++turn_stats.read_errors;
        *stats = turn_stats;
        ok = false;
        break;
      }
      for (int cpu = 0; cpu < turn_cpus; ++cpu) {
        *totals[key] += turn_values[cpu];
      }
    }
  }
  pthread_mutex_unlock(&turn_filter_lock);
  return ok;
}
