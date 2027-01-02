/*
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * https://opensource.org/license/bsd-3-clause
 *
 * Copyright (C) 2020 Miquel Ortega
 *
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the project nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE PROJECT AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE PROJECT OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

#include "prom_server.h"
#include "mainrelay.h"
#include "ns_turn_atomic.h" // for TURN_THREAD_LOCAL (portable thread-local on MSVC)
#include "ns_turn_ratelimit.h"
#include "ns_turn_utils.h"
#include <stdio.h>
#if !defined(WINDOWS)
#include <errno.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#if !defined(TURN_NO_PROMETHEUS)

#include "ebpf/turn_ebpf.h"

/* By default libmicrohttpd keeps an idle connection forever, and one client can take all of them. */
#define PROM_CONNECTION_TIMEOUT 10U /* seconds */
#define PROM_CONNECTIONS_PER_IP 32U

static prom_gauge_t *turn_ebpf_build_supported;
static prom_gauge_t *turn_ebpf_enabled;
static prom_gauge_t *turn_ebpf_observe_only;
static prom_gauge_t *turn_ebpf_attached_sockets;
static prom_counter_t *turn_ebpf_packets;
static prom_counter_t *turn_ebpf_errors;

static void turn_register_ebpf_metrics(void) {
  const char *packet_labels[] = {"action", "reason"};
  const char *error_labels[] = {"operation"};
  turn_ebpf_build_supported = prom_collector_registry_must_register_metric(
      prom_gauge_new("turn_ebpf_build_supported", "Whether this build includes the eBPF socket filter", 0, NULL));
#ifdef TURN_HAVE_EBPF
  prom_gauge_set(turn_ebpf_build_supported, 1, NULL);
#else
  prom_gauge_set(turn_ebpf_build_supported, 0, NULL);
#endif
  turn_ebpf_enabled = prom_collector_registry_must_register_metric(
      prom_gauge_new("turn_ebpf_enabled", "Whether the eBPF socket filter is enabled", 0, NULL));
  turn_ebpf_observe_only = prom_collector_registry_must_register_metric(
      prom_gauge_new("turn_ebpf_observe_only", "Whether the eBPF filter runs in observe-only mode", 0, NULL));
  turn_ebpf_attached_sockets = prom_collector_registry_must_register_metric(
      prom_gauge_new("turn_ebpf_attached_sockets", "Sockets with the eBPF filter attached", 0, NULL));
  turn_ebpf_packets = prom_collector_registry_must_register_metric(
      prom_counter_new("turn_ebpf_packets_total", "UDP packets by eBPF filter decision", 2, packet_labels));
  turn_ebpf_errors = prom_collector_registry_must_register_metric(
      prom_counter_new("turn_ebpf_errors_total", "eBPF filter errors by operation", 1, error_labels));

  const char *pass_reasons[] = {"stun", "channel_data", "dtls"};
  const char *reject_reasons[] = {"source_port", "short_packet", "invalid_stun", "invalid_channel_data",
                                  "unknown_protocol"};
  for (size_t i = 0; i < sizeof(pass_reasons) / sizeof(*pass_reasons); ++i) {
    prom_counter_add(turn_ebpf_packets, 0, (const char *[]){"pass", pass_reasons[i]});
  }
  for (size_t i = 0; i < sizeof(reject_reasons) / sizeof(*reject_reasons); ++i) {
    prom_counter_add(turn_ebpf_packets, 0, (const char *[]){"drop", reject_reasons[i]});
    prom_counter_add(turn_ebpf_packets, 0, (const char *[]){"would_drop", reject_reasons[i]});
  }
}

static void turn_update_ebpf_counter(prom_counter_t *counter, uint64_t value, uint64_t *last, const char **labels) {
  if (prom_counter_add(counter, (double)(value - *last), labels) == 0) {
    *last = value;
  }
}

static void turn_refresh_ebpf_stats(void) {
  /* Only the MHD scrape thread accesses the previous snapshot. */
  static turn_ebpf_stats last;
  turn_ebpf_stats stats = {0};
#ifdef TURN_HAVE_EBPF
  const bool valid = turn_ebpf_snapshot(&stats);
#else
  const bool valid = false;
#endif
  prom_gauge_set(turn_ebpf_enabled, stats.enabled, NULL);
  prom_gauge_set(turn_ebpf_observe_only, stats.enabled && stats.observe_only, NULL);
  prom_gauge_set(turn_ebpf_attached_sockets, (double)stats.attached_sockets, NULL);
  turn_update_ebpf_counter(turn_ebpf_errors, stats.load_errors, &last.load_errors, (const char *[]){"load"});
  turn_update_ebpf_counter(turn_ebpf_errors, stats.attach_errors, &last.attach_errors, (const char *[]){"attach"});
  turn_update_ebpf_counter(turn_ebpf_errors, stats.read_errors, &last.read_errors, (const char *[]){"read"});
  if (valid) {
    const char *action = stats.observe_only ? "would_drop" : "drop";
#define TURN_EBPF_PACKET(decision, reason)                                                                             \
  turn_update_ebpf_counter(turn_ebpf_packets, stats.reason, &last.reason, (const char *[]){decision, #reason})
    TURN_EBPF_PACKET("pass", stun);
    TURN_EBPF_PACKET("pass", channel_data);
    TURN_EBPF_PACKET("pass", dtls);
    TURN_EBPF_PACKET(action, source_port);
    TURN_EBPF_PACKET(action, short_packet);
    TURN_EBPF_PACKET(action, invalid_stun);
    TURN_EBPF_PACKET(action, invalid_channel_data);
    TURN_EBPF_PACKET(action, unknown_protocol);
#undef TURN_EBPF_PACKET
  }
}

prom_counter_t *packet_processed;
prom_counter_t *packet_dropped;
static prom_counter_t *write_dropped_packets;
static prom_counter_t *write_dropped_bytes;

prom_counter_t *stun_binding_request;
prom_counter_t *stun_binding_response;
prom_counter_t *stun_binding_error;

prom_counter_t *turn_unauthenticated_401_requests;
prom_counter_t *turn_unauthenticated_401_responses;
prom_counter_t *turn_unauthenticated_401_dropped_responses;
prom_counter_t *turn_unauthenticated_401_would_drop_responses;

prom_counter_t *turn_auth_credential_failures;

prom_counter_t *turn_ratelimit_hash_collisions;
prom_gauge_t *turn_ratelimit_occupied_buckets;
prom_gauge_t *turn_ratelimit_total_buckets;

prom_counter_t *turn_traffic_rcvp;
prom_counter_t *turn_traffic_rcvb;
prom_counter_t *turn_traffic_sentp;
prom_counter_t *turn_traffic_sentb;

prom_counter_t *turn_traffic_peer_rcvp;
prom_counter_t *turn_traffic_peer_rcvb;
prom_counter_t *turn_traffic_peer_sentp;
prom_counter_t *turn_traffic_peer_sentb;

prom_counter_t *turn_total_traffic_rcvp;
prom_counter_t *turn_total_traffic_rcvb;
prom_counter_t *turn_total_traffic_sentp;
prom_counter_t *turn_total_traffic_sentb;

prom_counter_t *turn_total_traffic_peer_rcvp;
prom_counter_t *turn_total_traffic_peer_rcvb;
prom_counter_t *turn_total_traffic_peer_sentp;
prom_counter_t *turn_total_traffic_peer_sentb;

prom_gauge_t *turn_total_allocations;

prom_counter_t *turn_udp_recvmmsg_calls;
prom_counter_t *turn_udp_recvmmsg_packets;
prom_counter_t *turn_udp_sendmmsg_flushes;
prom_counter_t *turn_udp_sendmmsg_datagrams;
prom_counter_t *turn_udp_sendmmsg_gso_datagrams;

#if MHD_VERSION >= 0x00097002
#define MHD_RESULT enum MHD_Result
#else
#define MHD_RESULT int
#endif

// Pull the 401 rate-limit table's self-instrumented stats into Prometheus
// metrics. Called only from the single MHD scrape thread, so the static delta
// tracker below needs no locking. The whole-table scan in
// ratelimit_count_occupied() touches the buckets once per scrape and never runs
// on the data path, so this stays off the hot path entirely.
static void prom_refresh_ratelimit_stats(void) {
  static uint32_t last_collisions = 0;
  uint32_t cur = ratelimit_get_collisions();
  uint32_t delta = cur - last_collisions; // unsigned subtraction is correct across the 2^32 wrap
  if (delta) {
    prom_counter_add(turn_ratelimit_hash_collisions, (double)delta, NULL);
    last_collisions = cur;
  }
  prom_gauge_set(turn_ratelimit_occupied_buckets, (double)ratelimit_count_occupied(), NULL);
}

static MHD_RESULT promhttp_handler(void *cls, struct MHD_Connection *connection, const char *url, const char *method,
                                   const char *version, const char *upload_data, size_t *upload_data_size,
                                   void **con_cls) {
  MHD_RESULT ret;
  (void)cls;
  (void)version;
  (void)upload_data;
  (void)upload_data_size;
  (void)con_cls;

  char *body = "not found";
  enum MHD_ResponseMemoryMode mode = MHD_RESPMEM_PERSISTENT;
  unsigned int status = MHD_HTTP_NOT_FOUND;

  if (strcmp(method, "GET") != 0) {
    status = MHD_HTTP_METHOD_NOT_ALLOWED;
    body = "method not allowed";
  } else if (strcmp(url, turn_params.prometheus_path) == 0) {
    prom_refresh_ratelimit_stats();
    turn_refresh_ebpf_stats();
    body = (char *)prom_collector_registry_bridge(PROM_COLLECTOR_REGISTRY_DEFAULT);
    if (body == NULL) {
      return MHD_NO;
    }
    mode = MHD_RESPMEM_MUST_FREE;
    status = MHD_HTTP_OK;
  } else if (strcmp(url, "/") == 0) {
    // Return 200 OK for root path as a health check
    body = "ok";
    mode = MHD_RESPMEM_PERSISTENT;
    status = MHD_HTTP_OK;
  }

  struct MHD_Response *response = MHD_create_response_from_buffer(strlen(body), body, mode);
  if (response == NULL) {
    if (mode == MHD_RESPMEM_MUST_FREE) {
      free(body);
    }
    ret = MHD_NO;
  } else {
    MHD_add_response_header(response, "Content-Type", "text/plain; version=0.0.4; charset=utf-8");
    ret = MHD_queue_response(connection, status, response);
    MHD_destroy_response(response);
  }
  return ret;
}

/* Read an entire file into a freshly malloc'd NUL-terminated buffer, or return
 * NULL on error. Used to load the PEM cert/key for the HTTPS metrics endpoint. */
static char *prom_read_file(const char *path) {
  FILE *f = fopen(path, "rb");
  if (f == NULL) {
    return NULL;
  }
  char *buf = NULL;
  if (fseek(f, 0, SEEK_END) == 0) {
    long size = ftell(f);
    if (size >= 0 && fseek(f, 0, SEEK_SET) == 0) {
      buf = turn_malloc((size_t)size + 1);
      if (buf != NULL) {
        if (fread(buf, 1, (size_t)size, f) != (size_t)size) {
          free(buf);
          buf = NULL;
        } else {
          buf[size] = '\0';
        }
      }
    }
  }
  fclose(f);
  return buf;
}

void start_prometheus_server(void) {
  if (!turn_params.prometheus) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "prometheus collector disabled, not started\n");
    return;
  }
  prom_collector_registry_default_init();
  turn_register_ebpf_metrics();

  const char *label[] = {"realm", NULL};
  size_t nlabels = 1;

  if (turn_params.prometheus_username_labels) {
    label[1] = "user";
    nlabels++;
  }

  // Create STUN counters
  stun_binding_request = prom_collector_registry_must_register_metric(
      prom_counter_new("stun_binding_request", "Incoming STUN Binding requests", 0, NULL));
  stun_binding_response = prom_collector_registry_must_register_metric(
      prom_counter_new("stun_binding_response", "Outgoing STUN Binding responses", 0, NULL));
  stun_binding_error = prom_collector_registry_must_register_metric(
      prom_counter_new("stun_binding_error", "STUN Binding errors", 0, NULL));

  turn_unauthenticated_401_requests = prom_collector_registry_must_register_metric(prom_counter_new(
      "turn_unauthenticated_401_requests", "UDP requests requiring a 401 Unauthorized response", 0, NULL));
  turn_unauthenticated_401_responses = prom_collector_registry_must_register_metric(
      prom_counter_new("turn_unauthenticated_401_responses", "UDP 401 Unauthorized responses emitted", 0, NULL));
  turn_unauthenticated_401_dropped_responses = prom_collector_registry_must_register_metric(prom_counter_new(
      "turn_unauthenticated_401_dropped_responses", "UDP 401 responses suppressed by DDoS mitigation", 0, NULL));
  turn_unauthenticated_401_would_drop_responses = prom_collector_registry_must_register_metric(
      prom_counter_new("turn_unauthenticated_401_would_drop_responses",
                       "UDP 401 responses the rate limit would suppress, sent in observe mode", 0, NULL));

  const char *causeLabel[] = {"cause"};
  turn_auth_credential_failures = prom_collector_registry_must_register_metric(
      prom_counter_new("turn_auth_credential_failures",
                       "Rejected authentications by cause: expired (time-limited username timestamp has passed; "
                       "rejected before integrity verification), integrity_mismatch (wrong credentials), or "
                       "not_found (unknown user)",
                       1, causeLabel));

  // 401 rate-limit hash-table health. Refreshed lazily at scrape time from the
  // lock-free table's self-instrumented counters (see prom_refresh_ratelimit_stats).
  turn_ratelimit_hash_collisions = prom_collector_registry_must_register_metric(
      prom_counter_new("turn_ratelimit_hash_collisions",
                       "401 rate-limit hash-bucket collisions (a source sharing another's live bucket)", 0, NULL));
  turn_ratelimit_occupied_buckets = prom_collector_registry_must_register_metric(prom_gauge_new(
      "turn_ratelimit_occupied_buckets", "401 rate-limit buckets currently tracking a live window", 0, NULL));
  turn_ratelimit_total_buckets = prom_collector_registry_must_register_metric(
      prom_gauge_new("turn_ratelimit_total_buckets", "401 rate-limit hash table capacity in buckets", 0, NULL));
  // Capacity is a compile-time constant; publish it once so occupancy can be
  // read as a utilization ratio in PromQL.
  prom_gauge_set(turn_ratelimit_total_buckets, (double)ratelimit_get_capacity(), NULL);

  // Create TURN traffic counter metrics
  turn_traffic_rcvp = prom_collector_registry_must_register_metric(
      prom_counter_new("turn_traffic_rcvp", "Represents finished sessions received packets", nlabels, label));
  turn_traffic_rcvb = prom_collector_registry_must_register_metric(
      prom_counter_new("turn_traffic_rcvb", "Represents finished sessions received bytes", nlabels, label));
  turn_traffic_sentp = prom_collector_registry_must_register_metric(
      prom_counter_new("turn_traffic_sentp", "Represents finished sessions sent packets", nlabels, label));
  turn_traffic_sentb = prom_collector_registry_must_register_metric(
      prom_counter_new("turn_traffic_sentb", "Represents finished sessions sent bytes", nlabels, label));

  // Create finished sessions traffic for peers counter metrics
  turn_traffic_peer_rcvp = prom_collector_registry_must_register_metric(
      prom_counter_new("turn_traffic_peer_rcvp", "Represents finished sessions peer received packets", nlabels, label));
  turn_traffic_peer_rcvb = prom_collector_registry_must_register_metric(
      prom_counter_new("turn_traffic_peer_rcvb", "Represents finished sessions peer received bytes", nlabels, label));
  turn_traffic_peer_sentp = prom_collector_registry_must_register_metric(
      prom_counter_new("turn_traffic_peer_sentp", "Represents finished sessions peer sent packets", nlabels, label));
  turn_traffic_peer_sentb = prom_collector_registry_must_register_metric(
      prom_counter_new("turn_traffic_peer_sentb", "Represents finished sessions peer sent bytes", nlabels, label));

  // Create total finished traffic counter metrics
  turn_total_traffic_rcvp = prom_collector_registry_must_register_metric(
      prom_counter_new("turn_total_traffic_rcvp", "Represents total finished sessions received packets", 0, NULL));
  turn_total_traffic_rcvb = prom_collector_registry_must_register_metric(
      prom_counter_new("turn_total_traffic_rcvb", "Represents total finished sessions received bytes", 0, NULL));
  turn_total_traffic_sentp = prom_collector_registry_must_register_metric(
      prom_counter_new("turn_total_traffic_sentp", "Represents total finished sessions sent packets", 0, NULL));
  turn_total_traffic_sentb = prom_collector_registry_must_register_metric(
      prom_counter_new("turn_total_traffic_sentb", "Represents total finished sessions sent bytes", 0, NULL));

  // Create total finished sessions traffic for peers counter metrics
  turn_total_traffic_peer_rcvp = prom_collector_registry_must_register_metric(prom_counter_new(
      "turn_total_traffic_peer_rcvp", "Represents total finished sessions peer received packets", 0, NULL));
  turn_total_traffic_peer_rcvb = prom_collector_registry_must_register_metric(prom_counter_new(
      "turn_total_traffic_peer_rcvb", "Represents total finished sessions peer received bytes", 0, NULL));
  turn_total_traffic_peer_sentp = prom_collector_registry_must_register_metric(prom_counter_new(
      "turn_total_traffic_peer_sentp", "Represents total finished sessions peer sent packets", 0, NULL));
  turn_total_traffic_peer_sentb = prom_collector_registry_must_register_metric(
      prom_counter_new("turn_total_traffic_peer_sentb", "Represents total finished sessions peer sent bytes", 0, NULL));

  // type is the client socket; protocol is tcp/udp (TLS is tcp, DTLS is udp);
  // family is the client address family (ipv4 or ipv6).
  const char *alloc_labels[] = {"type", "protocol", "family"};
  turn_total_allocations = prom_collector_registry_must_register_metric(prom_gauge_new(
      "turn_total_allocations", "Current allocations by client socket type, protocol, and IP family", 3, alloc_labels));
  // Packet counters
  packet_processed = prom_collector_registry_must_register_metric(
      prom_counter_new("turn_packet_processed", "Incoming packet processed", 0, NULL));
  write_dropped_packets = prom_collector_registry_must_register_metric(
      prom_counter_new("turn_udp_to_tcp_write_dropped_packets_total",
                       "Packets dropped at the TCP/TLS client output queue limit", 0, NULL));
  write_dropped_bytes = prom_collector_registry_must_register_metric(prom_counter_new(
      "turn_udp_to_tcp_write_dropped_bytes_total", "Bytes dropped at the TCP/TLS client output queue limit", 0, NULL));
  packet_dropped = prom_collector_registry_must_register_metric(
      prom_counter_new("turn_packet_dropped", "Incoming packet dropped", 0, NULL));

  // UDP recvmmsg/sendmmsg batching counters (Linux). Bumped once per syscall;
  // average batch size = rate(packets)/rate(calls) and rate(datagrams)/rate(flushes).
  turn_udp_recvmmsg_calls = prom_collector_registry_must_register_metric(
      prom_counter_new("turn_udp_recvmmsg_calls", "recvmmsg() syscalls that returned at least one datagram", 0, NULL));
  turn_udp_recvmmsg_packets = prom_collector_registry_must_register_metric(
      prom_counter_new("turn_udp_recvmmsg_packets", "Datagrams received via recvmmsg()", 0, NULL));
  turn_udp_sendmmsg_flushes = prom_collector_registry_must_register_metric(
      prom_counter_new("turn_udp_sendmmsg_flushes", "Egress batch flushes (sendmmsg/UDP-GSO)", 0, NULL));
  turn_udp_sendmmsg_datagrams = prom_collector_registry_must_register_metric(
      prom_counter_new("turn_udp_sendmmsg_datagrams", "Datagrams sent via egress batches", 0, NULL));
  turn_udp_sendmmsg_gso_datagrams = prom_collector_registry_must_register_metric(
      prom_counter_new("turn_udp_sendmmsg_gso_datagrams", "Datagrams coalesced via a single UDP-GSO sendmsg", 0, NULL));

  // some flags appeared first in microhttpd v0.9.53
  unsigned int flags = 0;
#if MHD_VERSION >= 0x00095300
  flags |= MHD_USE_ERROR_LOG;
#endif
  if (MHD_is_feature_supported(MHD_FEATURE_EPOLL)) {
#if MHD_VERSION >= 0x00095300
    flags |= MHD_USE_EPOLL_INTERNAL_THREAD;
#else
    flags |= MHD_USE_EPOLL_INTERNALLY_LINUX_ONLY; // old versions of microhttpd
#endif
    TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "prometheus exporter server will start using EPOLL\n");
  } else {
    flags |= MHD_USE_SELECT_INTERNALLY;
    // Select() will not work if all 1024 first file-descriptors are used.
    // In this case the prometheus server will be unreachable
    TURN_LOG_FUNC(TURN_LOG_LEVEL_WARNING, "prometheus exporter server will start using SELECT. "
                                          "The exporter might be unreachable on highly used servers\n");
  }

  // Optional HTTPS for the metrics endpoint. The cert/key buffers are kept for
  // the daemon's (process) lifetime, as libmicrohttpd references them.
  char *https_cert = NULL;
  char *https_key = NULL;
  if (turn_params.prometheus_tls) {
    const char *cert_path =
        turn_params.prometheus_cert_file[0] ? turn_params.prometheus_cert_file : turn_params.cert_file;
    const char *key_path =
        turn_params.prometheus_pkey_file[0] ? turn_params.prometheus_pkey_file : turn_params.pkey_file;
    if (!cert_path[0] || !key_path[0]) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "prometheus TLS requested but no certificate/key is configured "
                                          "(set --prometheus-cert/--prometheus-key or the server --cert/--pkey)\n");
      return;
    }
#if MHD_VERSION >= 0x00095300
    if (!MHD_is_feature_supported(MHD_FEATURE_TLS)) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "prometheus TLS requested but libmicrohttpd was built without TLS support\n");
      return;
    }
#endif
    https_cert = prom_read_file(cert_path);
    https_key = prom_read_file(key_path);
    if (https_cert == NULL || https_key == NULL) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "prometheus TLS: could not read certificate '%s' or key '%s'\n", cert_path,
                    key_path);
      free(https_cert);
      free(https_key);
      return;
    }
#if MHD_VERSION >= 0x00095300
    flags |= MHD_USE_TLS;
#else
    flags |= MHD_USE_SSL;
#endif
  }

  ioa_addr server_addr;
  addr_set_any(&server_addr);
  if (turn_params.prometheus_address[0]) {
    if (!turn_params.prometheus_addr.ss.sa_family) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "could not parse prometheus collector's server address\n");
      return;
    }
    addr_cpy(&server_addr, &turn_params.prometheus_addr);
    addr_set_port(&server_addr, turn_params.prometheus_port);

    if (is_ipv6_enabled() && server_addr.ss.sa_family == AF_INET6) {
      flags |= MHD_USE_IPv6;
    }
  } else {
    if (MHD_is_feature_supported(MHD_FEATURE_IPv6) && is_ipv6_enabled()) {
      flags |= MHD_USE_DUAL_STACK;
      server_addr.ss.sa_family = AF_INET6;
      server_addr.s6.sin6_port = htons((uint16_t)turn_params.prometheus_port);
    } else {
      server_addr.ss.sa_family = AF_INET;
      server_addr.s4.sin_port = htons((uint16_t)turn_params.prometheus_port);
    }
  }

  char addr[MAX_IOA_ADDR_STRING] = "";
  addr_to_string(&server_addr, addr);
  TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "prometheus exporter server will listen on %s (%s)\n", addr,
                turn_params.prometheus_tls ? "https" : "http");

  struct MHD_Daemon *daemon;
  if (turn_params.prometheus_tls) {
    daemon =
        MHD_start_daemon(flags, 0, NULL, NULL, &promhttp_handler, NULL, MHD_OPTION_LISTENING_ADDRESS_REUSE, 1,
                         MHD_OPTION_SOCK_ADDR, &server_addr, MHD_OPTION_CONNECTION_TIMEOUT, PROM_CONNECTION_TIMEOUT,
                         MHD_OPTION_PER_IP_CONNECTION_LIMIT, PROM_CONNECTIONS_PER_IP, MHD_OPTION_HTTPS_MEM_CERT,
                         https_cert, MHD_OPTION_HTTPS_MEM_KEY, https_key, MHD_OPTION_END);
  } else {
    daemon =
        MHD_start_daemon(flags, 0, NULL, NULL, &promhttp_handler, NULL, MHD_OPTION_LISTENING_ADDRESS_REUSE, 1,
                         MHD_OPTION_SOCK_ADDR, &server_addr, MHD_OPTION_CONNECTION_TIMEOUT, PROM_CONNECTION_TIMEOUT,
                         MHD_OPTION_PER_IP_CONNECTION_LIMIT, PROM_CONNECTIONS_PER_IP, MHD_OPTION_END);
  }
  if (daemon == NULL) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "could not start prometheus collector\n");
    free(https_cert);
    free(https_key);
    return;
  }

  TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "prometheus collector started successfully\n");
}

void prom_set_finished_traffic(const char *realm, const char *user, uint64_t rsvp, uint64_t rsvb, uint64_t sentp,
                               uint64_t sentb, bool peer) {
  if (turn_params.prometheus) {

    const char *label[] = {realm, NULL};
    if (turn_params.prometheus_username_labels) {
      label[1] = user;
    }

    if (peer) {
      prom_counter_add(turn_traffic_peer_rcvp, rsvp, label);
      prom_counter_add(turn_traffic_peer_rcvb, rsvb, label);
      prom_counter_add(turn_traffic_peer_sentp, sentp, label);
      prom_counter_add(turn_traffic_peer_sentb, sentb, label);

      prom_counter_add(turn_total_traffic_peer_rcvp, rsvp, NULL);
      prom_counter_add(turn_total_traffic_peer_rcvb, rsvb, NULL);
      prom_counter_add(turn_total_traffic_peer_sentp, sentp, NULL);
      prom_counter_add(turn_total_traffic_peer_sentb, sentb, NULL);
    } else {
      prom_counter_add(turn_traffic_rcvp, rsvp, label);
      prom_counter_add(turn_traffic_rcvb, rsvb, label);
      prom_counter_add(turn_traffic_sentp, sentp, label);
      prom_counter_add(turn_traffic_sentb, sentb, label);

      prom_counter_add(turn_total_traffic_rcvp, rsvp, NULL);
      prom_counter_add(turn_total_traffic_rcvb, rsvb, NULL);
      prom_counter_add(turn_total_traffic_sentp, sentp, NULL);
      prom_counter_add(turn_total_traffic_sentb, sentb, NULL);
    }
  }
}

/* L4 protocol of a client socket. TLS is tcp and DTLS is udp: the type label
 * already distinguishes the encrypted variants. */
static const char *prom_alloc_protocol(SOCKET_TYPE type) {
  if (is_tcp_socket(type) || type == TCP_SOCKET_PROXY) {
    return "tcp";
  }
  if (type == UDP_SOCKET || type == DTLS_SOCKET) {
    return "udp";
  }
  return "unknown";
}

static const char *prom_alloc_family(int family) {
  if (family == AF_INET) {
    return "ipv4";
  }
  if (family == AF_INET6) {
    return "ipv6";
  }
  return "unknown";
}

static void prom_alloc_labels(SOCKET_TYPE type, int family, const char **label) {
  label[0] = socket_type_name(type);
  label[1] = prom_alloc_protocol(type);
  label[2] = prom_alloc_family(family);
}

void prom_inc_allocation(SOCKET_TYPE type, int family) {
  if (turn_params.prometheus) {
    const char *label[3];
    prom_alloc_labels(type, family, label);
    prom_gauge_inc(turn_total_allocations, label);
  }
}

void prom_dec_allocation(SOCKET_TYPE type, int family) {
  if (turn_params.prometheus) {
    const char *label[3];
    prom_alloc_labels(type, family, label);
    prom_gauge_dec(turn_total_allocations, label);
  }
}

void prom_flush_udp_counters(const struct prom_udp_counter_deltas *d) {
  if (!turn_params.prometheus || !d) {
    return;
  }
  if (d->packets_processed) {
    prom_counter_add(packet_processed, (double)d->packets_processed, NULL);
  }
  if (d->packets_dropped) {
    prom_counter_add(packet_dropped, (double)d->packets_dropped, NULL);
  }
  if (d->write_dropped_packets) {
    prom_counter_add(write_dropped_packets, (double)d->write_dropped_packets, NULL);
  }
  if (d->write_dropped_bytes) {
    prom_counter_add(write_dropped_bytes, (double)d->write_dropped_bytes, NULL);
  }
  if (d->recvmmsg_calls) {
    prom_counter_add(turn_udp_recvmmsg_calls, (double)d->recvmmsg_calls, NULL);
  }
  if (d->recvmmsg_packets) {
    prom_counter_add(turn_udp_recvmmsg_packets, (double)d->recvmmsg_packets, NULL);
  }
  if (d->sendmmsg_flushes) {
    prom_counter_add(turn_udp_sendmmsg_flushes, (double)d->sendmmsg_flushes, NULL);
  }
  if (d->sendmmsg_datagrams) {
    prom_counter_add(turn_udp_sendmmsg_datagrams, (double)d->sendmmsg_datagrams, NULL);
  }
  if (d->sendmmsg_gso_datagrams) {
    prom_counter_add(turn_udp_sendmmsg_gso_datagrams, (double)d->sendmmsg_gso_datagrams, NULL);
  }
}

/* The 401 mitigation counters are bumped on the relay hot path (once per
 * unauthenticated UDP request -- the reflection surface, and the busiest path
 * under the very flood this feature mitigates). To keep the global prom_counter
 * locks off that path, each relay thread accumulates into lock-free
 * thread-local counters here and prom_flush_401_counters() pushes the deltas
 * once per second from the engine timer -- mirroring the UDP packet counters
 * (see prom_flush_udp_counters / maybe_flush_prom_counters). */
static TURN_THREAD_LOCAL uint64_t tl_401_requests, tl_401_requests_flushed;
static TURN_THREAD_LOCAL uint64_t tl_401_responses, tl_401_responses_flushed;
static TURN_THREAD_LOCAL uint64_t tl_401_dropped, tl_401_dropped_flushed;
static TURN_THREAD_LOCAL uint64_t tl_401_would_drop, tl_401_would_drop_flushed;

/* Auth-failure counters take the same lock-free thread-local path: a client holding a valid
 * nonce can drive them from every relay thread, so the prom registry lock stays off it. */
static TURN_THREAD_LOCAL uint64_t tl_auth_fail_expired, tl_auth_fail_expired_flushed;
static TURN_THREAD_LOCAL uint64_t tl_auth_fail_mismatch, tl_auth_fail_mismatch_flushed;
static TURN_THREAD_LOCAL uint64_t tl_auth_fail_not_found, tl_auth_fail_not_found_flushed;

void prom_inc_unauthenticated_401_request(void) {
  if (turn_params.prometheus) {
    tl_401_requests++;
  }
}

void prom_inc_unauthenticated_401_response(void) {
  if (turn_params.prometheus) {
    tl_401_responses++;
  }
}

void prom_inc_unauthenticated_401_dropped_response(void) {
  if (turn_params.prometheus) {
    tl_401_dropped++;
  }
}

void prom_inc_unauthenticated_reply_verdict(int err_code, turn_ratelimit_verdict verdict) {
  if (turn_params.prometheus && err_code == 401 && verdict == TURN_RATELIMIT_WOULD_SUPPRESS) {
    tl_401_would_drop++;
  }
}

void prom_flush_401_counters(void) {
  if (!turn_params.prometheus) {
    return;
  }
  uint64_t d;
  if ((d = tl_401_requests - tl_401_requests_flushed)) {
    prom_counter_add(turn_unauthenticated_401_requests, (double)d, NULL);
    tl_401_requests_flushed = tl_401_requests;
  }
  if ((d = tl_401_responses - tl_401_responses_flushed)) {
    prom_counter_add(turn_unauthenticated_401_responses, (double)d, NULL);
    tl_401_responses_flushed = tl_401_responses;
  }
  if ((d = tl_401_dropped - tl_401_dropped_flushed)) {
    prom_counter_add(turn_unauthenticated_401_dropped_responses, (double)d, NULL);
    tl_401_dropped_flushed = tl_401_dropped;
  }
  if ((d = tl_401_would_drop - tl_401_would_drop_flushed)) {
    prom_counter_add(turn_unauthenticated_401_would_drop_responses, (double)d, NULL);
    tl_401_would_drop_flushed = tl_401_would_drop;
  }
  if ((d = tl_auth_fail_expired - tl_auth_fail_expired_flushed)) {
    const char *label[] = {"expired"};
    prom_counter_add(turn_auth_credential_failures, (double)d, label);
    tl_auth_fail_expired_flushed = tl_auth_fail_expired;
  }
  if ((d = tl_auth_fail_mismatch - tl_auth_fail_mismatch_flushed)) {
    const char *label[] = {"integrity_mismatch"};
    prom_counter_add(turn_auth_credential_failures, (double)d, label);
    tl_auth_fail_mismatch_flushed = tl_auth_fail_mismatch;
  }
  if ((d = tl_auth_fail_not_found - tl_auth_fail_not_found_flushed)) {
    const char *label[] = {"not_found"};
    prom_counter_add(turn_auth_credential_failures, (double)d, label);
    tl_auth_fail_not_found_flushed = tl_auth_fail_not_found;
  }
}

void prom_inc_auth_credential_failure(turn_key_lookup_result cause) {
  if (turn_params.prometheus) {
    switch (cause) {
    case TURN_KEY_LOOKUP_EXPIRED:
      tl_auth_fail_expired++;
      break;
    case TURN_KEY_LOOKUP_INTEGRITY_MISMATCH:
      tl_auth_fail_mismatch++;
      break;
    default:
      tl_auth_fail_not_found++;
      break;
    }
  }
}

void prom_inc_stun_binding_request(void) {
  if (turn_params.prometheus) {
    prom_counter_add(stun_binding_request, 1, NULL);
  }
}

void prom_inc_stun_binding_response(void) {
  if (turn_params.prometheus) {
    prom_counter_add(stun_binding_response, 1, NULL);
  }
}

void prom_inc_stun_binding_error(void) {
  if (turn_params.prometheus) {
    prom_counter_add(stun_binding_error, 1, NULL);
  }
}

int is_ipv6_enabled(void) {
  int ret = 0;

#ifdef AF_INET6
  int fd = socket(AF_INET6, SOCK_STREAM, 0);
  if (fd == -1) {
    ret = errno != EAFNOSUPPORT;
  } else {
    ret = 1;
    close(fd);
  }
#endif /* AF_INET6 */

  return ret;
}

#else

void start_prometheus_server(void) {
  TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "turnserver compiled without prometheus support\n");
  return;
}

void prom_set_finished_traffic(const char *realm, const char *user, uint64_t rsvp, uint64_t rsvb, uint64_t sentp,
                               uint64_t sentb, bool peer) {
  UNUSED_ARG(realm);
  UNUSED_ARG(user);
  UNUSED_ARG(rsvp);
  UNUSED_ARG(rsvb);
  UNUSED_ARG(sentp);
  UNUSED_ARG(sentb);
  UNUSED_ARG(peer);
}

void prom_inc_allocation(SOCKET_TYPE type, int family) {
  UNUSED_ARG(type);
  UNUSED_ARG(family);
}

void prom_dec_allocation(SOCKET_TYPE type, int family) {
  UNUSED_ARG(type);
  UNUSED_ARG(family);
}

void prom_flush_udp_counters(const struct prom_udp_counter_deltas *d) { UNUSED_ARG(d); }

void prom_inc_unauthenticated_401_request(void) {}

void prom_inc_unauthenticated_401_response(void) {}

void prom_inc_unauthenticated_401_dropped_response(void) {}

void prom_inc_unauthenticated_reply_verdict(int err_code, turn_ratelimit_verdict verdict) {
  UNUSED_ARG(err_code);
  UNUSED_ARG(verdict);
}

void prom_inc_auth_credential_failure(turn_key_lookup_result cause) { UNUSED_ARG(cause); }

void prom_flush_401_counters(void) {}

#endif /* TURN_NO_PROMETHEUS */
