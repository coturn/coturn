/* SPDX-License-Identifier: BSD-3-Clause
 * Exercise output queue admission, drop accounting and 64-bit traffic reporting.
 * Redis and Prometheus are captured locally; no servers or sockets are needed.
 */
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <unity.h>

static void capture_log(const char *format, ...);
#define TURN_LOG_FUNC(level, ...) capture_log(__VA_ARGS__)
#include "ns_ioalib_engine_impl.c"

turn_params_t turn_params;
static struct prom_udp_counter_deltas flushed;
static unsigned int drop_logs;

void prom_flush_401_counters(void) {}
void prom_flush_udp_counters(const struct prom_udp_counter_deltas *d) { flushed = *d; }

static ioa_engine engine;
static turn_turnserver server;
static ts_ur_super_session session;
static char peer_log[1024];
static char peer_traffic[256];
static char peer_total[256];
static char client_total[256];
static uint64_t prom_values[2][4];
static unsigned int prom_calls;
static const uint64_t big = UINT64_C(4294967296);

static void capture_log(const char *format, ...) {
  if (strstr(format, "TCP/TLS client write limit")) {
    ++drop_logs;
  }
  if (strncmp(format, "peer usage:", 11) == 0) {
    va_list args;
    va_start(args, format);
    vsnprintf(peer_log, sizeof(peer_log), format, args);
    va_end(args);
  }
}

void send_message_to_redis(redis_context_handle rch, const char *command, const char *key, const char *format, ...) {
  UNUSED_ARG(rch);
  TEST_ASSERT_TRUE(strcmp(command, "publish") == 0 || strcmp(command, "del") == 0);
  char *dest = NULL;
  if (strstr(key, "/total_traffic/peer")) {
    dest = peer_total;
  } else if (strstr(key, "/total_traffic")) {
    dest = client_total;
  } else if (strstr(key, "/traffic/peer")) {
    dest = peer_traffic;
  }
  if (dest) {
    va_list args;
    va_start(args, format);
    vsnprintf(dest, 256, format, args);
    va_end(args);
  }
}

void prom_set_finished_traffic(const char *realm, const char *user, uint64_t rsvp, uint64_t rsvb, uint64_t sentp,
                               uint64_t sentb, bool peer) {
  TEST_ASSERT_EQUAL_STRING(session.realm_options.name[0] ? session.realm_options.name : NULL, realm);
  TEST_ASSERT_EQUAL_STRING("test", user);
  prom_values[peer][0] = rsvp;
  prom_values[peer][1] = rsvb;
  prom_values[peer][2] = sentp;
  prom_values[peer][3] = sentb;
  ++prom_calls;
}

ioa_engine_handle turn_server_get_engine(turn_turnserver *s) {
  TEST_ASSERT_EQUAL_PTR(&server, s);
  return &engine;
}
turn_time_t get_turn_server_time(turn_turnserver *s) {
  UNUSED_ARG(s);
  return session.start_time + 10;
}
int report_turn_session_info(turn_turnserver *s, ts_ur_super_session *ss, int force_invalid) {
  UNUSED_ARG(s);
  UNUSED_ARG(force_invalid);
  TEST_ASSERT_EQUAL_PTR(&session, ss);
  return 0;
}
const turn_dbdriver_t *get_dbdriver(void) { return NULL; }
void prom_dec_allocation(SOCKET_TYPE type, int family) {
  UNUSED_ARG(type);
  UNUSED_ARG(family);
}
void decrement_global_allocation_count(void) {}

void setUp(void) {
  memset(&engine, 0, sizeof(engine));
  memset(&flushed, 0, sizeof(flushed));
  turn_params.udp_to_tcp_write_limit = UDP_TO_TCP_WRITE_LIMIT_DEFAULT;
  turn_params.prometheus = false;
  drop_logs = 0;
  memset(&server, 0, sizeof(server));
  memset(&session, 0, sizeof(session));
  memset(prom_values, 0, sizeof(prom_values));
  prom_calls = 0;
  peer_log[0] = peer_traffic[0] = peer_total[0] = client_total[0] = '\0';
  engine.verbose = TURN_VERBOSE_NORMAL;
  session.server = &server;
  session.alloc.owner = &session;
  session.start_time = 100;
  strcpy((char *)session.username, "test");
}
void tearDown(void) {}

static void test_peer_usage_preserves_64_bit_counters(void) {
  session.peer_received_packets = big + 1;
  session.peer_received_bytes = big + 2;
  session.peer_sent_packets = big + 3;
  session.peer_sent_bytes = big + 4;
  session.t_peer_received_packets = big;
  session.t_peer_received_bytes = big;
  session.t_peer_sent_packets = big;
  session.t_peer_sent_bytes = big;
  session.t_received_bytes = big + 5;
  session.t_sent_bytes = big + 6;

  turn_report_session_usage(&session, 1);

  TEST_ASSERT_EQUAL_STRING("rcvp=4294967297, rcvb=4294967298, sentp=4294967299, sentb=4294967300", peer_traffic);
  TEST_ASSERT_NOT_NULL(strstr(peer_log, "rp=4294967297, rb=4294967298, sp=4294967299, sb=4294967300"));
  TEST_ASSERT_EQUAL_UINT64(2 * big + 1, session.t_peer_received_packets);
  TEST_ASSERT_EQUAL_UINT64(2 * big + 2, session.t_peer_received_bytes);
  TEST_ASSERT_EQUAL_UINT64(2 * big + 3, session.t_peer_sent_packets);
  TEST_ASSERT_EQUAL_UINT64(2 * big + 4, session.t_peer_sent_bytes);
  TEST_ASSERT_EQUAL_UINT32((2 * big + 2) / 10, session.peer_received_rate);
  TEST_ASSERT_EQUAL_UINT32((2 * big + 4) / 10, session.peer_sent_rate);
  TEST_ASSERT_EQUAL_UINT32((2 * big + 2) / 10 + (2 * big + 4) / 10, session.peer_total_rate);
  TEST_ASSERT_EQUAL_UINT32((big + 5) / 10, session.received_rate);
  TEST_ASSERT_EQUAL_UINT32((big + 6) / 10, session.sent_rate);
  TEST_ASSERT_EQUAL_UINT32((big + 5) / 10 + (big + 6) / 10, session.total_rate);
  TEST_ASSERT_EQUAL_UINT64(0, session.peer_received_packets);
  TEST_ASSERT_EQUAL_UINT64(0, session.peer_received_bytes);
  TEST_ASSERT_EQUAL_UINT64(0, session.peer_sent_packets);
  TEST_ASSERT_EQUAL_UINT64(0, session.peer_sent_bytes);

  /* A second interval adds to, rather than replacing or truncating, totals. */
  session.peer_received_packets = 1;
  session.peer_received_bytes = 2;
  session.peer_sent_packets = 3;
  session.peer_sent_bytes = 4;
  turn_report_session_usage(&session, 1);
  TEST_ASSERT_EQUAL_UINT64(2 * big + 2, session.t_peer_received_packets);
  TEST_ASSERT_EQUAL_UINT64(2 * big + 4, session.t_peer_received_bytes);
  TEST_ASSERT_EQUAL_UINT64(2 * big + 6, session.t_peer_sent_packets);
  TEST_ASSERT_EQUAL_UINT64(2 * big + 8, session.t_peer_sent_bytes);
}

static void check_finished_traffic(void) {
  session.t_received_packets = big + 1;
  session.t_received_bytes = big + 2;
  session.t_sent_packets = big + 3;
  session.t_sent_bytes = big + 4;
  session.t_peer_received_packets = 2 * big + 1;
  session.t_peer_received_bytes = 2 * big + 2;
  session.t_peer_sent_packets = 2 * big + 3;
  session.t_peer_sent_bytes = 2 * big + 4;

  turn_report_allocation_delete(&session.alloc, UDP_SOCKET);

  TEST_ASSERT_EQUAL_STRING("rcvp=4294967297, rcvb=4294967298, sentp=4294967299, sentb=4294967300", client_total);
  TEST_ASSERT_EQUAL_STRING("rcvp=8589934593, rcvb=8589934594, sentp=8589934595, sentb=8589934596", peer_total);
  TEST_ASSERT_EQUAL_UINT(2, prom_calls);
  for (unsigned int i = 0; i < 4; ++i) {
    TEST_ASSERT_EQUAL_UINT64(big + i + 1, prom_values[0][i]);
    TEST_ASSERT_EQUAL_UINT64(2 * big + i + 1, prom_values[1][i]);
  }
}
static void test_finished_traffic_without_realm(void) { check_finished_traffic(); }
static void test_finished_traffic_with_realm(void) {
  strcpy(session.realm_options.name, "example.org");
  check_finished_traffic();
}

static void test_write_limit_boundaries(void) {
  const size_t limit = UDP_TO_TCP_WRITE_LIMIT_DEFAULT;
  TEST_ASSERT_EQUAL_UINT(131072, limit);
  TEST_ASSERT_TRUE(write_buffer_has_capacity(limit - 1201, 1200, limit));
  TEST_ASSERT_FALSE(write_buffer_has_capacity(limit - 1200, 1200, limit));
  TEST_ASSERT_FALSE(write_buffer_has_capacity(0, limit + 1, limit));
  TEST_ASSERT_FALSE(write_buffer_has_capacity(limit, 0, limit));
  TEST_ASSERT_FALSE(write_buffer_has_capacity(SIZE_MAX, 1, limit));
  TEST_ASSERT_FALSE(write_buffer_has_capacity(1, SIZE_MAX, limit));
}

static void send_frame(ioa_socket *s, bool expected_skip) {
  ioa_network_buffer_handle nbh = ioa_network_buffer_allocate(&engine);
  memset(ioa_network_buffer_data(nbh), 0, 1200);
  ioa_network_buffer_set_size(nbh, 1200);
  int skip = 0;
  TEST_ASSERT_EQUAL_INT(1200, send_data_from_ioa_socket_nbh(s, NULL, nbh, TTL_IGNORE, TOS_IGNORE, &skip));
  TEST_ASSERT_EQUAL_INT(expected_skip, skip);
}

/* Stall a real libevent output queue by withholding event loop dispatch.
 * This makes the exact drop point independent of kernel buffers and RTT. */
static void check_stalled_client(SOCKET_TYPE type, size_t limit) {
  struct event_base *base = event_base_new();
  TEST_ASSERT_NOT_NULL(base);
  ioa_socket s = {0};
  s.e = &engine;
  s.magic = SOCKET_MAGIC;
  s.connected = true;
  s.st = type;
  s.sat = CLIENT_SOCKET;
  s.default_ttl = s.default_tos = -1;
  turn_params.udp_to_tcp_write_limit = limit;
#if TLS_SUPPORTED
  if (type == TLS_SOCKET) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_method());
    TEST_ASSERT_NOT_NULL(ctx);
    SSL *ssl = SSL_new(ctx);
    SSL_CTX_free(ctx);
    TEST_ASSERT_NOT_NULL(ssl);
    s.bev = bufferevent_openssl_socket_new(base, -1, ssl, BUFFEREVENT_SSL_CONNECTING, BEV_OPT_CLOSE_ON_FREE);
  } else
#endif
  {
    s.bev = bufferevent_socket_new(base, -1, 0);
  }
  TEST_ASSERT_NOT_NULL(s.bev);
  struct evbuffer *out = bufferevent_get_output(s.bev);
  const size_t frames = (limit - 1) / 1200;
  for (size_t i = 0; i < frames; ++i) {
    send_frame(&s, false);
  }
  send_frame(&s, true);
  send_frame(&s, true);
  TEST_ASSERT_EQUAL_UINT(frames * 1200, evbuffer_get_length(out));
  TEST_ASSERT_EQUAL_UINT(0, drop_logs);
  turn_params.prometheus = true;
  maybe_flush_prom_counters(&engine);
  TEST_ASSERT_EQUAL_UINT64(2, flushed.write_dropped_packets);
  TEST_ASSERT_EQUAL_UINT64(2400, flushed.write_dropped_bytes);
  TEST_ASSERT_EQUAL_UINT(1, drop_logs);
  maybe_flush_prom_counters(&engine);
  TEST_ASSERT_EQUAL_UINT64(0, flushed.write_dropped_packets);
  TEST_ASSERT_EQUAL_UINT64(0, flushed.write_dropped_bytes);
  TEST_ASSERT_EQUAL_UINT(1, drop_logs);

  /* Simulate a completed transport write, then check that sending resumes. */
  TEST_ASSERT_EQUAL_INT(0, evbuffer_unfreeze(out, 1));
  TEST_ASSERT_EQUAL_INT(0, evbuffer_drain(out, 1200));
  TEST_ASSERT_EQUAL_INT(0, evbuffer_freeze(out, 1));
  send_frame(&s, false);
  TEST_ASSERT_EQUAL_UINT(frames * 1200, evbuffer_get_length(out));
  turn_params.prometheus = false;
  send_frame(&s, true);
  maybe_flush_prom_counters(&engine);
  TEST_ASSERT_EQUAL_UINT(2, drop_logs);
  TEST_ASSERT_EQUAL_UINT64(0, engine.write_dropped_packets);

  /* Bandwidth rejection must not increment the queue counters. */
  session.bps = 1;
  s.session = &session;
  send_frame(&s, true);
  TEST_ASSERT_EQUAL_UINT64(0, engine.write_dropped_packets);

  s.sat = TCP_CLIENT_DATA_SOCKET;
  TEST_ASSERT_TRUE(is_socket_writeable(&s, 1200, CHECK_CLIENT_WRITE));
  TEST_ASSERT_EQUAL_INT(limit < BUFFEREVENT_MAX_TCP_TO_TCP_WRITE,
                        is_socket_writeable(&s, 1200, CHECK_RELAY_BACKPRESSURE));
  s.sat = TCP_RELAY_DATA_SOCKET;
  TEST_ASSERT_TRUE(is_socket_writeable(&s, 1200, CHECK_CLIENT_WRITE));
  s.sat = HTTP_CLIENT_SOCKET;
  TEST_ASSERT_FALSE(is_socket_writeable(&s, 1200, CHECK_CLIENT_WRITE));
  s.sat = CLIENT_SOCKET;
  s.st = UDP_SOCKET;
  TEST_ASSERT_TRUE(is_socket_writeable(&s, 1200, CHECK_CLIENT_WRITE));
  s.st = DTLS_SOCKET;
  TEST_ASSERT_TRUE(is_socket_writeable(&s, 1200, CHECK_CLIENT_WRITE));
  bufferevent_free(s.bev);
  event_base_free(base);
  while (engine.bufs.head) {
    pop_elem_from_buffer_list(&engine.bufs);
  }
}

static void test_previous_write_limit(void) { check_stalled_client(TCP_SOCKET, 32768); }
static void test_stalled_tcp_client(void) { check_stalled_client(TCP_SOCKET, UDP_TO_TCP_WRITE_LIMIT_DEFAULT); }
#if TLS_SUPPORTED
static void test_stalled_tls_client(void) { check_stalled_client(TLS_SOCKET, 256U << 10); }
#endif

int main(void) {
  UNITY_BEGIN();
  RUN_TEST(test_write_limit_boundaries);
  RUN_TEST(test_previous_write_limit);
  RUN_TEST(test_stalled_tcp_client);
#if TLS_SUPPORTED
  RUN_TEST(test_stalled_tls_client);
#endif
  RUN_TEST(test_peer_usage_preserves_64_bit_counters);
  RUN_TEST(test_finished_traffic_without_realm);
  RUN_TEST(test_finished_traffic_with_realm);
  return UNITY_END();
}
