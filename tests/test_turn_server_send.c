/*
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * https://opensource.org/license/bsd-3-clause
 *
 * Unit-test harness for the TURN server core, src/server/ns_turn_server.c,
 * plus its first tests: Send indication peer-address selection.
 *
 * ns_turn_server.c is written against the abstract ioa_* interface in
 * src/server/ns_turn_ioalib.h, which src/apps/relay implements with real
 * sockets, libevent timers and a database. That interface is the seam this
 * harness uses: the functional stubs below stand in for the relay, so the
 * server core runs in-process with no socket, no event loop and no I/O, and a
 * test can hand it a STUN message and inspect exactly what it decided to
 * relay. Everything the tested paths never touch is an abort()ing link stub in
 * test_turn_server_stubs.c.
 *
 * ns_turn_server.c is compiled into this translation unit (the same pattern
 * test_alt_server_list.c uses for netengine.c) because the per-method handlers
 * are static.
 *
 * Adding a test for another method: build the request with the client library
 * as make_send_indication() does, call the handler, and assert on
 * sent_capture / the session state. A handler that reaches a path currently
 * covered by an abort() stub will abort with the symbol name, which tells you
 * which stub to promote from test_turn_server_stubs.c to a functional one
 * here.
 */

#include <unity.h>

#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

/* The server core logs through this instead of the default logger, so a test
 * can assert on a log line. ns_turn_utils.h keeps a TURN_LOG_FUNC that is
 * already defined. */
static void test_log(const char *format, ...);
#define TURN_LOG_FUNC(level, ...) test_log(__VA_ARGS__)

#include "ns_turn_server.c"

static char last_log[1024];

static void test_log(const char *format, ...) {
  va_list args;
  va_start(args, format);
  vsnprintf(last_log, sizeof(last_log), format, args);
  va_end(args);
}

/* ---------------------------------------------------------------- *
 * Network buffers                                                   *
 * ---------------------------------------------------------------- */

/* Mirrors the offset/coffset arithmetic of the real stun_buffer_list_elem in
 * src/apps/relay/ns_ioalib_engine_impl.c, so the DATA-payload offset handling
 * in handle_turn_send() is exercised as it is in production rather than
 * simplified away. */
typedef struct {
  uint8_t buf[65536];
  size_t len;
  uint16_t offset;
  uint8_t coffset;
} test_buffer;

static test_buffer test_nbh;
static turn_time_t reported_lifetime;

uint8_t *ioa_network_buffer_data(ioa_network_buffer_handle nbh) {
  test_buffer *b = (test_buffer *)nbh;
  return b->buf + b->offset - b->coffset;
}

size_t ioa_network_buffer_get_size(ioa_network_buffer_handle nbh) {
  if (!nbh) {
    return 0;
  }
  return ((test_buffer *)nbh)->len;
}

void ioa_network_buffer_set_size(ioa_network_buffer_handle nbh, size_t len) { ((test_buffer *)nbh)->len = len; }

void ioa_network_buffer_add_offset_size(ioa_network_buffer_handle nbh, uint16_t offset, uint8_t coffset, size_t len) {
  test_buffer *b = (test_buffer *)nbh;
  b->len = len;
  b->offset = (uint16_t)(b->offset + offset);
  b->coffset = (uint8_t)(b->coffset + coffset);
}

void ioa_network_buffer_header_init(ioa_network_buffer_handle nbh) { UNUSED_ARG(nbh); }

size_t ioa_network_buffer_get_capacity_udp(void) { return sizeof(test_nbh.buf); }

ioa_network_buffer_handle ioa_network_buffer_allocate(ioa_engine_handle e) {
  UNUSED_ARG(e);
  return &test_nbh;
}

/* Clear the length so reads after release fail deterministically. */
void ioa_network_buffer_delete(ioa_engine_handle e, ioa_network_buffer_handle nbh) {
  UNUSED_ARG(e);
  if (nbh) {
    ((test_buffer *)nbh)->len = 0;
  }
}

/* ---------------------------------------------------------------- *
 * Relay socket                                                      *
 * ---------------------------------------------------------------- */

/* Allocation promotion accesses udp_pending_slot directly on the client. */
static ioa_socket relay_socket_v4, client_socket_v4;
static ioa_socket_handle mobility_detached;
static bool mobility_register_fails;
static unsigned mobility_detached_closes;
static ts_ur_super_session *mobility_attached;

int get_ioa_socket_address_family(const ioa_socket_handle s) { return s->family; }

SOCKET_TYPE get_ioa_socket_type(const ioa_socket_handle s) { return s->st; }

int ioa_socket_tobeclosed(const ioa_socket_handle s) { return s->tobeclosed; }

void set_ioa_socket_tobeclosed(ioa_socket_handle s) { s->tobeclosed = 1; }

static ioa_socket_handle closed_after_flush;
void turn_close_ioa_socket_after_flush(ioa_socket_handle s) { closed_after_flush = s; }

ioa_socket_handle detach_ioa_socket(ioa_socket_handle s) {
  UNUSED_ARG(s);
  return mobility_detached;
}

int register_callback_on_ioa_socket(ioa_engine_handle e, ioa_socket_handle s, int event_type, ioa_net_event_handler cb,
                                    void *ctx, int clean_preexisting) {
  UNUSED_ARG(e);
  UNUSED_ARG(event_type);
  UNUSED_ARG(cb);
  UNUSED_ARG(ctx);
  UNUSED_ARG(clean_preexisting);
  if (s == &relay_socket_v4) {
    return 0;
  }
  return s == mobility_detached && !mobility_register_fails ? 0 : -1;
}

void set_ioa_socket_session(ioa_socket_handle s, ts_ur_super_session *session) {
  s->session = session;
  if (s == mobility_detached) {
    mobility_attached = session;
  }
}

void set_ioa_socket_sub_session(ioa_socket_handle s, tcp_connection *tc) { s->sub_session = tc; }

void set_ioa_socket_app_type(ioa_socket_handle s, SOCKET_APP_TYPE sat) { s->sat = sat; }

SOCKET_APP_TYPE get_ioa_socket_app_type(ioa_socket_handle s) {
  UNUSED_ARG(s);
  return CLIENT_SOCKET;
}

ioa_addr *get_remote_addr_from_ioa_socket(ioa_socket_handle s) {
  UNUSED_ARG(s);
  static ioa_addr src;
  src.ss.sa_family = AF_INET;
  return &src;
}

ioa_addr *get_local_addr_from_ioa_socket(ioa_socket_handle s) {
  UNUSED_ARG(s);
  static ioa_addr local;
  local.ss.sa_family = AF_INET;
  return &local;
}

void stun_report_binding(void *session, STUN_PROMETHEUS_METRIC_TYPE type) {
  UNUSED_ARG(session);
  UNUSED_ARG(type);
}

/* A fixture session lives on the stack. Observe the close without freeing it. */
static unsigned deferred_closes;
static ts_ur_super_session ss;
static unsigned timer_deletes;
static unsigned timer_sets;
static unsigned watchdog_sets;
static bool timer_create_fails;
static int timer_interval;
static int watchdog_interval;
static int timer_token;
static get_username_resume_cb pending_resume;
static uint64_t pending_id;

ioa_timer_handle set_ioa_timer(ioa_engine_handle e, int secs, int ms, ioa_timer_event_handler cb, void *ctx,
                               int persist, const char *txt) {
  UNUSED_ARG(e);
  UNUSED_ARG(ms);
  UNUSED_ARG(persist);
  UNUSED_ARG(txt);
  ++timer_sets;
  timer_interval = secs;
  if (cb == client_to_be_allocated_timeout_handler && ctx == &ss) {
    ++watchdog_sets;
    watchdog_interval = secs;
  }
  return timer_create_fails ? NULL : &timer_token;
}

void delete_ioa_timer(ioa_timer_handle th) {
  UNUSED_ARG(th);
  ++timer_deletes;
}
void close_ioa_socket_after_processing_if_necessary(ioa_socket_handle s) {
  if (ioa_socket_tobeclosed(s)) {
    ++deferred_closes;
    if (s == mobility_detached) {
      close_ioa_socket(s);
    }
  }
}

/* What the server decided to relay, captured instead of sent. */
static struct {
  int calls;
  bool skip;
  ioa_addr dest;
  size_t len;
  uint8_t payload[1500];
  ioa_socket_handle s;
  int ttl;
  int tos;
  int df;
} sent_capture;

int send_data_from_ioa_socket_nbh(ioa_socket_handle s, ioa_addr *dest_addr, ioa_network_buffer_handle nbh, int ttl,
                                  int tos, int *skip) {
  sent_capture.calls++;
  sent_capture.s = s;
  sent_capture.ttl = ttl;
  sent_capture.tos = tos;
  if (dest_addr) {
    addr_cpy(&(sent_capture.dest), dest_addr);
  }
  sent_capture.len = ioa_network_buffer_get_size(nbh);
  if (sent_capture.len > sizeof(sent_capture.payload)) {
    sent_capture.len = sizeof(sent_capture.payload);
  }
  memcpy(sent_capture.payload, ioa_network_buffer_data(nbh), sent_capture.len);
  if (skip) {
    *skip = sent_capture.skip;
  }
  /* The real send takes ownership of nbh and releases it. */
  ioa_network_buffer_delete(NULL, nbh);
  return (int)sent_capture.len;
}

int set_df_on_ioa_socket(ioa_socket_handle s, int value) {
  UNUSED_ARG(s);
  sent_capture.df = value;
  return 0;
}

void turn_report_session_usage(void *session, int force_invalid) {
  UNUSED_ARG(session);
  UNUSED_ARG(force_invalid);
}

/* Reached from clear_allocation() in tearDown(). The relay socket is a plain
 * struct here, so tearing it down is a no-op. */
void turn_report_allocation_delete(void *a, SOCKET_TYPE socket_type) {
  UNUSED_ARG(a);
  UNUSED_ARG(socket_type);
}

void clear_ioa_socket_session_if(ioa_socket_handle s, void *ss_arg) {
  UNUSED_ARG(s);
  UNUSED_ARG(ss_arg);
}

void close_ioa_socket(ioa_socket_handle s) {
  if (s == mobility_detached) {
    ++mobility_detached_closes;
    turn_udp_pending_release(&s->udp_pending_slot);
  }
}

/* is_multiplex_peer_udp_relay() short-circuits on !server->multiplex_peer_mode,
 * so this is only reached if a test opts into multiplex-peer mode. */
ioa_socket_handle mp_get_socket(ioa_engine_handle e, int family) {
  UNUSED_ARG(e);
  UNUSED_ARG(family);
  return NULL;
}

/* Engine-wide peer access lists, consulted by good_peer_addr() on the
 * CreatePermission and ChannelBind paths. Empty unless a test publishes one. */
static const ip_range_list_t *engine_whitelist;
static const ip_range_list_t *engine_blacklist;

/* Runs as the denied-list lock is released. A test uses it to stand in for the
 * refresh thread, which replaces the list once no reader holds the lock. */
static void (*on_blacklist_unlock)(void);

const ip_range_list_t *ioa_get_whitelist(ioa_engine_handle e) {
  UNUSED_ARG(e);
  return engine_whitelist;
}

const ip_range_list_t *ioa_get_blacklist(ioa_engine_handle e) {
  UNUSED_ARG(e);
  return engine_blacklist;
}

void ioa_lock_whitelist(ioa_engine_handle e) { UNUSED_ARG(e); }
void ioa_unlock_whitelist(ioa_engine_handle e) { UNUSED_ARG(e); }
void ioa_lock_blacklist(ioa_engine_handle e) { UNUSED_ARG(e); }
void ioa_unlock_blacklist(ioa_engine_handle e) {
  UNUSED_ARG(e);
  if (on_blacklist_unlock) {
    on_blacklist_unlock();
  }
}

static bool peer_is_own_service;

bool ioa_is_own_service(const ioa_addr *addr) {
  UNUSED_ARG(addr);
  return peer_is_own_service;
}

/* ---------------------------------------------------------------- *
 * Realms                                                            *
 * ---------------------------------------------------------------- */

/* Stands in for the realm table in userdb.c: answers with options named after
 * the realm asked for, and records the name so a test can tell whether the
 * server core consulted the table at all. */
static char last_realm_lookup[STUN_MAX_REALM_SIZE + 1];

void get_realm_options_by_name(char *realm, realm_options_t *ro) {
  snprintf(last_realm_lookup, sizeof(last_realm_lookup), "%s", realm);
  memset(ro, 0, sizeof(*ro));
  snprintf(ro->name, sizeof(ro->name), "%s", realm);
}

void get_default_realm_options(realm_options_t *ro) {
  memset(ro, 0, sizeof(*ro));
  snprintf(ro->name, sizeof(ro->name), "%s", "north.gov");
}

/* ---------------------------------------------------------------- *
 * Fixture                                                           *
 * ---------------------------------------------------------------- */

static turn_turnserver server;

/* Response buffer for the handlers that build one. Separate from test_nbh so a
 * test can inspect request and response independently. */
static test_buffer response_nbh;

/* Backing storage for the turn_turnserver fields that are pointers to config
 * values. good_peer_addr() and update_turn_permission_lifetime() dereference
 * these unconditionally. */
static bool allow_loopback_peers;
static bool no_multicast_peers;
static vint permission_lifetime;
static vint channel_lifetime;

/* TTL presented on the incoming datagram; a test lowers it to reach the
 * TTL-exhausted path. */
static int recv_ttl;

/* Number of comprehension-required attributes the handler could not process,
 * recorded so a test can assert on the 420 path. */
static uint16_t last_ua_num;

#define PEER_A "127.0.0.1"
#define PEER_B "127.0.0.2"
#define PEER_PORT_A (4000)
#define PEER_PORT_B (5000)

static void make_addr(ioa_addr *addr, const char *ip, uint16_t port) {
  TEST_ASSERT_EQUAL_INT(0, make_ioa_addr((const uint8_t *)ip, port, addr));
}

void setUp(void) {
  memset(&server, 0, sizeof(server));
  memset(&ss, 0, sizeof(ss));
  memset(&sent_capture, 0, sizeof(sent_capture));
  memset(&test_nbh, 0, sizeof(test_nbh));
  reported_lifetime = 0;
  memset(&response_nbh, 0, sizeof(response_nbh));
  memset(last_log, 0, sizeof(last_log));
  timer_deletes = timer_sets = 0;
  watchdog_sets = 0;
  timer_create_fails = false;
  timer_interval = 0;
  watchdog_interval = 0;
  pending_resume = NULL;
  pending_id = 0;
  mobility_detached = NULL;
  mobility_register_fails = false;
  mobility_detached_closes = 0;
  mobility_attached = NULL;
  engine_whitelist = NULL;
  engine_blacklist = NULL;
  on_blacklist_unlock = NULL;
  memset(last_realm_lookup, 0, sizeof(last_realm_lookup));

  memset(&relay_socket_v4, 0, sizeof(relay_socket_v4));
  memset(&client_socket_v4, 0, sizeof(client_socket_v4));
  relay_socket_v4.family = AF_INET;
  relay_socket_v4.st = UDP_SOCKET;
  relay_socket_v4.tobeclosed = false;
  client_socket_v4.family = AF_INET;
  client_socket_v4.st = UDP_SOCKET;
  client_socket_v4.tobeclosed = false;

  server.dont_fragment = DONT_FRAGMENT_UNSUPPORTED;
  server.ct = TURN_CREDENTIALS_NONE;

  /* The tests relay to 127.0.0.x, which good_peer_addr() rejects by default. */
  allow_loopback_peers = true;
  no_multicast_peers = false;
  server.allow_loopback_peers = &allow_loopback_peers;
  server.no_multicast_peers = &no_multicast_peers;

  permission_lifetime = STUN_DEFAULT_PERMISSION_LIFETIME;
  channel_lifetime = STUN_DEFAULT_CHANNEL_LIFETIME;
  server.permission_lifetime = &permission_lifetime;
  server.channel_lifetime = &channel_lifetime;

  recv_ttl = 64;
  last_ua_num = 0;

  /* update_turn_permission_lifetime() reaches the server through the session. */
  ss.server = &server;
  ss.client_socket = (ioa_socket_handle)&client_socket_v4;

  init_allocation(&ss, &(ss.alloc), NULL);
  set_allocation_valid(&(ss.alloc), true);
  ss.alloc.relay_sessions[ALLOC_INDEX(AF_INET)].s = (ioa_socket_handle)&relay_socket_v4;
}

void tearDown(void) { clear_allocation(&(ss.alloc), UDP_SOCKET); }

static void add_permission(const char *ip, uint16_t port) {
  ioa_addr addr;
  make_addr(&addr, ip, port);
  TEST_ASSERT_NOT_NULL(allocation_add_permission(&(ss.alloc), &addr));
}

/* Incremental message builder over the fixture buffer, so a test can compose an
 * attribute sequence a conformant client would never send. */
static size_t msg_len;

static void msg_begin(uint16_t method, bool indication) {
  msg_len = 0;
  if (indication) {
    stun_init_indication_str(method, test_nbh.buf, &msg_len);
  } else {
    stun_init_request_str(method, test_nbh.buf, &msg_len);
  }
}

static void msg_add_peer(const ioa_addr *peer) {
  TEST_ASSERT_TRUE(stun_attr_add_addr_str(test_nbh.buf, &msg_len, STUN_ATTRIBUTE_XOR_PEER_ADDRESS, peer));
}

static void msg_add_data(const uint8_t *payload, size_t payload_len) {
  TEST_ASSERT_TRUE(stun_attr_add_str(test_nbh.buf, &msg_len, STUN_ATTRIBUTE_DATA, payload, (int)payload_len));
}

static void msg_add_dont_fragment(void) {
  TEST_ASSERT_TRUE(stun_attr_add_str(test_nbh.buf, &msg_len, STUN_ATTRIBUTE_DONT_FRAGMENT, NULL, 0));
}

static void msg_add_channel_number(uint16_t chnum) {
  TEST_ASSERT_TRUE(stun_attr_add_channel_number_str(test_nbh.buf, &msg_len, chnum));
}

static void msg_finish(void) {
  test_nbh.len = msg_len;
  test_nbh.offset = 0;
  test_nbh.coffset = 0;
}

/* Builds a Send indication carrying peer_count XOR-PEER-ADDRESS attributes
 * followed by a DATA attribute, and loads it into the fixture buffer. */
static void make_send_indication(const ioa_addr *peers, size_t peer_count, const uint8_t *payload, size_t payload_len) {
  msg_begin(STUN_METHOD_SEND, true);
  for (size_t i = 0; i < peer_count; ++i) {
    msg_add_peer(&(peers[i]));
  }
  msg_add_data(payload, payload_len);
  msg_finish();
}

/* Drives handle_turn_send() over the fixture buffer and returns its err_code
 * (0 when the indication was accepted). */
static int run_send(void) {
  ioa_net_data in_buffer;
  memset(&in_buffer, 0, sizeof(in_buffer));
  in_buffer.nbh = &test_nbh;
  in_buffer.recv_ttl = recv_ttl;
  in_buffer.recv_tos = 0;

  int err_code = 0;
  const uint8_t *reason = NULL;
  uint16_t unknown_attrs[MAX_NUMBER_OF_UNKNOWN_ATTRS];
  uint16_t ua_num = 0;
  memset(unknown_attrs, 0, sizeof(unknown_attrs));

  TEST_ASSERT_EQUAL_INT(0, handle_turn_send(&server, &ss, &err_code, &reason, unknown_attrs, &ua_num, &in_buffer));
  last_ua_num = ua_num;
  return err_code;
}

/* Drives handle_turn_create_permission() over the fixture buffer. Returns the
 * err_code; resp_constructed reports whether a success response was built. */
static int run_create_permission(int *resp_constructed) {
  ioa_net_data in_buffer;
  memset(&in_buffer, 0, sizeof(in_buffer));
  in_buffer.nbh = &test_nbh;
  in_buffer.recv_ttl = recv_ttl;

  stun_tid tid;
  memset(&tid, 0, sizeof(tid));
  stun_tid_from_message_str(test_nbh.buf, test_nbh.len, &tid);

  int err_code = 0;
  int constructed = 0;
  const uint8_t *reason = NULL;
  uint16_t unknown_attrs[MAX_NUMBER_OF_UNKNOWN_ATTRS];
  uint16_t ua_num = 0;
  memset(unknown_attrs, 0, sizeof(unknown_attrs));

  handle_turn_create_permission(&server, &ss, &tid, &constructed, &err_code, &reason, unknown_attrs, &ua_num,
                                &in_buffer, &response_nbh);
  last_ua_num = ua_num;
  if (resp_constructed) {
    *resp_constructed = constructed;
  }
  return err_code;
}

/* Drives handle_turn_channel_bind() over the fixture buffer. Returns the
 * err_code; resp_constructed reports whether a success response was built. */
static int run_channel_bind(int *resp_constructed) {
  ioa_net_data in_buffer;
  memset(&in_buffer, 0, sizeof(in_buffer));
  in_buffer.nbh = &test_nbh;
  in_buffer.recv_ttl = recv_ttl;

  stun_tid tid;
  memset(&tid, 0, sizeof(tid));
  stun_tid_from_message_str(test_nbh.buf, test_nbh.len, &tid);

  int err_code = 0;
  int constructed = 0;
  const uint8_t *reason = NULL;
  uint16_t unknown_attrs[MAX_NUMBER_OF_UNKNOWN_ATTRS];
  uint16_t ua_num = 0;
  memset(unknown_attrs, 0, sizeof(unknown_attrs));

  handle_turn_channel_bind(&server, &ss, &tid, &constructed, &err_code, &reason, unknown_attrs, &ua_num, &in_buffer,
                           &response_nbh);
  last_ua_num = ua_num;
  if (resp_constructed) {
    *resp_constructed = constructed;
  }
  return err_code;
}

static bool has_permission(const char *ip, uint16_t port) {
  ioa_addr addr;
  make_addr(&addr, ip, port);
  return allocation_get_permission(&(ss.alloc), &addr) != NULL;
}

/* ---------------------------------------------------------------- *
 * Tests                                                             *
 * ---------------------------------------------------------------- */

/* Harness sanity: the ordinary one-peer case must relay the DATA payload
 * verbatim to the peer named by the single XOR-PEER-ADDRESS. */
static void test_send_relays_payload_to_the_permitted_peer(void) {
  ioa_addr peer;
  make_addr(&peer, PEER_A, PEER_PORT_A);
  add_permission(PEER_A, PEER_PORT_A);

  const uint8_t payload[] = {0xde, 0xad, 0xbe, 0xef, 0x01};
  make_send_indication(&peer, 1, payload, sizeof(payload));

  TEST_ASSERT_EQUAL_INT(0, run_send());
  TEST_ASSERT_EQUAL_INT(1, sent_capture.calls);
  TEST_ASSERT_TRUE(addr_eq(&peer, &(sent_capture.dest)));
  TEST_ASSERT_EQUAL_size_t(sizeof(payload), sent_capture.len);
  TEST_ASSERT_EQUAL_MEMORY(payload, sent_capture.payload, sizeof(payload));
  /* RFC 8656 Section 11.2: the relayed datagram carries the received TTL minus one. */
  TEST_ASSERT_EQUAL_INT(63, sent_capture.ttl);
}

/* RFC 8489 Section 14: only the first occurrence of a repeated attribute needs
 * to be processed. The peer that receives the data must therefore be the one
 * named first, whatever follows it. */
static void test_send_uses_first_of_duplicate_peer_addresses(void) {
  ioa_addr peers[2];
  make_addr(&(peers[0]), PEER_A, PEER_PORT_A);
  make_addr(&(peers[1]), PEER_B, PEER_PORT_B);
  add_permission(PEER_A, PEER_PORT_A);
  add_permission(PEER_B, PEER_PORT_B);

  const uint8_t payload[] = {0x11, 0x22, 0x33, 0x44};
  make_send_indication(peers, 2, payload, sizeof(payload));

  TEST_ASSERT_EQUAL_INT(0, run_send());
  TEST_ASSERT_EQUAL_INT(1, sent_capture.calls);
  TEST_ASSERT_TRUE(addr_eq(&(peers[0]), &(sent_capture.dest)));
  TEST_ASSERT_FALSE(addr_eq(&(peers[1]), &(sent_capture.dest)));
  TEST_ASSERT_EQUAL_MEMORY(payload, sent_capture.payload, sizeof(payload));
}

/* The permission check applies to the address actually used, so a trailing
 * permitted address cannot smuggle data past a first address that has none. */
static void test_send_is_dropped_when_only_a_later_peer_is_permitted(void) {
  ioa_addr peers[2];
  make_addr(&(peers[0]), PEER_A, PEER_PORT_A);
  make_addr(&(peers[1]), PEER_B, PEER_PORT_B);
  add_permission(PEER_B, PEER_PORT_B);

  const uint8_t payload[] = {0x55, 0x66};
  make_send_indication(peers, 2, payload, sizeof(payload));

  TEST_ASSERT_EQUAL_INT(0, run_send());
  TEST_ASSERT_EQUAL_INT(0, sent_capture.calls);
}

/* Six repetitions, to show the choice is the first occurrence rather than an
 * artifact of pairwise ordering. */
static void test_send_uses_first_of_many_duplicate_peer_addresses(void) {
  ioa_addr peers[6];
  make_addr(&(peers[0]), PEER_A, PEER_PORT_A);
  add_permission(PEER_A, PEER_PORT_A);
  for (size_t i = 1; i < 6; ++i) {
    make_addr(&(peers[i]), PEER_B, (uint16_t)(PEER_PORT_B + i));
    add_permission(PEER_B, (uint16_t)(PEER_PORT_B + i));
  }

  const uint8_t payload[] = {0x77};
  make_send_indication(peers, 6, payload, sizeof(payload));

  TEST_ASSERT_EQUAL_INT(0, run_send());
  TEST_ASSERT_EQUAL_INT(1, sent_capture.calls);
  TEST_ASSERT_TRUE(addr_eq(&(peers[0]), &(sent_capture.dest)));
}

/* RFC 8656 Section 11.2: a Send indication without XOR-PEER-ADDRESS is
 * discarded. */
static void test_send_without_peer_address_is_discarded(void) {
  const uint8_t payload[] = {0x88, 0x99};
  make_send_indication(NULL, 0, payload, sizeof(payload));

  TEST_ASSERT_EQUAL_INT(400, run_send());
  TEST_ASSERT_EQUAL_INT(0, sent_capture.calls);
}

/* RFC 8656 Section 11.2: Send indications do not install permissions, so an
 * unpermitted peer is silently dropped rather than answered. */
static void test_send_to_unpermitted_peer_is_dropped_without_error(void) {
  ioa_addr peer;
  make_addr(&peer, PEER_A, PEER_PORT_A);

  const uint8_t payload[] = {0xaa};
  make_send_indication(&peer, 1, payload, sizeof(payload));

  TEST_ASSERT_EQUAL_INT(0, run_send());
  TEST_ASSERT_EQUAL_INT(0, sent_capture.calls);
  TEST_ASSERT_NULL(allocation_get_permission(&(ss.alloc), &peer));
}

/* A permission covers the peer IP regardless of port. Even with that
 * permission, a Send indication must not reach the relay socket at port 0. */
static void test_send_to_permitted_peer_port_zero_is_dropped(void) {
  ioa_addr peer;
  make_addr(&peer, PEER_A, 0);
  add_permission(PEER_A, PEER_PORT_A);
  const uint8_t payload[] = {0xaa};
  make_send_indication(&peer, 1, payload, sizeof(payload));

  TEST_ASSERT_EQUAL_INT(400, run_send());
  TEST_ASSERT_EQUAL_INT(0, sent_capture.calls);
  TEST_ASSERT_EQUAL_UINT64(0, ss.peer_sent_packets);
}

static void test_send_uses_first_zero_port_peer_without_falling_through(void) {
  ioa_addr peers[2];
  make_addr(&peers[0], PEER_A, 0);
  make_addr(&peers[1], PEER_A, PEER_PORT_A);
  add_permission(PEER_A, PEER_PORT_A);
  const uint8_t payload[] = {0xbb};
  make_send_indication(peers, 2, payload, sizeof(payload));

  TEST_ASSERT_EQUAL_INT(400, run_send());
  TEST_ASSERT_EQUAL_INT(0, sent_capture.calls);
}

/* RFC 8656 Section 11.2: the DATA attribute is allowed to carry zero bytes. */
static void test_send_relays_zero_length_data(void) {
  ioa_addr peer;
  make_addr(&peer, PEER_A, PEER_PORT_A);
  add_permission(PEER_A, PEER_PORT_A);

  msg_begin(STUN_METHOD_SEND, true);
  msg_add_peer(&peer);
  msg_add_data(NULL, 0);
  msg_finish();

  TEST_ASSERT_EQUAL_INT(0, run_send());
  TEST_ASSERT_EQUAL_INT(1, sent_capture.calls);
  TEST_ASSERT_TRUE(addr_eq(&peer, &(sent_capture.dest)));
  TEST_ASSERT_EQUAL_size_t(0, sent_capture.len);
}

/* RFC 8656 Section 11.2: a Send indication must carry a DATA attribute, and one
 * that does not is discarded. */
static void test_send_without_data_is_discarded(void) {
  ioa_addr peer;
  make_addr(&peer, PEER_A, PEER_PORT_A);
  add_permission(PEER_A, PEER_PORT_A);

  msg_begin(STUN_METHOD_SEND, true);
  msg_add_peer(&peer);
  msg_finish();

  TEST_ASSERT_EQUAL_INT(400, run_send());
  TEST_ASSERT_EQUAL_INT(0, sent_capture.calls);
}

/* RFC 8489 Section 14: a repeated DATA attribute is not an error - the first
 * occurrence is relayed and the duplicate ignored, as for XOR-PEER-ADDRESS. */
static void test_send_uses_first_of_duplicate_data(void) {
  ioa_addr peer;
  make_addr(&peer, PEER_A, PEER_PORT_A);
  add_permission(PEER_A, PEER_PORT_A);

  const uint8_t first[] = {0x01, 0x02};
  const uint8_t second[] = {0x03, 0x04};
  msg_begin(STUN_METHOD_SEND, true);
  msg_add_peer(&peer);
  msg_add_data(first, sizeof(first));
  msg_add_data(second, sizeof(second));
  msg_finish();

  TEST_ASSERT_EQUAL_INT(0, run_send());
  TEST_ASSERT_EQUAL_INT(1, sent_capture.calls);
  TEST_ASSERT_EQUAL_size_t(sizeof(first), sent_capture.len);
  TEST_ASSERT_EQUAL_MEMORY(first, sent_capture.payload, sizeof(first));
}

/* RFC 8656 Section 14.9 (DONT-FRAGMENT is comprehension-required): a server
 * that cannot set DF reports it as an unknown attribute, and the indication is
 * not relayed. */
static void test_send_dont_fragment_is_unknown_when_unsupported(void) {
  ioa_addr peer;
  make_addr(&peer, PEER_A, PEER_PORT_A);
  add_permission(PEER_A, PEER_PORT_A);

  const uint8_t payload[] = {0xab};
  server.dont_fragment = DONT_FRAGMENT_UNSUPPORTED;
  msg_begin(STUN_METHOD_SEND, true);
  msg_add_peer(&peer);
  msg_add_dont_fragment();
  msg_add_data(payload, sizeof(payload));
  msg_finish();

  TEST_ASSERT_EQUAL_INT(420, run_send());
  TEST_ASSERT_EQUAL_UINT16(1, last_ua_num);
  TEST_ASSERT_EQUAL_INT(0, sent_capture.calls);
}

/* RFC 8656 Section 11.2: when the server supports it, DONT-FRAGMENT sets the DF
 * bit on the relayed datagram. */
static void test_send_dont_fragment_sets_df_when_supported(void) {
  ioa_addr peer;
  make_addr(&peer, PEER_A, PEER_PORT_A);
  add_permission(PEER_A, PEER_PORT_A);

  const uint8_t payload[] = {0xcd};
  server.dont_fragment = DONT_FRAGMENT_SUPPORTED;
  msg_begin(STUN_METHOD_SEND, true);
  msg_add_peer(&peer);
  msg_add_dont_fragment();
  msg_add_data(payload, sizeof(payload));
  msg_finish();

  TEST_ASSERT_EQUAL_INT(0, run_send());
  TEST_ASSERT_EQUAL_INT(1, sent_capture.calls);
  TEST_ASSERT_EQUAL_INT(1, sent_capture.df);
}

/* RFC 6062 Section 5.3: Send and Data indications are not used with a TCP
 * allocation. */
static void test_send_over_a_tcp_relay_is_rejected(void) {
  ioa_addr peer;
  make_addr(&peer, PEER_A, PEER_PORT_A);
  add_permission(PEER_A, PEER_PORT_A);

  const uint8_t payload[] = {0x01};
  make_send_indication(&peer, 1, payload, sizeof(payload));
  ss.is_tcp_relay = true;

  TEST_ASSERT_EQUAL_INT(403, run_send());
  TEST_ASSERT_EQUAL_INT(0, sent_capture.calls);
}

/* A session whose allocation has gone away relays nothing, and says nothing:
 * an indication has no response to carry an error. */
static void test_send_without_a_valid_allocation_is_dropped(void) {
  ioa_addr peer;
  make_addr(&peer, PEER_A, PEER_PORT_A);
  add_permission(PEER_A, PEER_PORT_A);

  const uint8_t payload[] = {0x01};
  make_send_indication(&peer, 1, payload, sizeof(payload));
  set_allocation_valid(&(ss.alloc), false);

  TEST_ASSERT_EQUAL_INT(0, run_send());
  TEST_ASSERT_EQUAL_INT(0, sent_capture.calls);
}

/* The relayed datagram carries the received TTL minus one, so a datagram that
 * arrives with the TTL already exhausted is dropped rather than relayed with a
 * negative value. */
static void test_send_with_exhausted_ttl_is_dropped(void) {
  ioa_addr peer;
  make_addr(&peer, PEER_A, PEER_PORT_A);
  add_permission(PEER_A, PEER_PORT_A);

  const uint8_t payload[] = {0x01};
  make_send_indication(&peer, 1, payload, sizeof(payload));
  recv_ttl = 0;

  TEST_ASSERT_EQUAL_INT(0, run_send());
  TEST_ASSERT_EQUAL_INT(0, sent_capture.calls);
}

/* RFC 8656 Section 9.2: a CreatePermission request may carry several
 * XOR-PEER-ADDRESS attributes, and a permission is installed for each. This is
 * why CreatePermission counts addresses where Send takes only the first. */
static void test_create_permission_installs_every_peer_address(void) {
  ioa_addr peers[3];
  make_addr(&(peers[0]), PEER_A, PEER_PORT_A);
  make_addr(&(peers[1]), PEER_B, PEER_PORT_B);
  make_addr(&(peers[2]), PEER_B, (uint16_t)(PEER_PORT_B + 1));

  msg_begin(STUN_METHOD_CREATE_PERMISSION, false);
  for (size_t i = 0; i < 3; ++i) {
    msg_add_peer(&(peers[i]));
  }
  msg_finish();

  int resp_constructed = 0;
  TEST_ASSERT_EQUAL_INT(0, run_create_permission(&resp_constructed));
  TEST_ASSERT_EQUAL_INT(1, resp_constructed);
  TEST_ASSERT_TRUE(has_permission(PEER_A, PEER_PORT_A));
  TEST_ASSERT_TRUE(has_permission(PEER_B, PEER_PORT_B));
}

/* RFC 8656 Section 9.2: a permission covers the peer's IP address only, so one
 * created for a given port also admits traffic on another. The permission
 * hashtable keys on the address without the port, so this holds end to end
 * rather than resting on the handler zeroing the port. */
static void test_create_permission_ignores_the_port(void) {
  ioa_addr peer;
  make_addr(&peer, PEER_A, PEER_PORT_A);

  msg_begin(STUN_METHOD_CREATE_PERMISSION, false);
  msg_add_peer(&peer);
  msg_finish();

  TEST_ASSERT_EQUAL_INT(0, run_create_permission(NULL));
  TEST_ASSERT_TRUE(has_permission(PEER_A, (uint16_t)(PEER_PORT_A + 1234)));
}

/* A CreatePermission naming no peer at all is malformed. */
static void test_create_permission_without_peer_address_is_rejected(void) {
  msg_begin(STUN_METHOD_CREATE_PERMISSION, false);
  msg_finish();

  TEST_ASSERT_EQUAL_INT(400, run_create_permission(NULL));
}

#define DENIED_RANGE "10.0.0.0-10.255.255.255"

static ip_range_t denied_range;
static const ip_range_list_t denied_list = {&denied_range, 1};

/* update_white_and_black_lists() frees the list it swaps out. Scrubbing the
 * entry models that memory being reused, without the test reading freed
 * memory itself. */
static void refresh_denied_list(void) { memset(denied_range.str, '#', sizeof(denied_range.str) - 1); }

/* The engine-wide denied list belongs to the refresh thread as soon as its
 * lock is released, so the range named in the denial log line has to be read
 * while the lock is still held. */
static void test_create_permission_reads_the_denied_range_under_the_lock(void) {
  ioa_addr min;
  ioa_addr max;
  ioa_addr peer;
  make_addr(&min, "10.0.0.0", 0);
  make_addr(&max, "10.255.255.255", 0);
  make_addr(&peer, "10.1.2.3", PEER_PORT_A);

  memset(&denied_range, 0, sizeof(denied_range));
  snprintf(denied_range.str, sizeof(denied_range.str), "%s", DENIED_RANGE);
  ioa_addr_range_set(&(denied_range.enc), &min, &max);
  engine_blacklist = &denied_list;
  on_blacklist_unlock = refresh_denied_list;

  msg_begin(STUN_METHOD_CREATE_PERMISSION, false);
  msg_add_peer(&peer);
  msg_finish();

  TEST_ASSERT_EQUAL_INT(403, run_create_permission(NULL));
  TEST_ASSERT_NOT_NULL(strstr(last_log, DENIED_RANGE));
}

static void test_create_permission_ipv6_allow_does_not_override_ipv4_deny(void) {
  ioa_addr min = {0}, max = {0}, peer = {0};
  ip_range_t allowed_range = {0};
  ip_range_t blocked_range = {0};
  ip_range_list_t allowed_list = {&allowed_range, 1};
  ip_range_list_t blocked_list = {&blocked_range, 1};

  make_addr(&min, "10.0.0.0", 0);
  make_addr(&max, "10.255.255.255", 0);
  ioa_addr_range_set(&blocked_range.enc, &min, &max);
  server.ip_whitelist = &allowed_list;
  server.ip_blacklist = &blocked_list;

  make_addr(&peer, "10.1.2.3", PEER_PORT_A);
  const char *ipv6_max[] = {"::ffff", "2001:db8::ffff", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "::"};
  for (size_t i = 0; i < sizeof(ipv6_max) / sizeof(ipv6_max[0]); ++i) {
    make_addr(&min, "::", 0);
    make_addr(&max, ipv6_max[i], 0);
    ioa_addr_range_set(&allowed_range.enc, &min, &max);
    msg_begin(STUN_METHOD_CREATE_PERMISSION, false);
    msg_add_peer(&peer);
    msg_finish();
    TEST_ASSERT_EQUAL_INT_MESSAGE(403, run_create_permission(NULL), ipv6_max[i]);
  }

  make_addr(&min, "0.0.0.0", 0);
  ioa_addr_range_set(&allowed_range.enc, &min, &min);
  msg_begin(STUN_METHOD_CREATE_PERMISSION, false);
  msg_add_peer(&peer);
  msg_finish();
  TEST_ASSERT_EQUAL_INT(403, run_create_permission(NULL));
}

static void test_create_permission_ipv6_deny_does_not_block_ipv4(void) {
  ioa_addr min = {0}, max = {0}, peer = {0};
  ip_range_t blocked_range = {0};
  ip_range_list_t blocked_list = {&blocked_range, 1};
  make_addr(&min, "::", 0);
  make_addr(&max, "::ffff", 0);
  ioa_addr_range_set(&blocked_range.enc, &min, &max);
  server.ip_blacklist = &blocked_list;

  make_addr(&peer, "10.1.2.3", PEER_PORT_A);
  msg_begin(STUN_METHOD_CREATE_PERMISSION, false);
  msg_add_peer(&peer);
  msg_finish();
  TEST_ASSERT_EQUAL_INT(0, run_create_permission(NULL));
}

static void test_embedded_ipv4_peer_does_not_use_ipv6_allow_to_bypass_ipv4_deny(void) {
  ioa_addr min = {0}, max = {0}, peer = {0};
  ip_range_t allowed_range = {0}, blocked_range = {0};
  ip_range_list_t allowed_list = {&allowed_range, 1}, blocked_list = {&blocked_range, 1};
  const char *encodings[] = {"::ffff:10.1.2.3", "::10.1.2.3", "2002:a01:203::", "64:ff9b::a01:203"};

  make_addr(&min, "::", 0);
  make_addr(&max, "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", 0);
  ioa_addr_range_set(&allowed_range.enc, &min, &max);
  make_addr(&min, "10.0.0.0", 0);
  make_addr(&max, "10.255.255.255", 0);
  ioa_addr_range_set(&blocked_range.enc, &min, &max);
  server.ip_whitelist = &allowed_list;
  server.ip_blacklist = &blocked_list;

  for (size_t i = 0; i < sizeof(encodings) / sizeof(encodings[0]); ++i) {
    make_addr(&peer, encodings[i], PEER_PORT_A);
    TEST_ASSERT_FALSE_MESSAGE(good_peer_addr(&server, NULL, &peer, ss.id), encodings[i]);
  }

  server.ip_whitelist = NULL;
  engine_whitelist = &allowed_list;
  for (size_t i = 0; i < sizeof(encodings) / sizeof(encodings[0]); ++i) {
    make_addr(&peer, encodings[i], PEER_PORT_A);
    TEST_ASSERT_FALSE_MESSAGE(good_peer_addr(&server, NULL, &peer, ss.id), encodings[i]);
  }

  make_addr(&min, "10.1.2.3", 0);
  ioa_addr_range_set(&allowed_range.enc, &min, &min);
  make_addr(&peer, "::ffff:10.1.2.3", PEER_PORT_A);
  TEST_ASSERT_TRUE(good_peer_addr(&server, NULL, &peer, ss.id));
}

/* A channel number in the strict RFC 8656 Section 12 range. */
#define TEST_CHANNEL_NUMBER (0x4001)

/* Harness sanity for the ChannelBind path: one peer address binds that peer to
 * the channel and a success response is built. */
static void test_channel_bind_binds_the_peer_address(void) {
  ioa_addr peer;
  make_addr(&peer, PEER_A, PEER_PORT_A);

  msg_begin(STUN_METHOD_CHANNEL_BIND, false);
  msg_add_channel_number(TEST_CHANNEL_NUMBER);
  msg_add_peer(&peer);
  msg_finish();

  int constructed = 0;
  TEST_ASSERT_EQUAL_INT(0, run_channel_bind(&constructed));
  TEST_ASSERT_TRUE(constructed);

  ch_info *chn = allocation_get_ch_info(&(ss.alloc), TEST_CHANNEL_NUMBER);
  TEST_ASSERT_NOT_NULL(chn);
  TEST_ASSERT_TRUE(addr_eq(&peer, &(chn->peer_addr)));
}

/* RFC 8656 Section 5: for any request other than Allocate, a 5-tuple that
 * does not identify an existing allocation is rejected with 437 (Allocation
 * Mismatch). A ChannelBind received after its allocation expires reports
 * that rather than falling through to the generic Bad Request response. */
static void test_channel_bind_without_a_valid_allocation_reports_mismatch(void) {
  ioa_addr peer;
  make_addr(&peer, PEER_A, PEER_PORT_A);

  msg_begin(STUN_METHOD_CHANNEL_BIND, false);
  msg_add_channel_number(TEST_CHANNEL_NUMBER);
  msg_add_peer(&peer);
  msg_finish();
  set_allocation_valid(&(ss.alloc), false);

  int constructed = 0;
  TEST_ASSERT_EQUAL_INT(437, run_channel_bind(&constructed));
  TEST_ASSERT_FALSE(constructed);
}

/* RFC 8489 Section 14: only the first occurrence of a repeated attribute needs
 * to be processed. A channel binds to exactly one peer, so the first
 * XOR-PEER-ADDRESS must win however many follow it - otherwise the bound peer
 * is attribute-order dependent. */
static void test_channel_bind_uses_first_of_duplicate_peer_addresses(void) {
  ioa_addr peers[2];
  make_addr(&(peers[0]), PEER_A, PEER_PORT_A);
  make_addr(&(peers[1]), PEER_B, PEER_PORT_B);

  msg_begin(STUN_METHOD_CHANNEL_BIND, false);
  msg_add_channel_number(TEST_CHANNEL_NUMBER);
  msg_add_peer(&(peers[0]));
  msg_add_peer(&(peers[1]));
  msg_finish();

  TEST_ASSERT_EQUAL_INT(0, run_channel_bind(NULL));

  ch_info *chn = allocation_get_ch_info(&(ss.alloc), TEST_CHANNEL_NUMBER);
  TEST_ASSERT_NOT_NULL(chn);
  TEST_ASSERT_TRUE(addr_eq(&(peers[0]), &(chn->peer_addr)));
  TEST_ASSERT_FALSE(addr_eq(&(peers[1]), &(chn->peer_addr)));
}

/* The permission installed alongside the channel follows the same first-wins
 * choice, so a trailing address cannot open a permission of its own. */
static void test_channel_bind_permits_only_the_first_peer(void) {
  ioa_addr peers[2];
  make_addr(&(peers[0]), PEER_A, PEER_PORT_A);
  make_addr(&(peers[1]), PEER_B, PEER_PORT_B);

  msg_begin(STUN_METHOD_CHANNEL_BIND, false);
  msg_add_channel_number(TEST_CHANNEL_NUMBER);
  msg_add_peer(&(peers[0]));
  msg_add_peer(&(peers[1]));
  msg_finish();

  TEST_ASSERT_EQUAL_INT(0, run_channel_bind(NULL));
  TEST_ASSERT_TRUE(has_permission(PEER_A, PEER_PORT_A));
  TEST_ASSERT_FALSE(has_permission(PEER_B, PEER_PORT_B));
}

/* Long-term credentials the fixture session authenticated with, as
 * check_stun_auth() leaves them on the session after a successful Allocate. */
#define SESSION_USER "alice"
#define SESSION_REALM "north.gov"
#define SESSION_NONCE "0123456789abcdef"
#define OTHER_REALM "south.gov"

static hmackey_t session_key;
static vint stale_nonce;

static void authenticate_session(void) {
  server.ct = TURN_CREDENTIALS_LONG_TERM;
  stale_nonce = 0;
  server.stale_nonce = &stale_nonce;

  snprintf(ss.realm_options.name, sizeof(ss.realm_options.name), "%s", SESSION_REALM);
  snprintf((char *)ss.username, sizeof(ss.username), "%s", SESSION_USER);
  snprintf((char *)ss.nonce, sizeof(ss.nonce), "%s", SESSION_NONCE);

  TEST_ASSERT_TRUE(stun_produce_integrity_key_str((const uint8_t *)SESSION_USER, (const uint8_t *)SESSION_REALM,
                                                  (const uint8_t *)"secret", session_key, SHATYPE_DEFAULT));
  memcpy(ss.hmackey, session_key, sizeof(hmackey_t));
  ss.hmackey_set = 1;
}

/* Builds a ConnectionBind request signed with the session's key, naming
 * `realm` in its REALM attribute, and loads it into the fixture buffer. */
static void make_connection_bind(const char *realm) {
  const uint8_t connection_id[4] = {0x01, 0x02, 0x03, 0x04};
  msg_begin(STUN_METHOD_CONNECTION_BIND, false);
  TEST_ASSERT_TRUE(
      stun_attr_add_str(test_nbh.buf, &msg_len, STUN_ATTRIBUTE_CONNECTION_ID, connection_id, sizeof(connection_id)));
  TEST_ASSERT_TRUE(stun_attr_add_integrity_by_key_str(test_nbh.buf, &msg_len, (const uint8_t *)SESSION_USER,
                                                      (const uint8_t *)realm, session_key, ss.nonce, SHATYPE_DEFAULT));
  msg_finish();
}

/* Drives check_stun_auth() over the fixture buffer for `method`. Returns the
 * err_code; message_integrity reports whether the request authenticated. */
static int run_check_stun_auth(uint16_t method, int *message_integrity) {
  ioa_net_data in_buffer;
  memset(&in_buffer, 0, sizeof(in_buffer));
  in_buffer.nbh = &test_nbh;
  in_buffer.recv_ttl = recv_ttl;

  stun_tid tid;
  memset(&tid, 0, sizeof(tid));
  stun_tid_from_message_str(test_nbh.buf, test_nbh.len, &tid);

  int err_code = 0;
  int resp_constructed = 0;
  int integrity = 0;
  int postpone_reply = 0;
  const uint8_t *reason = NULL;

  check_stun_auth(&server, &ss, &tid, &resp_constructed, &err_code, &reason, &in_buffer, &response_nbh, method,
                  &integrity, &postpone_reply, 0);
  if (message_integrity) {
    *message_integrity = integrity;
  }
  return err_code;
}

static void check_allocate_credentials(const char *realm, hmackey_t key, int expected_error) {
  msg_begin(STUN_METHOD_ALLOCATE, false);
  TEST_ASSERT_TRUE(stun_attr_add_integrity_by_key_str(test_nbh.buf, &msg_len, (const uint8_t *)SESSION_USER,
                                                      (const uint8_t *)realm, key, ss.nonce, SHATYPE_DEFAULT));
  msg_finish();
  int integrity = 0;
  TEST_ASSERT_EQUAL_INT(expected_error, run_check_stun_auth(STUN_METHOD_ALLOCATE, &integrity));
  TEST_ASSERT_EQUAL_INT(expected_error == 0, integrity);
}

static void test_origin_realm_change_discards_cached_credentials(void) {
  authenticate_session();
  memset(ss.pwd, 'x', sizeof(ss.pwd));
  realm_options_t options = ss.realm_options;
  snprintf(options.name, sizeof(options.name), "%s", OTHER_REALM);
  apply_origin_realm(&ss, &options);

  hmackey_t empty_key = {0};
  password_t empty_password = {0};
  TEST_ASSERT_EQUAL_STRING(OTHER_REALM, ss.realm_options.name);
  TEST_ASSERT_FALSE(ss.hmackey_set);
  TEST_ASSERT_EQUAL_MEMORY(empty_key, ss.hmackey, sizeof(empty_key));
  TEST_ASSERT_EQUAL_MEMORY(empty_password, ss.pwd, sizeof(empty_password));

  check_allocate_credentials(OTHER_REALM, session_key, 401);

  /* Model the credential lookup for the same username in the newly selected realm. */
  hmackey_t new_key = {0};
  TEST_ASSERT_TRUE(stun_produce_integrity_key_str((const uint8_t *)SESSION_USER, (const uint8_t *)OTHER_REALM,
                                                  (const uint8_t *)"other-secret", new_key, SHATYPE_DEFAULT));
  memcpy(ss.hmackey, new_key, sizeof(new_key));
  ss.hmackey_set = 1;
  check_allocate_credentials(OTHER_REALM, new_key, 0);
}

static void test_same_origin_realm_preserves_cached_credentials(void) {
  authenticate_session();
  realm_options_t options = ss.realm_options;
  options.perf_options.total_quota = 7;
  apply_origin_realm(&ss, &options);

  TEST_ASSERT_TRUE(ss.hmackey_set);
  TEST_ASSERT_EQUAL_MEMORY(session_key, ss.hmackey, sizeof(session_key));
  TEST_ASSERT_EQUAL_INT(7, ss.realm_options.perf_options.total_quota);
  check_allocate_credentials(SESSION_REALM, session_key, 0);
}

#define MAPPED_ORIGIN "https://mapped.example:443"
#define OTHER_MAPPED_ORIGIN "https://other.example:443"

int get_realm_options_by_origin(char *origin, realm_options_t *options) {
  const bool mapped = strcmp(origin, MAPPED_ORIGIN) == 0;
  const bool other_mapped = strcmp(origin, OTHER_MAPPED_ORIGIN) == 0;
  memset(options, 0, sizeof(*options));
  snprintf(options->name, sizeof(options->name), "%s", mapped ? SESSION_REALM : other_mapped ? OTHER_REALM : "default");
  return mapped || other_mapped;
}

static char quota_realm[STUN_MAX_REALM_SIZE + 1];
static char quota_username[STUN_MAX_USERNAME_SIZE + 1];

static int record_quota_username(uint8_t *username, bool oauth, uint8_t *realm) {
  UNUSED_ARG(oauth);
  UNUSED_ARG(realm);
  snprintf(quota_username, sizeof(quota_username), "%s", username);
  return -1; /* Inspect the identity at the quota check. */
}

static int record_quota_realm(uint8_t *username, bool oauth, uint8_t *realm) {
  UNUSED_ARG(username);
  UNUSED_ARG(oauth);
  snprintf(quota_realm, sizeof(quota_realm), "%s", (char *)realm);
  return -1; /* Stop after the authenticated allocation reaches the quota check. */
}

static void begin_origin_allocate(void) {
  authenticate_session();
  static bool disabled = false;
  static vint max_lifetime = 600;
  server.stun_only = &disabled;
  server.mobility = &disabled;
  server.no_udp_relay = &disabled;
  server.max_allocate_lifetime = &max_lifetime;
  server.chquotacb = record_quota_realm;
  quota_realm[0] = 0;
  set_allocation_valid(&ss.alloc, false);
  msg_begin(STUN_METHOD_ALLOCATE, false);
  const uint8_t transport[] = {IPPROTO_UDP, 0, 0, 0};
  TEST_ASSERT_TRUE(stun_attr_add_str(test_nbh.buf, &msg_len, STUN_ATTRIBUTE_REQUESTED_TRANSPORT, transport, 4));
}

static void finish_origin_allocate(void) {
  TEST_ASSERT_TRUE(turn_attr_add_integrity_by_key_len_str(
      test_nbh.buf, &msg_len, (const uint8_t *)SESSION_USER, (const uint8_t *)SESSION_REALM, ss.hmackey,
      turn_session_hmackey_size(&server, &ss), ss.nonce, SHATYPE_DEFAULT));
  msg_finish();
}

static void replay_origin_allocate(void) {
  ioa_net_data in_buffer = {.nbh = &test_nbh};
  int response = 0;
  handle_turn_command(&server, &ss, &in_buffer, &response_nbh, &response, 0);
  TEST_ASSERT_TRUE(ss.origin_set);
  TEST_ASSERT_TRUE(response);
}

static int charges, releases, bandwidth, bandwidth_requests;
static bool deny_bandwidth;

static int charge_quota(uint8_t *username, bool oauth, uint8_t *realm) {
  TEST_ASSERT_EQUAL_STRING(SESSION_USER, username);
  TEST_ASSERT_EQUAL(ss.quota.charged ? ss.quota.oauth : ss.oauth, oauth);
  ++charges;
  snprintf(quota_realm, sizeof(quota_realm), "%s", realm);
  return 0;
}

static void release_quota(uint8_t *username, bool oauth, uint8_t *realm) {
  TEST_ASSERT_EQUAL_STRING(SESSION_USER, username);
  TEST_ASSERT_EQUAL(ss.quota.oauth, oauth);
  TEST_ASSERT_EQUAL_STRING(ss.quota.realm, realm);
  ++releases;
}

static band_limit_t record_bandwidth(band_limit_t bps, int positive) {
  if (positive) {
    ++bandwidth_requests;
    if (deny_bandwidth) {
      return 0;
    }
  }
  bandwidth += positive ? (int)bps : -(int)bps;
  return bps;
}

int get_ioa_socket_from_reservation(ioa_engine_handle e, uint64_t token, ioa_socket_handle *socket) {
  UNUSED_ARG(e);
  UNUSED_ARG(token);
  *socket = NULL;
  return -1;
}

static void begin_quota_allocate(void) {
  begin_origin_allocate();
  ss.origin_set = true;
  ss.realm_options.perf_options.max_bps = 100;
  server.chquotacb = charge_quota;
  server.raqcb = release_quota;
  server.allocate_bps_func = record_bandwidth;
  charges = releases = bandwidth = bandwidth_requests = 0;
  deny_bandwidth = false;
}

static void test_allocate_charges_first_of_duplicate_usernames(void) {
  begin_origin_allocate();
  server.chquotacb = record_quota_username;
  quota_username[0] = 0;
  TEST_ASSERT_TRUE(stun_attr_add_str(test_nbh.buf, &msg_len, STUN_ATTRIBUTE_USERNAME, (const uint8_t *)SESSION_USER,
                                     strlen(SESSION_USER)));
  TEST_ASSERT_TRUE(stun_attr_add_str(test_nbh.buf, &msg_len, STUN_ATTRIBUTE_USERNAME, (const uint8_t *)"other-user",
                                     strlen("other-user")));
  TEST_ASSERT_TRUE(
      stun_attr_add_str(test_nbh.buf, &msg_len, STUN_ATTRIBUTE_NONCE, ss.nonce, strlen((const char *)ss.nonce)));
  TEST_ASSERT_TRUE(stun_attr_add_str(test_nbh.buf, &msg_len, STUN_ATTRIBUTE_REALM, (const uint8_t *)SESSION_REALM,
                                     strlen(SESSION_REALM)));
  password_t password = {0};
  TEST_ASSERT_TRUE(turn_attr_add_integrity_key_len_str(TURN_CREDENTIALS_LONG_TERM, test_nbh.buf, &msg_len, ss.hmackey,
                                                       turn_session_hmackey_size(&server, &ss), password,
                                                       SHATYPE_DEFAULT));
  msg_finish();
  replay_origin_allocate();
  TEST_ASSERT_EQUAL_STRING(SESSION_USER, quota_username);
}

static void expect_allocate_error(int expected) {
  finish_origin_allocate();
  replay_origin_allocate();
  int error = 0;
  TEST_ASSERT_TRUE(stun_is_error_response_str(response_nbh.buf, response_nbh.len, &error, NULL, 0));
  TEST_ASSERT_EQUAL_INT(expected, error);
}

static void test_quota_acquire_denial_leaves_session_uncharged(void) {
  begin_quota_allocate();
  ss.origin_set = false;
  TEST_ASSERT_FALSE(quota_acquire(&ss, ss.username));
  TEST_ASSERT_EQUAL_INT(0, charges);
  ss.origin_set = true;
  server.chquotacb = record_quota_realm;
  TEST_ASSERT_FALSE(quota_acquire(&ss, ss.username));
  TEST_ASSERT_FALSE(ss.quota.charged);
}

static void test_quota_tracks_original_identity(void) {
  begin_quota_allocate();
  ss.oauth = true;
  TEST_ASSERT_TRUE(quota_acquire(&ss, ss.username));
  ss.oauth = false;
  snprintf((char *)ss.username, sizeof(ss.username), "rotated");
  snprintf(ss.realm_options.name, sizeof(ss.realm_options.name), "%s", OTHER_REALM);
  TEST_ASSERT_TRUE(quota_acquire(&ss, ss.username));
  TEST_ASSERT_EQUAL_INT(1, charges);
  TEST_ASSERT_EQUAL_STRING(SESSION_REALM, quota_realm);
  TEST_ASSERT_EQUAL_STRING(SESSION_REALM, ss.quota.realm);
  TEST_ASSERT_TRUE(ss.quota.oauth);
  quota_release(&ss);
  quota_release(&ss);
  TEST_ASSERT_EQUAL_INT(1, releases);
}

static void test_draining_skips_quota(void) {
  begin_quota_allocate();
  server.is_draining = true;
  expect_allocate_error(403);
  TEST_ASSERT_EQUAL_INT(0, charges);
}

static void check_even_port_policy(bool disabled, int r_bit) {
  begin_quota_allocate();
  server.no_even_port = disabled;
  if (r_bit >= 0) {
    const uint8_t value = r_bit ? 0x80 : 0;
    TEST_ASSERT_TRUE(stun_attr_add_str(test_nbh.buf, &msg_len, STUN_ATTRIBUTE_EVEN_PORT, &value, 1));
  }

  if (disabled && r_bit >= 0) {
    expect_allocate_error(508);
    TEST_ASSERT_EQUAL_INT(0, charges);
    TEST_ASSERT_EQUAL_INT(0, releases);
    TEST_ASSERT_EQUAL_INT(0, bandwidth_requests);
  } else {
    deny_bandwidth = true;
    expect_allocate_error(486);
    TEST_ASSERT_EQUAL_INT(1, charges);
    TEST_ASSERT_EQUAL_INT(1, releases);
  }
  TEST_ASSERT_FALSE(ss.quota.charged);
}

static void test_no_even_port_rejects_r0_without_quota(void) { check_even_port_policy(true, 0); }

static void test_no_even_port_rejects_r1_without_quota(void) { check_even_port_policy(true, 1); }

static void test_default_allows_even_port_r0(void) { check_even_port_policy(false, 0); }

static void test_default_allows_even_port_r1(void) { check_even_port_policy(false, 1); }

static void test_no_even_port_allows_allocate_without_even_port(void) { check_even_port_policy(true, -1); }

static void test_bandwidth_failure_returns_quota(void) {
  begin_quota_allocate();
  deny_bandwidth = true;
  expect_allocate_error(486);
  TEST_ASSERT_EQUAL_INT(1, charges);
  TEST_ASSERT_EQUAL_INT(1, releases);
  TEST_ASSERT_FALSE(ss.quota.charged);
}

static void add_missing_reservation(void) {
  const uint8_t token[8] = {1};
  TEST_ASSERT_TRUE(stun_attr_add_str(test_nbh.buf, &msg_len, STUN_ATTRIBUTE_RESERVATION_TOKEN, token, 8));
}

static void test_relay_failure_returns_new_reservations(void) {
  begin_quota_allocate();
  add_missing_reservation();
  expect_allocate_error(508);
  TEST_ASSERT_EQUAL_INT(1, charges);
  TEST_ASSERT_EQUAL_INT(1, releases);
  TEST_ASSERT_EQUAL_INT(1, bandwidth_requests);
  TEST_ASSERT_EQUAL_INT(0, bandwidth);
  TEST_ASSERT_EQUAL_INT(0, ss.bps);
  TEST_ASSERT_FALSE(get_relay_session_failure(&ss.alloc, AF_INET));
  TEST_ASSERT_FALSE(ss.quota.charged);
}

static void test_relay_failure_preserves_existing_reservations(void) {
  begin_quota_allocate();
  TEST_ASSERT_TRUE(quota_acquire(&ss, ss.username));
  ss.bps = record_bandwidth(100, 1);
  add_missing_reservation();
  expect_allocate_error(508);
  TEST_ASSERT_EQUAL_INT(1, charges);
  TEST_ASSERT_EQUAL_INT(0, releases);
  TEST_ASSERT_EQUAL_INT(100, bandwidth);
  TEST_ASSERT_TRUE(ss.quota.charged);
}

static void test_allocate_uses_first_mapped_origin(void) {
  begin_origin_allocate();
  const char unmapped[] = "https://unknown.example";
  TEST_ASSERT_TRUE(stun_attr_add_str(test_nbh.buf, &msg_len, STUN_ATTRIBUTE_ORIGIN, (const uint8_t *)MAPPED_ORIGIN,
                                     sizeof(MAPPED_ORIGIN) - 1));
  TEST_ASSERT_TRUE(stun_attr_add_str(test_nbh.buf, &msg_len, STUN_ATTRIBUTE_ORIGIN, (const uint8_t *)unmapped,
                                     sizeof(unmapped) - 1));
  finish_origin_allocate();
  replay_origin_allocate();
  TEST_ASSERT_EQUAL_STRING(MAPPED_ORIGIN, ss.origin);
  TEST_ASSERT_EQUAL_STRING(SESSION_REALM, quota_realm);
}

static void test_allocate_ignores_later_conflicting_origin(void) {
  begin_origin_allocate();
  TEST_ASSERT_TRUE(stun_attr_add_str(test_nbh.buf, &msg_len, STUN_ATTRIBUTE_ORIGIN, (const uint8_t *)MAPPED_ORIGIN,
                                     sizeof(MAPPED_ORIGIN) - 1));
  TEST_ASSERT_TRUE(stun_attr_add_str(test_nbh.buf, &msg_len, STUN_ATTRIBUTE_ORIGIN,
                                     (const uint8_t *)OTHER_MAPPED_ORIGIN, sizeof(OTHER_MAPPED_ORIGIN) - 1));
  finish_origin_allocate();
  replay_origin_allocate();
  TEST_ASSERT_EQUAL_STRING(MAPPED_ORIGIN, ss.origin);
  TEST_ASSERT_EQUAL_STRING(SESSION_REALM, quota_realm);
}

static void test_allocate_does_not_skip_unmapped_first_origin(void) {
  begin_origin_allocate();
  const char unmapped[] = "https://unknown.example";
  TEST_ASSERT_TRUE(stun_attr_add_str(test_nbh.buf, &msg_len, STUN_ATTRIBUTE_ORIGIN, (const uint8_t *)unmapped,
                                     sizeof(unmapped) - 1));
  TEST_ASSERT_TRUE(stun_attr_add_str(test_nbh.buf, &msg_len, STUN_ATTRIBUTE_ORIGIN, (const uint8_t *)MAPPED_ORIGIN,
                                     sizeof(MAPPED_ORIGIN) - 1));
  msg_finish();
  ioa_net_data in_buffer = {.nbh = &test_nbh};
  int response = 0;
  handle_turn_command(&server, &ss, &in_buffer, &response_nbh, &response, 0);
  TEST_ASSERT_TRUE(response);
  TEST_ASSERT_EQUAL_STRING("https://unknown.example:443", ss.origin);
  TEST_ASSERT_EQUAL_STRING("default", ss.realm_options.name);
}

static void test_allocate_ignores_later_nonempty_mobility_ticket(void) {
  begin_origin_allocate();
  static bool mobility = true;
  server.mobility = &mobility;
  TEST_ASSERT_TRUE(stun_attr_add_str(test_nbh.buf, &msg_len, STUN_ATTRIBUTE_MOBILITY_TICKET, NULL, 0));
  const uint8_t later[] = {1};
  TEST_ASSERT_TRUE(stun_attr_add_str(test_nbh.buf, &msg_len, STUN_ATTRIBUTE_MOBILITY_TICKET, later, sizeof(later)));
  expect_allocate_error(486);
  TEST_ASSERT_TRUE(ss.is_mobile);
}

static void test_origin_consistency_checks_first_duplicate(void) {
  begin_origin_allocate();
  set_allocation_valid(&ss.alloc, true);
  static bool check_origin = true;
  server.check_origin = &check_origin;
  ss.origin_set = true;
  snprintf(ss.origin, sizeof(ss.origin), "%s", MAPPED_ORIGIN);
  msg_begin(STUN_METHOD_REFRESH, false);
  TEST_ASSERT_TRUE(stun_attr_add_str(test_nbh.buf, &msg_len, STUN_ATTRIBUTE_ORIGIN,
                                     (const uint8_t *)OTHER_MAPPED_ORIGIN, sizeof(OTHER_MAPPED_ORIGIN) - 1));
  TEST_ASSERT_TRUE(stun_attr_add_str(test_nbh.buf, &msg_len, STUN_ATTRIBUTE_ORIGIN, (const uint8_t *)MAPPED_ORIGIN,
                                     sizeof(MAPPED_ORIGIN) - 1));
  TEST_ASSERT_TRUE(stun_attr_add_integrity_by_key_str(test_nbh.buf, &msg_len, (const uint8_t *)SESSION_USER,
                                                      (const uint8_t *)SESSION_REALM, session_key, ss.nonce,
                                                      SHATYPE_DEFAULT));
  msg_finish();
  ioa_net_data in_buffer = {.nbh = &test_nbh};
  int response = 0, error = 0;
  handle_turn_command(&server, &ss, &in_buffer, &response_nbh, &response, 0);
  TEST_ASSERT_TRUE(response);
  TEST_ASSERT_TRUE(stun_is_error_response_str(response_nbh.buf, response_nbh.len, &error, NULL, 0));
  TEST_ASSERT_EQUAL_INT(441, error);
}

static void test_connect_checks_first_peer_when_duplicate_is_allowed(void) {
  ioa_addr denied, allowed, min, max;
  make_addr(&denied, "10.1.2.3", PEER_PORT_A);
  make_addr(&allowed, PEER_A, PEER_PORT_A);
  make_addr(&min, "10.0.0.0", 0);
  make_addr(&max, "10.255.255.255", 0);
  memset(&denied_range, 0, sizeof(denied_range));
  ioa_addr_range_set(&denied_range.enc, &min, &max);
  engine_blacklist = &denied_list;
  ss.is_tcp_relay = true;
  msg_begin(STUN_METHOD_CONNECT, false);
  msg_add_peer(&denied);
  msg_add_peer(&allowed);
  msg_finish();

  ioa_net_data in_buffer = {.nbh = &test_nbh};
  stun_tid tid;
  stun_tid_from_message_str(test_nbh.buf, test_nbh.len, &tid);
  int error = 0;
  const uint8_t *reason = NULL;
  uint16_t unknown[MAX_NUMBER_OF_UNKNOWN_ATTRS] = {0}, count = 0;
  handle_turn_connect(&server, &ss, &tid, &error, &reason, unknown, &count, &in_buffer);
  TEST_ASSERT_EQUAL_INT(403, error);
}

static void test_connect_to_own_service_is_forbidden(void) {
  ioa_addr peer;
  make_addr(&peer, PEER_A, PEER_PORT_A);
  peer_is_own_service = true;
  ss.is_tcp_relay = true;
  msg_begin(STUN_METHOD_CONNECT, false);
  msg_add_peer(&peer);
  msg_finish();

  ioa_net_data in_buffer = {.nbh = &test_nbh};
  stun_tid tid;
  stun_tid_from_message_str(test_nbh.buf, test_nbh.len, &tid);
  int error = 0;
  const uint8_t *reason = NULL;
  uint16_t unknown[MAX_NUMBER_OF_UNKNOWN_ATTRS] = {0}, count = 0;
  handle_turn_connect(&server, &ss, &tid, &error, &reason, unknown, &count, &in_buffer);
  peer_is_own_service = false;
  TEST_ASSERT_EQUAL_INT(403, error);
}

/* Returns the error code of the answer, or 0 if the connection is bound to `data_socket`. */
static int bind_connection(tcp_connection_id id, ioa_socket_handle data_socket) {
  ioa_net_data in_buffer = {.nbh = &test_nbh};
  stun_tid tid;
  stun_tid_from_message_str(test_nbh.buf, test_nbh.len, &tid);
  data_socket->family = AF_INET;
  data_socket->st = TCP_SOCKET;
  mobility_detached = data_socket; /* the only other socket that takes a callback here */
  mobility_detached_closes = 0;
  closed_after_flush = NULL;

  const int ret = turnserver_accept_tcp_client_data_connection(&server, id, &tid, data_socket, 0, &in_buffer, 0);
  TEST_ASSERT_EQUAL_PTR(data_socket, sent_capture.s);
  int err_code = 0;
  uint8_t err_msg[1025];
  if (stun_is_error_response_str(sent_capture.payload, sent_capture.len, &err_code, err_msg, sizeof(err_msg))) {
    TEST_ASSERT_EQUAL_INT(-1, ret);
    /* The answer is still in the output queue. */
    TEST_ASSERT_EQUAL_PTR(data_socket, closed_after_flush);
    TEST_ASSERT_EQUAL_UINT(0, mobility_detached_closes);
    return err_code;
  }
  TEST_ASSERT_TRUE(stun_is_success_response_str(sent_capture.payload, sent_capture.len));
  TEST_ASSERT_EQUAL_INT(0, ret);
  return 0;
}

/* Anyone can send a ConnectionBind, so an error must leave the connection to its owner, who can
 * then still bind it and relay data. The request to be refused is in the fixture buffer. */
static void check_owner_can_bind_after(int expected_error) {
  const uint8_t wire_id[4] = {0x01, 0x02, 0x03, 0x04};
  tcp_connection_id id;
  memcpy(&id, wire_id, sizeof(id));

  ioa_socket peer_socket = {.family = AF_INET, .st = TCP_SOCKET};
  tcp_connection connection = {.id = id, .state = TC_STATE_PEER_CONNECTED, .peer_s = &peer_socket, .owner = &ss.alloc};
  ur_map *connections = ur_map_create();
  ur_map_put(connections, (ur_map_key_type)id, (ur_map_value_type)&connection);
  server.tcp_relay_connections = connections;

  ioa_socket refused_socket = {0};
  TEST_ASSERT_EQUAL_INT(expected_error, bind_connection(id, &refused_socket));
  TEST_ASSERT_EQUAL_PTR(&connection, get_tcp_connection_by_id(connections, id));
  TEST_ASSERT_NULL(connection.client_s);

  ioa_socket data_socket = {0};
  make_connection_bind(SESSION_REALM);
  TEST_ASSERT_EQUAL_INT(0, bind_connection(id, &data_socket));
  TEST_ASSERT_EQUAL_PTR(&data_socket, connection.client_s);
  TEST_ASSERT_NULL(get_tcp_connection_by_id(connections, id));

  test_nbh.offset = 0;
  test_nbh.coffset = 0;
  memcpy(test_nbh.buf, "ping", 4);
  test_nbh.len = 4;
  ioa_net_data data = {.nbh = &test_nbh};
  tcp_client_input_handler_rfc6062data(&data_socket, IOA_EV_READ, &data, &connection, 0);
  TEST_ASSERT_EQUAL_PTR(&peer_socket, sent_capture.s);
  TEST_ASSERT_EQUAL_size_t(4, sent_capture.len);
  TEST_ASSERT_EQUAL_MEMORY("ping", sent_capture.payload, 4);

  /* The id is used up now. */
  ioa_socket late_socket = {0};
  make_connection_bind(SESSION_REALM);
  TEST_ASSERT_EQUAL_INT(400, bind_connection(id, &late_socket));
  TEST_ASSERT_EQUAL_PTR(&data_socket, connection.client_s);

  server.tcp_relay_connections = NULL;
  ur_map_free(&connections);
}

static void test_connection_can_be_bound_after_a_wrong_realm(void) {
  authenticate_session();
  make_connection_bind(OTHER_REALM);
  check_owner_can_bind_after(441);
}

static void test_connection_can_be_bound_after_an_expired_nonce(void) {
  authenticate_session();
  make_connection_bind(SESSION_REALM);
  stale_nonce = 600;
  server.ctime = 1000;
  ss.nonce_expiration_time = 999;
  check_owner_can_bind_after(438);
}

static void test_connection_can_be_bound_after_a_wrong_key(void) {
  authenticate_session();
  session_key[0] ^= 1;
  make_connection_bind(SESSION_REALM);
  session_key[0] ^= 1;
  check_owner_can_bind_after(401);
}

static void test_connection_expires_after_a_refused_bind(void) {
  ur_map *connections = ur_map_create();
  server.tcp_relay_connections = connections;
  ss.alloc.tcp_connections = connections;
  ioa_addr peer;
  make_addr(&peer, PEER_A, PEER_PORT_A);
  int err_code = 0;
  tcp_connection *connection = create_tcp_connection(server.id, &ss.alloc, NULL, &peer, &err_code);
  TEST_ASSERT_NOT_NULL(connection);
  connection->state = TC_STATE_PEER_CONNECTED;
  connection->conn_bind_timeout = set_ioa_timer(NULL, TCP_CONN_BIND_TIMEOUT, 0, tcp_conn_bind_timeout_handler,
                                                connection, 0, "tcp_conn_bind_timeout_handler");
  const tcp_connection_id id = connection->id;

  authenticate_session();
  make_connection_bind(OTHER_REALM);
  ioa_socket refused_socket = {0};
  TEST_ASSERT_EQUAL_INT(441, bind_connection(id, &refused_socket));
  TEST_ASSERT_NOT_NULL(connection->conn_bind_timeout);
  TEST_ASSERT_EQUAL_PTR(connection, get_tcp_connection_by_id(connections, id));

  tcp_conn_bind_timeout_handler(NULL, connection);
  TEST_ASSERT_NULL(get_tcp_connection_by_id(connections, id));
  TEST_ASSERT_NULL(get_tcp_connection_by_peer(&ss.alloc, &peer));

  ss.alloc.tcp_connections = NULL;
  server.tcp_relay_connections = NULL;
  ur_map_free(&connections);
}

static uint64_t routed_connection_id;
static int capture_connection_bind_route(turnserver_id id, uint64_t cid, stun_tid *tid, ioa_socket_handle socket,
                                         int integrity, MESSAGE_TO_RELAY_TYPE type, ioa_net_data *data, int resume) {
  UNUSED_ARG(id);
  UNUSED_ARG(tid);
  UNUSED_ARG(socket);
  UNUSED_ARG(integrity);
  UNUSED_ARG(data);
  UNUSED_ARG(resume);
  TEST_ASSERT_EQUAL(RMT_CB_SOCKET, type);
  routed_connection_id = cid;
  return 0;
}

static void test_connection_bind_routes_first_connection_id(void) {
  const uint8_t first[4] = {1, 2, 3, 4}, second[4] = {5, 6, 7, 8};
  tcp_connection_id expected;
  memcpy(&expected, first, sizeof(expected));
  set_allocation_valid(&ss.alloc, false);
  client_socket_v4.st = TCP_SOCKET;
  mobility_detached = &client_socket_v4;
  server.send_socket_to_relay = capture_connection_bind_route;
  routed_connection_id = 0;
  msg_begin(STUN_METHOD_CONNECTION_BIND, false);
  TEST_ASSERT_TRUE(stun_attr_add_str(test_nbh.buf, &msg_len, STUN_ATTRIBUTE_CONNECTION_ID, first, 4));
  TEST_ASSERT_TRUE(stun_attr_add_str(test_nbh.buf, &msg_len, STUN_ATTRIBUTE_CONNECTION_ID, second, 4));
  msg_finish();

  ioa_net_data in_buffer = {.nbh = &test_nbh};
  stun_tid tid;
  stun_tid_from_message_str(test_nbh.buf, test_nbh.len, &tid);
  int constructed = 0, error = 0;
  const uint8_t *reason = NULL;
  uint16_t unknown[MAX_NUMBER_OF_UNKNOWN_ATTRS] = {0}, count = 0;
  handle_turn_connection_bind(&server, &ss, &tid, &constructed, &error, &reason, unknown, &count, &in_buffer,
                              &response_nbh, 0, 0);
  TEST_ASSERT_EQUAL_INT(437, error);
  TEST_ASSERT_EQUAL_UINT64(expected, routed_connection_id);
}

static void test_refresh_uses_first_lifetime(void) {
  static bool mobility = false;
  static vint max_lifetime = 3600;
  server.mobility = &mobility;
  server.max_allocate_lifetime = &max_lifetime;
  const uint32_t first = htonl(600), second = 0;
  msg_begin(STUN_METHOD_REFRESH, false);
  TEST_ASSERT_TRUE(stun_attr_add_str(test_nbh.buf, &msg_len, STUN_ATTRIBUTE_LIFETIME, (const uint8_t *)&first, 4));
  TEST_ASSERT_TRUE(stun_attr_add_str(test_nbh.buf, &msg_len, STUN_ATTRIBUTE_LIFETIME, (const uint8_t *)&second, 4));
  msg_finish();
  ioa_net_data in_buffer = {.nbh = &test_nbh};
  stun_tid tid;
  stun_tid_from_message_str(test_nbh.buf, test_nbh.len, &tid);
  int constructed = 0, error = 0, no_response = 0;
  const uint8_t *reason = NULL;
  uint16_t unknown[MAX_NUMBER_OF_UNKNOWN_ATTRS] = {0}, count = 0;
  handle_turn_refresh(&server, &ss, &tid, &constructed, &error, &reason, unknown, &count, &in_buffer, &response_nbh, 0,
                      &no_response, 0);
  TEST_ASSERT_EQUAL_INT(0, error);
  TEST_ASSERT_EQUAL_UINT32(600, reported_lifetime);
  TEST_ASSERT_TRUE(is_allocation_valid(&ss.alloc));
}

static void test_refresh_without_lifetime_honors_a_maximum_below_the_default(void) {
  static bool mobility = false;
  static vint max_lifetime = 30;
  server.mobility = &mobility;
  server.max_allocate_lifetime = &max_lifetime;
  msg_begin(STUN_METHOD_REFRESH, false);
  msg_finish();
  ioa_net_data in_buffer = {.nbh = &test_nbh};
  stun_tid tid;
  stun_tid_from_message_str(test_nbh.buf, test_nbh.len, &tid);
  int constructed = 0, error = 0, no_response = 0;
  const uint8_t *reason = NULL;
  uint16_t unknown[MAX_NUMBER_OF_UNKNOWN_ATTRS] = {0}, count = 0;
  handle_turn_refresh(&server, &ss, &tid, &constructed, &error, &reason, unknown, &count, &in_buffer, &response_nbh, 0,
                      &no_response, 0);
  TEST_ASSERT_EQUAL_INT(0, error);
  TEST_ASSERT_EQUAL_UINT32(30, reported_lifetime);
  TEST_ASSERT_TRUE(is_allocation_valid(&ss.alloc));
}

static int capture_mobility_route(turnserver_id id, uint64_t cid, stun_tid *tid, ioa_socket_handle socket,
                                  int integrity, MESSAGE_TO_RELAY_TYPE type, ioa_net_data *data, int resume) {
  UNUSED_ARG(id);
  UNUSED_ARG(tid);
  UNUSED_ARG(socket);
  UNUSED_ARG(integrity);
  UNUSED_ARG(data);
  UNUSED_ARG(resume);
  TEST_ASSERT_EQUAL(RMT_MOBILE_SOCKET, type);
  routed_connection_id = cid;
  return 0;
}

static void test_refresh_routes_first_mobility_ticket(void) {
  static bool mobility = true;
  const mobile_id_t first = UINT64_C(0x0100000000000001);
  const mobile_id_t second = UINT64_C(0x0200000000000002);
  char first_ticket[sizeof(ss.s_mobile_id)], second_ticket[sizeof(ss.s_mobile_id)];
  TEST_ASSERT_TRUE(mobile_id_to_string(first, first_ticket, sizeof(first_ticket)) > 0);
  TEST_ASSERT_TRUE(mobile_id_to_string(second, second_ticket, sizeof(second_ticket)) > 0);
  server.mobility = &mobility;
  server.send_socket_to_relay = capture_mobility_route;
  set_allocation_valid(&ss.alloc, false);
  mobility_detached = &client_socket_v4;
  routed_connection_id = 0;
  msg_begin(STUN_METHOD_REFRESH, false);
  TEST_ASSERT_TRUE(stun_attr_add_str(test_nbh.buf, &msg_len, STUN_ATTRIBUTE_MOBILITY_TICKET,
                                     (const uint8_t *)first_ticket, strlen(first_ticket)));
  TEST_ASSERT_TRUE(stun_attr_add_str(test_nbh.buf, &msg_len, STUN_ATTRIBUTE_MOBILITY_TICKET,
                                     (const uint8_t *)second_ticket, strlen(second_ticket)));
  msg_finish();
  ioa_net_data in_buffer = {.nbh = &test_nbh};
  stun_tid tid;
  stun_tid_from_message_str(test_nbh.buf, test_nbh.len, &tid);
  int constructed = 0, error = 0, no_response = 0;
  const uint8_t *reason = NULL;
  uint16_t unknown[MAX_NUMBER_OF_UNKNOWN_ATTRS] = {0}, count = 0;
  handle_turn_refresh(&server, &ss, &tid, &constructed, &error, &reason, unknown, &count, &in_buffer, &response_nbh, 0,
                      &no_response, 0);
  TEST_ASSERT_EQUAL_INT(0, error);
  TEST_ASSERT_EQUAL_UINT64(first, routed_connection_id);
}

static uint8_t *lookup_changed_origin_credentials(turnserver_id id, turn_credential_type ct, int in_oauth,
                                                  int *out_oauth, uint8_t *username, uint8_t *realm,
                                                  get_username_resume_cb resume, ioa_net_data *in_buffer,
                                                  uint64_t ctxkey, int *postpone_reply) {
  UNUSED_ARG(id);
  UNUSED_ARG(ct);
  UNUSED_ARG(in_oauth);
  UNUSED_ARG(out_oauth);
  UNUSED_ARG(resume);
  UNUSED_ARG(in_buffer);
  UNUSED_ARG(ctxkey);
  TEST_ASSERT_EQUAL_STRING(SESSION_USER, username);
  TEST_ASSERT_EQUAL_STRING(OTHER_REALM, realm);
  TEST_ASSERT_FALSE(ss.hmackey_set);
  TEST_ASSERT_EQUAL_UINT8(0, ss.pwd[0]);
  snprintf(last_realm_lookup, sizeof(last_realm_lookup), "%s", (char *)realm);
  *postpone_reply = 1;
  return NULL;
}

static void test_allocate_changed_origin_reloads_credentials_in_selected_realm(void) {
  begin_origin_allocate();
  client_socket_v4.st = TCP_SOCKET;
  memset(ss.pwd, 'x', sizeof(ss.pwd));
  TEST_ASSERT_TRUE(stun_attr_add_str(test_nbh.buf, &msg_len, STUN_ATTRIBUTE_ORIGIN,
                                     (const uint8_t *)OTHER_MAPPED_ORIGIN, sizeof(OTHER_MAPPED_ORIGIN) - 1));
  TEST_ASSERT_TRUE(stun_attr_add_integrity_by_key_str(test_nbh.buf, &msg_len, (const uint8_t *)SESSION_USER,
                                                      (const uint8_t *)OTHER_REALM, session_key, ss.nonce,
                                                      SHATYPE_DEFAULT));
  msg_finish();

  ioa_net_data in_buffer = {.nbh = &test_nbh};
  int response = 0;
  handle_turn_command(&server, &ss, &in_buffer, &response_nbh, &response, 0);
  int error = 0;
  TEST_ASSERT_TRUE(response);
  TEST_ASSERT_TRUE(stun_is_error_response_str(response_nbh.buf, response_nbh.len, &error, NULL, 0));
  TEST_ASSERT_EQUAL_INT(401, error);
  TEST_ASSERT_EQUAL_STRING(OTHER_REALM, ss.realm_options.name);
  TEST_ASSERT_EQUAL_STRING(OTHER_MAPPED_ORIGIN, ss.origin);
  TEST_ASSERT_FALSE(ss.origin_set);
  TEST_ASSERT_FALSE(ss.hmackey_set);
  hmackey_t empty_key = {0};
  password_t empty_password = {0};
  TEST_ASSERT_EQUAL_MEMORY(empty_key, ss.hmackey, sizeof(empty_key));
  TEST_ASSERT_EQUAL_MEMORY(empty_password, ss.pwd, sizeof(empty_password));
  TEST_ASSERT_EQUAL_STRING("", quota_realm);

  hmackey_t new_key = {0};
  TEST_ASSERT_TRUE(stun_produce_integrity_key_str((const uint8_t *)SESSION_USER, (const uint8_t *)OTHER_REALM,
                                                  (const uint8_t *)"other-secret", new_key, SHATYPE_DEFAULT));
  msg_begin(STUN_METHOD_ALLOCATE, false);
  const uint8_t transport[] = {IPPROTO_UDP, 0, 0, 0};
  TEST_ASSERT_TRUE(stun_attr_add_str(test_nbh.buf, &msg_len, STUN_ATTRIBUTE_REQUESTED_TRANSPORT, transport, 4));
  TEST_ASSERT_TRUE(stun_attr_add_str(test_nbh.buf, &msg_len, STUN_ATTRIBUTE_ORIGIN,
                                     (const uint8_t *)OTHER_MAPPED_ORIGIN, sizeof(OTHER_MAPPED_ORIGIN) - 1));
  TEST_ASSERT_TRUE(stun_attr_add_integrity_by_key_str(test_nbh.buf, &msg_len, (const uint8_t *)SESSION_USER,
                                                      (const uint8_t *)OTHER_REALM, new_key, ss.nonce,
                                                      SHATYPE_DEFAULT));
  msg_finish();
  server.userkeycb = lookup_changed_origin_credentials;
  response = 0;
  handle_turn_command(&server, &ss, &in_buffer, &response_nbh, &response, 1);
  TEST_ASSERT_FALSE(response);
  TEST_ASSERT_EQUAL_STRING(OTHER_REALM, last_realm_lookup);
  TEST_ASSERT_FALSE(ss.origin_set);
  TEST_ASSERT_EQUAL_STRING("", quota_realm);

  /* Model the asynchronous lookup callback installing the selected realm's key. */
  memcpy(ss.hmackey, new_key, sizeof(new_key));
  ss.hmackey_set = 1;
  replay_origin_allocate();
  TEST_ASSERT_EQUAL_STRING(OTHER_REALM, quota_realm);
  TEST_ASSERT_EQUAL_MEMORY(new_key, ss.hmackey, sizeof(new_key));
}

static void test_allocate_replay_uses_validated_oauth_realm_for_quota(void) {
  begin_origin_allocate();
  server.oauth = ss.oauth = 1;
  ss.oauth_expiration_time = time(NULL) + 600;
  const uint8_t token[] = {1, 2, 3};
  TEST_ASSERT_TRUE(stun_attr_add_str(test_nbh.buf, &msg_len, STUN_ATTRIBUTE_OAUTH_ACCESS_TOKEN, token, sizeof(token)));
  TEST_ASSERT_TRUE(stun_attr_add_str(test_nbh.buf, &msg_len, STUN_ATTRIBUTE_ORIGIN, (const uint8_t *)MAPPED_ORIGIN,
                                     sizeof(MAPPED_ORIGIN) - 1));
  finish_origin_allocate();

  /* The first pass selected the origin. The callback then installed the token key's realm. */
  snprintf(ss.origin, sizeof(ss.origin), "%s", MAPPED_ORIGIN);
  snprintf(ss.realm_options.name, sizeof(ss.realm_options.name), "%s", OTHER_REALM);
  stun_tid_from_message_str(test_nbh.buf, test_nbh.len, &ss.oauth_lookup_tid);
  TEST_ASSERT_TRUE(oauth_token_hash(&test_nbh, ss.oauth_lookup_token_hash));
  ss.oauth_lookup_done = ss.oauth_lookup_success = true;
  replay_origin_allocate();
  TEST_ASSERT_FALSE(ss.oauth_lookup_done);
  TEST_ASSERT_EQUAL_STRING(OTHER_REALM, quota_realm);
}

/* Harness sanity: a ConnectionBind in the allocation's realm, signed with the
 * allocation's key, authenticates and leaves the session's realm alone. */
static void test_connection_bind_in_the_allocations_realm_authenticates(void) {
  authenticate_session();
  make_connection_bind(SESSION_REALM);

  int integrity = 0;
  TEST_ASSERT_EQUAL_INT(0, run_check_stun_auth(STUN_METHOD_CONNECTION_BIND, &integrity));
  TEST_ASSERT_EQUAL_INT(1, integrity);
  TEST_ASSERT_EQUAL_STRING(SESSION_REALM, ss.realm_options.name);
}

/* RFC 6062 Section 5.4: ConnectionBind is authenticated with the allocation's
 * credentials, so a REALM other than the allocation's is a credential mismatch
 * (441), exactly as it is for every other authenticated method. The session
 * the connection id resolves to belongs to the allocation's owner; its realm
 * options select per-realm quota and peer access lists and must not be replaced
 * by a value the request supplied before the request was verified. */
static void test_connection_bind_rejects_a_realm_other_than_the_allocations(void) {
  authenticate_session();
  make_connection_bind(OTHER_REALM);

  int integrity = 0;
  TEST_ASSERT_EQUAL_INT(441, run_check_stun_auth(STUN_METHOD_CONNECTION_BIND, &integrity));
  TEST_ASSERT_EQUAL_INT(0, integrity);
  TEST_ASSERT_EQUAL_STRING(SESSION_REALM, ss.realm_options.name);
  TEST_ASSERT_EQUAL_STRING("", last_realm_lookup);
}

/* Spelled as a literal, not as TURN_RANDOM_NONCE_LENGTH: the generator bounds
 * itself with that macro, so asserting it would hold for any width the macro
 * happened to take. 16 is the wire format. */
#define RANDOM_NONCE_WIRE_LENGTH 16

/* The legacy challenge nonce is 16 lowercase hex chars on every platform. It
 * is written into a buffer sized for the longer stateless nonce, so a
 * generator bound by the buffer rather than by its own format emits 24 chars
 * (64-bit) or 20 (LLP64/32-bit) instead - a wire-format change for servers
 * that never enabled --stateless-nonce. Loop, because only draws above 2^32
 * overflow the format. */
static void test_random_challenge_nonce_is_sixteen_lowercase_hex_chars(void) {
  TEST_ASSERT_EQUAL_size_t(RANDOM_NONCE_WIRE_LENGTH, (size_t)TURN_RANDOM_NONCE_LENGTH);

  for (int attempt = 0; attempt < 64; ++attempt) {
    uint8_t nonce[NONCE_MAX_SIZE];
    memset(nonce, 0xff, sizeof(nonce));

    generate_random_challenge_nonce(nonce);

    TEST_ASSERT_EQUAL_size_t(RANDOM_NONCE_WIRE_LENGTH, strlen((char *)nonce));
    for (size_t i = 0; i < RANDOM_NONCE_WIRE_LENGTH; ++i) {
      const char c = (char)nonce[i];
      TEST_ASSERT_TRUE(((c >= '0') && (c <= '9')) || ((c >= 'a') && (c <= 'f')));
    }
    /* The generator gets a NONCE_MAX_SIZE buffer but may only use its own
     * format's size, so everything past the terminator is still untouched. */
    for (size_t i = RANDOM_NONCE_WIRE_LENGTH + 1; i < sizeof(nonce); ++i) {
      TEST_ASSERT_EQUAL_HEX8(0xff, nonce[i]);
    }
  }
}

/* ---------------------------------------------------------------- *
 * Unauthenticated-reply rate limit (--unauthorized-ratelimit)       *
 * ---------------------------------------------------------------- */

#define REPLY_LIMIT (2)
#define REPLY_ATTEMPTS (REPLY_LIMIT + 1)

static turn_ratelimit_mode reply_mode;
static vint reply_limit;
static turn_ratelimit_verdict reply_verdicts[REPLY_ATTEMPTS];
static int reply_err_codes[REPLY_ATTEMPTS];
static int reply_reports;
static int dropped_401_reports;

static void record_reply(int err_code, turn_ratelimit_verdict verdict) {
  if (reply_reports < REPLY_ATTEMPTS) {
    reply_err_codes[reply_reports] = err_code;
    reply_verdicts[reply_reports] = verdict;
  }
  reply_reports++;
}

static void record_dropped_401(void) { dropped_401_reports++; }

/* Sends REPLY_ATTEMPTS replies from one source inside a single 1-second
 * window (retrying if a window boundary falls in between) and records which
 * ones the caller was told to suppress. */
static void charge_replies(turn_ratelimit_mode mode, int err_code, bool suppressed[REPLY_ATTEMPTS]) {
  ioa_addr src = {0};
  make_addr(&src, "203.0.113.7", 3478);

  reply_mode = mode;
  reply_limit = REPLY_LIMIT;
  server.ratelimit_unauthorized_mode = &reply_mode;
  server.ratelimit_unauthorized_requests_per_sec = &reply_limit;
  set_unauthenticated_reply_metric_cb(&server, record_reply);
  set_unauthenticated_401_metric_cbs(&server, NULL, NULL, record_dropped_401);

  turn_time_t start = 0;
  do {
    ratelimit_init();
    reply_reports = 0;
    dropped_401_reports = 0;
    start = turn_time();
    for (int i = 0; i < REPLY_ATTEMPTS; ++i) {
      suppressed[i] = turn_server_unauthenticated_reply_suppressed(&server, &src, err_code);
    }
  } while (turn_time() != start);
}

static void test_reply_ratelimit_off_sends_and_reports_every_reply(void) {
  bool suppressed[REPLY_ATTEMPTS] = {0};
  charge_replies(TURN_RATELIMIT_OFF, 401, suppressed);

  TEST_ASSERT_EQUAL_INT(REPLY_ATTEMPTS, reply_reports);
  for (int i = 0; i < REPLY_ATTEMPTS; ++i) {
    TEST_ASSERT_FALSE(suppressed[i]);
    TEST_ASSERT_EQUAL_INT(TURN_RATELIMIT_SENT, reply_verdicts[i]);
    TEST_ASSERT_EQUAL_INT(401, reply_err_codes[i]);
  }
  TEST_ASSERT_EQUAL_INT(0, dropped_401_reports);
  /* Off never touches the shared table. */
  TEST_ASSERT_EQUAL_UINT32(0, ratelimit_count_occupied());
}

static void test_reply_ratelimit_observe_sends_over_the_limit(void) {
  bool suppressed[REPLY_ATTEMPTS] = {0};
  charge_replies(TURN_RATELIMIT_OBSERVE, 401, suppressed);

  TEST_ASSERT_EQUAL_INT(REPLY_ATTEMPTS, reply_reports);
  for (int i = 0; i < REPLY_ATTEMPTS; ++i) {
    TEST_ASSERT_FALSE(suppressed[i]);
  }
  TEST_ASSERT_EQUAL_INT(TURN_RATELIMIT_SENT, reply_verdicts[0]);
  TEST_ASSERT_EQUAL_INT(TURN_RATELIMIT_SENT, reply_verdicts[1]);
  TEST_ASSERT_EQUAL_INT(TURN_RATELIMIT_WOULD_SUPPRESS, reply_verdicts[2]);
  TEST_ASSERT_EQUAL_INT(0, dropped_401_reports);
}

static void test_reply_ratelimit_enforce_suppresses_over_the_limit(void) {
  bool suppressed[REPLY_ATTEMPTS] = {0};
  charge_replies(TURN_RATELIMIT_ENFORCE, 401, suppressed);

  TEST_ASSERT_FALSE(suppressed[0]);
  TEST_ASSERT_FALSE(suppressed[1]);
  TEST_ASSERT_TRUE(suppressed[2]);
  TEST_ASSERT_EQUAL_INT(TURN_RATELIMIT_SENT, reply_verdicts[0]);
  TEST_ASSERT_EQUAL_INT(TURN_RATELIMIT_SENT, reply_verdicts[1]);
  TEST_ASSERT_EQUAL_INT(TURN_RATELIMIT_SUPPRESSED, reply_verdicts[2]);
  TEST_ASSERT_EQUAL_INT(1, dropped_401_reports);
}

/* The 401-specific dropped-response metric must not count other replies. */
static void test_reply_ratelimit_enforce_438_is_not_a_dropped_401(void) {
  bool suppressed[REPLY_ATTEMPTS] = {0};
  charge_replies(TURN_RATELIMIT_ENFORCE, 438, suppressed);

  TEST_ASSERT_TRUE(suppressed[2]);
  TEST_ASSERT_EQUAL_INT(TURN_RATELIMIT_SUPPRESSED, reply_verdicts[2]);
  TEST_ASSERT_EQUAL_INT(438, reply_err_codes[2]);
  TEST_ASSERT_EQUAL_INT(0, dropped_401_reports);
}

static void test_reply_ratelimit_enforce_padded_binding_success(void) {
  bool suppressed[REPLY_ATTEMPTS] = {0};
  charge_replies(TURN_RATELIMIT_ENFORCE, 0, suppressed);

  TEST_ASSERT_FALSE(suppressed[0]);
  TEST_ASSERT_FALSE(suppressed[1]);
  TEST_ASSERT_TRUE(suppressed[2]);
  TEST_ASSERT_EQUAL_INT(0, reply_err_codes[2]);
  TEST_ASSERT_EQUAL_INT(TURN_RATELIMIT_SUPPRESSED, reply_verdicts[2]);
  TEST_ASSERT_EQUAL_INT(0, dropped_401_reports);
}

static void test_write_client_connection_excludes_skipped_writes(void) {
  ss.client_socket = (ioa_socket_handle)&client_socket_v4;
  test_nbh.len = 120;
  sent_capture.skip = true;
  TEST_ASSERT_EQUAL_INT(120, write_client_connection(&server, &ss, &test_nbh, TTL_IGNORE, TOS_IGNORE));
  TEST_ASSERT_EQUAL_UINT32(0, ss.sent_packets);
  TEST_ASSERT_EQUAL_UINT32(0, ss.sent_bytes);
}

static void test_write_client_connection_counts_sent_bytes(void) {
  ss.client_socket = (ioa_socket_handle)&client_socket_v4;
  test_nbh.len = 120;

  TEST_ASSERT_EQUAL_INT(120, write_client_connection(&server, &ss, &test_nbh, TTL_IGNORE, TOS_IGNORE));
  TEST_ASSERT_EQUAL_PTR(&client_socket_v4, sent_capture.s);
  TEST_ASSERT_EQUAL_UINT32(1, ss.sent_packets);
  TEST_ASSERT_EQUAL_UINT32(120, ss.sent_bytes);
}

/* ---------------------------------------------------------------- *
 * Temporary UDP session lifetime                                    *
 * ---------------------------------------------------------------- */

/* Fixture starts with a valid allocation for the Send/ChannelBind tests.
 * The reap predicate applies only when the first datagram left none. */
static void prepare_unallocated_udp_session(void) {
  set_allocation_valid(&(ss.alloc), false);
  ss.alloc.relay_sessions[ALLOC_INDEX(AF_INET)].s = NULL;
  ss.to_be_closed = false;
  ss.mobile_resume_target = 0;
  server.ct = TURN_CREDENTIALS_NONE;
  client_socket_v4.st = UDP_SOCKET;
  client_socket_v4.tobeclosed = false;
  ss.client_socket = (ioa_socket_handle)&client_socket_v4;
}

/* A bare no-auth UDP request that never allocated must be marked for reap so
 * it does not linger until the 60s to-be-allocated watchdog. */
static void test_noauth_udp_without_allocation_is_reaped(void) {
  prepare_unallocated_udp_session();
  TEST_ASSERT_TRUE(should_reap_unallocated_udp(&ss));
}

static void test_udp_pending_timeout_is_bounded(void) {
  TEST_ASSERT_EQUAL_INT(15, udp_pending_timeout(60));
  TEST_ASSERT_EQUAL_INT(15, udp_pending_timeout(0));
  TEST_ASSERT_EQUAL_INT(15, udp_pending_timeout(-1));
  TEST_ASSERT_EQUAL_INT(3, udp_pending_timeout(3));
}

static void check_udp_session_setup_failure(bool callback_fails, bool timer_fails, bool buffer_missing) {
  ioa_socket client = {0};
  client.family = AF_INET;
  client.st = UDP_SOCKET;
  mobility_detached = &client;
  mobility_register_fails = callback_fails;
  timer_create_fails = timer_fails;
  bool disabled = false;
  server.mobility = &disabled;
  server.stun_only = &disabled;
  server.sessions_map = ur_map_create();
  ioa_addr source;
  make_addr(&source, "192.0.2.44", 3000);
  client.udp_pending_slot = turn_udp_pending_reserve(&source, 1, 1);
  TEST_ASSERT_NOT_EQUAL(0, client.udp_pending_slot);
  struct socket_message sm = {0};
  sm.s = &client;
  sm.nd.nbh = buffer_missing ? NULL : &test_nbh;

  TEST_ASSERT_EQUAL_INT(0, open_client_connection_session(&server, &sm));
  TEST_ASSERT_NULL(sm.s);
  TEST_ASSERT_EQUAL_UINT(1, mobility_detached_closes);
  TEST_ASSERT_EQUAL_UINT32(0, client.udp_pending_slot);
  TEST_ASSERT_EQUAL_UINT32(0, turn_udp_pending_count());
  TEST_ASSERT_FALSE(ur_map_get(server.sessions_map, 1, NULL));

  uint32_t recovered = turn_udp_pending_reserve(&source, 1, 1);
  TEST_ASSERT_NOT_EQUAL(0, recovered);
  turn_udp_pending_release(&recovered);
  TEST_ASSERT_EQUAL_UINT32(0, turn_udp_pending_count());
  ur_map_free(&server.sessions_map);
  mobility_detached = NULL;
}

static void test_failed_client_callback_registration_releases_reservation(void) {
  check_udp_session_setup_failure(true, false, false);
}

static void test_failed_client_timer_registration_releases_reservation(void) {
  check_udp_session_setup_failure(false, true, false);
}

static void test_missing_initial_udp_buffer_releases_reservation(void) {
  check_udp_session_setup_failure(false, false, true);
}

static void test_pending_auth_timeout_releases_reservation(void) {
  ioa_socket client = {0};
  client.family = AF_INET;
  client.st = UDP_SOCKET;
  mobility_detached = &client;
  bool disabled = false;
  server.mobility = &disabled;
  server.sessions_map = ur_map_create();
  ioa_addr source;
  make_addr(&source, "192.0.2.45", 3000);
  client.udp_pending_slot = turn_udp_pending_reserve(&source, 1, 1);
  TEST_ASSERT_NOT_EQUAL(0, client.udp_pending_slot);
  ts_ur_super_session *pending = create_new_ss(&server);
  pending->client_socket = &client;
  pending->udp_auth_pending = true;
  pending->to_be_allocated_timeout_ev = &timer_token;

  client_to_be_allocated_timeout_handler(NULL, pending);

  TEST_ASSERT_EQUAL_UINT(1, mobility_detached_closes);
  TEST_ASSERT_EQUAL_UINT32(0, turn_udp_pending_count());
  TEST_ASSERT_FALSE(ur_map_get(server.sessions_map, 1, NULL));
  uint32_t recovered = turn_udp_pending_reserve(&source, 1, 1);
  TEST_ASSERT_NOT_EQUAL(0, recovered);
  turn_udp_pending_release(&recovered);
  ur_map_free(&server.sessions_map);
  mobility_detached = NULL;
}

static void test_failed_watchdog_replacement_preserves_previous_timer(void) {
  prepare_unallocated_udp_session();
  bool stun_only = false;
  server.stun_only = &stun_only;
  int previous_token = 0;
  ss.to_be_allocated_timeout_ev = &previous_token;
  timer_create_fails = true;

  turn_session_refresh_to_be_allocated_timeout(&ss);

  TEST_ASSERT_EQUAL_UINT(1, watchdog_sets);
  TEST_ASSERT_EQUAL_INT(TURN_MAX_ALLOCATE_TIMEOUT, watchdog_interval);
  TEST_ASSERT_EQUAL_UINT(0, timer_deletes);
  TEST_ASSERT_EQUAL_PTR(&previous_token, ss.to_be_allocated_timeout_ev);
  ss.to_be_allocated_timeout_ev = NULL;
}

static void test_established_allocation_ignores_temporary_watchdog(void) {
  ss.to_be_allocated_timeout_ev = &timer_token;
  ss.alloc.relay_sessions[ALLOC_INDEX(AF_INET)].lifetime_ev = &timer_token;

  client_to_be_allocated_timeout_handler(NULL, &ss);

  TEST_ASSERT_FALSE(ss.to_be_closed);
  TEST_ASSERT_FALSE(client_socket_v4.tobeclosed);
  TEST_ASSERT_TRUE(is_allocation_valid(&ss.alloc));
  TEST_ASSERT_EQUAL_UINT(0, timer_deletes);
  ss.to_be_allocated_timeout_ev = NULL;
  ss.alloc.relay_sessions[ALLOC_INDEX(AF_INET)].lifetime_ev = NULL;
}

static void test_long_term_udp_without_continuation_is_reaped(void) {
  prepare_unallocated_udp_session();
  server.ct = TURN_CREDENTIALS_LONG_TERM;
  TEST_ASSERT_TRUE(should_reap_unallocated_udp(&ss));
  finish_client_input(&ss);
  TEST_ASSERT_TRUE(ss.to_be_closed);
  TEST_ASSERT_TRUE(client_socket_v4.tobeclosed);
}

static void test_udp_ignored_binding_leaves_no_session(void) {
  prepare_unallocated_udp_session();
  server.ct = TURN_CREDENTIALS_LONG_TERM;
  bool no_stun = true;
  server.no_stun = &no_stun;
  msg_begin(STUN_METHOD_BINDING, false);
  msg_finish();
  test_buffer request = test_nbh;
  ioa_net_data input = {.nbh = &request};
  client_input_handler(ss.client_socket, IOA_EV_READ, &input, &ss, 1);
  TEST_ASSERT_EQUAL_INT(0, sent_capture.calls);
  TEST_ASSERT_TRUE(client_socket_v4.tobeclosed);
}

/* Exercise relay-side Binding processing with the alternate service disabled. */
static void test_udp_binding_success_releases_temporary_state(void) {
  prepare_unallocated_udp_session();
  server.ct = TURN_CREDENTIALS_LONG_TERM;
  bool disabled = false;
  server.no_stun = server.secure_stun = server.stun_backward_compatibility = &disabled;
  msg_begin(STUN_METHOD_BINDING, false);
  TEST_ASSERT_TRUE(stun_attr_add_padding_str(test_nbh.buf, &msg_len, 4));
  msg_finish();
  test_buffer request = test_nbh;
  ioa_net_data input = {.nbh = &request};
  client_input_handler(ss.client_socket, IOA_EV_READ, &input, &ss, 1);
  TEST_ASSERT_EQUAL_INT(1, sent_capture.calls);
  TEST_ASSERT_TRUE(stun_is_success_response_str(sent_capture.payload, sent_capture.len));
  TEST_ASSERT_TRUE(client_socket_v4.tobeclosed);
}

static void check_udp_challenge(bool stateless) {
  begin_origin_allocate();
  ss.nonce[0] = 0;
  const uint8_t key[32] = {1};
  set_stateless_nonce(&server, &stateless, key, sizeof(key));
  msg_finish();
  test_buffer request = test_nbh;
  ioa_net_data input = {.nbh = &request};
  client_input_handler(ss.client_socket, IOA_EV_READ, &input, &ss, 1);
  TEST_ASSERT_EQUAL_INT(1, sent_capture.calls);
  int error = 0;
  TEST_ASSERT_TRUE(stun_is_error_response_str(sent_capture.payload, sent_capture.len, &error, NULL, 0));
  TEST_ASSERT_EQUAL_INT(401, error);
  TEST_ASSERT_EQUAL(!stateless, ss.udp_challenge_pending);
  TEST_ASSERT_EQUAL(stateless, client_socket_v4.tobeclosed);
}

static void test_udp_stateful_challenge_survives(void) { check_udp_challenge(false); }

static void test_udp_stateless_challenge_is_reaped_after_send(void) { check_udp_challenge(true); }

int create_relay_ioa_sockets(ioa_engine_handle e, ioa_socket_handle client_s, int address_family, uint8_t transport,
                             int even_port, ioa_socket_handle *rtp_s, ioa_socket_handle *rtcp_s,
                             uint64_t *out_reservation_token, int *err_code, const uint8_t **reason, accept_cb acb,
                             void *acbarg, bool multiplex_peer_mode) {
  UNUSED_ARG(e);
  UNUSED_ARG(even_port);
  UNUSED_ARG(rtcp_s);
  UNUSED_ARG(out_reservation_token);
  UNUSED_ARG(err_code);
  UNUSED_ARG(reason);
  UNUSED_ARG(acb);
  if (client_s != ss.client_socket || acbarg != &ss || multiplex_peer_mode || transport != IPPROTO_UDP ||
      address_family != STUN_ATTRIBUTE_REQUESTED_ADDRESS_FAMILY_VALUE_IPV4) {
    return -1;
  }
  *rtp_s = &relay_socket_v4;
  return 0;
}

int set_ioa_socket_buf_size(ioa_socket_handle s, int sz) {
  UNUSED_ARG(sz);
  return s == &relay_socket_v4 ? 0 : -1;
}

void turn_report_allocation_set(void *a, turn_time_t lifetime, int refresh) {
  TEST_ASSERT_EQUAL_PTR(&ss.alloc, a);
  TEST_ASSERT_TRUE(lifetime > 0);
  reported_lifetime = lifetime;
  UNUSED_ARG(refresh);
}

static unsigned lookups;
static uint8_t *postpone_user_lookup(turnserver_id id, turn_credential_type ct, int in_oauth, int *out_oauth,
                                     uint8_t *username, uint8_t *realm, get_username_resume_cb resume,
                                     ioa_net_data *input, uint64_t ctxkey, int *postpone_reply) {
  UNUSED_ARG(id);
  UNUSED_ARG(ct);
  UNUSED_ARG(in_oauth);
  UNUSED_ARG(out_oauth);
  UNUSED_ARG(username);
  UNUSED_ARG(realm);
  UNUSED_ARG(input);
  TEST_ASSERT_TRUE(resume == resume_processing_after_username_check);
  TEST_ASSERT_EQUAL_UINT64(ss.id, ctxkey);
  pending_resume = resume;
  pending_id = ctxkey;
  ++lookups;
  *postpone_reply = 1;
  return NULL;
}

static void test_udp_auth_lookup_retained_until_completion(void) {
  begin_origin_allocate();
  finish_origin_allocate();
  ss.hmackey_set = 0;
  server.sessions_map = ur_map_create();
  put_session_into_map(&ss);
  server.userkeycb = postpone_user_lookup;
  bool stateless = true;
  const uint8_t key[32] = {1};
  set_stateless_nonce(&server, &stateless, key, sizeof(key));
  lookups = deferred_closes = 0;
  test_buffer request = test_nbh;
  ioa_net_data input = {.nbh = &request};
  client_input_handler(ss.client_socket, IOA_EV_READ, &input, &ss, 1);
  TEST_ASSERT_TRUE(ss.udp_auth_pending);
  TEST_ASSERT_FALSE(ss.to_be_closed);
  client_input_handler(ss.client_socket, IOA_EV_READ, &input, &ss, 1);
  TEST_ASSERT_EQUAL_UINT(1, lookups);
  TEST_ASSERT_EQUAL_INT(0, sent_capture.calls);

  password_t password = {0};
  resume_processing_after_username_check(0, TURN_KEY_LOOKUP_NOT_FOUND, 0, 0, session_key, password, &server, ss.id,
                                         &input, (uint8_t *)SESSION_REALM);
  TEST_ASSERT_FALSE(ss.udp_auth_pending);
  TEST_ASSERT_EQUAL_INT(1, sent_capture.calls);
  TEST_ASSERT_EQUAL_UINT(1, deferred_closes);
  TEST_ASSERT_NULL(input.nbh);
  ur_map_free(&server.sessions_map);
}

static void test_failed_async_auth_releases_pending_reservation(void) {
  begin_origin_allocate();
  finish_origin_allocate();
  ss.hmackey_set = 0;
  server.sessions_map = ur_map_create();
  put_session_into_map(&ss);
  server.userkeycb = postpone_user_lookup;
  bool stateless = true;
  const uint8_t key[32] = {1};
  set_stateless_nonce(&server, &stateless, key, sizeof(key));
  ioa_socket client = {0};
  client.family = AF_INET;
  client.st = UDP_SOCKET;
  mobility_detached = &client;
  ss.client_socket = &client;
  ioa_addr source;
  make_addr(&source, "192.0.2.46", 3000);
  client.udp_pending_slot = turn_udp_pending_reserve(&source, 1, 1);
  TEST_ASSERT_NOT_EQUAL(0, client.udp_pending_slot);
  test_buffer request = test_nbh;
  ioa_net_data input = {.nbh = &request};

  client_input_handler(ss.client_socket, IOA_EV_READ, &input, &ss, 1);
  TEST_ASSERT_TRUE(ss.udp_auth_pending);
  password_t password = {0};
  resume_processing_after_username_check(0, TURN_KEY_LOOKUP_NOT_FOUND, 0, 0, session_key, password, &server, ss.id,
                                         &input, (uint8_t *)SESSION_REALM);

  TEST_ASSERT_FALSE(ss.udp_auth_pending);
  TEST_ASSERT_EQUAL_UINT(1, mobility_detached_closes);
  TEST_ASSERT_EQUAL_UINT32(0, turn_udp_pending_count());
  uint32_t recovered = turn_udp_pending_reserve(&source, 1, 1);
  TEST_ASSERT_NOT_EQUAL(0, recovered);
  turn_udp_pending_release(&recovered);
  ur_map_free(&server.sessions_map);
  mobility_detached = NULL;
}

static void test_delayed_udp_allocate_restores_watchdog_and_releases_slot(void) {
  begin_origin_allocate();
  ss.nonce[0] = 0;
  ss.hmackey_set = 0;
  server.sessions_map = ur_map_create();
  put_session_into_map(&ss);
  server.userkeycb = postpone_user_lookup;
  server.chquotacb = charge_quota;
  server.raqcb = release_quota;
  charges = releases = lookups = 0;
  int old_watchdog_token = 0;
  ss.to_be_allocated_timeout_ev = &old_watchdog_token;
  client_socket_v4.udp_pending_slot = turn_udp_pending_reserve(get_remote_addr_from_ioa_socket(ss.client_socket), 1, 1);
  TEST_ASSERT_NOT_EQUAL(0, client_socket_v4.udp_pending_slot);
  msg_finish();

  test_buffer request = test_nbh;
  ioa_net_data input = {.nbh = &request};
  client_input_handler(ss.client_socket, IOA_EV_READ, &input, &ss, 1);
  TEST_ASSERT_TRUE(ss.udp_challenge_pending);
  TEST_ASSERT_EQUAL_UINT(0, lookups);
  TEST_ASSERT_EQUAL_UINT(0, timer_sets);
  TEST_ASSERT_EQUAL_PTR(&old_watchdog_token, ss.to_be_allocated_timeout_ev);

  msg_begin(STUN_METHOD_ALLOCATE, false);
  const uint8_t transport[] = {IPPROTO_UDP, 0, 0, 0};
  TEST_ASSERT_TRUE(stun_attr_add_str(test_nbh.buf, &msg_len, STUN_ATTRIBUTE_REQUESTED_TRANSPORT, transport, 4));
  TEST_ASSERT_TRUE(stun_attr_add_integrity_by_key_str(test_nbh.buf, &msg_len, (const uint8_t *)SESSION_USER,
                                                      (const uint8_t *)SESSION_REALM, session_key, ss.nonce,
                                                      SHATYPE_DEFAULT));
  msg_finish();
  const test_buffer retry = test_nbh;
  request = retry;
  client_input_handler(ss.client_socket, IOA_EV_READ, &input, &ss, 1);
  TEST_ASSERT_TRUE(ss.udp_auth_pending);
  TEST_ASSERT_EQUAL_UINT(1, lookups);
  TEST_ASSERT_EQUAL_UINT(0, timer_sets);
  TEST_ASSERT_EQUAL_PTR(&old_watchdog_token, ss.to_be_allocated_timeout_ev);
  TEST_ASSERT_EQUAL_UINT32(1, turn_udp_pending_count());

  /* A retransmission while lookup is pending cannot extend the deadline. */
  client_input_handler(ss.client_socket, IOA_EV_READ, &input, &ss, 1);
  TEST_ASSERT_EQUAL_UINT(1, lookups);
  TEST_ASSERT_EQUAL_UINT(0, watchdog_sets);
  TEST_ASSERT_EQUAL_PTR(&old_watchdog_token, ss.to_be_allocated_timeout_ev);
  TEST_ASSERT_EQUAL_UINT32(1, turn_udp_pending_count());

  password_t password = {0};
  TEST_ASSERT_NOT_NULL(pending_resume);
  pending_resume(1, TURN_KEY_LOOKUP_OK, 0, 0, session_key, password, &server, pending_id, &input,
                 (uint8_t *)SESSION_REALM);
  TEST_ASSERT_NULL(input.nbh);
  TEST_ASSERT_TRUE(is_allocation_valid(&ss.alloc));
  TEST_ASSERT_TRUE(stun_is_success_response_str(sent_capture.payload, sent_capture.len));
  TEST_ASSERT_EQUAL_UINT(1, watchdog_sets);
  TEST_ASSERT_EQUAL_INT(TURN_MAX_ALLOCATE_TIMEOUT, watchdog_interval);
  TEST_ASSERT_EQUAL_PTR(&timer_token, ss.to_be_allocated_timeout_ev);
  TEST_ASSERT_EQUAL_UINT(1, timer_deletes);
  TEST_ASSERT_EQUAL_UINT32(0, turn_udp_pending_count());
  TEST_ASSERT_EQUAL_UINT32(0, client_socket_v4.udp_pending_slot);
  TEST_ASSERT_FALSE(ss.udp_auth_pending);
  TEST_ASSERT_FALSE(ss.udp_challenge_pending);
  TEST_ASSERT_EQUAL_UINT(1, charges);

  /* Repeating the authenticated Allocate never re-arms the watchdog. */
  request = retry;
  input.nbh = &request;
  client_input_handler(ss.client_socket, IOA_EV_READ, &input, &ss, 1);
  TEST_ASSERT_EQUAL_UINT(1, watchdog_sets);
  TEST_ASSERT_EQUAL_UINT(1, lookups);
  TEST_ASSERT_TRUE(is_allocation_valid(&ss.alloc));
  quota_release(&ss);
  ss.to_be_allocated_timeout_ev = NULL;
  ur_map_free(&server.sessions_map);
}

/* The event loop serializes two callbacks due at the same instant. If auth is
 * dispatched first, it must replace the temporary watchdog before it fires. */
static void test_auth_callback_at_deadline_wins_before_timeout(void) {
  begin_origin_allocate();
  finish_origin_allocate();
  ss.hmackey_set = 0;
  server.sessions_map = ur_map_create();
  put_session_into_map(&ss);
  server.userkeycb = postpone_user_lookup;
  server.chquotacb = charge_quota;
  server.raqcb = release_quota;
  charges = releases = lookups = 0;
  int temporary_watchdog = 0;
  ss.to_be_allocated_timeout_ev = &temporary_watchdog;
  client_socket_v4.udp_pending_slot = turn_udp_pending_reserve(get_remote_addr_from_ioa_socket(ss.client_socket), 1, 1);
  TEST_ASSERT_NOT_EQUAL(0, client_socket_v4.udp_pending_slot);
  test_buffer request = test_nbh;
  ioa_net_data input = {.nbh = &request};

  client_input_handler(ss.client_socket, IOA_EV_READ, &input, &ss, 1);
  TEST_ASSERT_TRUE(ss.udp_auth_pending);
  TEST_ASSERT_EQUAL_UINT(1, lookups);
  TEST_ASSERT_EQUAL_PTR(&temporary_watchdog, ss.to_be_allocated_timeout_ev);
  TEST_ASSERT_EQUAL_UINT32(1, turn_udp_pending_count());

  password_t password = {0};
  TEST_ASSERT_NOT_NULL(pending_resume);
  pending_resume(1, TURN_KEY_LOOKUP_OK, 0, 0, session_key, password, &server, pending_id, &input,
                 (uint8_t *)SESSION_REALM);

  TEST_ASSERT_NULL(input.nbh);
  TEST_ASSERT_TRUE(is_allocation_valid(&ss.alloc));
  TEST_ASSERT_TRUE(stun_is_success_response_str(sent_capture.payload, sent_capture.len));
  TEST_ASSERT_EQUAL_INT(1, sent_capture.calls);
  TEST_ASSERT_EQUAL_UINT(1, timer_deletes);
  TEST_ASSERT_EQUAL_PTR(&timer_token, ss.to_be_allocated_timeout_ev);
  TEST_ASSERT_EQUAL_INT(TURN_MAX_ALLOCATE_TIMEOUT, watchdog_interval);
  TEST_ASSERT_EQUAL_UINT32(0, turn_udp_pending_count());
  TEST_ASSERT_EQUAL_UINT32(0, client_socket_v4.udp_pending_slot);
  TEST_ASSERT_EQUAL_UINT(1, charges);
  TEST_ASSERT_FALSE(ss.to_be_closed);

  quota_release(&ss);
  ss.to_be_allocated_timeout_ev = NULL;
  ur_map_free(&server.sessions_map);
}

/* If the watchdog is dispatched first at the same deadline, the queued auth
 * result must find no session and release its saved request exactly once. */
static void test_auth_callback_at_deadline_loses_to_timeout(void) {
  ioa_socket client = {0};
  client.family = AF_INET;
  client.st = UDP_SOCKET;
  mobility_detached = &client;
  bool disabled = false;
  server.mobility = &disabled;
  server.sessions_map = ur_map_create();
  ioa_addr source;
  make_addr(&source, "192.0.2.47", 3000);
  client.udp_pending_slot = turn_udp_pending_reserve(&source, 1, 1);
  TEST_ASSERT_NOT_EQUAL(0, client.udp_pending_slot);
  ts_ur_super_session *pending = create_new_ss(&server);
  const uint64_t id = pending->id;
  pending->client_socket = &client;
  pending->udp_auth_pending = true;
  pending->to_be_allocated_timeout_ev = &timer_token;
  test_buffer saved_request = {0};
  saved_request.len = 32;
  ioa_net_data input = {.nbh = &saved_request};
  password_t password = {0};

  client_to_be_allocated_timeout_handler(NULL, pending);
  TEST_ASSERT_FALSE(ur_map_get(server.sessions_map, id, NULL));
  TEST_ASSERT_EQUAL_UINT(1, mobility_detached_closes);
  TEST_ASSERT_EQUAL_UINT(1, timer_deletes);
  TEST_ASSERT_EQUAL_UINT32(0, turn_udp_pending_count());

  resume_processing_after_username_check(1, TURN_KEY_LOOKUP_OK, 0, 0, session_key, password, &server, id, &input,
                                         (uint8_t *)SESSION_REALM);
  TEST_ASSERT_NULL(input.nbh);
  TEST_ASSERT_EQUAL_size_t(0, saved_request.len);
  TEST_ASSERT_EQUAL_INT(0, sent_capture.calls);
  TEST_ASSERT_EQUAL_UINT(1, mobility_detached_closes);
  TEST_ASSERT_EQUAL_UINT(1, timer_deletes);
  TEST_ASSERT_EQUAL_UINT32(0, turn_udp_pending_count());
  ur_map_free(&server.sessions_map);
  mobility_detached = NULL;
}

static void test_late_auth_callback_releases_saved_packet(void) {
  prepare_unallocated_udp_session();
  server.sessions_map = ur_map_create();
  test_buffer request = {0};
  request.len = 32;
  ioa_net_data input = {.nbh = &request};
  password_t password = {0};

  /* The watchdog has already removed this session from the map. */
  resume_processing_after_username_check(1, TURN_KEY_LOOKUP_OK, 0, 0, session_key, password, &server, 42, &input,
                                         (uint8_t *)SESSION_REALM);

  TEST_ASSERT_NULL(input.nbh);
  TEST_ASSERT_EQUAL_size_t(0, request.len);
  TEST_ASSERT_EQUAL_INT(0, sent_capture.calls);
  ur_map_free(&server.sessions_map);
}

static void test_disconnected_auth_callback_releases_saved_packet(void) {
  prepare_unallocated_udp_session();
  server.sessions_map = ur_map_create();
  ss.id = 42;
  ur_map_put(server.sessions_map, ss.id, (ur_map_value_type)&ss);
  ss.client_socket = NULL;
  test_buffer request = {0};
  request.len = 32;
  ioa_net_data input = {.nbh = &request};
  password_t password = {0};

  resume_processing_after_username_check(1, TURN_KEY_LOOKUP_OK, 0, 0, session_key, password, &server, ss.id, &input,
                                         (uint8_t *)SESSION_REALM);

  TEST_ASSERT_NULL(input.nbh);
  TEST_ASSERT_EQUAL_size_t(0, request.len);
  TEST_ASSERT_EQUAL_INT(0, sent_capture.calls);
  ur_map_free(&server.sessions_map);
}

/* A successful Allocate leaves a valid allocation; that session must stay. */
static void test_noauth_udp_with_valid_allocation_is_not_reaped(void) {
  prepare_unallocated_udp_session();
  set_allocation_valid(&(ss.alloc), true);
  ss.alloc.relay_sessions[ALLOC_INDEX(AF_INET)].s = (ioa_socket_handle)&relay_socket_v4;
  TEST_ASSERT_FALSE(should_reap_unallocated_udp(&ss));
}

/* Mobility resume parks a new 5-tuple against the original allocation session. */
static void test_mobility_resume_udp_without_allocation_is_not_reaped(void) {
  prepare_unallocated_udp_session();
  ss.mobile_resume_target = 42;
  TEST_ASSERT_FALSE(should_reap_unallocated_udp(&ss));
}

static void test_abandoned_mobility_transition_rearms_pending_reap(void) {
  server.sessions_map = ur_map_create();
  ss.id = 42;
  ur_map_put(server.sessions_map, ss.id, (ur_map_value_type)&ss);
  ts_ur_super_session pending = {0};
  pending.id = 43;
  pending.server = &server;
  ur_map_put(server.sessions_map, pending.id, (ur_map_value_type)&pending);
  ss.mobile_pending_resume = pending.id;
  ss.mobile_transition_deadline = 100;
  pending.mobile_resume_target = ss.id;

  mobile_abort_transition(&server, &ss);

  TEST_ASSERT_EQUAL_UINT64(0, ss.mobile_pending_resume);
  TEST_ASSERT_EQUAL_UINT64(0, ss.mobile_transition_deadline);
  TEST_ASSERT_EQUAL_UINT64(0, pending.mobile_resume_target);
  TEST_ASSERT_TRUE(pending.to_be_closed);
  TEST_ASSERT_EQUAL_UINT(1, timer_sets);
  TEST_ASSERT_EQUAL_INT(1, timer_interval);
  TEST_ASSERT_EQUAL_PTR(&timer_token, pending.to_be_allocated_timeout_ev);
  TEST_ASSERT_FALSE(ss.to_be_closed);
  TEST_ASSERT_TRUE(is_allocation_valid(&ss.alloc));

  pending.to_be_allocated_timeout_ev = NULL;
  ur_map_free(&server.sessions_map);
}

static void test_abandoned_mobility_transition_retries_failed_reap_timer(void) {
  server.sessions_map = ur_map_create();
  ss.id = 42;
  ur_map_put(server.sessions_map, ss.id, (ur_map_value_type)&ss);
  ts_ur_super_session pending = {0};
  pending.id = 43;
  pending.server = &server;
  ur_map_put(server.sessions_map, pending.id, (ur_map_value_type)&pending);
  ss.mobile_pending_resume = pending.id;
  ss.mobile_transition_deadline = 100;
  pending.mobile_resume_target = ss.id;
  timer_create_fails = true;

  mobile_abort_transition(&server, &ss);

  TEST_ASSERT_EQUAL_UINT(1, timer_sets);
  TEST_ASSERT_EQUAL_UINT64(pending.id, ss.mobile_pending_resume);
  TEST_ASSERT_EQUAL_UINT64(100, ss.mobile_transition_deadline);
  TEST_ASSERT_EQUAL_UINT64(ss.id, pending.mobile_resume_target);
  TEST_ASSERT_TRUE(pending.to_be_closed);
  TEST_ASSERT_NULL(pending.to_be_allocated_timeout_ev);

  timer_create_fails = false;
  mobile_abort_transition(&server, &ss);
  TEST_ASSERT_EQUAL_UINT(2, timer_sets);
  TEST_ASSERT_EQUAL_UINT64(0, ss.mobile_pending_resume);
  TEST_ASSERT_EQUAL_UINT64(0, pending.mobile_resume_target);
  TEST_ASSERT_EQUAL_PTR(&timer_token, pending.to_be_allocated_timeout_ev);
  pending.to_be_allocated_timeout_ev = NULL;
  ur_map_free(&server.sessions_map);
}

static void test_mobility_promotion_releases_pending_reservation(void) {
  server.sessions_map = ur_map_create();
  ss.id = 42;
  ur_map_put(server.sessions_map, ss.id, (ur_map_value_type)&ss);
  ts_ur_super_session pending = {0};
  pending.id = 43;
  pending.server = &server;
  pending.client_socket = (ioa_socket_handle)&client_socket_v4;
  pending.mobile_resume_target = ss.id;
  ss.mobile_pending_resume = pending.id;
  ioa_socket detached = {0};
  mobility_detached = &detached;
  ioa_addr source = {0};
  TEST_ASSERT_EQUAL_INT(0, make_ioa_addr((const uint8_t *)"192.0.2.1", 5000, &source));
  detached.udp_pending_slot = turn_udp_pending_reserve(&source, 1, 1);
  TEST_ASSERT_NOT_EQUAL(0, detached.udp_pending_slot);

  TEST_ASSERT_EQUAL_PTR(&ss, mobile_complete_transition(&server, &pending));
  TEST_ASSERT_EQUAL_PTR(&detached, ss.client_socket);
  TEST_ASSERT_EQUAL_PTR(&ss, mobility_attached);
  TEST_ASSERT_TRUE(pending.to_be_closed);
  TEST_ASSERT_EQUAL_UINT64(0, ss.mobile_pending_resume);
  TEST_ASSERT_EQUAL_UINT32(0, detached.udp_pending_slot);
  TEST_ASSERT_EQUAL_UINT32(0, turn_udp_pending_count());
  TEST_ASSERT_EQUAL_UINT(0, mobility_detached_closes);
  ss.client_socket = (ioa_socket_handle)&client_socket_v4;
  ur_map_free(&server.sessions_map);
}

static void test_mobility_registration_failure_preserves_original_allocation(void) {
  server.sessions_map = ur_map_create();
  ss.id = 42;
  ur_map_put(server.sessions_map, ss.id, (ur_map_value_type)&ss);
  ts_ur_super_session pending = {0};
  pending.id = 43;
  pending.server = &server;
  pending.client_socket = (ioa_socket_handle)&client_socket_v4;
  pending.mobile_resume_target = ss.id;
  ss.mobile_pending_resume = pending.id;
  ioa_socket detached = {0};
  mobility_detached = &detached;
  mobility_register_fails = true;
  ioa_addr source = {0};
  TEST_ASSERT_EQUAL_INT(0, make_ioa_addr((const uint8_t *)"192.0.2.1", 5000, &source));
  detached.udp_pending_slot = turn_udp_pending_reserve(&source, 1, 1);
  TEST_ASSERT_NOT_EQUAL(0, detached.udp_pending_slot);

  TEST_ASSERT_NULL(mobile_complete_transition(&server, &pending));
  TEST_ASSERT_EQUAL_PTR(&client_socket_v4, ss.client_socket);
  TEST_ASSERT_TRUE(is_allocation_valid(&ss.alloc));
  TEST_ASSERT_NULL(mobility_attached);
  TEST_ASSERT_TRUE(pending.to_be_closed);
  TEST_ASSERT_EQUAL_UINT(1, mobility_detached_closes);
  TEST_ASSERT_EQUAL_UINT32(0, turn_udp_pending_count());
  ur_map_free(&server.sessions_map);
}

static void test_mobility_detach_failure_preserves_original_allocation(void) {
  server.sessions_map = ur_map_create();
  ss.id = 42;
  ur_map_put(server.sessions_map, ss.id, (ur_map_value_type)&ss);
  ts_ur_super_session pending = {0};
  pending.id = 43;
  pending.server = &server;
  pending.client_socket = (ioa_socket_handle)&client_socket_v4;
  pending.mobile_resume_target = ss.id;
  ss.mobile_pending_resume = pending.id;
  /* A null detached socket models failure to create the new connected fd. */
  mobility_detached = NULL;

  TEST_ASSERT_NULL(mobile_complete_transition(&server, &pending));
  TEST_ASSERT_EQUAL_PTR(&client_socket_v4, ss.client_socket);
  TEST_ASSERT_TRUE(is_allocation_valid(&ss.alloc));
  TEST_ASSERT_TRUE(pending.to_be_closed);
  TEST_ASSERT_EQUAL_UINT64(0, ss.mobile_pending_resume);
  TEST_ASSERT_NULL(mobility_attached);
  ur_map_free(&server.sessions_map);
}

/* Resume ss's allocation from a new client address. Returns the error code. */
static int resume_by_ticket(const uint8_t *family) {
  static bool mobility = true;
  static vint max_lifetime = 3600;
  server.mobility = &mobility;
  server.max_allocate_lifetime = &max_lifetime;
  server.ctime = 1000;
  server.sessions_map = ur_map_create();
  server.mobile_connections_map = ur_map_create();
  ss.id = 42;
  ss.is_mobile = 1;
  put_session_into_map(&ss);

  ioa_socket new_path = client_socket_v4;
  ts_ur_super_session pending = {0};
  pending.id = 43;
  pending.server = &server;
  pending.client_socket = &new_path;

  const uint32_t lifetime = htonl(600);
  msg_begin(STUN_METHOD_REFRESH, false);
  TEST_ASSERT_TRUE(stun_attr_add_str(test_nbh.buf, &msg_len, STUN_ATTRIBUTE_MOBILITY_TICKET,
                                     (const uint8_t *)ss.s_mobile_id, (int)strlen(ss.s_mobile_id)));
  TEST_ASSERT_TRUE(stun_attr_add_str(test_nbh.buf, &msg_len, STUN_ATTRIBUTE_LIFETIME, (const uint8_t *)&lifetime, 4));
  if (family) {
    TEST_ASSERT_TRUE(stun_attr_add_str(test_nbh.buf, &msg_len, STUN_ATTRIBUTE_REQUESTED_ADDRESS_FAMILY, family, 4));
  }
  msg_finish();
  ioa_net_data in_buffer = {.nbh = &test_nbh};
  stun_tid tid;
  stun_tid_from_message_str(test_nbh.buf, test_nbh.len, &tid);
  int constructed = 0, error = 0, no_response = 0;
  const uint8_t *reason = NULL;
  uint16_t unknown[MAX_NUMBER_OF_UNKNOWN_ATTRS] = {0}, count = 0;
  handle_turn_refresh(&server, &pending, &tid, &constructed, &error, &reason, unknown, &count, &in_buffer,
                      &response_nbh, 0, &no_response, 0);

  ur_map_free(&server.sessions_map);
  ur_map_free(&server.mobile_connections_map);
  return error;
}

static void test_mobility_resume_refreshes_original_allocation(void) {
  ioa_socket relay_socket_v6 = {.family = AF_INET6, .st = UDP_SOCKET};
  relay_endpoint_session *relays = ss.alloc.relay_sessions;
  relays[ALLOC_IPV6_INDEX].s = &relay_socket_v6;
  relays[ALLOC_IPV4_INDEX].expiration_time = relays[ALLOC_IPV6_INDEX].expiration_time = 1010;

  TEST_ASSERT_EQUAL_INT(0, resume_by_ticket(NULL));
  TEST_ASSERT_EQUAL_UINT32(600, reported_lifetime);
  TEST_ASSERT_EQUAL_UINT32(1600, relays[ALLOC_IPV4_INDEX].expiration_time);
  TEST_ASSERT_EQUAL_UINT32(1600, relays[ALLOC_IPV6_INDEX].expiration_time);
  clear_allocation(&ss.alloc, UDP_SOCKET);
}

static void test_mobility_resume_refreshes_requested_family(void) {
  const uint8_t ipv6[4] = {STUN_ATTRIBUTE_REQUESTED_ADDRESS_FAMILY_VALUE_IPV6};
  ioa_socket relay_socket_v6 = {.family = AF_INET6, .st = UDP_SOCKET};
  relay_endpoint_session *relays = ss.alloc.relay_sessions;
  relays[ALLOC_IPV6_INDEX].s = &relay_socket_v6;
  relays[ALLOC_IPV4_INDEX].expiration_time = relays[ALLOC_IPV6_INDEX].expiration_time = 1010;

  TEST_ASSERT_EQUAL_INT(0, resume_by_ticket(ipv6));
  TEST_ASSERT_EQUAL_UINT32(1010, relays[ALLOC_IPV4_INDEX].expiration_time);
  TEST_ASSERT_EQUAL_UINT32(1600, relays[ALLOC_IPV6_INDEX].expiration_time);
  clear_allocation(&ss.alloc, UDP_SOCKET);
}

static void test_mobility_resume_rejects_family_without_relay(void) {
  const uint8_t ipv6[4] = {STUN_ATTRIBUTE_REQUESTED_ADDRESS_FAMILY_VALUE_IPV6};
  relay_endpoint_session *relays = ss.alloc.relay_sessions;
  relays[ALLOC_IPV4_INDEX].expiration_time = 1010;

  TEST_ASSERT_EQUAL_INT(443, resume_by_ticket(ipv6));
  TEST_ASSERT_EQUAL_UINT32(1010, relays[ALLOC_IPV4_INDEX].expiration_time);
  TEST_ASSERT_EQUAL_UINT64(0, ss.mobile_pending_resume);
}

/* TCP relays are outside the UDP session-map flood this test covers. */
static void test_noauth_tcp_without_allocation_is_not_reaped(void) {
  prepare_unallocated_udp_session();
  client_socket_v4.st = TCP_SOCKET;
  TEST_ASSERT_FALSE(should_reap_unallocated_udp(&ss));
}

/* Already scheduled for teardown: the existing initial-packet path owns it. */
static void test_already_marked_session_is_not_reaped_again(void) {
  prepare_unallocated_udp_session();
  ss.to_be_closed = true;
  TEST_ASSERT_FALSE(should_reap_unallocated_udp(&ss));
}

static void test_socket_already_closing_is_not_reaped_again(void) {
  prepare_unallocated_udp_session();
  client_socket_v4.tobeclosed = true;
  TEST_ASSERT_FALSE(should_reap_unallocated_udp(&ss));
}

/* The admin snapshot must preserve both interval and total peer counters. */
static void test_session_info_preserves_64_bit_traffic(void) {
  const uint64_t big = UINT64_C(4294967296);
  struct turn_session_info info = {0};
  ss.alloc.is_valid = true;
  ss.quota.charged = true;
  ss.client_socket = NULL;
  ss.alloc.relay_sessions[ALLOC_IPV4_INDEX].s = NULL;
  ss.alloc.relay_sessions[ALLOC_IPV6_INDEX].s = NULL;
  ss.peer_received_packets = big + 1;
  ss.peer_received_bytes = big + 2;
  ss.peer_sent_packets = big + 3;
  ss.peer_sent_bytes = big + 4;
  ss.t_peer_received_packets = 2 * big + 1;
  ss.t_peer_sent_bytes = 2 * big + 4;
  ss.received_rate = 5;
  ss.sent_rate = 6;
  ss.peer_received_rate = 7;
  ss.peer_sent_rate = 8;

  TEST_ASSERT_EQUAL_INT(0, turn_session_info_copy_from(&info, &ss));
  TEST_ASSERT_TRUE(info.valid);
  TEST_ASSERT_EQUAL_UINT64(2 * big + 1, info.peer_received_packets);
  TEST_ASSERT_EQUAL_UINT64(big + 2, info.peer_received_bytes);
  TEST_ASSERT_EQUAL_UINT64(big + 3, info.peer_sent_packets);
  TEST_ASSERT_EQUAL_UINT64(2 * big + 4, info.peer_sent_bytes);
  TEST_ASSERT_EQUAL_UINT32(5, info.received_rate);
  TEST_ASSERT_EQUAL_UINT32(6, info.sent_rate);
  TEST_ASSERT_EQUAL_UINT32(11, info.total_rate);
  TEST_ASSERT_EQUAL_UINT32(7, info.peer_received_rate);
  TEST_ASSERT_EQUAL_UINT32(8, info.peer_sent_rate);
  TEST_ASSERT_EQUAL_UINT32(15, info.peer_total_rate);
  turn_session_info_clean(&info);
}

/* A large allocation must produce a complete, deduplicated admin snapshot. */
static void test_session_info_copies_many_channel_peers(void) {
  struct turn_session_info info = {0};
  turn_permission_slot *slot = &ss.alloc.addr_to_perm.table[0].main_slots[0];
  ss.alloc.is_valid = true;
  ss.quota.charged = true;
  slot->info.allocated = true;
  make_addr(&slot->info.addr, "8.0.0.1", 0);
  lm_map_init(&slot->info.chns);
  for (int port = 1000; port < 5090; ++port) {
    TEST_ASSERT_TRUE(lm_map_put(&slot->info.chns, port, slot));
  }

  TEST_ASSERT_EQUAL_INT(0, turn_session_info_copy_from(&info, &ss));
  TEST_ASSERT_EQUAL_UINT(TURN_MAIN_PEERS_ARRAY_SIZE, info.main_peers_size);
  TEST_ASSERT_EQUAL_UINT(4091 - TURN_MAIN_PEERS_ARRAY_SIZE, info.extra_peers_size);
  turn_session_info_clean(&info);

  const clock_t start = clock();
  for (int i = 0; i < 100; ++i) {
    TEST_ASSERT_EQUAL_INT(0, turn_session_info_copy_from(&info, &ss));
    turn_session_info_clean(&info);
  }
  TEST_ASSERT_TRUE((double)(clock() - start) / CLOCKS_PER_SEC < 2.0);
  lm_map_clean(&slot->info.chns);
}

static void test_session_report_keeps_state_changing_request_methods(void) {
  TEST_ASSERT_TRUE(turn_should_report_request(STUN_METHOD_REFRESH, true));
  TEST_ASSERT_TRUE(turn_should_report_request(STUN_METHOD_CREATE_PERMISSION, true));
  TEST_ASSERT_TRUE(turn_should_report_request(STUN_METHOD_CHANNEL_BIND, true));
  TEST_ASSERT_FALSE(turn_should_report_request(STUN_METHOD_REFRESH, false));
  TEST_ASSERT_FALSE(turn_should_report_request(STUN_METHOD_BINDING, true));
  TEST_ASSERT_FALSE(turn_should_report_request(STUN_METHOD_SEND, false));
  TEST_ASSERT_FALSE(turn_should_report_request(0x0FFF, true));
}

const char *get_ioa_socket_tls_method(ioa_socket_handle s) {
  UNUSED_ARG(s);
  return "";
}
const char *get_ioa_socket_tls_cipher(ioa_socket_handle s) {
  UNUSED_ARG(s);
  return "";
}

static void test_cancellation_checks_live_allocation_owner(void) {
  const admin_authorization_t owner = {.scope = ADMIN_SCOPE_REALM, .realm = "alpha"};
  const admin_authorization_t other = {.scope = ADMIN_SCOPE_REALM, .realm = "beta"};
  const admin_authorization_t global = {.scope = ADMIN_SCOPE_GLOBAL};
  const admin_authorization_t missing = {0};
  const admin_authorization_t empty = {.scope = ADMIN_SCOPE_REALM};
  strcpy(ss.realm_options.name, "alpha");
  strcpy((char *)ss.quota.realm, "alpha");
  ss.quota.charged = true;
  TEST_ASSERT_TRUE(can_cancel_session(&ss, &owner));
  TEST_ASSERT_TRUE(can_cancel_session(&ss, &global));
  TEST_ASSERT_FALSE(can_cancel_session(&ss, &missing));
  TEST_ASSERT_FALSE(can_cancel_session(&ss, NULL));
  TEST_ASSERT_FALSE(can_cancel_session(&ss, &empty));

  server.sessions_map = ur_map_create();
  ss.id = 42;
  ur_map_put(server.sessions_map, ss.id, (ur_map_value_type)&ss);
  turn_cancel_session(&server, ss.id, &other);
  TEST_ASSERT_EQUAL_PTR(&ss, get_session_from_map(&server, ss.id));
  TEST_ASSERT_EQUAL_PTR(&client_socket_v4, ss.client_socket);
  TEST_ASSERT_TRUE(ss.quota.charged);
  TEST_ASSERT_TRUE(is_allocation_valid(&ss.alloc));
  ur_map_free(&server.sessions_map);

  strcpy(ss.realm_options.name, "beta");
  TEST_ASSERT_FALSE(can_cancel_session(&ss, &owner));
  TEST_ASSERT_FALSE(can_cancel_session(&ss, &other));
  strcpy(ss.realm_options.name, "alpha");
  ss.quota.charged = false;
  TEST_ASSERT_FALSE(can_cancel_session(&ss, &owner));
  ss.quota.charged = true;
  ss.alloc.is_valid = false;
  TEST_ASSERT_FALSE(can_cancel_session(&ss, &owner));
}

static void test_authorized_cancellation_removes_session(void) {
  const admin_authorization_t scopes[] = {{.scope = ADMIN_SCOPE_REALM, .realm = "alpha"},
                                          {.scope = ADMIN_SCOPE_GLOBAL}};
  server.sessions_map = ur_map_create();
  for (size_t i = 0; i < sizeof(scopes) / sizeof(scopes[0]); ++i) {
    ts_ur_super_session *target = calloc(1, sizeof(*target));
    TEST_ASSERT_NOT_NULL(target);
    target->server = &server;
    target->id = 42;
    target->client_socket = (ioa_socket_handle)&client_socket_v4;
    init_allocation(target, &target->alloc, NULL);
    set_allocation_valid(&target->alloc, true);
    target->quota.charged = true;
    strcpy(target->realm_options.name, "alpha");
    strcpy((char *)target->quota.realm, "alpha");
    ur_map_put(server.sessions_map, 42, (ur_map_value_type)target);
    turn_cancel_session(&server, 42, &scopes[i]);
    TEST_ASSERT_NULL(get_session_from_map(&server, 42));
  }
  ur_map_free(&server.sessions_map);
}

int main(void) {
  UNITY_BEGIN();
  RUN_TEST(test_authorized_cancellation_removes_session);
  RUN_TEST(test_cancellation_checks_live_allocation_owner);
  RUN_TEST(test_session_info_preserves_64_bit_traffic);
  RUN_TEST(test_session_info_copies_many_channel_peers);
  RUN_TEST(test_session_report_keeps_state_changing_request_methods);
  RUN_TEST(test_send_relays_payload_to_the_permitted_peer);
  RUN_TEST(test_send_uses_first_of_duplicate_peer_addresses);
  RUN_TEST(test_send_is_dropped_when_only_a_later_peer_is_permitted);
  RUN_TEST(test_send_uses_first_of_many_duplicate_peer_addresses);
  RUN_TEST(test_send_without_peer_address_is_discarded);
  RUN_TEST(test_send_to_unpermitted_peer_is_dropped_without_error);
  RUN_TEST(test_send_to_permitted_peer_port_zero_is_dropped);
  RUN_TEST(test_send_uses_first_zero_port_peer_without_falling_through);
  RUN_TEST(test_send_relays_zero_length_data);
  RUN_TEST(test_send_without_data_is_discarded);
  RUN_TEST(test_send_uses_first_of_duplicate_data);
  RUN_TEST(test_send_dont_fragment_is_unknown_when_unsupported);
  RUN_TEST(test_send_dont_fragment_sets_df_when_supported);
  RUN_TEST(test_send_over_a_tcp_relay_is_rejected);
  RUN_TEST(test_send_without_a_valid_allocation_is_dropped);
  RUN_TEST(test_send_with_exhausted_ttl_is_dropped);
  RUN_TEST(test_create_permission_installs_every_peer_address);
  RUN_TEST(test_create_permission_ignores_the_port);
  RUN_TEST(test_create_permission_without_peer_address_is_rejected);
  RUN_TEST(test_create_permission_reads_the_denied_range_under_the_lock);
  RUN_TEST(test_create_permission_ipv6_allow_does_not_override_ipv4_deny);
  RUN_TEST(test_create_permission_ipv6_deny_does_not_block_ipv4);
  RUN_TEST(test_embedded_ipv4_peer_does_not_use_ipv6_allow_to_bypass_ipv4_deny);
  RUN_TEST(test_channel_bind_binds_the_peer_address);
  RUN_TEST(test_channel_bind_without_a_valid_allocation_reports_mismatch);
  RUN_TEST(test_channel_bind_uses_first_of_duplicate_peer_addresses);
  RUN_TEST(test_channel_bind_permits_only_the_first_peer);
  RUN_TEST(test_quota_acquire_denial_leaves_session_uncharged);
  RUN_TEST(test_allocate_charges_first_of_duplicate_usernames);
  RUN_TEST(test_quota_tracks_original_identity);
  RUN_TEST(test_draining_skips_quota);
  RUN_TEST(test_no_even_port_rejects_r0_without_quota);
  RUN_TEST(test_no_even_port_rejects_r1_without_quota);
  RUN_TEST(test_default_allows_even_port_r0);
  RUN_TEST(test_default_allows_even_port_r1);
  RUN_TEST(test_no_even_port_allows_allocate_without_even_port);
  RUN_TEST(test_bandwidth_failure_returns_quota);
  RUN_TEST(test_relay_failure_returns_new_reservations);
  RUN_TEST(test_relay_failure_preserves_existing_reservations);
  RUN_TEST(test_allocate_uses_first_mapped_origin);
  RUN_TEST(test_allocate_ignores_later_conflicting_origin);
  RUN_TEST(test_allocate_does_not_skip_unmapped_first_origin);
  RUN_TEST(test_allocate_ignores_later_nonempty_mobility_ticket);
  RUN_TEST(test_origin_consistency_checks_first_duplicate);
  RUN_TEST(test_connect_checks_first_peer_when_duplicate_is_allowed);
  RUN_TEST(test_connect_to_own_service_is_forbidden);
  RUN_TEST(test_connection_bind_routes_first_connection_id);
  RUN_TEST(test_connection_can_be_bound_after_a_wrong_realm);
  RUN_TEST(test_connection_can_be_bound_after_an_expired_nonce);
  RUN_TEST(test_connection_can_be_bound_after_a_wrong_key);
  RUN_TEST(test_connection_expires_after_a_refused_bind);
  RUN_TEST(test_refresh_uses_first_lifetime);
  RUN_TEST(test_refresh_without_lifetime_honors_a_maximum_below_the_default);
  RUN_TEST(test_refresh_routes_first_mobility_ticket);
  RUN_TEST(test_allocate_changed_origin_reloads_credentials_in_selected_realm);
  RUN_TEST(test_allocate_replay_uses_validated_oauth_realm_for_quota);
  RUN_TEST(test_origin_realm_change_discards_cached_credentials);
  RUN_TEST(test_same_origin_realm_preserves_cached_credentials);
  RUN_TEST(test_connection_bind_in_the_allocations_realm_authenticates);
  RUN_TEST(test_connection_bind_rejects_a_realm_other_than_the_allocations);
  RUN_TEST(test_random_challenge_nonce_is_sixteen_lowercase_hex_chars);
  RUN_TEST(test_reply_ratelimit_off_sends_and_reports_every_reply);
  RUN_TEST(test_reply_ratelimit_observe_sends_over_the_limit);
  RUN_TEST(test_reply_ratelimit_enforce_suppresses_over_the_limit);
  RUN_TEST(test_reply_ratelimit_enforce_438_is_not_a_dropped_401);
  RUN_TEST(test_reply_ratelimit_enforce_padded_binding_success);
  RUN_TEST(test_write_client_connection_excludes_skipped_writes);
  RUN_TEST(test_write_client_connection_counts_sent_bytes);
  RUN_TEST(test_noauth_udp_without_allocation_is_reaped);
  RUN_TEST(test_udp_pending_timeout_is_bounded);
  RUN_TEST(test_failed_client_callback_registration_releases_reservation);
  RUN_TEST(test_failed_client_timer_registration_releases_reservation);
  RUN_TEST(test_missing_initial_udp_buffer_releases_reservation);
  RUN_TEST(test_pending_auth_timeout_releases_reservation);
  RUN_TEST(test_failed_watchdog_replacement_preserves_previous_timer);
  RUN_TEST(test_established_allocation_ignores_temporary_watchdog);
  RUN_TEST(test_long_term_udp_without_continuation_is_reaped);
  RUN_TEST(test_udp_ignored_binding_leaves_no_session);
  RUN_TEST(test_udp_binding_success_releases_temporary_state);
  RUN_TEST(test_udp_stateful_challenge_survives);
  RUN_TEST(test_udp_stateless_challenge_is_reaped_after_send);
  RUN_TEST(test_udp_auth_lookup_retained_until_completion);
  RUN_TEST(test_failed_async_auth_releases_pending_reservation);
  RUN_TEST(test_delayed_udp_allocate_restores_watchdog_and_releases_slot);
  RUN_TEST(test_auth_callback_at_deadline_wins_before_timeout);
  RUN_TEST(test_auth_callback_at_deadline_loses_to_timeout);
  RUN_TEST(test_late_auth_callback_releases_saved_packet);
  RUN_TEST(test_disconnected_auth_callback_releases_saved_packet);
  RUN_TEST(test_noauth_udp_with_valid_allocation_is_not_reaped);
  RUN_TEST(test_mobility_resume_udp_without_allocation_is_not_reaped);
  RUN_TEST(test_abandoned_mobility_transition_rearms_pending_reap);
  RUN_TEST(test_abandoned_mobility_transition_retries_failed_reap_timer);
  RUN_TEST(test_mobility_promotion_releases_pending_reservation);
  RUN_TEST(test_mobility_registration_failure_preserves_original_allocation);
  RUN_TEST(test_mobility_detach_failure_preserves_original_allocation);
  RUN_TEST(test_mobility_resume_refreshes_original_allocation);
  RUN_TEST(test_mobility_resume_refreshes_requested_family);
  RUN_TEST(test_mobility_resume_rejects_family_without_relay);
  RUN_TEST(test_noauth_tcp_without_allocation_is_not_reaped);
  RUN_TEST(test_already_marked_session_is_not_reaped_again);
  RUN_TEST(test_socket_already_closing_is_not_reaped_again);
  return UNITY_END();
}
