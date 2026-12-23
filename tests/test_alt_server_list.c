/*
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * https://opensource.org/license/bsd-3-clause
 *
 * Regression tests for the alternate-server list management in
 * src/apps/relay/netengine.c (add_alt_server / del_alt_server).
 *
 * The main regression pinned here is #1988: del_alt_server used to call
 * turn_malloc(sizeof(ioa_addr) * (list->size - 1)) when removing an entry.
 * With a single-entry list that is turn_malloc(0), which returns NULL for a
 * zero-size request, and the subsequent `if (!new_addrs) return;` bailed out
 * with list->m still locked and the entry still present. Every later
 * add/del/set_alternate_server on the same list then blocked forever. The fix
 * only allocates when more than one entry survives, so removing the last
 * entry must leave an empty list AND an unlocked mutex.
 *
 * netengine.c is compiled into this test translation unit (the same pattern
 * test_redis_format.c uses for hiredis_libevent2.c) so the tests can drive the
 * static add_alt_server/del_alt_server directly on a local list; the rest of
 * the relay symbols it references are satisfied by test_alt_server_stubs.c.
 */

#include <unity.h>

#include <pthread.h>
#include <string.h>

#include "netengine.c"
#include "turn_udp_pending.h"

/* mainrelay.c normally defines this; in the test we own it. The tests below
 * operate on a local list, so a zeroed instance is enough. */
turn_params_t turn_params;

static turn_server_addrs_list_t list;
static unsigned shutdown_calls;
static unsigned queued_socket_closes;
static unsigned queued_buffer_deletes;
static bool close_peer_on_shutdown;
static ts_ur_super_session *shutdown_peer_a;
static ts_ur_super_session *shutdown_peer_b;

void close_ioa_socket(ioa_socket_handle socket) {
  ++queued_socket_closes;
  turn_udp_pending_release(&socket->udp_pending_slot);
  socket->done = 1;
}

void ioa_network_buffer_delete(ioa_engine_handle e, ioa_network_buffer_handle nbh) {
  UNUSED_ARG(e);
  if (nbh) {
    ++queued_buffer_deletes;
    free(nbh);
  }
}

int shutdown_client_connection(turn_turnserver *server, ts_ur_super_session *ss, int force, const char *reason) {
  TEST_ASSERT_EQUAL_INT(1, force);
  TEST_ASSERT_EQUAL_STRING("Server shutdown", reason);
  ioa_socket_handle socket = ss->client_socket;
  turn_udp_pending_release(&socket->udp_pending_slot);
  TEST_ASSERT_TRUE(ur_map_del(server->sessions_map, ss->id, NULL));
  ++shutdown_calls;
  if (close_peer_on_shutdown && shutdown_calls == 1) {
    ts_ur_super_session *peer = ss == shutdown_peer_a ? shutdown_peer_b : shutdown_peer_a;
    turn_udp_pending_release(&peer->client_socket->udp_pending_slot);
    TEST_ASSERT_TRUE(ur_map_del(server->sessions_map, peer->id, NULL));
  }
  return 0;
}

void setUp(void) {
  memset(&list, 0, sizeof(list));
  turn_atomic_store_u32(&pending_auth_lookups, 0);
  shutdown_calls = 0;
  queued_socket_closes = queued_buffer_deletes = 0;
  close_peer_on_shutdown = false;
  shutdown_peer_a = shutdown_peer_b = NULL;
  TEST_ASSERT_EQUAL_INT(0, TURN_MUTEX_INIT(&list.m));
  TEST_ASSERT_EQUAL_UINT32(0, turn_udp_pending_count());
}

static void test_auth_lookup_limit_releases_capacity(void) {
  for (uint32_t i = 0; i < MAX_PENDING_AUTH_LOOKUPS; ++i) {
    TEST_ASSERT_TRUE(reserve_auth_lookup());
  }
  TEST_ASSERT_FALSE(reserve_auth_lookup());
  TEST_ASSERT_EQUAL_UINT32(MAX_PENDING_AUTH_LOOKUPS, turn_atomic_load_u32(&pending_auth_lookups));

  turn_atomic_fetch_add_u32(&pending_auth_lookups, UINT32_MAX);
  TEST_ASSERT_TRUE(reserve_auth_lookup());
  TEST_ASSERT_EQUAL_UINT32(MAX_PENDING_AUTH_LOOKUPS, turn_atomic_load_u32(&pending_auth_lookups));
  turn_atomic_store_u32(&pending_auth_lookups, 0);
}

static void test_auth_lookup_overload_discards_request_buffer(void) {
  turn_atomic_store_u32(&pending_auth_lookups, MAX_PENDING_AUTH_LOOKUPS);
  struct auth_message *message = turn_calloc(1, sizeof(*message));
  message->in_buffer.nbh = turn_malloc(1);

  send_auth_message_to_auth_server(message);

  TEST_ASSERT_EQUAL_UINT(1, queued_buffer_deletes);
  TEST_ASSERT_EQUAL_UINT32(MAX_PENDING_AUTH_LOOKUPS, turn_atomic_load_u32(&pending_auth_lookups));
  turn_atomic_store_u32(&pending_auth_lookups, 0);
}

static void test_shutdown_drains_pending_sessions_and_recovers_source_capacity(void) {
  turn_turnserver server = {0};
  server.sessions_map = ur_map_create();
  ioa_addr source = {0};
  TEST_ASSERT_EQUAL_INT(0, make_ioa_addr((const uint8_t *)"192.0.2.71", 3000, &source));
  ioa_socket children[2] = {0};
  ts_ur_super_session sessions[2] = {0};
  for (unsigned i = 0; i < 2; ++i) {
    children[i].udp_pending_slot = turn_udp_pending_reserve(&source, 2, 2);
    TEST_ASSERT_NOT_EQUAL(0, children[i].udp_pending_slot);
    sessions[i].id = i + 1;
    sessions[i].client_socket = &children[i];
    TEST_ASSERT_TRUE(ur_map_put(server.sessions_map, sessions[i].id, &sessions[i]));
  }
  TEST_ASSERT_EQUAL_UINT32(2, turn_udp_pending_count());
  TEST_ASSERT_EQUAL_UINT32(0, turn_udp_pending_reserve(&source, 3, 2));

  drain_relay_sessions(&server);

  TEST_ASSERT_EQUAL_UINT(2, shutdown_calls);
  TEST_ASSERT_EQUAL_size_t(0, ur_map_size(server.sessions_map));
  TEST_ASSERT_EQUAL_UINT32(0, turn_udp_pending_count());
  uint32_t recovered = turn_udp_pending_reserve(&source, 1, 1);
  TEST_ASSERT_NOT_EQUAL(0, recovered);
  turn_udp_pending_release(&recovered);
  ur_map_free(&server.sessions_map);
}

static void test_shutdown_skips_sessions_closed_by_mobility_cleanup(void) {
  turn_turnserver server = {0};
  server.sessions_map = ur_map_create();
  ioa_addr source = {0};
  TEST_ASSERT_EQUAL_INT(0, make_ioa_addr((const uint8_t *)"192.0.2.72", 3000, &source));
  ioa_socket children[2] = {0};
  ts_ur_super_session sessions[2] = {0};
  for (unsigned i = 0; i < 2; ++i) {
    children[i].udp_pending_slot = turn_udp_pending_reserve(&source, 2, 2);
    TEST_ASSERT_NOT_EQUAL(0, children[i].udp_pending_slot);
    sessions[i].id = i + 1;
    sessions[i].client_socket = &children[i];
    TEST_ASSERT_TRUE(ur_map_put(server.sessions_map, sessions[i].id, &sessions[i]));
  }
  shutdown_peer_a = &sessions[0];
  shutdown_peer_b = &sessions[1];
  close_peer_on_shutdown = true;

  drain_relay_sessions(&server);

  TEST_ASSERT_EQUAL_UINT(1, shutdown_calls);
  TEST_ASSERT_EQUAL_size_t(0, ur_map_size(server.sessions_map));
  TEST_ASSERT_EQUAL_UINT32(0, turn_udp_pending_count());
  ur_map_free(&server.sessions_map);
}

static void test_shutdown_discards_queued_relay_sockets_and_auth_buffers(void) {
  TEST_ASSERT_EQUAL_INT(0, evthread_use_pthreads());
  struct event_base *base = event_base_new();
  struct bufferevent *relay_pair[2] = {0};
  struct bufferevent *auth_pair[2] = {0};
  TEST_ASSERT_NOT_NULL(base);
  TEST_ASSERT_EQUAL_INT(0, bufferevent_pair_new(base, TURN_BUFFEREVENTS_OPTIONS, relay_pair));
  TEST_ASSERT_EQUAL_INT(0, bufferevent_pair_new(base, TURN_BUFFEREVENTS_OPTIONS, auth_pair));
  struct evbuffer *outbound = bufferevent_get_output(relay_pair[0]);
  struct evbuffer *inbound = evbuffer_new();
  struct evbuffer *auth_queue = bufferevent_get_output(auth_pair[0]);
  TEST_ASSERT_NOT_NULL(outbound);
  TEST_ASSERT_NOT_NULL(inbound);
  TEST_ASSERT_NOT_NULL(auth_queue);
  ioa_addr source = {0};
  TEST_ASSERT_EQUAL_INT(0, make_ioa_addr((const uint8_t *)"192.0.2.73", 3000, &source));
  ioa_socket sockets[3] = {0};
  const MESSAGE_TO_RELAY_TYPE types[] = {RMT_MOBILE_SOCKET, RMT_SOCKET, RMT_CB_SOCKET};
  for (unsigned i = 0; i < 3; ++i) {
    sockets[i].udp_pending_slot = turn_udp_pending_reserve(&source, 3, 3);
    TEST_ASSERT_NOT_EQUAL(0, sockets[i].udp_pending_slot);
    struct message_to_relay message = {0};
    message.t = types[i];
    if (message.t == RMT_CB_SOCKET) {
      message.m.cb_sm.s = &sockets[i];
      message.m.cb_sm.nd.nbh = turn_malloc(1);
    } else {
      message.m.sm.s = &sockets[i];
      message.m.sm.nd.nbh = turn_malloc(1);
    }
    TEST_ASSERT_EQUAL_INT(0, evbuffer_add(i == 0 ? outbound : inbound, &message, sizeof(message)));
  }
  struct auth_message *auth = turn_calloc(1, sizeof(*auth));
  auth->in_buffer.nbh = turn_malloc(1);
  TEST_ASSERT_EQUAL_INT(0, evbuffer_add(auth_queue, &auth, sizeof(auth)));

  discard_queued_relay_messages(outbound);
  discard_queued_relay_messages(inbound);
  discard_queued_auth_messages(auth_queue);

  TEST_ASSERT_EQUAL_UINT(3, queued_socket_closes);
  TEST_ASSERT_EQUAL_UINT(4, queued_buffer_deletes);
  TEST_ASSERT_EQUAL_UINT32(0, turn_udp_pending_count());
  TEST_ASSERT_EQUAL_size_t(0, evbuffer_get_length(outbound));
  TEST_ASSERT_EQUAL_size_t(0, evbuffer_get_length(inbound));
  TEST_ASSERT_EQUAL_size_t(0, evbuffer_get_length(auth_queue));
  evbuffer_free(inbound);
  bufferevent_free(relay_pair[0]);
  bufferevent_free(relay_pair[1]);
  bufferevent_free(auth_pair[0]);
  bufferevent_free(auth_pair[1]);
  event_base_free(base);
}

void tearDown(void) {
  TEST_ASSERT_EQUAL_UINT32(0, turn_udp_pending_count());
  free(list.addrs);
  list.addrs = NULL;
  list.size = 0;
  TURN_MUTEX_DESTROY(&list.m);
}

/* 0 = mutex was free (and is re-released here); non-zero = still locked. */
static int trylock_result(turn_server_addrs_list_t *l) {
  int r = pthread_mutex_trylock((pthread_mutex_t *)l->m.mutex);
  if (r == 0) {
    pthread_mutex_unlock((pthread_mutex_t *)l->m.mutex);
  }
  return r;
}

static void expect_addr(const char *saddr, const ioa_addr *got) {
  ioa_addr want;
  TEST_ASSERT_EQUAL_INT(0, make_ioa_addr_from_full_string((const uint8_t *)saddr, 3478, &want));
  TEST_ASSERT_TRUE(addr_eq(&want, got));
}

/* The #1988 regression: removing the only entry must empty the list and
 * release the mutex instead of bailing out with it held. */
static void test_del_last_entry_empties_list_and_releases_mutex(void) {
  add_alt_server("1.2.3.4:3478", 3478, &list);
  TEST_ASSERT_EQUAL_size_t(1, list.size);

  del_alt_server("1.2.3.4:3478", 3478, &list);

  TEST_ASSERT_EQUAL_size_t(0, list.size);
  TEST_ASSERT_NULL(list.addrs);
  TEST_ASSERT_EQUAL_INT_MESSAGE(0, trylock_result(&list),
                                "del_alt_server returned with the list mutex still locked (#1988)");
}

/* After draining the list, it must still be usable: the old code left the
 * mutex locked, so this add would deadlock. */
static void test_list_usable_after_removing_last_entry(void) {
  add_alt_server("1.2.3.4:3478", 3478, &list);
  del_alt_server("1.2.3.4:3478", 3478, &list);

  add_alt_server("5.6.7.8:9999", 3478, &list);
  TEST_ASSERT_EQUAL_size_t(1, list.size);
  expect_addr("5.6.7.8:9999", &list.addrs[0]);
  TEST_ASSERT_EQUAL_INT(0, trylock_result(&list));
}

/* Drain a multi-entry list one entry at a time down to zero; the last del
 * takes the same size==1 path as the single-entry case. */
static void test_drain_multi_entry_list_to_zero(void) {
  add_alt_server("1.1.1.1:1111", 3478, &list);
  add_alt_server("2.2.2.2:2222", 3478, &list);
  add_alt_server("3.3.3.3:3333", 3478, &list);
  TEST_ASSERT_EQUAL_size_t(3, list.size);

  del_alt_server("2.2.2.2:2222", 3478, &list);
  TEST_ASSERT_EQUAL_size_t(2, list.size);
  expect_addr("1.1.1.1:1111", &list.addrs[0]);
  expect_addr("3.3.3.3:3333", &list.addrs[1]);

  del_alt_server("1.1.1.1:1111", 3478, &list);
  TEST_ASSERT_EQUAL_size_t(1, list.size);
  expect_addr("3.3.3.3:3333", &list.addrs[0]);

  del_alt_server("3.3.3.3:3333", 3478, &list);
  TEST_ASSERT_EQUAL_size_t(0, list.size);
  TEST_ASSERT_NULL(list.addrs);
  TEST_ASSERT_EQUAL_INT(0, trylock_result(&list));
}

/* Removing an address that is not in the list must not modify it. */
static void test_del_missing_entry_is_a_noop(void) {
  add_alt_server("1.2.3.4:3478", 3478, &list);

  del_alt_server("9.9.9.9:3478", 3478, &list);

  TEST_ASSERT_EQUAL_size_t(1, list.size);
  expect_addr("1.2.3.4:3478", &list.addrs[0]);
  TEST_ASSERT_EQUAL_INT(0, trylock_result(&list));
}

/* Same host, different port is a different alternate server. */
static void test_del_matches_port_too(void) {
  add_alt_server("1.2.3.4:1111", 3478, &list);

  del_alt_server("1.2.3.4:2222", 3478, &list);
  TEST_ASSERT_EQUAL_size_t(1, list.size);

  del_alt_server("1.2.3.4:1111", 3478, &list);
  TEST_ASSERT_EQUAL_size_t(0, list.size);
  TEST_ASSERT_EQUAL_INT(0, trylock_result(&list));
}

/* A malformed address must be rejected without touching the list and without
 * keeping the mutex (this path logs and falls through to the unlock). */
static void test_del_bad_address_releases_mutex(void) {
  add_alt_server("1.2.3.4:3478", 3478, &list);

  del_alt_server("not-an-address::::", 3478, &list);

  TEST_ASSERT_EQUAL_size_t(1, list.size);
  TEST_ASSERT_EQUAL_INT(0, trylock_result(&list));
}

int main(void) {
  UNITY_BEGIN();
  RUN_TEST(test_auth_lookup_limit_releases_capacity);
  RUN_TEST(test_auth_lookup_overload_discards_request_buffer);
  RUN_TEST(test_shutdown_drains_pending_sessions_and_recovers_source_capacity);
  RUN_TEST(test_shutdown_skips_sessions_closed_by_mobility_cleanup);
  RUN_TEST(test_shutdown_discards_queued_relay_sockets_and_auth_buffers);
  RUN_TEST(test_del_last_entry_empties_list_and_releases_mutex);
  RUN_TEST(test_list_usable_after_removing_last_entry);
  RUN_TEST(test_drain_multi_entry_list_to_zero);
  RUN_TEST(test_del_missing_entry_is_a_noop);
  RUN_TEST(test_del_matches_port_too);
  RUN_TEST(test_del_bad_address_releases_mutex);
  return UNITY_END();
}
