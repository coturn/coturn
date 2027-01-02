/*
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * https://opensource.org/license/bsd-3-clause
 *
 * Regression tests for detach_ioa_socket() TTL/TOS cache handling.
 *
 * A UDP child socket shares the listener's fd and may carry a stale
 * current_ttl / current_tos (inherited while the listener was poisoned by a
 * relayed datagram, or left behind after set_socket_ttl redirected to the
 * parent). detach_ioa_socket() creates a fresh fd for that child: the cache on
 * the detached socket must come from set_socket_options() on the new fd, not
 * from the stale child fields. When there is no parent (same fd is reused),
 * the existing cache must be preserved.
 *
 * create_new_connected_udp_socket() in dtls_listener.c has the same "new fd"
 * rule (always keep set_socket_options; never copy the listener cache).
 */

#include "apputils.h"
#include "ns_ioalib_impl.h"
#include "ns_turn_utils.h"

#include <unity.h>

#include <string.h>
#include <unistd.h>

void setUp(void) {}
void tearDown(void) {}

static void make_loopback_pair(ioa_addr *local, ioa_addr *remote, evutil_socket_t *fd_out) {
  evutil_socket_t fd = socket(AF_INET, SOCK_DGRAM, 0);
  TEST_ASSERT_TRUE(fd >= 0);

  /* detach_ioa_socket() re-binds a new fd to the same local addr; both sockets
   * need reuse (SO_REUSEADDR / SO_REUSEPORT) the way the real listener does. */
  TEST_ASSERT_EQUAL_INT(0, socket_set_reusable(fd, 1, UDP_SOCKET));

  struct sockaddr_in sa;
  memset(&sa, 0, sizeof(sa));
  sa.sin_family = AF_INET;
  sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  sa.sin_port = 0;
  TEST_ASSERT_EQUAL_INT(0, bind(fd, (struct sockaddr *)&sa, sizeof(sa)));

  socklen_t slen = sizeof(sa);
  TEST_ASSERT_EQUAL_INT(0, getsockname(fd, (struct sockaddr *)&sa, &slen));
  local->s4 = sa;

  /* Distinct remote so addr_connect in detach has somewhere to go. */
  memset(&sa, 0, sizeof(sa));
  sa.sin_family = AF_INET;
  sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  sa.sin_port = htons(9); /* discard */
  remote->s4 = sa;

  *fd_out = fd;
}

static ioa_engine_handle make_engine(void) {
  ioa_engine_handle e = (ioa_engine_handle)turn_calloc(1, sizeof(ioa_engine));
  return e;
}

static ioa_socket_handle make_parent(ioa_engine_handle e, evutil_socket_t fd, const ioa_addr *local) {
  ioa_socket_handle s = create_ioa_socket_from_fd(e, fd, NULL, UDP_SOCKET, LISTENER_SOCKET, NULL, local);
  TEST_ASSERT_NOT_NULL(s);
  TEST_ASSERT_TRUE(s->default_ttl > 1);
  TEST_ASSERT_EQUAL_INT(s->default_ttl, s->current_ttl);
  return s;
}

static ioa_socket_handle make_child(ioa_engine_handle e, ioa_socket_handle parent, const ioa_addr *local,
                                    const ioa_addr *remote) {
  ioa_socket_handle s = create_ioa_socket_from_fd(e, -1, parent, UDP_SOCKET, CLIENT_SOCKET, remote, local);
  TEST_ASSERT_NOT_NULL(s);
  TEST_ASSERT_EQUAL_PTR(parent, s->parent_s);
  TEST_ASSERT_EQUAL_INT(parent->fd, s->fd);
  return s;
}

/* Child with a poisoned TTL/TOS cache must not keep that cache after detach. */
static void test_detach_new_fd_rejects_stale_child_ttl_tos_cache(void) {
  ioa_engine_handle e = make_engine();
  ioa_addr local = {0};
  ioa_addr remote = {0};
  evutil_socket_t listen_fd = -1;
  make_loopback_pair(&local, &remote, &listen_fd);

  ioa_socket_handle parent = make_parent(e, listen_fd, &local);
  ioa_socket_handle child = make_child(e, parent, &local, &remote);

  const int kernel_ttl = parent->default_ttl;
  const int kernel_tos = parent->default_tos;
  TEST_ASSERT_TRUE(kernel_ttl > 1);

  /* Simulate a child created (or left) while the shared listener TTL was 1. */
  child->current_ttl = 1;
  child->current_tos = (kernel_tos == 0) ? 0x2e : 0;

  ioa_socket_handle detached = detach_ioa_socket(child);
  TEST_ASSERT_NOT_NULL(detached);
  TEST_ASSERT_NULL(detached->parent_s);
  TEST_ASSERT_TRUE(detached->fd >= 0);
  TEST_ASSERT_NOT_EQUAL_INT(listen_fd, detached->fd);

  const int fresh_ttl = get_raw_socket_ttl(detached->fd, AF_INET);
  const int fresh_tos = get_raw_socket_tos(detached->fd, AF_INET);
  TEST_ASSERT_TRUE(fresh_ttl > 1);
  TEST_ASSERT_EQUAL_INT(fresh_ttl, detached->current_ttl);
  TEST_ASSERT_EQUAL_INT(fresh_ttl, detached->default_ttl);
  TEST_ASSERT_EQUAL_INT(fresh_tos, detached->current_tos);
  TEST_ASSERT_EQUAL_INT(fresh_tos, detached->default_tos);
  TEST_ASSERT_NOT_EQUAL_INT(1, detached->current_ttl);

  close_ioa_socket(detached);
  close_ioa_socket(child);
  close_ioa_socket(parent);
  free(e);
}

/* Without a parent, detach reuses the same fd and must keep the cache. */
static void test_detach_same_fd_preserves_ttl_tos_cache(void) {
  ioa_engine_handle e = make_engine();
  ioa_addr local = {0};
  ioa_addr remote = {0};
  evutil_socket_t fd = -1;
  make_loopback_pair(&local, &remote, &fd);

  ioa_socket_handle s = create_ioa_socket_from_fd(e, fd, NULL, UDP_SOCKET, CLIENT_SOCKET, &remote, &local);
  TEST_ASSERT_NOT_NULL(s);
  TEST_ASSERT_NULL(s->parent_s);

  const int keep_ttl = s->default_ttl > 2 ? 2 : s->default_ttl;
  const int keep_tos = (s->default_tos == 0) ? 0x2e : 0;
  TEST_ASSERT_EQUAL_INT(0, set_raw_socket_ttl(s->fd, AF_INET, keep_ttl));
  TEST_ASSERT_EQUAL_INT(0, set_raw_socket_tos(s->fd, AF_INET, keep_tos));
  s->current_ttl = keep_ttl;
  s->current_tos = keep_tos;

  ioa_socket_handle detached = detach_ioa_socket(s);
  TEST_ASSERT_NOT_NULL(detached);
  TEST_ASSERT_EQUAL_INT(fd, detached->fd);
  TEST_ASSERT_EQUAL_INT(keep_ttl, detached->current_ttl);
  TEST_ASSERT_EQUAL_INT(keep_tos, detached->current_tos);
  TEST_ASSERT_EQUAL_INT(s->default_ttl, detached->default_ttl);
  TEST_ASSERT_EQUAL_INT(s->default_tos, detached->default_tos);

  close_ioa_socket(detached);
  close_ioa_socket(s);
  free(e);
}

static void test_shared_relay_survives_peer_send_error_and_close_check(void) {
  ioa_engine_handle e = make_engine();
  ioa_addr local = {0};
  ioa_addr peer = {0};
  evutil_socket_t fd = -1;
  make_loopback_pair(&local, &peer, &fd);
  ioa_socket_handle relay = create_ioa_socket_from_fd(e, fd, NULL, UDP_SOCKET, RELAY_SOCKET, NULL, &local);
  TEST_ASSERT_NOT_NULL(relay);
  e->mp_sock_v4 = relay;
  e->mp_enabled = 1;

  /* A pipe has a valid descriptor but sendto() rejects it as a socket. */
  int pipe_fds[2];
  TEST_ASSERT_EQUAL_INT(0, pipe(pipe_fds));
  const evutil_socket_t valid_fd = relay->fd;
  relay->fd = pipe_fds[1];
  ioa_network_buffer_handle nbh = ioa_network_buffer_allocate(e);
  TEST_ASSERT_NOT_NULL(nbh);
  ioa_network_buffer_data(nbh)[0] = 42;
  ioa_network_buffer_set_size(nbh, 1);
  TEST_ASSERT_TRUE(send_data_from_ioa_socket_nbh(relay, &peer, nbh, TTL_IGNORE, TOS_IGNORE, NULL) < 0);
  relay->fd = valid_fd;
  close(pipe_fds[0]);
  close(pipe_fds[1]);
  TEST_ASSERT_FALSE(ioa_socket_tobeclosed(relay));

  /* The close check must also guard against a flag set by another path. */
  relay->tobeclosed = 1;
  close_ioa_socket_after_processing_if_necessary(relay);
  TEST_ASSERT_EQUAL_PTR(relay, e->mp_sock_v4);
  TEST_ASSERT_FALSE(ioa_socket_tobeclosed(relay));

  addr_set_port(&peer, 9);
  nbh = ioa_network_buffer_allocate(e);
  TEST_ASSERT_NOT_NULL(nbh);
  ioa_network_buffer_data(nbh)[0] = 43;
  ioa_network_buffer_set_size(nbh, 1);
  TEST_ASSERT_EQUAL_INT(1, send_data_from_ioa_socket_nbh(relay, &peer, nbh, TTL_IGNORE, TOS_IGNORE, NULL));

  e->mp_sock_v4 = NULL;
  close_ioa_socket(relay);
  /* send_data_from_ioa_socket_nbh() returns buffers to the engine cache.
   * Drain the fixture's cache before freeing its engine. */
  while (e->bufs.tsz) {
    ioa_network_buffer_handle pooled = ioa_network_buffer_allocate(e);
    ioa_network_buffer_delete(NULL, pooled);
  }
  free(e);
}

/* Closing a TCP socket resets the connection, unless the close waits for queued data. */
static void test_close_after_flush_does_not_reset_the_connection(void) {
  ioa_engine_handle e = make_engine();
  evutil_socket_t fd = socket(AF_INET, SOCK_STREAM, 0);
  TEST_ASSERT_TRUE(fd >= 0);
  ioa_socket_handle s = create_ioa_socket_from_fd(e, fd, NULL, TCP_SOCKET, CLIENT_SOCKET, NULL, NULL);
  TEST_ASSERT_NOT_NULL(s);

  struct linger so_linger = {0};
  socklen_t len = sizeof(so_linger);
  TEST_ASSERT_EQUAL_INT(0, getsockopt(fd, SOL_SOCKET, SO_LINGER, (void *)&so_linger, &len));
  TEST_ASSERT_TRUE(so_linger.l_onoff != 0);

  turn_close_ioa_socket_after_flush(s);
  TEST_ASSERT_EQUAL_INT(0, getsockopt(fd, SOL_SOCKET, SO_LINGER, (void *)&so_linger, &len));
  TEST_ASSERT_TRUE(so_linger.l_onoff == 0);

  close_ioa_socket(s);
  free(e);
}

static void test_detach_moves_pending_udp_slot(void) {
  ioa_engine_handle e = make_engine();
  ioa_addr local = {0};
  ioa_addr remote = {0};
  local.s4.sin_family = AF_INET;
  remote.s4.sin_family = AF_INET;
  remote.s4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  evutil_socket_t fd = socket(AF_INET, SOCK_DGRAM, 0);
  TEST_ASSERT_TRUE(fd >= 0);
  ioa_socket_handle child = create_ioa_socket_from_fd(e, fd, NULL, UDP_SOCKET, CLIENT_SOCKET, &remote, &local);
  TEST_ASSERT_NOT_NULL(child);
  child->udp_pending_slot = turn_udp_pending_reserve(&remote, 1, 1);
  TEST_ASSERT_NOT_EQUAL(0, child->udp_pending_slot);
  ioa_socket_handle detached = detach_ioa_socket(child);
  TEST_ASSERT_NOT_NULL(detached);
  TEST_ASSERT_EQUAL_UINT32(0, child->udp_pending_slot);
  close_ioa_socket(child);
  TEST_ASSERT_EQUAL_UINT32(1, turn_udp_pending_count());
  TEST_ASSERT_EQUAL_UINT32(0, turn_udp_pending_reserve(&remote, 2, 1));
  close_ioa_socket(detached);
  TEST_ASSERT_EQUAL_UINT32(0, turn_udp_pending_count());
  uint32_t recovered = turn_udp_pending_reserve(&remote, 1, 1);
  TEST_ASSERT_NOT_EQUAL(0, recovered);
  turn_udp_pending_release(&recovered);
  free(e);
}

static void test_closing_all_pending_children_restores_every_source_budget(void) {
  ioa_engine_handle e = make_engine();
  ioa_socket listener = {.fd = -1};
  ioa_addr first_source = {0};
  ioa_addr second_source = {0};
  first_source.s4.sin_family = AF_INET;
  first_source.s4.sin_addr.s_addr = htonl(0x7f000001);
  second_source.s4.sin_family = AF_INET;
  second_source.s4.sin_addr.s_addr = htonl(0x7f000002);

  ioa_socket_handle first = create_ioa_socket_from_fd(e, -1, &listener, UDP_SOCKET, CLIENT_SOCKET, &first_source, NULL);
  ioa_socket_handle second =
      create_ioa_socket_from_fd(e, -1, &listener, UDP_SOCKET, CLIENT_SOCKET, &second_source, NULL);
  TEST_ASSERT_NOT_NULL(first);
  TEST_ASSERT_NOT_NULL(second);
  first->udp_pending_slot = turn_udp_pending_reserve(&first_source, 2, 1);
  second->udp_pending_slot = turn_udp_pending_reserve(&second_source, 2, 1);
  TEST_ASSERT_NOT_EQUAL(0, first->udp_pending_slot);
  TEST_ASSERT_NOT_EQUAL(0, second->udp_pending_slot);
  TEST_ASSERT_EQUAL_UINT32(2, turn_udp_pending_count());
  TEST_ASSERT_EQUAL_UINT32(0, turn_udp_pending_reserve(&first_source, 2, 1));
  TEST_ASSERT_EQUAL_UINT32(0, turn_udp_pending_reserve(&second_source, 2, 1));

  close_ioa_socket(first);
  TEST_ASSERT_EQUAL_UINT32(1, turn_udp_pending_count());
  uint32_t recovered_first = turn_udp_pending_reserve(&first_source, 2, 1);
  TEST_ASSERT_NOT_EQUAL(0, recovered_first);
  turn_udp_pending_release(&recovered_first);
  close_ioa_socket(second);
  TEST_ASSERT_EQUAL_UINT32(0, turn_udp_pending_count());
  uint32_t recovered_second = turn_udp_pending_reserve(&second_source, 2, 1);
  TEST_ASSERT_NOT_EQUAL(0, recovered_second);
  turn_udp_pending_release(&recovered_second);
  free(e);
}

int main(void) {
  UNITY_BEGIN();
  RUN_TEST(test_close_after_flush_does_not_reset_the_connection);
  RUN_TEST(test_detach_moves_pending_udp_slot);
  RUN_TEST(test_closing_all_pending_children_restores_every_source_budget);
  RUN_TEST(test_detach_new_fd_rejects_stale_child_ttl_tos_cache);
  RUN_TEST(test_detach_same_fd_preserves_ttl_tos_cache);
  RUN_TEST(test_shared_relay_survives_peer_send_error_and_close_check);
  return UNITY_END();
}
