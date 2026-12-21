/* SPDX-License-Identifier: BSD-3-Clause */

/* Only this test target redirects the engine's libevent calls. */
#undef event_new
#undef event_add
#undef event_free

#include "apputils.h"
#include "ns_ioalib_impl.h"
#include "ns_turn_utils.h"

#include <unity.h>

static ioa_engine_handle engine;
static bool fail_new, fail_add;
static unsigned int created, scheduled, freed, fired;
static struct timeval interval;

struct event *test_event_new(struct event_base *base, evutil_socket_t fd, short flags, event_callback_fn cb, void *ctx);
int test_event_add(struct event *ev, const struct timeval *tv);
void test_event_free(struct event *ev);

struct event *test_event_new(struct event_base *base, evutil_socket_t fd, short flags, event_callback_fn cb,
                             void *ctx) {
  if (fail_new) {
    return NULL;
  }
  ++created;
  return event_new(base, fd, flags, cb, ctx);
}

int test_event_add(struct event *ev, const struct timeval *tv) {
  ++scheduled;
  interval = *tv;
  return fail_add ? -1 : event_add(ev, tv);
}

void test_event_free(struct event *ev) {
  ++freed;
  event_free(ev);
}

void setUp(void) {
  fail_new = fail_add = false;
  created = scheduled = freed = fired = 0;
  engine = turn_calloc(1, sizeof(ioa_engine));
  TEST_ASSERT_NOT_NULL(engine);
  engine->event_base = event_base_new();
  TEST_ASSERT_NOT_NULL(engine->event_base);
}

void tearDown(void) {
  event_base_free(engine->event_base);
  free(engine);
  TEST_ASSERT_EQUAL_UINT(created, freed);
  TEST_ASSERT_EQUAL_UINT32(0, turn_udp_pending_count());
}

static void on_timeout(ioa_engine_handle e, void *ctx) {
  TEST_ASSERT_EQUAL_PTR(engine, e);
  ++*(unsigned int *)ctx;
}

static void expire_pending_socket(ioa_engine_handle e, void *ctx) {
  TEST_ASSERT_EQUAL_PTR(engine, e);
  ++fired;
  close_ioa_socket((ioa_socket_handle)ctx);
}

static void test_timer_dispatch_and_cancel(void) {
  timer_event *timer = set_ioa_timer(engine, 15, 0, on_timeout, &fired, 1, "pending UDP");
  TEST_ASSERT_NOT_NULL(timer);
  TEST_ASSERT_EQUAL_UINT(1, scheduled);
  TEST_ASSERT_EQUAL_INT(15, interval.tv_sec);
  TEST_ASSERT_EQUAL_INT(0, interval.tv_usec);
  TEST_ASSERT_TRUE(event_pending(timer->ev, EV_TIMEOUT, NULL));
  TEST_ASSERT_TRUE(event_get_events(timer->ev) & EV_PERSIST);

  /* Dispatch immediately without waiting for wall-clock time to pass. */
  event_active(timer->ev, EV_TIMEOUT, 1);
  event_base_loop(engine->event_base, EVLOOP_NONBLOCK);
  TEST_ASSERT_EQUAL_UINT(1, fired);
  event_active(timer->ev, EV_TIMEOUT, 1);
  delete_ioa_timer(timer);
  event_base_loop(engine->event_base, EVLOOP_NONBLOCK);
  TEST_ASSERT_EQUAL_UINT(1, fired);
}

static void test_common_timeout_and_millisecond_override(void) {
  const struct timeval duration = {30, 0};
  const struct timeval *common = event_base_init_common_timeout(engine->event_base, &duration);
  TEST_ASSERT_NOT_NULL(common);
  engine->predef_timer_intervals[0] = 30;
  engine->predef_timers[0] = *common;

  ioa_timer_handle timer = set_ioa_timer(engine, 30, 0, on_timeout, &fired, 0, "common");
  TEST_ASSERT_NOT_NULL(timer);
  TEST_ASSERT_EQUAL_INT(common->tv_sec, interval.tv_sec);
  TEST_ASSERT_EQUAL_INT(common->tv_usec, interval.tv_usec);
  delete_ioa_timer(timer);

  timer = set_ioa_timer(engine, 30, 125, on_timeout, &fired, 0, "fractional");
  TEST_ASSERT_NOT_NULL(timer);
  TEST_ASSERT_EQUAL_INT(30, interval.tv_sec);
  TEST_ASSERT_EQUAL_INT(125000, interval.tv_usec);
  delete_ioa_timer(timer);
  TEST_ASSERT_EQUAL_UINT(2, scheduled);
}

static void test_timer_creation_failure(void) {
  fail_new = true;
  TEST_ASSERT_NULL(set_ioa_timer(engine, 15, 0, on_timeout, &fired, 1, "pending UDP"));
  TEST_ASSERT_EQUAL_UINT(0, scheduled);
}

static void test_timer_schedule_failure_frees_event(void) {
  fail_add = true;
  TEST_ASSERT_NULL(set_ioa_timer(engine, 15, 0, on_timeout, &fired, 1, "pending UDP"));
  TEST_ASSERT_EQUAL_UINT(1, scheduled);
  TEST_ASSERT_EQUAL_UINT(1, freed);
  event_base_loop(engine->event_base, EVLOOP_NONBLOCK);
  TEST_ASSERT_EQUAL_UINT(0, fired);
}

static void test_pending_and_dtls_deadlines_are_independent(void) {
  unsigned int dtls_fired = 0;
  timer_event *pending = set_ioa_timer(engine, 15, 0, on_timeout, &fired, 1, "pending UDP");
  TEST_ASSERT_NOT_NULL(pending);
  TEST_ASSERT_EQUAL_INT(15, interval.tv_sec);
  timer_event *dtls = set_ioa_timer(engine, 10, 0, on_timeout, &dtls_fired, 1, "DTLS handshake");
  TEST_ASSERT_NOT_NULL(dtls);
  TEST_ASSERT_EQUAL_INT(10, interval.tv_sec);
  TEST_ASSERT_TRUE(event_pending(pending->ev, EV_TIMEOUT, NULL));
  TEST_ASSERT_TRUE(event_pending(dtls->ev, EV_TIMEOUT, NULL));

  /* A pending-session expiration must not cancel the handshake timer. */
  event_active(pending->ev, EV_TIMEOUT, 1);
  event_base_loop(engine->event_base, EVLOOP_NONBLOCK);
  TEST_ASSERT_EQUAL_UINT(1, fired);
  TEST_ASSERT_EQUAL_UINT(0, dtls_fired);
  TEST_ASSERT_TRUE(event_pending(dtls->ev, EV_TIMEOUT, NULL));

  delete_ioa_timer(pending);
  event_active(dtls->ev, EV_TIMEOUT, 1);
  event_base_loop(engine->event_base, EVLOOP_NONBLOCK);
  TEST_ASSERT_EQUAL_UINT(1, dtls_fired);
  delete_ioa_timer(dtls);
}

static void test_failed_replacement_keeps_existing_deadline(void) {
  timer_event *original = set_ioa_timer(engine, 3, 0, on_timeout, &fired, 1, "short configured deadline");
  TEST_ASSERT_NOT_NULL(original);
  TEST_ASSERT_EQUAL_INT(3, interval.tv_sec);

  fail_add = true;
  TEST_ASSERT_NULL(set_ioa_timer(engine, 15, 0, on_timeout, &fired, 1, "replacement"));
  TEST_ASSERT_TRUE(event_pending(original->ev, EV_TIMEOUT, NULL));
  fail_add = false;
  event_active(original->ev, EV_TIMEOUT, 1);
  event_base_loop(engine->event_base, EVLOOP_NONBLOCK);
  TEST_ASSERT_EQUAL_UINT(1, fired);
  delete_ioa_timer(original);
}

static void test_successful_replacement_cancels_old_deadline(void) {
  timer_event *pending = set_ioa_timer(engine, 15, 0, on_timeout, &fired, 1, "pending UDP");
  TEST_ASSERT_NOT_NULL(pending);
  TEST_ASSERT_EQUAL_INT(15, interval.tv_sec);
  timer_event *normal = set_ioa_timer(engine, 60, 0, on_timeout, &fired, 1, "allocation watchdog");
  TEST_ASSERT_NOT_NULL(normal);
  TEST_ASSERT_EQUAL_INT(60, interval.tv_sec);

  event_active(pending->ev, EV_TIMEOUT, 1);
  delete_ioa_timer(pending);
  event_base_loop(engine->event_base, EVLOOP_NONBLOCK);
  TEST_ASSERT_EQUAL_UINT(0, fired);
  TEST_ASSERT_TRUE(event_pending(normal->ev, EV_TIMEOUT, NULL));

  event_active(normal->ev, EV_TIMEOUT, 1);
  event_base_loop(engine->event_base, EVLOOP_NONBLOCK);
  TEST_ASSERT_EQUAL_UINT(1, fired);
  delete_ioa_timer(normal);
}

static void test_pending_child_close_and_promotion(void) {
  /* UDP children share a listener descriptor. No I/O is needed here. */
  ioa_socket listener = {.fd = -1};
  ioa_addr remote = {0};
  remote.s4.sin_family = AF_INET;
  remote.s4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  ioa_socket_handle child = create_ioa_socket_from_fd(engine, -1, &listener, UDP_SOCKET, CLIENT_SOCKET, &remote, NULL);
  TEST_ASSERT_NOT_NULL(child);
  child->udp_pending_slot = turn_udp_pending_reserve(&remote, 1, 1);
  TEST_ASSERT_NOT_EQUAL(0, child->udp_pending_slot);
  close_ioa_socket(child);
  TEST_ASSERT_EQUAL_UINT32(0, turn_udp_pending_count());

  child = create_ioa_socket_from_fd(engine, -1, &listener, UDP_SOCKET, CLIENT_SOCKET, &remote, NULL);
  TEST_ASSERT_NOT_NULL(child);
  child->udp_pending_slot = turn_udp_pending_reserve(&remote, 1, 1);
  TEST_ASSERT_NOT_EQUAL(0, child->udp_pending_slot);
  turn_udp_pending_release(&child->udp_pending_slot);
  uint32_t next = turn_udp_pending_reserve(&remote, 1, 1);
  TEST_ASSERT_NOT_EQUAL(0, next);
  close_ioa_socket(child);
  TEST_ASSERT_EQUAL_UINT32(1, turn_udp_pending_count());
  turn_udp_pending_release(&next);
}

static void test_pending_deadline_releases_socket_reservation(void) {
  ioa_socket listener = {.fd = -1};
  ioa_addr remote = {0};
  remote.s4.sin_family = AF_INET;
  remote.s4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  ioa_socket_handle child = create_ioa_socket_from_fd(engine, -1, &listener, UDP_SOCKET, CLIENT_SOCKET, &remote, NULL);
  TEST_ASSERT_NOT_NULL(child);
  child->udp_pending_slot = turn_udp_pending_reserve(&remote, 1, 1);
  TEST_ASSERT_NOT_EQUAL(0, child->udp_pending_slot);
  TEST_ASSERT_EQUAL_UINT32(1, turn_udp_pending_count());

  timer_event *deadline = set_ioa_timer(engine, 15, 0, expire_pending_socket, child, 0, "pending UDP deadline");
  TEST_ASSERT_NOT_NULL(deadline);
  event_active(deadline->ev, EV_TIMEOUT, 1);
  event_base_loop(engine->event_base, EVLOOP_NONBLOCK);
  TEST_ASSERT_EQUAL_UINT(1, fired);
  TEST_ASSERT_EQUAL_UINT32(0, turn_udp_pending_count());
  delete_ioa_timer(deadline);

  uint32_t recovered = turn_udp_pending_reserve(&remote, 1, 1);
  TEST_ASSERT_NOT_EQUAL(0, recovered);
  turn_udp_pending_release(&recovered);
}

int main(void) {
  UNITY_BEGIN();
  RUN_TEST(test_timer_dispatch_and_cancel);
  RUN_TEST(test_common_timeout_and_millisecond_override);
  RUN_TEST(test_timer_creation_failure);
  RUN_TEST(test_timer_schedule_failure_frees_event);
  RUN_TEST(test_pending_and_dtls_deadlines_are_independent);
  RUN_TEST(test_failed_replacement_keeps_existing_deadline);
  RUN_TEST(test_successful_replacement_cancels_old_deadline);
  RUN_TEST(test_pending_child_close_and_promotion);
  RUN_TEST(test_pending_deadline_releases_socket_reservation);
  return UNITY_END();
}
