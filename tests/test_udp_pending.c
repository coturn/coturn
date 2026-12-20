/* SPDX-License-Identifier: BSD-3-Clause */
#include "turn_udp_pending.h"
#include <pthread.h>
#include <stdio.h>
#include <unity.h>

void setUp(void) { TEST_ASSERT_EQUAL_UINT32(0, turn_udp_pending_count()); }
void tearDown(void) { TEST_ASSERT_EQUAL_UINT32(0, turn_udp_pending_count()); }

static ioa_addr source(const char *ip, uint16_t port) {
  ioa_addr addr = {0};
  TEST_ASSERT_EQUAL_INT(0, make_ioa_addr((const uint8_t *)ip, port, &addr));
  return addr;
}

static void test_global_limit_rolls_back_source(void) {
  ioa_addr a = source("192.0.2.1", 5000);
  ioa_addr b = source("192.0.2.2", 5000);
  uint32_t first = turn_udp_pending_reserve(&a, 1, 1);
  TEST_ASSERT_NOT_EQUAL(0, first);
  TEST_ASSERT_EQUAL_UINT32(0, turn_udp_pending_reserve(&b, 1, 1));
  turn_udp_pending_release(&first);
  uint32_t second = turn_udp_pending_reserve(&b, 1, 1);
  TEST_ASSERT_NOT_EQUAL(0, second);
  turn_udp_pending_release(&first);
  TEST_ASSERT_EQUAL_UINT32(1, turn_udp_pending_count());
  turn_udp_pending_release(&second);
}

static void test_source_limits(void) {
  ioa_addr a = source("192.0.2.1", 5000);
  ioa_addr b = source("192.0.2.1", 5001);
  ioa_addr mapped = source("::ffff:192.0.2.1", 5100);
  ioa_addr c = source("2001:db8::1", 5000);
  ioa_addr d = source("2001:db8::2", 5100);
  uint32_t first = turn_udp_pending_reserve(&a, 3, 1);
  TEST_ASSERT_NOT_EQUAL(0, first);
  TEST_ASSERT_EQUAL_UINT32(0, turn_udp_pending_reserve(&b, 3, 1));
  TEST_ASSERT_EQUAL_UINT32(0, turn_udp_pending_reserve(&mapped, 3, 1));
  uint32_t second = turn_udp_pending_reserve(&c, 3, 1);
  TEST_ASSERT_NOT_EQUAL(0, second);
  TEST_ASSERT_EQUAL_UINT32(0, turn_udp_pending_reserve(&d, 3, 1));
  TEST_ASSERT_EQUAL_UINT32(2, turn_udp_pending_count());
  turn_udp_pending_release(&first);
  turn_udp_pending_release(&second);
}

static void test_zero_limits_and_repeated_release(void) {
  ioa_addr a = source("198.51.100.3", 1000);
  TEST_ASSERT_EQUAL_UINT32(0, turn_udp_pending_reserve(&a, 0, 4));
  TEST_ASSERT_EQUAL_UINT32(0, turn_udp_pending_reserve(&a, 4, 0));
  TEST_ASSERT_EQUAL_UINT32(0, turn_udp_pending_count());
  uint32_t slot = turn_udp_pending_reserve(&a, 1, 1);
  TEST_ASSERT_NOT_EQUAL(0, slot);
  turn_udp_pending_release(&slot);
  turn_udp_pending_release(&slot);
  TEST_ASSERT_EQUAL_UINT32(0, turn_udp_pending_count());
  slot = turn_udp_pending_reserve(&a, 1, 1);
  TEST_ASSERT_NOT_EQUAL(0, slot);
  turn_udp_pending_release(&slot);
}

typedef struct {
  ioa_addr addr;
  uint32_t global_limit;
  uint32_t source_limit;
  uint32_t slot;
} reservation_worker;

static void *reserve_in_thread(void *arg) {
  reservation_worker *worker = arg;
  worker->slot = turn_udp_pending_reserve(&worker->addr, worker->global_limit, worker->source_limit);
  return NULL;
}

static void concurrent_case(unsigned workers, uint32_t global_limit, uint32_t source_limit, bool shared_source) {
  pthread_t threads[256];
  reservation_worker jobs[256] = {0};
  TEST_ASSERT_LESS_OR_EQUAL_UINT32(256, workers);
  for (unsigned i = 0; i < workers; ++i) {
    char ip[64];
    if (shared_source) {
      snprintf(ip, sizeof(ip), "2001:db8:1::%x", i + 1); /* same /64, different hosts */
    } else {
      snprintf(ip, sizeof(ip), "2001:db8:%x::1", i + 1); /* independent /64s */
    }
    jobs[i].addr = source(ip, (uint16_t)(2000 + i));
    jobs[i].global_limit = global_limit;
    jobs[i].source_limit = source_limit;
    TEST_ASSERT_EQUAL_INT(0, pthread_create(&threads[i], NULL, reserve_in_thread, &jobs[i]));
  }
  for (unsigned i = 0; i < workers; ++i) {
    TEST_ASSERT_EQUAL_INT(0, pthread_join(threads[i], NULL));
  }
  uint32_t successful = 0;
  for (unsigned i = 0; i < workers; ++i) {
    successful += jobs[i].slot != 0;
  }
  TEST_ASSERT_LESS_OR_EQUAL_UINT32(global_limit, successful);
  if (shared_source) {
    TEST_ASSERT_LESS_OR_EQUAL_UINT32(source_limit, successful);
    uint32_t expected = workers < global_limit ? workers : global_limit;
    if (expected > source_limit) expected = source_limit;
    TEST_ASSERT_EQUAL_UINT32(expected, successful);
  } else if (global_limit <= workers) {
    TEST_ASSERT_EQUAL_UINT32(global_limit, successful);
  }
  TEST_ASSERT_EQUAL_UINT32(successful, turn_udp_pending_count());
  for (unsigned i = 0; i < workers; ++i) {
    turn_udp_pending_release(&jobs[i].slot);
  }
  TEST_ASSERT_EQUAL_UINT32(0, turn_udp_pending_count());
}

static void test_concurrent_capacity_and_recovery(void) {
  const unsigned counts[] = {1, 2, 4, 8, 16, 32, 64, 128, 256};
  for (unsigned i = 0; i < sizeof(counts) / sizeof(counts[0]); ++i) {
    concurrent_case(counts[i], 1, 1, true);
    concurrent_case(counts[i], 8, 4, true);
    concurrent_case(counts[i], 64, 64, false);
    concurrent_case(counts[i], 2048, 1, false);
  }
}

int main(void) {
  UNITY_BEGIN();
  RUN_TEST(test_global_limit_rolls_back_source);
  RUN_TEST(test_source_limits);
  RUN_TEST(test_zero_limits_and_repeated_release);
  RUN_TEST(test_concurrent_capacity_and_recovery);
  return UNITY_END();
}
