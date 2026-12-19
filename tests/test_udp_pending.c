/* SPDX-License-Identifier: BSD-3-Clause */
#include "turn_udp_pending.h"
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

int main(void) {
  UNITY_BEGIN();
  RUN_TEST(test_global_limit_rolls_back_source);
  RUN_TEST(test_source_limits);
  return UNITY_END();
}
