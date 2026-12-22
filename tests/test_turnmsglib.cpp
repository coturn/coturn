/*
 * Unit tests for the C++ wrapper in src/client++/TurnMsgLib.h.
 */

#include "TurnMsgLib.h"

#include <unity.h>

void setUp(void) {}
void tearDown(void) {}

/* Builds a Binding success response with a fixed, non-zero transaction id and
 * one address attribute of the given type. */
static size_t build_response_with_addr(uint8_t *buf, uint16_t attr_type, const ioa_addr *addr) {
  stun_tid tid;
  for (size_t i = 0; i < STUN_TID_SIZE; ++i) {
    tid.tsx_id[i] = (uint8_t)(0xA0 + i);
  }
  size_t len = 0;
  stun_init_success_response_str(STUN_METHOD_BINDING, buf, &len, &tid);
  TEST_ASSERT_TRUE(stun_attr_add_addr_str(buf, &len, attr_type, addr));
  return len;
}

static void check_addr_attr_round_trip(const char *saddr, uint16_t attr_type) {
  ioa_addr expected;
  TEST_ASSERT_EQUAL_INT(0, make_ioa_addr((const uint8_t *)saddr, 3478, &expected));

  uint8_t buf[512] = {0};
  const size_t len = build_response_with_addr(buf, attr_type, &expected);

  /* The C API decodes the attribute correctly. */
  ioa_addr from_c;
  TEST_ASSERT_TRUE(stun_attr_get_first_addr_str(buf, len, attr_type, &from_c, NULL));
  TEST_ASSERT_TRUE(addr_eq(&expected, &from_c));

  /* The C++ wrapper must decode it the same way. */
  turn::StunAttrIterator iter(buf, len, attr_type);
  TEST_ASSERT_FALSE(iter.eof());
  turn::StunAttrAddr attr(iter);
  ioa_addr from_cpp;
  attr.getAddr(from_cpp);
  TEST_ASSERT_TRUE(addr_eq(&expected, &from_cpp));
}

static void test_xor_mapped_address_ipv6(void) {
  check_addr_attr_round_trip("2001:db8::1", STUN_ATTRIBUTE_XOR_MAPPED_ADDRESS);
}

static void test_xor_relayed_address_ipv6(void) {
  check_addr_attr_round_trip("2001:db8:1234:5678:9abc:def0:1234:5678", STUN_ATTRIBUTE_XOR_RELAYED_ADDRESS);
}

static void test_xor_mapped_address_ipv4(void) {
  check_addr_attr_round_trip("192.0.2.10", STUN_ATTRIBUTE_XOR_MAPPED_ADDRESS);
}

static void test_plain_mapped_address_ipv6(void) {
  check_addr_attr_round_trip("2001:db8::2", STUN_ATTRIBUTE_MAPPED_ADDRESS);
}

/* Address attribute added through the C++ message classes, then read back
 * with both the C API and the C++ iterator. */
static void test_response_built_with_wrapper_round_trips(void) {
  ioa_addr expected;
  TEST_ASSERT_EQUAL_INT(0, make_ioa_addr((const uint8_t *)"2001:db8::3", 5349, &expected));

  stun_tid tid;
  for (size_t i = 0; i < STUN_TID_SIZE; ++i) {
    tid.tsx_id[i] = (uint8_t)(0x10 + i);
  }
  turn::StunMsgResponse resp(STUN_METHOD_BINDING, tid);
  resp.construct();
  turn::StunAttrAddr attr(STUN_ATTRIBUTE_XOR_MAPPED_ADDRESS);
  attr.setAddr(expected);
  TEST_ASSERT_EQUAL_INT(0, resp.addAttr(attr));

  ioa_addr from_c;
  TEST_ASSERT_TRUE(stun_attr_get_first_addr_str(resp.getRawBuffer(), resp.getSize(), STUN_ATTRIBUTE_XOR_MAPPED_ADDRESS,
                                                &from_c, NULL));
  TEST_ASSERT_TRUE(addr_eq(&expected, &from_c));

  turn::StunAttrIterator iter(resp, STUN_ATTRIBUTE_XOR_MAPPED_ADDRESS);
  turn::StunAttrAddr decoded(iter);
  ioa_addr from_cpp;
  decoded.getAddr(from_cpp);
  TEST_ASSERT_TRUE(addr_eq(&expected, &from_cpp));
}

static void test_empty_attribute_from_iterator_and_setter(void) {
  uint8_t buf[512] = {0};
  size_t len = 0;
  stun_init_request_str(STUN_METHOD_ALLOCATE, buf, &len);
  TEST_ASSERT_TRUE(stun_attr_add_str(buf, &len, STUN_ATTRIBUTE_DONT_FRAGMENT, NULL, 0));
  turn::StunAttrIterator iter(buf, len, STUN_ATTRIBUTE_DONT_FRAGMENT);
  turn::StunAttr attr(iter);
  size_t size = 1;
  TEST_ASSERT_NOT_NULL(attr.getRawValue(size));
  TEST_ASSERT_EQUAL_size_t(0, size);

  uint8_t value = 42;
  attr.setRawValue(&value, 1);
  attr.setRawValue(NULL, 0);
  size = 1;
  TEST_ASSERT_NOT_NULL(attr.getRawValue(size));
  TEST_ASSERT_EQUAL_size_t(0, size);
}

int main(void) {
  UNITY_BEGIN();
  RUN_TEST(test_empty_attribute_from_iterator_and_setter);
  RUN_TEST(test_xor_mapped_address_ipv6);
  RUN_TEST(test_xor_relayed_address_ipv6);
  RUN_TEST(test_xor_mapped_address_ipv4);
  RUN_TEST(test_plain_mapped_address_ipv6);
  RUN_TEST(test_response_built_with_wrapper_round_trips);
  return UNITY_END();
}
