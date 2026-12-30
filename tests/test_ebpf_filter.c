// SPDX-License-Identifier: BSD-3-Clause
#include "ebpf/turn_filter_shared.h"
#include "ns_turn_ioaddr.h"
#include "ns_turn_msg.h"
#include "unity.h"
#include <string.h>

void setUp(void) {}
void tearDown(void) {}

static void turn_test_udp_fixtures(void) {
  static const unsigned char allow_all[8192] = {0};
  static const struct {
    const char *name;
    unsigned char payload[28];
    unsigned int size;
    unsigned char dtls;
    enum turn_filter_reason reason;
  } fixtures[] = {
      {"Binding", {0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42}, 20, 0, TURN_FILTER_STUN},
      {"RFC 3489 Binding", {0, 1}, 20, 0, TURN_FILTER_STUN},
      {"Allocate", {0, 3, 0, 8, 0x21, 0x12, 0xa4, 0x42, [21] = 0x19, [23] = 4, 17}, 28, 0, TURN_FILTER_STUN},
      {"ChannelData", {0x40, 0, 0, 1, 42}, 5, 0, TURN_FILTER_CHANNEL_DATA},
      {"Padded ChannelData", {0x4f, 0xff, 0, 1, 42}, 8, 0, TURN_FILTER_CHANNEL_DATA},
      {"Truncated ChannelData", {0x40, 0, 0, 5}, 8, 0, TURN_FILTER_INVALID_CHANNEL_DATA},
      {"DTLS 1.0", {0x16, 0xfe, 0xff}, 13, 1, TURN_FILTER_DTLS},
      {"DTLS 1.2", {0x17, 0xfe, 0xfd}, 13, 1, TURN_FILTER_DTLS},
      {"DTLS disabled", {0x16, 0xfe, 0xfd}, 13, 0, TURN_FILTER_INVALID_STUN},
      {"Truncated header", {0}, 3, 0, TURN_FILTER_SHORT_PACKET},
      {"Truncated STUN", {0, 1, 0, 4}, 20, 0, TURN_FILTER_INVALID_STUN},
      {"Unaligned STUN", {0, 1, 0, 1}, 21, 0, TURN_FILTER_INVALID_STUN},
      {"Unknown protocol", {0x80}, 20, 1, TURN_FILTER_UNKNOWN_PROTOCOL},
  };
  for (unsigned int i = 0; i < sizeof(fixtures) / sizeof(fixtures[0]); ++i) {
    unsigned char packet[36] = {0};
    memcpy(packet + 8, fixtures[i].payload, fixtures[i].size);
    TEST_ASSERT_EQUAL_UINT_MESSAGE(fixtures[i].reason,
                                   turn_classify_header(packet, 8 + fixtures[i].size, allow_all, fixtures[i].dtls),
                                   fixtures[i].name);
  }
}

static void turn_test_parser_compatibility(void) {
  static const unsigned char allow_all[8192] = {0};
  unsigned char packet[8 + 64] = {0};
  unsigned char *payload = packet + 8;
  for (unsigned int length = 0; length <= 64; ++length) {
    payload[3] = (unsigned char)length;
    for (unsigned int size = 4; size <= 64; ++size) {
      size_t consumed = size;
      payload[0] = 0x40;
      TEST_ASSERT_EQUAL(stun_is_channel_message_str(payload, &consumed, NULL, false),
                        turn_classify_header(packet, size + 8, allow_all, 0) == TURN_FILTER_CHANNEL_DATA);
      payload[0] = 0;
      payload[1] = 1;
      memcpy(payload + 4, "\x21\x12\xa4\x42", 4);
      TEST_ASSERT_EQUAL(stun_is_command_message_str(payload, size),
                        turn_classify_header(packet, size + 8, allow_all, 0) == TURN_FILTER_STUN &&
                            turn_classify_cookie(payload + 4, 0) == TURN_FILTER_STUN);
    }
  }
}

static void turn_test_magic_cookie(void) {
  const unsigned char cookie[] = {0x21, 0x12, 0xa4, 0x42};
  const unsigned char classic[] = {0x21, 0x12, 0xa4, 0x43};
  TEST_ASSERT_EQUAL_UINT(TURN_FILTER_STUN, turn_classify_cookie(cookie, 0));
  TEST_ASSERT_EQUAL_UINT(TURN_FILTER_INVALID_STUN, turn_classify_cookie(classic, 0));
  TEST_ASSERT_EQUAL_UINT(TURN_FILTER_STUN, turn_classify_cookie(classic, 1));
}

static void turn_test_port_bitmap(void) {
  unsigned char denied[8192] = {0};
  unsigned char packet[28] = {0xff, 0xff, [9] = 1};
  denied[8191] = 0x80;
  denied[0] = 2;
  TEST_ASSERT_EQUAL_UINT(TURN_FILTER_SOURCE_PORT, turn_classify_header(packet, sizeof(packet), denied, 0));
  packet[0] = 0;
  packet[1] = 1;
  TEST_ASSERT_EQUAL_UINT(TURN_FILTER_SOURCE_PORT, turn_classify_header(packet, sizeof(packet), denied, 0));
  packet[0] = 1;
  packet[1] = 0;
  TEST_ASSERT_EQUAL_UINT(TURN_FILTER_STUN, turn_classify_header(packet, sizeof(packet), denied, 0));
}

int main(void) {
  UNITY_BEGIN();
  RUN_TEST(turn_test_udp_fixtures);
  RUN_TEST(turn_test_parser_compatibility);
  RUN_TEST(turn_test_magic_cookie);
  RUN_TEST(turn_test_port_bitmap);
  return UNITY_END();
}
