// SPDX-License-Identifier: BSD-3-Clause
#pragma once

enum turn_filter_reason {
  TURN_FILTER_STUN,
  TURN_FILTER_CHANNEL_DATA,
  TURN_FILTER_DTLS,
  TURN_FILTER_SOURCE_PORT,
  TURN_FILTER_SHORT_PACKET,
  TURN_FILTER_INVALID_STUN,
  TURN_FILTER_INVALID_CHANNEL_DATA,
  TURN_FILTER_UNKNOWN_PROTOCOL,
  TURN_FILTER_REASON_COUNT
};

/* The socket filter supplies the first 12 bytes starting at the UDP header. */
static inline unsigned int turn_classify_header(const unsigned char *header, unsigned int size,
                                                const volatile unsigned char *deny_ports, unsigned char dtls) {
  if (size < 12) {
    return TURN_FILTER_SHORT_PACKET;
  }
  const unsigned short port = ((unsigned short)header[0] << 8) | header[1];
  unsigned int port_index = port >> 3;
#ifdef __bpf__
  /* Keep the array bound visible to the verifier after optimization. */
  asm volatile("" : "+r"(port_index));
#endif
  if (deny_ports[port_index & 8191u] & (1u << (port & 7))) {
    return TURN_FILTER_SOURCE_PORT;
  }

  size -= 8;
  const unsigned int length = ((unsigned int)header[10] << 8) | header[11];
  const unsigned char first = header[8];
  if (first >= 0x40 && first <= 0x7f) {
    /* Mirror stun_is_channel_message_str with optional UDP padding. */
    const unsigned int actual = size - 4;
    if (length > actual || ((actual & 3) && length != actual && (!length || actual - length > 3))) {
      return TURN_FILTER_INVALID_CHANNEL_DATA;
    }
    return TURN_FILTER_CHANNEL_DATA;
  }
  if (first >= 0x80) {
    return TURN_FILTER_UNKNOWN_PROTOCOL;
  }
  if (first >= 0x14 && first <= 0x17 && header[9] == 0xfe && (header[10] == 0xff || header[10] == 0xfd) && dtls) {
    return TURN_FILTER_DTLS;
  }
  return !(length & 3) && size == length + 20 ? TURN_FILTER_STUN : TURN_FILTER_INVALID_STUN;
}

/* RFC 3489 Binding requests have no magic cookie. */
static inline unsigned int turn_classify_cookie(const unsigned char *cookie, unsigned char legacy) {
  if (legacy || (cookie[0] == 0x21 && cookie[1] == 0x12 && cookie[2] == 0xa4 && cookie[3] == 0x42)) {
    return TURN_FILTER_STUN;
  }
  return TURN_FILTER_INVALID_STUN;
}
