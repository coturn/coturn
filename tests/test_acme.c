/*
 * SPDX-License-Identifier: MIT
 *
 * Regression test for the ACME-redirect signed->unsigned conversion bug:
 * is_acme_req() returns a negative int on every
 * rejection path; storing it in a size_t wrapped it past the lower-bound
 * guard, leaving the request path un-terminated and leaking adjacent heap
 * through the 301 Location header.
 *
 * try_acme_redirect() rejects a request with return code 2 *before* it ever
 * touches the socket, so these cases can be exercised with a dummy handle.
 */

#include "acme.h"

#include "ns_ioalib_impl.h"

#include "unity.h"

#include <string.h>

// The engine functions that an accepted request needs.
static uint8_t sent[2048];
static size_t sent_len;
static int send_result;

ioa_network_buffer_handle ioa_network_buffer_allocate(ioa_engine_handle e) {
  (void)e;
  return (ioa_network_buffer_handle)sent;
}

uint8_t *ioa_network_buffer_data(ioa_network_buffer_handle nbh) { return (uint8_t *)nbh; }

void ioa_network_buffer_set_size(ioa_network_buffer_handle nbh, size_t len) {
  (void)nbh;
  sent_len = len;
}

int send_data_from_ioa_socket_nbh(ioa_socket_handle s, ioa_addr *dest_addr, ioa_network_buffer_handle nbh, int ttl,
                                  int tos, int *skip) {
  (void)s;
  (void)dest_addr;
  (void)nbh;
  (void)ttl;
  (void)tos;
  (void)skip;
  return send_result;
}

void setUp(void) {
  sent_len = 0;
  send_result = 0;
}
void tearDown(void) {}

// A non-NULL placeholder handle: rejected requests return before dereferencing
// it, so its contents are never read.
static ioa_socket_handle dummy_socket(void) {
  static char placeholder;
  return (ioa_socket_handle)&placeholder;
}

#define URL "https://acme.example/"

// An ordinary "GET / HTTP/1.1" that is not an acme-challenge
// path. is_acme_req() returns -1; pre-fix this slipped through (return 0) and
// disclosed heap. It must now be rejected with 2.
void test_non_acme_get_is_rejected(void) {
  char req[256] = {0};
  const char *prefix = "GET / HTTP/1.1\r\nHost: ";
  size_t len = strlen(prefix);
  memcpy(req, prefix, len);
  // pad with a header value so the total length clears the >= 64 lower bound
  // and stays under the 480 upper bound the guard enforces.
  memset(req + len, 'z', 48);
  len += 48;
  memcpy(req + len, "\r\n\r\n", 4);
  len += 4;

  TEST_ASSERT_EQUAL_INT(2, try_acme_redirect(req, len, URL, dummy_socket()));
}

// A well-formed acme prefix but with a too-short / bad trailer path -> -2.
void test_bad_trailer_is_rejected(void) {
  char req[256] = {0};
  const char *r = "GET /.well-known/acme-challenge/short BADTRAILER____________________";
  size_t len = strlen(r);
  memcpy(req, r, len);
  TEST_ASSERT_EQUAL_INT(2, try_acme_redirect(req, len, URL, dummy_socket()));
}

// Disallowed character in the path -> -3.
void test_bad_char_is_rejected(void) {
  char req[256] = {0};
  const char *r = "GET /.well-known/acme-challenge/abc/def!ghijkl HTTP/1.1\r\nHost: a\r\n\r\n";
  size_t len = strlen(r);
  memcpy(req, r, len);
  TEST_ASSERT_EQUAL_INT(2, try_acme_redirect(req, len, URL, dummy_socket()));
}

// Guard rejects an over-long request before is_acme_req() runs.
void test_oversized_request_is_rejected(void) {
  char req[600];
  memset(req, 'A', sizeof(req));
  TEST_ASSERT_EQUAL_INT(2, try_acme_redirect(req, sizeof(req), URL, dummy_socket()));
}

// Empty/NULL url is a configuration rejection (return 1), independent of the path.
void test_null_url_is_rejected(void) {
  char req[64] = {0};
  TEST_ASSERT_EQUAL_INT(1, try_acme_redirect(req, sizeof(req), NULL, dummy_socket()));
}

static int redirect_valid_request(void) {
  static turn_turnserver server;
  static ts_ur_super_session session;
  static ioa_socket socket;
  session.server = &server;
  socket.session = &session;

  char req[] = "GET /.well-known/acme-challenge/abcdefghijklmnop HTTP/1.1\r\nHost: a\r\n\r\n";
  return try_acme_redirect(req, strlen(req), URL, &socket);
}

void test_redirect_is_sent(void) {
  const char *head = "HTTP/1.1 301 Moved Permanently\r\n";
  TEST_ASSERT_EQUAL_INT(0, redirect_valid_request());
  TEST_ASSERT_LESS_THAN_size_t(sizeof(sent), sent_len);
  sent[sent_len] = 0;
  TEST_ASSERT_EQUAL_MEMORY(head, sent, strlen(head));
  TEST_ASSERT_NOT_NULL(strstr((char *)sent, "\r\nLocation: " URL "abcdefghijklmnop\r\n"));
}

void test_failed_send_is_reported(void) {
  send_result = -1;
  TEST_ASSERT_EQUAL_INT(3, redirect_valid_request());
}

int main(void) {
  UNITY_BEGIN();
  RUN_TEST(test_non_acme_get_is_rejected);
  RUN_TEST(test_bad_trailer_is_rejected);
  RUN_TEST(test_bad_char_is_rejected);
  RUN_TEST(test_oversized_request_is_rejected);
  RUN_TEST(test_null_url_is_rejected);
  RUN_TEST(test_redirect_is_sent);
  RUN_TEST(test_failed_send_is_reported);
  return UNITY_END();
}
