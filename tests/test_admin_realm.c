/* SPDX-License-Identifier: BSD-3-Clause
 * Exercise the HTTPS dispatcher with an authenticated connection. The database
 * callbacks record writes and the relay sender captures the queued scope.
 */
#undef main
#include <unity.h>

#define get_dbdriver test_dbdriver
#define get_realm test_realm
#define ioa_network_buffer_data test_data
#define ioa_network_buffer_get_size test_size
#define ioa_socket_tobeclosed skip_render
#define send_str_from_ioa_socket_tcp test_send
#define send_session_cancellation_to_relay test_cancel
#include "turn_admin_server.c"

static struct admin_session account;
static struct _ioa_socket client;
static realm_params_t realm;
static int writes, status, queue_result;
static turnsession_id queued;
static admin_authorization_t scope;

uint8_t *test_data(ioa_network_buffer_handle buf) { return (uint8_t *)buf; }
size_t test_size(ioa_network_buffer_handle buf) { return strlen((char *)buf); }
int skip_render(ioa_socket_handle s) { return 1; }
int test_send(ioa_socket_handle s, const void *data) {
  sscanf(data, "HTTP/1.1 %d", &status);
  return 0;
}
int test_cancel(turnsession_id id, const admin_authorization_t *auth) {
  queued = id;
  scope = *auth;
  return queue_result;
}
realm_params_t *test_realm(char *name) { return &realm; }

static int add_origin(uint8_t *origin, uint8_t *r) { return ++writes; }
static int del_origin(uint8_t *origin) { return ++writes; }
static int record_option(uint8_t *r, unsigned long value, const char *key) { return ++writes; }
static int peer(const char *kind, uint8_t *r, const char *ip, int del) { return ++writes; }
static int secret(uint8_t *value, uint8_t *r) {
  TEST_ASSERT_EQUAL_STRING("alpha", (char *)r);
  return ++writes;
}
static int user(uint8_t *name, uint8_t *r, const char *key) { return secret(name, r); }

const turn_dbdriver_t *test_dbdriver(void) {
  static const turn_dbdriver_t db = {.add_origin = add_origin,
                                     .del_origin = del_origin,
                                     .set_permission_ip = peer,
                                     .set_realm_option_one = record_option,
                                     .set_user_key = user,
                                     .set_secret = secret};
  return &db;
}

void setUp(void) {
  memset(&account, 0, sizeof(account));
  memset(&realm, 0, sizeof(realm));
  strcpy(account.as_realm, "alpha");
  strcpy(realm.options.name, "alpha");
  account.as_ok = 1;
  client.special_session = &account;
  queued = writes = status = queue_result = 0;
}
void tearDown(void) {}

static void dispatch(const char *path) {
  char request[512];
  snprintf(request, sizeof(request), "GET %s HTTP/1.1\r\nHost: localhost\r\n\r\n", path);
  status = 0;
  handle_https(&client, (ioa_network_buffer_handle)request);
}

static void test_policy_writes_require_superuser(void) {
  const char *paths[] = {
      "/os?add_origin=https%3A%2F%2Fexample.org&add_user_realm=alpha",
      "/os?do=https%3A%2F%2Fexample.org",
      "/update?togglepar=cr-total-quota&cr-total-quota=37",
      "/update?togglepar=cr-user-quota&cr-user-quota=37",
      "/update?togglepar=cr-max-bps&cr-max-bps=37",
      "/update?aip=192.0.2.1&aipk=allowed&aipr=alpha",
      "/update?aip=192.0.2.1&aipk=denied&aipr=alpha",
      "/update?dip=192.0.2.1&dipk=allowed&dipr=alpha",
      "/update?dip=192.0.2.1&dipk=denied&dipr=alpha",
  };
  for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); ++i) {
    dispatch(paths[i]);
    TEST_ASSERT_EQUAL_INT_MESSAGE(403, status, paths[i]);
    TEST_ASSERT_EQUAL_INT(0, writes);
  }
  TEST_ASSERT_EQUAL_INT(0, realm.options.perf_options.total_quota);
  TEST_ASSERT_EQUAL_INT(0, realm.options.perf_options.user_quota);
  TEST_ASSERT_EQUAL_INT(0, realm.options.perf_options.max_bps);
  account.as_realm[0] = 0;
  for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); ++i) {
    writes = 0;
    dispatch(paths[i]);
    TEST_ASSERT_GREATER_THAN_INT_MESSAGE(0, writes, paths[i]);
  }
  TEST_ASSERT_EQUAL_INT(37, realm.options.perf_options.total_quota);
  TEST_ASSERT_EQUAL_INT(37, realm.options.perf_options.user_quota);
  TEST_ASSERT_EQUAL_INT(37, realm.options.perf_options.max_bps);
}

static void test_legacy_mixed_family_peer_range_is_normalized(void) {
  ip_range_list_t list = {0};
  const char *range = "10.0.0.0-2001:db8::ffff";
  TEST_ASSERT_EQUAL_INT(0, add_ip_list_range(range, "alpha", &list));
  TEST_ASSERT_EQUAL_INT(2, list.ranges_number);
  for (size_t i = 0; i < list.ranges_number; ++i) {
    TEST_ASSERT_EQUAL_STRING(range, list.rs[i].str);
    TEST_ASSERT_EQUAL_STRING("alpha", list.rs[i].realm);
    TEST_ASSERT_EQUAL_INT(list.rs[i].enc.min.ss.sa_family, list.rs[i].enc.max.ss.sa_family);
  }

  const char *inside[] = {
      "10.0.0.0",   "10.1.2.3",       "255.255.255.255", "::", "2001:db8::1", "2001:db8::ffff", "::ffff:10.1.2.3",
      "::10.1.2.3", "2002:a01:203::", "64:ff9b::a01:203"};
  const char *outside[] = {"9.255.255.255", "2001:db8::1:0", "2001:db9::1"};
  for (size_t i = 0; i < sizeof(inside) / sizeof(inside[0]); ++i) {
    ioa_addr peer = {0};
    TEST_ASSERT_EQUAL_INT(0, make_ioa_addr((const uint8_t *)inside[i], 0, &peer));
    TEST_ASSERT_TRUE_MESSAGE(ioa_addr_in_range(&list.rs[0].enc, &peer) || ioa_addr_in_range(&list.rs[1].enc, &peer),
                             inside[i]);
  }
  for (size_t i = 0; i < sizeof(outside) / sizeof(outside[0]); ++i) {
    ioa_addr peer = {0};
    TEST_ASSERT_EQUAL_INT(0, make_ioa_addr((const uint8_t *)outside[i], 0, &peer));
    TEST_ASSERT_FALSE_MESSAGE(ioa_addr_in_range(&list.rs[0].enc, &peer) || ioa_addr_in_range(&list.rs[1].enc, &peer),
                              outside[i]);
  }
  free(list.rs);
  TEST_ASSERT_EQUAL_INT(-1, check_new_ip_list_range(range));
}

/* A malformed range can not be added, but a stored one can still be deleted. */
static void test_malformed_peer_ranges_are_not_added(void) {
  const char *ranges[] = {"10.0.0.0-", "-10.0.0.0", "10.0.0.9-10.0.0.1", "10.0.0.0-2001:db8::1"};
  char path[128];
  account.as_realm[0] = 0;
  for (size_t i = 0; i < sizeof(ranges) / sizeof(ranges[0]); ++i) {
    writes = 0;
    snprintf(path, sizeof(path), "/update?aip=%s&aipk=denied&aipr=alpha", ranges[i]);
    dispatch(path);
    TEST_ASSERT_EQUAL_INT_MESSAGE(0, writes, ranges[i]);
    snprintf(path, sizeof(path), "/update?dip=%s&dipk=denied&dipr=alpha", ranges[i]);
    dispatch(path);
    TEST_ASSERT_EQUAL_INT_MESSAGE(1, writes, ranges[i]);
  }
  writes = 0;
  dispatch("/update?aip=10.0.0.1-10.0.0.9&aipk=denied&aipr=alpha");
  TEST_ASSERT_EQUAL_INT(1, writes);
}

static void test_scope_from_authenticated_account(void) {
  dispatch("/ps?realm=beta&cs=000042");
  TEST_ASSERT_EQUAL_UINT64(42, queued);
  TEST_ASSERT_EQUAL_INT(ADMIN_SCOPE_REALM, scope.scope);
  TEST_ASSERT_EQUAL_STRING("alpha", scope.realm);
  TEST_ASSERT_EQUAL_STRING("alpha", account.as_realm);
  dispatch("/us?add_user=local&pwd=test&pwd1=test&add_user_realm=beta");
  dispatch("/ss?add_secret=local&add_user_realm=beta");
  TEST_ASSERT_EQUAL_INT(2, writes);
  account.as_realm[0] = 0;
  dispatch("/ps?realm=beta&cs=43");
  TEST_ASSERT_EQUAL_UINT64(43, queued);
  TEST_ASSERT_EQUAL_INT(ADMIN_SCOPE_GLOBAL, scope.scope);
  TEST_ASSERT_EQUAL_STRING("beta", account.as_eff_realm);
  struct cli_session cli = {.ts = (telnet_t *)&client};
  cancel_session(&cli, "44");
  TEST_ASSERT_EQUAL_UINT64(44, queued);
  TEST_ASSERT_EQUAL_INT(ADMIN_SCOPE_GLOBAL, scope.scope);
}

static void test_peer_controls_follow_role(void) {
  ip_range_t entry = {.str = "192.0.2.1", .realm = "alpha"};
  ip_range_list_t rules = {.rs = &entry, .ranges_number = 1};
  current_socket = &client;
  struct str_buffer *sb = str_buffer_new();
  https_print_ip_range_list(sb, &rules, "Allowed", "allowed", 1);
  TEST_ASSERT_NOT_NULL(strstr(str_buffer_get_str(sb), "192.0.2.1"));
  TEST_ASSERT_NULL(strstr(str_buffer_get_str(sb), "Add IP"));
  TEST_ASSERT_NULL(strstr(str_buffer_get_str(sb), "delete"));
  str_buffer_free(sb);
  account.as_realm[0] = 0;
  sb = str_buffer_new();
  https_print_ip_range_list(sb, &rules, "Allowed", "allowed", 1);
  TEST_ASSERT_NOT_NULL(strstr(str_buffer_get_str(sb), "Add IP"));
  TEST_ASSERT_NOT_NULL(strstr(str_buffer_get_str(sb), "delete"));
  str_buffer_free(sb);
  current_socket = NULL;
}

static void test_origin_post_requires_superuser(void) {
  char request[] = "POST /os HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\n"
                   "Content-Length: 36\r\n\r\nadd_origin=https%3A%2F%2Fexample.org";
  handle_https(&client, (ioa_network_buffer_handle)request);
  TEST_ASSERT_EQUAL_INT(403, status);
  TEST_ASSERT_EQUAL_INT(0, writes);
}

static bool is_own_service(const char *ip, uint16_t port) {
  ioa_addr addr = {0};
  TEST_ASSERT_EQUAL_INT(0, make_ioa_addr((const uint8_t *)ip, port, &addr));
  return ioa_is_own_service(&addr);
}

static void test_own_service_is_a_local_address_with_a_service_port(void) {
  TEST_ASSERT_FALSE(is_own_service("127.0.0.1", 9641));
  turn_params.prometheus = true;
  turn_params.prometheus_port = 9641;
  TEST_ASSERT_TRUE(is_own_service("127.0.0.1", 9641));
#if defined(__linux__)
  TEST_ASSERT_TRUE(is_own_service("127.0.0.2", 9641));
#endif
  TEST_ASSERT_FALSE(is_own_service("127.0.0.1", 9642));
  /* A peer elsewhere can use the same port. */
  TEST_ASSERT_FALSE(is_own_service("203.0.113.1", 9641));
  turn_params.prometheus = false;
}

/* Something else can use the same port on the other addresses of the host. */
static void test_own_service_with_an_address_is_only_there(void) {
  turn_params.prometheus = true;
  turn_params.prometheus_port = 9641;
  TEST_ASSERT_EQUAL_INT(0, make_ioa_addr((const uint8_t *)"127.0.0.2", 0, &turn_params.prometheus_addr));
  TEST_ASSERT_TRUE(is_own_service("127.0.0.2", 9641));
  TEST_ASSERT_TRUE(is_own_service("::ffff:127.0.0.2", 9641));
  TEST_ASSERT_FALSE(is_own_service("127.0.0.1", 9641));
  addr_set_any(&turn_params.prometheus_addr);
  turn_params.prometheus = false;

  TEST_ASSERT_FALSE(is_own_service("127.0.0.2", WEB_ADMIN_DEFAULT_PORT));
  use_web_admin = 1;
  TEST_ASSERT_EQUAL_INT(0, make_ioa_addr((const uint8_t *)"127.0.0.2", 0, &web_admin_addr));
  TEST_ASSERT_TRUE(is_own_service("127.0.0.2", WEB_ADMIN_DEFAULT_PORT));
  TEST_ASSERT_FALSE(is_own_service("127.0.0.1", WEB_ADMIN_DEFAULT_PORT));
  addr_set_any(&web_admin_addr);
  use_web_admin = 0;

  TEST_ASSERT_FALSE(is_own_service("127.0.0.2", CLI_DEFAULT_PORT));
  use_cli = true;
  TEST_ASSERT_EQUAL_INT(0, make_ioa_addr((const uint8_t *)"127.0.0.2", 0, &cli_addr));
  TEST_ASSERT_TRUE(is_own_service("127.0.0.2", CLI_DEFAULT_PORT));
  TEST_ASSERT_FALSE(is_own_service("127.0.0.1", CLI_DEFAULT_PORT));
  addr_set_any(&cli_addr);
  use_cli = false;
}

static bool cli_is_at(const char *listener, const char *ip) {
  TEST_ASSERT_EQUAL_INT(0, make_ioa_addr((const uint8_t *)listener, 0, &cli_addr));
  use_cli = true;
  const bool found = is_own_service(ip, CLI_DEFAULT_PORT);
  use_cli = false;
  addr_set_any(&cli_addr);
  return found;
}

static void test_own_service_address_families(void) {
  /* A mapped address is the same listener as the IPv4 address in it. */
  TEST_ASSERT_TRUE(cli_is_at("::ffff:127.0.0.2", "127.0.0.2"));
  TEST_ASSERT_TRUE(cli_is_at("::ffff:127.0.0.2", "::ffff:127.0.0.2"));
  TEST_ASSERT_FALSE(cli_is_at("::ffff:127.0.0.2", "127.0.0.1"));
  TEST_ASSERT_TRUE(cli_is_at("::ffff:0.0.0.0", "127.0.0.1"));

  /* A 6to4 address is a listener of its own. */
  TEST_ASSERT_TRUE(cli_is_at("2002:cb00:7101::1", "2002:cb00:7101::1"));
  TEST_ASSERT_FALSE(cli_is_at("2002:cb00:7101::1", "203.0.113.1"));

  /* An IPv4 socket does not accept IPv6 connections. */
  TEST_ASSERT_TRUE(cli_is_at("0.0.0.0", "::ffff:127.0.0.1"));
  TEST_ASSERT_FALSE(cli_is_at("0.0.0.0", "::1"));
}

static void test_invalid_ids(void) {
  dispatch("/ps?cs=42x");
  dispatch("/ps?cs=-1");
  dispatch("/ps?cs=0");
  dispatch("/ps?cs=256000000000000000");
  dispatch("/ps?cs=18446744073709551616");
  TEST_ASSERT_EQUAL_UINT64(0, queued);
  TEST_ASSERT_EQUAL_INT(400, status);
  queue_result = -1;
  dispatch("/ps?cs=42");
  TEST_ASSERT_EQUAL_INT(503, status);
}

static void test_log_request_line_neutralizes_control_bytes(void) {
  char line[64];
  TEST_ASSERT_EQUAL_STRING(
      "GET /?x=?[2J?]0;bad? HTTP/1.1",
      turn_http_request_line("GET /?x=\x1b[2J\x1b]0;bad\a HTTP/1.1\r\nForged: yes", line, sizeof(line)));
  TEST_ASSERT_EQUAL_STRING("POST /logon HTTP/1.1",
                           turn_http_request_line("POST /logon HTTP/1.1\r\npwd=secret", line, sizeof(line)));
  char short_line[5];
  TEST_ASSERT_EQUAL_STRING("GET ", turn_http_request_line("GET /long", short_line, sizeof(short_line)));
}

static void test_account_throttle_survives_source_rotation(void) {
  TURN_MUTEX_INIT(&admin_logon_throttle_mutex);
  memset(admin_logon_accounts, 0, sizeof(admin_logon_accounts));
  memset(admin_logon_throttle, 0, sizeof(admin_logon_throttle));
  const char *uname = "admin";
  for (int i = 0; i < ADMIN_LOGON_MAX_FAILURES; ++i) {
    char ip[32];
    ioa_addr source;
    snprintf(ip, sizeof(ip), "127.0.0.%d", i + 2);
    TEST_ASSERT_EQUAL_INT(0, make_ioa_addr((const uint8_t *)ip, 0, &source));
    TEST_ASSERT_FALSE(admin_logon_is_locked(&source));
    TEST_ASSERT_FALSE(admin_logon_account_is_locked(uname));
    admin_logon_record_failure(&source);
    admin_logon_account_record_failure(uname);
  }
  TEST_ASSERT_TRUE(admin_logon_account_is_locked(uname));
  TEST_ASSERT_FALSE(admin_logon_account_is_locked("another-admin"));
  ioa_addr successful_source;
  TEST_ASSERT_EQUAL_INT(0, make_ioa_addr((const uint8_t *)"127.0.0.9", 0, &successful_source));
  admin_logon_record_success(&successful_source);
  /* A successful login from another source must not erase this budget. */
  TEST_ASSERT_TRUE(admin_logon_account_is_locked(uname));
}

int main(void) {
  UNITY_BEGIN();
  RUN_TEST(test_log_request_line_neutralizes_control_bytes);
  RUN_TEST(test_account_throttle_survives_source_rotation);
  RUN_TEST(test_policy_writes_require_superuser);
  RUN_TEST(test_malformed_peer_ranges_are_not_added);
  RUN_TEST(test_legacy_mixed_family_peer_range_is_normalized);
  RUN_TEST(test_scope_from_authenticated_account);
  RUN_TEST(test_own_service_is_a_local_address_with_a_service_port);
  RUN_TEST(test_own_service_with_an_address_is_only_there);
  RUN_TEST(test_own_service_address_families);
  RUN_TEST(test_invalid_ids);
  RUN_TEST(test_peer_controls_follow_role);
  RUN_TEST(test_origin_post_requires_superuser);
  return UNITY_END();
}
