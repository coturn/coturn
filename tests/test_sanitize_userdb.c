/*
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * https://opensource.org/license/bsd-3-clause
 *
 * Pins that sanitize_userdb_string() redacts Redis/MySQL key=value secrets and
 * URI userinfo so connection strings never land in logs with a cleartext
 * password.
 */

#include "dbdrivers/dbdriver.h"

#include <unity.h>

#include <stdlib.h>
#include <string.h>

void setUp(void) {}
void tearDown(void) {}

static void assert_sanitized(const char *input, const char *expect_absent, const char *expect_present) {
  char *out = sanitize_userdb_string((char *)input);
  TEST_ASSERT_NOT_NULL(out);
  TEST_ASSERT_NULL(strstr(out, expect_absent));
  if (expect_present) {
    TEST_ASSERT_NOT_NULL(strstr(out, expect_present));
  }
  free(out);
}

static void test_redis_password_kv(void) {
  assert_sanitized("host=127.0.0.1 password=s3cret dbname=2", "s3cret", "password=");
}

static void test_redis_pwd_alias(void) { assert_sanitized("host=127.0.0.1 pwd=s3cret port=6379", "s3cret", "pwd="); }

static void test_redis_secret_alias(void) { assert_sanitized("host=127.0.0.1 secret=s3cret", "s3cret", "secret="); }

static void test_mongodb_uri(void) {
  assert_sanitized("mongodb://turn:s3cret@127.0.0.1:27017/turn", "s3cret", "mongodb://");
}

static void test_mongodb_srv_uri(void) {
  assert_sanitized("mongodb+srv://turn:s3cret@cluster.example/turn", "s3cret", "mongodb+srv://");
}

static void test_postgresql_uri_still_redacted(void) {
  assert_sanitized("postgresql://turn:s3cret@127.0.0.1/coturn", "s3cret", "postgresql://");
}

static void test_password_substring_not_false_positive(void) {
  char *out = sanitize_userdb_string((char *)"host=127.0.0.1 mypassword=keep");
  TEST_ASSERT_NOT_NULL(out);
  TEST_ASSERT_NOT_NULL(strstr(out, "mypassword=keep"));
  free(out);
}

static void test_redis_password_value_with_ampersand(void) {
  char *out = sanitize_userdb_string((char *)"host=127.0.0.1 pass"
                                             "word=prefix&SECRET_SUFFIX dbname=2");
  TEST_ASSERT_NOT_NULL(out);
  TEST_ASSERT_NULL(strstr(out, "prefix"));
  TEST_ASSERT_NULL(strstr(out, "SECRET_SUFFIX"));
  free(out);
}

static void test_redis_password_value_with_tab(void) {
  char *out = sanitize_userdb_string((char *)"host=127.0.0.1 pass"
                                             "word=prefix\tSECRET_SUFFIX port=6379");
  TEST_ASSERT_NOT_NULL(out);
  TEST_ASSERT_NULL(strstr(out, "prefix"));
  TEST_ASSERT_NULL(strstr(out, "SECRET_SUFFIX"));
  free(out);
}

static void test_mysql_password_value_with_ampersand(void) {
  char *out = sanitize_userdb_string((char *)"host=127.0.0.1 pass"
                                             "word=prefix&SECRET_SUFFIX dbname=turn");
  TEST_ASSERT_NOT_NULL(out);
  TEST_ASSERT_NULL(strstr(out, "prefix"));
  TEST_ASSERT_NULL(strstr(out, "SECRET_SUFFIX"));
  free(out);
}

static void test_uri_query_secret(void) {
  assert_sanitized("mongodb://127.0.0.1/turn?pass"
                   "word=s3cret&retryWrites=true",
                   "s3cret", "retryWrites=true");
}

int main(void) {
  UNITY_BEGIN();
  RUN_TEST(test_redis_password_kv);
  RUN_TEST(test_redis_password_value_with_ampersand);
  RUN_TEST(test_redis_password_value_with_tab);
  RUN_TEST(test_mysql_password_value_with_ampersand);
  RUN_TEST(test_uri_query_secret);
  RUN_TEST(test_redis_pwd_alias);
  RUN_TEST(test_redis_secret_alias);
  RUN_TEST(test_mongodb_uri);
  RUN_TEST(test_mongodb_srv_uri);
  RUN_TEST(test_postgresql_uri_still_redacted);
  RUN_TEST(test_password_substring_not_false_positive);
  return UNITY_END();
}
