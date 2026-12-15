/*
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * https://opensource.org/license/bsd-3-clause
 *
 * Copyright (C) 2011, 2012, 2013 Citrix Systems
 * Copyright (C) 2014 Vivocha S.p.A.
 *
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the project nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE PROJECT AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE PROJECT OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

#include "../mainrelay.h"

#include "apputils.h"

#include "dbd_mongo.h"
#include "dbd_mysql.h"
#include "dbd_pgsql.h"
#include "dbd_redis.h"
#include "dbd_sqlite.h"
#include "dbdriver.h"

static void make_connection_key(void) { (void)pthread_key_create(&connection_key, NULL); }

pthread_key_t connection_key;
pthread_once_t connection_key_once = PTHREAD_ONCE_INIT;

void convert_string_key_to_binary(const char *keysource, hmackey_t key, size_t sz) {
  char is[3];
  size_t i;
  unsigned int v;
  is[2] = 0;
  for (i = 0; i < sz; i++) {
    /* Each key byte is two hex chars: stop at the NUL rather than read past a
       source string shorter than 2*sz. The short-circuit checks the first char
       before touching the second, so the NUL terminator itself is never
       overstepped. */
    if (keysource[i * 2] == 0 || keysource[i * 2 + 1] == 0) {
      break;
    }
    is[0] = keysource[i * 2];
    is[1] = keysource[i * 2 + 1];
    sscanf(is, "%02x", &v);
    key[i] = (unsigned char)v;
  }
}

persistent_users_db_t *get_persistent_users_db(void) { return &(turn_params.default_users_db.persistent_users_db); }

const turn_dbdriver_t *get_dbdriver(void) {
  if (turn_params.default_users_db.userdb_type == TURN_USERDB_TYPE_UNKNOWN) {
    return NULL;
  }

  (void)pthread_once(&connection_key_once, make_connection_key);

  static const turn_dbdriver_t *_driver = NULL;

  if (_driver == NULL) {

    switch (turn_params.default_users_db.userdb_type) {
#if !defined(TURN_NO_SQLITE)
    case TURN_USERDB_TYPE_SQLITE:
      _driver = get_sqlite_dbdriver();
      break;
#endif
#if !defined(TURN_NO_PQ)
    case TURN_USERDB_TYPE_PQ:
      _driver = get_pgsql_dbdriver();
      break;
#endif
#if !defined(TURN_NO_MYSQL)
    case TURN_USERDB_TYPE_MYSQL:
      _driver = get_mysql_dbdriver();
      break;
#endif
#if !defined(TURN_NO_MONGO)
    case TURN_USERDB_TYPE_MONGO:
      _driver = get_mongo_dbdriver();
      break;
#endif
    case TURN_USERDB_TYPE_REDIS:
      _driver = get_redis_dbdriver();
      break;
    default:
      break;
    }
  }
  return _driver;
}

/* Redact the value of every key=... occurrence of a secret field name. */
static void sanitize_kv_secret_format(char *s, const char *key, const char *boundaries, const char *delimiters) {
  const size_t keylen = strlen(key);
  char *p = s;
  while ((p = strstr(p, key)) != NULL) {
    /* Require a key boundary so "mypassword=" is not treated as "password=". */
    if (p != s && strchr(boundaries, p[-1]) == NULL) {
      p += keylen;
      continue;
    }
    p += keylen;
    char *pend = strpbrk(p, delimiters);
    const size_t plen = pend ? (size_t)(pend - p) : strlen(p);
    memset(p, '*', plen);
    p += plen;
  }
}

static void sanitize_uri_query_secrets(char *s, const char *key) {
  char *uri = strstr(s, "://");
  while (uri != NULL) {
    char *query = strchr(uri + 3, '?');
    char *next_uri = strstr(uri + 3, "://");
    if (query != NULL && (next_uri == NULL || query < next_uri)) {
      sanitize_kv_secret_format(query, key, "?&", "&#");
    }
    uri = next_uri;
  }
}

static void sanitize_kv_secret(char *s, const char *key) {
  sanitize_kv_secret_format(s, key, " ", " ");
  sanitize_uri_query_secrets(s, key);
}

/* Mask URI userinfo (user:password@) for any scheme://...@host form. */
static void sanitize_uri_userinfo(char *s) {
  char *scheme = strstr(s, "://");
  while (scheme != NULL) {
    char *userinfo = scheme + 3;
    char *at = strchr(userinfo, '@');
    char *slash = strchr(userinfo, '/');
    if (at != NULL && (slash == NULL || at < slash)) {
      memset(userinfo, '*', (size_t)(at - userinfo));
    }
    scheme = strstr(userinfo, "://");
  }
}

char *sanitize_userdb_string(char *udb) {
  /* Redis/MySQL key=value secrets, plus URI userinfo (postgres/mongo/mysql). */
  char *ret = turn_strdup(udb);
  sanitize_kv_secret(ret, "password=");
  sanitize_kv_secret(ret, "pwd=");
  sanitize_kv_secret(ret, "passwd=");
  sanitize_kv_secret(ret, "secret=");
  sanitize_uri_userinfo(ret);
  return ret;
}
