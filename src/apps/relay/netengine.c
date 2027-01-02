/*
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * https://opensource.org/license/bsd-3-clause
 *
 * Copyright (C) 2011, 2012, 2013 Citrix Systems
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

#include "mainrelay.h"
#ifdef TURN_HAVE_EBPF
#include "ebpf/turn_ebpf.h"
#endif
#include <errno.h>

#include "ns_turn_ioalib.h"
#include "prom_server.h"

//////////// Backward compatibility with OpenSSL 1.0.x //////////////
#if defined(LIBRESSL_VERSION_NUMBER) && LIBRESSL_VERSION_NUMBER <= 0x3040000fL
#define SSL_CTX_up_ref(ctx) CRYPTO_add(&(ctx)->references, 1, CRYPTO_LOCK_SSL_CTX)
#endif

//////////// Barrier for the threads //////////////

#if !defined(PTHREAD_BARRIER_SERIAL_THREAD)
#define PTHREAD_BARRIER_SERIAL_THREAD (-1)
#endif

#if defined(TURN_NO_THREAD_BARRIERS)
/* Portable thread barrier for platforms that lack pthread_barrier_* (e.g.
 * macOS). Built on a mutex + condition variable, which are universally
 * available. This replaces the former sleep(5) shim: it is both instant and
 * race-free (the shim let threads proceed if any setup took longer than the
 * fixed sleep). */
typedef struct {
  pthread_mutex_t mtx;
  pthread_cond_t cond;
  unsigned int threshold;  /* number of threads to rendezvous */
  unsigned int count;      /* threads currently waiting */
  unsigned int generation; /* bumped each time the barrier trips, guards reuse */
} turn_barrier_t;

static int turn_barrier_init(turn_barrier_t *b, unsigned int n) {
  if (n == 0) {
    errno = EINVAL;
    return -1;
  }
  if (pthread_mutex_init(&b->mtx, NULL) != 0) {
    return -1;
  }
  if (pthread_cond_init(&b->cond, NULL) != 0) {
    pthread_mutex_destroy(&b->mtx);
    return -1;
  }
  b->threshold = n;
  b->count = 0;
  b->generation = 0;
  return 0;
}

static int turn_barrier_wait(turn_barrier_t *b) {
  pthread_mutex_lock(&b->mtx);
  const unsigned int gen = b->generation;
  if (++b->count == b->threshold) {
    /* Last thread to arrive releases the rest and resets for reuse. */
    b->generation++;
    b->count = 0;
    pthread_cond_broadcast(&b->cond);
    pthread_mutex_unlock(&b->mtx);
    return PTHREAD_BARRIER_SERIAL_THREAD;
  }
  /* The generation guard absorbs spurious condvar wakeups. */
  while (gen == b->generation) {
    pthread_cond_wait(&b->cond, &b->mtx);
  }
  pthread_mutex_unlock(&b->mtx);
  return 0;
}

#define TURN_BARRIER turn_barrier_t
#define TURN_BARRIER_INIT(b, n) turn_barrier_init((b), (n))
#define TURN_BARRIER_WAIT(b) turn_barrier_wait((b))
#else
#define TURN_BARRIER pthread_barrier_t
#define TURN_BARRIER_INIT(b, n) pthread_barrier_init((b), NULL, (n))
#define TURN_BARRIER_WAIT(b) pthread_barrier_wait((b))
#endif

static unsigned int barrier_count = 0;
static TURN_BARRIER barrier;
static TURN_BARRIER relay_setup_barrier;

////////////// Auth Server ////////////////

typedef unsigned char authserver_id;

struct auth_server {
  authserver_id id;
  struct event_base *event_base;
  struct bufferevent *in_buf;
  struct bufferevent *out_buf;
  pthread_t thr;
  redis_context_handle rch;
};

#define MIN_AUTHSERVER_NUMBER (3)
#define MIN_AUTHSERVER_NUMBER_INLINE (2)
static authserver_id authserver_number = MIN_AUTHSERVER_NUMBER;
static struct auth_server authserver[256];

//////////////////////////////////////////////

#define get_real_general_relay_servers_number()                                                                        \
  (turn_params.general_relay_servers_number > 1 ? turn_params.general_relay_servers_number : 1)

static struct relay_server *general_relay_servers[1 + ((turnserver_id)-1)];

static struct relay_server *get_relay_server(turnserver_id id);

//////////////////////////////////////////////

static void run_events(struct event_base *eb, ioa_engine_handle e);
static void setup_relay_server(struct relay_server *rs, ioa_engine_handle e, int to_set_rfc5780);

/////////////// BARRIERS ///////////////////

static void barrier_wait_func(const char *func, int line) {
  int br = 0;
  do {
    br = TURN_BARRIER_WAIT(&barrier);
    if ((br < 0) && (br != PTHREAD_BARRIER_SERIAL_THREAD)) {
      const int err = socket_errno();
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "barrier wait: %s\n", strerror(errno));
      printf("%s:%s:%d: %d\n", __FUNCTION__, func, line, err);
    }
  } while (((br < 0) && (br != PTHREAD_BARRIER_SERIAL_THREAD)) && socket_eintr());
}

#define barrier_wait() barrier_wait_func(__FUNCTION__, __LINE__)

/////////////// Bandwidth //////////////////

static band_limit_t allocate_bps(band_limit_t bps, int positive) {
  band_limit_t ret = 0;
  if (bps > 0) {
    if (positive) {
      const band_limit_t cap = turn_atomic_load_u32(&turn_params.bps_capacity);
      if (!cap) {
        turn_atomic_fetch_add_u32(&turn_params.bps_capacity_allocated, bps);
        ret = bps;
      } else {
        band_limit_t old_alloc = turn_atomic_load_u32(&turn_params.bps_capacity_allocated);
        while (old_alloc < cap) {
          const band_limit_t reserve = cap - old_alloc;
          const band_limit_t to_alloc = (reserve <= bps) ? reserve : bps;
          if (turn_atomic_cas_u32(&turn_params.bps_capacity_allocated, old_alloc, old_alloc + to_alloc)) {
            ret = to_alloc;
            break;
          }
          /* CAS failed: another thread changed the counter. The strong CAS
           * wrapper does not report the observed value, so reload before retry. */
          old_alloc = turn_atomic_load_u32(&turn_params.bps_capacity_allocated);
        }
      }
    } else {
      band_limit_t old_alloc = turn_atomic_load_u32(&turn_params.bps_capacity_allocated);
      while (old_alloc > 0) {
        const band_limit_t new_alloc = (old_alloc >= bps) ? (old_alloc - bps) : 0;
        if (turn_atomic_cas_u32(&turn_params.bps_capacity_allocated, old_alloc, new_alloc)) {
          break;
        }
        old_alloc = turn_atomic_load_u32(&turn_params.bps_capacity_allocated);
      }
    }
  }

  return ret;
}

band_limit_t get_bps_capacity_allocated(void) { return turn_atomic_load_u32(&turn_params.bps_capacity_allocated); }

band_limit_t get_bps_capacity(void) { return turn_atomic_load_u32(&turn_params.bps_capacity); }

void set_bps_capacity(band_limit_t value) { turn_atomic_store_u32(&turn_params.bps_capacity, value); }

band_limit_t get_max_bps(void) { return turn_atomic_load_u32(&turn_params.max_bps); }

void set_max_bps(band_limit_t value) { turn_atomic_store_u32(&turn_params.max_bps, value); }

/////////////// AUX SERVERS ////////////////

static void add_aux_server_list(const char *saddr, turn_server_addrs_list_t *list) {
  if (saddr && list) {
    ioa_addr addr;
    if (make_ioa_addr_from_full_string((const uint8_t *)saddr, 0, &addr) != 0) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "Wrong full address format: %s\n", saddr);
    } else {
      list->addrs = (ioa_addr *)turn_realloc(list->addrs, sizeof(ioa_addr) * (list->size + 1));
      addr_cpy(&(list->addrs[(list->size)++]), &addr);
      {
        char s[MAX_IOA_ADDR_STRING];
        addr_to_string(&addr, s);
        TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "Aux server: %s\n", s);
      }
    }
  }
}

void add_aux_server(const char *saddr) { add_aux_server_list(saddr, &turn_params.aux_servers_list); }

/////////////// ALTERNATE SERVERS ////////////////

static void add_alt_server(const char *saddr, uint16_t default_port, turn_server_addrs_list_t *list) {
  if (saddr && list) {
    ioa_addr addr;

    TURN_MUTEX_LOCK(&(list->m));

    if (make_ioa_addr_from_full_string((const uint8_t *)saddr, default_port, &addr) != 0) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "Wrong IP address format: %s\n", saddr);
    } else {
      list->addrs = (ioa_addr *)turn_realloc(list->addrs, sizeof(ioa_addr) * (list->size + 1));
      addr_cpy(&(list->addrs[(list->size)++]), &addr);
      {
        char s[MAX_IOA_ADDR_STRING];
        addr_to_string(&addr, s);
        TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "Alternate server added: %s\n", s);
      }
    }

    TURN_MUTEX_UNLOCK(&(list->m));
  }
}

static void del_alt_server(const char *saddr, uint16_t default_port, turn_server_addrs_list_t *list) {
  if (saddr && list && list->size && list->addrs) {

    ioa_addr addr;

    TURN_MUTEX_LOCK(&(list->m));

    if (make_ioa_addr_from_full_string((const uint8_t *)saddr, default_port, &addr) != 0) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "Wrong IP address format: %s\n", saddr);
    } else {

      size_t i;
      for (i = 0; i < list->size; ++i) {
        if (addr_eq(&(list->addrs[i]), &addr)) {
          break;
        }
      }

      if (i < list->size) {

        /* Removing the last entry means shrinking to zero elements. Requesting
         * turn_malloc(0) would return NULL (the fail-fast wrappers only ever
         * return NULL for a zero-size request), and NULL-checking a wrapper
         * result is not allowed, so only allocate when there is something left
         * to keep. */
        ioa_addr *new_addrs = NULL;
        if (list->size > 1) {
          new_addrs = (ioa_addr *)turn_malloc(sizeof(ioa_addr) * (list->size - 1));
          for (size_t j = 0; j < i; ++j) {
            addr_cpy(&(new_addrs[j]), &(list->addrs[j]));
          }
          for (size_t j = i; j < list->size - 1; ++j) {
            addr_cpy(&(new_addrs[j]), &(list->addrs[j + 1]));
          }
        }

        free(list->addrs);
        list->addrs = new_addrs;
        list->size -= 1;

        {
          char s[MAX_IOA_ADDR_STRING];
          addr_to_string(&addr, s);
          TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "Alternate server removed: %s\n", s);
        }
      }
    }

    TURN_MUTEX_UNLOCK(&(list->m));
  }
}

void add_alternate_server(const char *saddr) {
  add_alt_server(saddr, DEFAULT_STUN_PORT, &turn_params.alternate_servers_list);
}

void del_alternate_server(const char *saddr) {
  del_alt_server(saddr, DEFAULT_STUN_PORT, &turn_params.alternate_servers_list);
}

void add_tls_alternate_server(const char *saddr) {
  add_alt_server(saddr, DEFAULT_STUN_TLS_PORT, &turn_params.tls_alternate_servers_list);
}

void del_tls_alternate_server(const char *saddr) {
  del_alt_server(saddr, DEFAULT_STUN_TLS_PORT, &turn_params.tls_alternate_servers_list);
}

void add_tcp_alternate_server(const char *saddr) {
  add_alt_server(saddr, DEFAULT_STUN_PORT, &turn_params.tcp_alternate_servers_list);
}

void del_tcp_alternate_server(const char *saddr) {
  del_alt_server(saddr, DEFAULT_STUN_PORT, &turn_params.tcp_alternate_servers_list);
}

void add_udp_alternate_server(const char *saddr) {
  add_alt_server(saddr, DEFAULT_STUN_PORT, &turn_params.udp_alternate_servers_list);
}

void del_udp_alternate_server(const char *saddr) {
  del_alt_server(saddr, DEFAULT_STUN_PORT, &turn_params.udp_alternate_servers_list);
}

//////////////////////////////////////////////////

typedef struct update_ssl_ctx_cb_args {
  ioa_engine_handle engine;
  turn_params_t *params;
  struct event *next;
} update_ssl_ctx_cb_args_t;

/*
 * Copy SSL context at "from", which may be NULL if no context in use
 */
static void replace_one_ssl_ctx(SSL_CTX **to, SSL_CTX *from) {
  if (*to) {
    SSL_CTX_free(*to);
  }

  if (from != NULL) {
    SSL_CTX_up_ref(from);
  }

  *to = from;
}

/*
 * Synchronise the ioa_engine's SSL certificates with the global ones
 */
static void update_ssl_ctx(evutil_socket_t sock, short events, update_ssl_ctx_cb_args_t *args) {
  ioa_engine_handle e = args->engine;
  turn_params_t *params = args->params;

  /* No mutex with "e" as these are only used in the same event loop */
  TURN_MUTEX_LOCK(&turn_params.tls_mutex);
  replace_one_ssl_ctx(&e->tls_ctx, params->tls_ctx);
#if DTLS_SUPPORTED
  replace_one_ssl_ctx(&e->dtls_ctx, params->dtls_ctx);
#endif
  struct event *next = args->next;
  TURN_MUTEX_UNLOCK(&turn_params.tls_mutex);

  if (next != NULL) {
    event_active(next, EV_READ, 0);
  }

  UNUSED_ARG(sock);
  UNUSED_ARG(events);
}

void set_ssl_ctx(ioa_engine_handle e, turn_params_t *params) {
  update_ssl_ctx_cb_args_t *args = (update_ssl_ctx_cb_args_t *)turn_malloc(sizeof(update_ssl_ctx_cb_args_t));
  args->engine = e;
  args->params = params;
  args->next = NULL;

  update_ssl_ctx(-1, 0, args);

  struct event_base *base = e->event_base;
  if (base != NULL) {
    struct event *ev = event_new(base, -1, EV_PERSIST, (event_callback_fn)update_ssl_ctx, (void *)args);
    TURN_MUTEX_LOCK(&turn_params.tls_mutex);
    args->next = params->tls_ctx_update_ev;
    params->tls_ctx_update_ev = ev;
    TURN_MUTEX_UNLOCK(&turn_params.tls_mutex);
  } else {
    if (args) {
      free(args);
    }
  }
}

//////////////////////////////////////////////////

void add_listener_addr(const char *addr) {
  ioa_addr baddr;
  if (make_ioa_addr((const uint8_t *)addr, 0, &baddr) < 0) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "Cannot add a listener address: %s\n", addr);
  } else {

    char sbaddr[MAX_IOA_ADDR_STRING];
    addr_to_string_no_port(&baddr, sbaddr);

    size_t i = 0;
    for (i = 0; i < turn_params.listener.addrs_number; ++i) {
      if (addr_eq(turn_params.listener.encaddrs[i], &baddr)) {
        return;
      }
    }
    ++turn_params.listener.addrs_number;
    ++turn_params.listener.services_number;
    turn_params.listener.addrs =
        (char **)turn_realloc(turn_params.listener.addrs, sizeof(char *) * turn_params.listener.addrs_number);
    turn_params.listener.addrs[turn_params.listener.addrs_number - 1] = turn_strdup(sbaddr);
    turn_params.listener.encaddrs = (ioa_addr **)turn_realloc(turn_params.listener.encaddrs,
                                                              sizeof(ioa_addr *) * turn_params.listener.addrs_number);
    turn_params.listener.encaddrs[turn_params.listener.addrs_number - 1] = (ioa_addr *)turn_malloc(sizeof(ioa_addr));
    addr_cpy(turn_params.listener.encaddrs[turn_params.listener.addrs_number - 1], &baddr);
    TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "Listener address to use: %s\n", sbaddr);
  }
}

int add_relay_addr(const char *addr) {
  ioa_addr baddr;
  if (make_ioa_addr((const uint8_t *)addr, 0, &baddr) < 0) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "Cannot add a relay address: %s\n", addr);
    return -1;
  } else {

    char sbaddr[MAX_IOA_ADDR_STRING];
    addr_to_string_no_port(&baddr, sbaddr);

    size_t i = 0;
    for (i = 0; i < turn_params.relays_number; ++i) {
      if (!strcmp(turn_params.relay_addrs[i], sbaddr)) {
        return 0;
      }
    }

    ++turn_params.relays_number;
    turn_params.relay_addrs =
        (char **)turn_realloc(turn_params.relay_addrs, sizeof(char *) * turn_params.relays_number);
    turn_params.relay_addrs[turn_params.relays_number - 1] = turn_strdup(sbaddr);

    TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "Relay address to use: %s\n", sbaddr);
    return 1;
  }
}

static void allocate_relay_addrs_ports(void) {
  int i;
  TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "Wait for relay ports initialization...\n");
  for (i = 0; i < (int)turn_params.relays_number; i++) {
    ioa_addr baddr;
    if (make_ioa_addr((const uint8_t *)turn_params.relay_addrs[i], 0, &baddr) >= 0) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "  relay %s initialization...\n", turn_params.relay_addrs[i]);
      turnipports_add_ip(STUN_ATTRIBUTE_TRANSPORT_UDP_VALUE, &baddr);
      turnipports_add_ip(STUN_ATTRIBUTE_TRANSPORT_TCP_VALUE, &baddr);
      TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "  relay %s initialization done\n", turn_params.relay_addrs[i]);
    }
  }
  TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "Relay ports initialization done\n");
}

//////////////////////////////////////////////////

// communications between listener and relays ==>>

static int handle_relay_message(relay_server_handle rs, struct message_to_relay *sm);

static struct relay_server *get_relay_server(turnserver_id id) {
  const size_t dest = id;
  if (dest >= get_real_general_relay_servers_number()) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "%s: Too large general relay number: %d, total=%d\n", __FUNCTION__, (int)dest,
                  (int)get_real_general_relay_servers_number());
  }
  struct relay_server *rs = general_relay_servers[dest];
  if (!rs) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "%s: Wrong general relay number: %d, total=%d\n", __FUNCTION__, (int)dest,
                  (int)get_real_general_relay_servers_number());
  }
  return rs;
}

static turn_atomic_u32 auth_message_counter = 0;
static turn_atomic_u32 pending_auth_lookups = 0;
#define MAX_PENDING_AUTH_LOOKUPS 4096u

static bool reserve_auth_lookup(void) {
  for (;;) {
    const uint32_t count = turn_atomic_load_u32(&pending_auth_lookups);
    if (count >= MAX_PENDING_AUTH_LOOKUPS) {
      return false;
    }
    if (turn_atomic_cas_u32(&pending_auth_lookups, count, count + 1)) {
      return true;
    }
  }
}

static void send_auth_message_to_relay(struct auth_message *am) {
  struct evbuffer *output = NULL;
  struct relay_server *relay_server = NULL;

  if (am) {
    relay_server = get_relay_server(am->id);
  }

  if (relay_server) {
    output = bufferevent_get_output(relay_server->auth_out_buf);
  } else if (am) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "%s: can't find relay for turn_server_id: %d\n", __FUNCTION__, (int)am->id);
  }

  if (output && evbuffer_add(output, &am, sizeof(am)) >= 0) {
    return;
  }

  if (am) {
    ioa_network_buffer_delete(NULL, am->in_buffer.nbh);
    free(am);
  }
}

static bool can_auth_message_inline(const struct auth_message *am) {
  return am && turn_params.use_auth_secret_with_timestamp && !am->in_oauth && am->ct == TURN_CREDENTIALS_LONG_TERM &&
         am->in_buffer.nbh && get_secrets_list_size(&turn_params.default_users_db.ram_db.static_auth_secrets) > 0;
}

void send_auth_message_to_auth_server(struct auth_message *am) {
  if (can_auth_message_inline(am)) {
    if (get_user_key(am->in_oauth, &(am->out_oauth), &(am->oauth_expiration_time), am->username, am->realm, am->key,
                     am->in_buffer.nbh, &(am->key_lookup)) < 0) {
      am->success = 0;
    } else {
      am->success = 1;
    }
    send_auth_message_to_relay(am);
    return;
  }

  if (!reserve_auth_lookup()) {
    ioa_network_buffer_delete(NULL, am->in_buffer.nbh);
    free(am);
    return;
  }

  const authserver_id sn =
      (authserver_id)(turn_atomic_fetch_add_u32(&auth_message_counter, 1) % (authserver_number - 1)) + 1;

  struct evbuffer *output = bufferevent_get_output(authserver[sn].out_buf);
  if (evbuffer_add(output, &am, sizeof(am)) < 0) {
    turn_atomic_fetch_add_u32(&pending_auth_lookups, UINT32_MAX);
    fprintf(stderr, "%s: Weird buffer error\n", __FUNCTION__);
    ioa_network_buffer_delete(NULL, am->in_buffer.nbh);
    free(am);
  }
}

static void auth_server_receive_message(struct bufferevent *bev, void *ptr) {
  UNUSED_ARG(ptr);

  struct auth_message *am = NULL;
  int n = 0;
  struct evbuffer *input = bufferevent_get_input(bev);

  while ((n = evbuffer_remove(input, &am, sizeof(am))) > 0) {
    if (n != sizeof(am)) {
      fprintf(stderr, "%s: Weird buffer error: size=%d\n", __FUNCTION__, n);
      continue;
    }

    if (get_user_key(am->in_oauth, &(am->out_oauth), &(am->oauth_expiration_time), am->username, am->realm, am->key,
                     am->in_buffer.nbh, &(am->key_lookup)) < 0) {
      am->success = 0;
    } else {
      am->success = 1;
    }

    turn_atomic_fetch_add_u32(&pending_auth_lookups, UINT32_MAX);
    send_auth_message_to_relay(am);
  }
}

static int send_socket_to_general_relay(ioa_engine_handle e, struct message_to_relay *sm) {
  struct relay_server *rdest = sm->relay_server;

  if (!rdest) {
    const size_t dest = (hash_int32(addr_get_port(&(sm->m.sm.nd.src_addr)))) % get_real_general_relay_servers_number();
    rdest = general_relay_servers[dest];
  }

  struct message_to_relay *smptr = sm;

  smptr->t = RMT_SOCKET;

  struct evbuffer *output = NULL;
  int success = 0;

  if (!rdest) {
    goto label_end;
  }

  output = bufferevent_get_output(rdest->out_buf);

  if (output) {

    if (evbuffer_add(output, smptr, sizeof(struct message_to_relay)) < 0) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "%s: Cannot add message to relay output buffer\n", __FUNCTION__);
    } else {
      success = 1;
      smptr->m.sm.nd.nbh = NULL;
    }
  }

label_end:

  if (!success) {
    ioa_network_buffer_delete(e, smptr->m.sm.nd.nbh);
    smptr->m.sm.nd.nbh = NULL;
    IOA_CLOSE_SOCKET(smptr->m.sm.s);
    return -1;
  }

  return 0;
}

static int send_socket_to_relay(turnserver_id id, uint64_t cid, stun_tid *tid, ioa_socket_handle s,
                                int message_integrity, MESSAGE_TO_RELAY_TYPE rmt, ioa_net_data *nd, int can_resume) {
  int ret = -1;

  struct message_to_relay sm;
  memset(&sm, 0, sizeof(struct message_to_relay));
  sm.t = rmt;

  ioa_socket_handle s_to_delete = s;

  struct relay_server *rs = get_relay_server(id);
  if (!rs) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "%s: can't find relay for turn_server_id: %d\n", __FUNCTION__, (int)id);
    goto err;
  }

  switch (rmt) {
  case (RMT_CB_SOCKET): {

    if (nd && nd->nbh) {
      sm.m.cb_sm.id = id;
      sm.m.cb_sm.connection_id = (tcp_connection_id)cid;
      stun_tid_cpy(&(sm.m.cb_sm.tid), tid);
      sm.m.cb_sm.s = s;
      sm.m.cb_sm.message_integrity = message_integrity;

      addr_cpy(&(sm.m.cb_sm.nd.src_addr), &(nd->src_addr));
      addr_cpy(&(sm.m.cb_sm.nd.dst_addr), &(nd->dst_addr));
      sm.m.cb_sm.nd.recv_tos = nd->recv_tos;
      sm.m.cb_sm.nd.recv_ttl = nd->recv_ttl;
      sm.m.cb_sm.nd.nbh = nd->nbh;
      sm.m.cb_sm.can_resume = can_resume;

      nd->nbh = NULL;
      s_to_delete = NULL;
      ret = 0;
    }

    break;
  }
  case (RMT_MOBILE_SOCKET): {

    if (nd && nd->nbh) {
      sm.m.sm.s = s;
      addr_cpy(&(sm.m.sm.nd.src_addr), &(nd->src_addr));
      addr_cpy(&(sm.m.sm.nd.dst_addr), &(nd->dst_addr));
      sm.m.sm.nd.recv_tos = nd->recv_tos;
      sm.m.sm.nd.recv_ttl = nd->recv_ttl;
      sm.m.sm.nd.nbh = nd->nbh;
      sm.m.sm.can_resume = can_resume;

      nd->nbh = NULL;
      s_to_delete = NULL;
      ret = 0;

    } else {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "%s: Empty buffer with mobile socket\n", __FUNCTION__);
    }

    break;
  }
  default: {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "%s: UNKNOWN RMT message: %d\n", __FUNCTION__, (int)rmt);
  }
  }

  if (ret == 0) {

    struct evbuffer *output = bufferevent_get_output(rs->out_buf);
    if (!output || evbuffer_add(output, &sm, sizeof(sm)) < 0) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "%s: Cannot queue relay message\n", __FUNCTION__);
      ret = -1;
      s_to_delete = s;
    }
  }

err:

  IOA_CLOSE_SOCKET(s_to_delete);
  if (nd && nd->nbh) {
    ioa_network_buffer_delete(NULL, nd->nbh);
    nd->nbh = NULL;
  }

  if (ret < 0) {
    if (rmt == RMT_MOBILE_SOCKET) {
      ioa_network_buffer_delete(NULL, sm.m.sm.nd.nbh);
      sm.m.sm.nd.nbh = NULL;
    } else if (rmt == RMT_CB_SOCKET) {
      ioa_network_buffer_delete(NULL, sm.m.cb_sm.nd.nbh);
      sm.m.cb_sm.nd.nbh = NULL;
    }
  }

  return ret;
}

int send_session_cancellation_to_relay(turnsession_id sid, const admin_authorization_t *auth) {
  int ret = 0;

  struct message_to_relay sm;
  memset(&sm, 0, sizeof(struct message_to_relay));
  if (!auth || !sid || sid / TURN_SESSION_ID_FACTOR > UINT8_MAX) {
    return -1;
  }
  sm.t = RMT_CANCEL_SESSION;
  sm.m.csm.auth = *auth;

  const turnserver_id id = (turnserver_id)(sid / TURN_SESSION_ID_FACTOR);

  struct relay_server *rs = get_relay_server(id);
  if (!rs) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "%s: can't find relay for turn_server_id: %d\n", __FUNCTION__, (int)id);
    ret = -1;
    goto err;
  }

  sm.relay_server = rs;
  sm.m.csm.id = sid;

  {
    struct evbuffer *output = bufferevent_get_output(rs->out_buf);
    if (output) {
      ret = evbuffer_add(output, &sm, sizeof(sm));
    } else {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "%s: Empty output buffer\n", __FUNCTION__);
      ret = -1;
    }
  }

err:
  return ret;
}

static int handle_relay_message(relay_server_handle rs, struct message_to_relay *sm) {
  if (rs && sm) {

    switch (sm->t) {

    case RMT_CANCEL_SESSION: {
      turn_cancel_session(&rs->server, sm->m.csm.id, &sm->m.csm.auth);
    } break;
    case RMT_SOCKET: {

      if (sm->m.sm.s->defer_nbh) {
        if (!sm->m.sm.nd.nbh) {
          sm->m.sm.nd.nbh = sm->m.sm.s->defer_nbh;
          sm->m.sm.s->defer_nbh = NULL;
        } else {
          ioa_network_buffer_delete(rs->ioa_eng, sm->m.sm.s->defer_nbh);
          sm->m.sm.s->defer_nbh = NULL;
        }
      }

      ioa_socket_handle s = sm->m.sm.s;

      if (!s) {
        TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "%s: socket EMPTY\n", __FUNCTION__);
      } else if (s->read_event || s->bev) {
        TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "%s: socket wrongly preset: %p : %p\n", __FUNCTION__, s->read_event,
                      s->bev);
        IOA_CLOSE_SOCKET(s);
        sm->m.sm.s = NULL;
      } else {
        s->e = rs->ioa_eng;
        if (open_client_connection_session(&(rs->server), &(sm->m.sm)) < 0) {
          IOA_CLOSE_SOCKET(s);
          sm->m.sm.s = NULL;
        }
      }

      ioa_network_buffer_delete(rs->ioa_eng, sm->m.sm.nd.nbh);
      sm->m.sm.nd.nbh = NULL;
    } break;
    case RMT_CB_SOCKET:

      turnserver_accept_tcp_client_data_connection(
          &(rs->server), sm->m.cb_sm.connection_id, &(sm->m.cb_sm.tid), sm->m.cb_sm.s, sm->m.cb_sm.message_integrity,
          &(sm->m.cb_sm.nd),
          /*sm->m.cb_sm.can_resume*/
          /* Note: we cannot resume this call, it must be authenticated in-place.
           * There are two reasons for that:
           * 1) Technical. That's very difficult with the current code structure.
           * 2) Security (more important). We do not want 'stealing' connections between the users.
           * */
          0);

      ioa_network_buffer_delete(rs->ioa_eng, sm->m.cb_sm.nd.nbh);
      sm->m.cb_sm.nd.nbh = NULL;

      break;
    case RMT_MOBILE_SOCKET: {

      ioa_socket_handle s = sm->m.sm.s;

      if (!s) {
        TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "%s: mobile socket EMPTY\n", __FUNCTION__);
      } else if (s->read_event || s->bev) {
        TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "%s: mobile socket wrongly preset: %p : %p\n", __FUNCTION__, s->read_event,
                      s->bev);
        IOA_CLOSE_SOCKET(s);
        sm->m.sm.s = NULL;
      } else {
        s->e = rs->ioa_eng;
        if (open_client_connection_session(&(rs->server), &(sm->m.sm)) < 0) {
          IOA_CLOSE_SOCKET(s);
          sm->m.sm.s = NULL;
        }
      }

      ioa_network_buffer_delete(rs->ioa_eng, sm->m.sm.nd.nbh);
      sm->m.sm.nd.nbh = NULL;
      break;
    }
    default: {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "Weird buffer type: %s\n", strerror(errno));
    }
    }
  }

  return 0;
}

static void handle_relay_auth_message(struct relay_server *rs, struct auth_message *am) {
  am->resume_func(am->success, am->key_lookup, am->out_oauth, am->oauth_expiration_time, am->key, am->pwd,
                  &(rs->server), am->ctxkey, &(am->in_buffer), am->realm);
  if (am->in_buffer.nbh) {
    ioa_network_buffer_delete(rs->ioa_eng, am->in_buffer.nbh);
    am->in_buffer.nbh = NULL;
  }
}

static void relay_receive_message(struct bufferevent *bev, void *ptr) {
  struct message_to_relay sm;
  int n = 0;
  struct evbuffer *input = bufferevent_get_input(bev);
  struct relay_server *rs = (struct relay_server *)ptr;

  while ((n = evbuffer_remove(input, &sm, sizeof(struct message_to_relay))) > 0) {

    if (n != sizeof(struct message_to_relay)) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "Weird buffer error: %s\n", strerror(errno));
      continue;
    }

    handle_relay_message(rs, &sm);
  }
}

static void relay_receive_auth_message(struct bufferevent *bev, void *ptr) {
  struct auth_message *am = NULL;
  int n = 0;
  struct evbuffer *input = bufferevent_get_input(bev);
  struct relay_server *rs = (struct relay_server *)ptr;

  while ((n = evbuffer_remove(input, &am, sizeof(am))) > 0) {

    if (n != sizeof(am)) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "Weird auth_buffer error: %s\n", strerror(errno));
      continue;
    }

    handle_relay_auth_message(rs, am);
    free(am);
  }
}

static int send_message_from_listener_to_client(ioa_engine_handle e, ioa_network_buffer_handle nbh, ioa_addr *origin,
                                                ioa_addr *destination) {

  struct message_to_listener mm;
  mm.t = LMT_TO_CLIENT;
  addr_cpy(&(mm.m.tc.origin), origin);
  addr_cpy(&(mm.m.tc.destination), destination);
  mm.m.tc.nbh = ioa_network_buffer_allocate(e);
  ioa_network_buffer_header_init(mm.m.tc.nbh);
  memcpy(ioa_network_buffer_data(mm.m.tc.nbh), ioa_network_buffer_data(nbh), ioa_network_buffer_get_size(nbh));
  ioa_network_buffer_set_size(mm.m.tc.nbh, ioa_network_buffer_get_size(nbh));

  struct evbuffer *output = bufferevent_get_output(turn_params.listener.out_buf);

  evbuffer_add(output, &mm, sizeof(struct message_to_listener));

  return 0;
}

static void listener_receive_message(struct bufferevent *bev, void *ptr) {
  UNUSED_ARG(ptr);

  struct message_to_listener mm;
  int n = 0;
  struct evbuffer *input = bufferevent_get_input(bev);

  while ((n = evbuffer_remove(input, &mm, sizeof(struct message_to_listener))) > 0) {
    if (n != sizeof(struct message_to_listener)) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "Weird buffer error: %s\n", strerror(errno));
      continue;
    }

    if (mm.t != LMT_TO_CLIENT) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "Weird buffer type: %s\n", strerror(errno));
      continue;
    }

    size_t relay_thread_index = 0;

    {
      size_t ri;
      for (ri = 0; ri < get_real_general_relay_servers_number(); ri++) {
        if (!(general_relay_servers[ri])) {
          TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "%s: Wrong general relay number: %d, total %d\n", __FUNCTION__, (int)ri,
                        (int)get_real_general_relay_servers_number());
        } else if (pthread_equal(general_relay_servers[ri]->thr, pthread_self())) {
          relay_thread_index = ri;
          break;
        }
      }
    }

    int found = 0;
    size_t match = turn_params.listener.addrs_number;
    size_t wildcard_match = match;
    for (size_t i = 0; i < turn_params.listener.addrs_number; i++) {
      if (!turn_params.listener.encaddrs || !turn_params.listener.encaddrs[i]) {
        continue;
      }
      if (addr_eq_no_port(turn_params.listener.encaddrs[i], &mm.m.tc.origin)) {
        match = i;
        break;
      }
      if (wildcard_match == turn_params.listener.addrs_number &&
          turn_params.listener.encaddrs[i]->ss.sa_family == mm.m.tc.origin.ss.sa_family &&
          addr_any_no_port(turn_params.listener.encaddrs[i])) {
        wildcard_match = i;
      }
    }
    if (match == turn_params.listener.addrs_number) {
      match = wildcard_match;
    }

    if (match < turn_params.listener.addrs_number) {
      const uint16_t o_port = addr_get_port(&mm.m.tc.origin);
      size_t svc_idx = turn_params.listener.services_number;
      if (turn_params.listener.addrs_number == turn_params.listener.services_number) {
        if (o_port == turn_params.listener_port) {
          svc_idx = match;
        } else {
          TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "%s: Wrong origin port(1): %hu\n", __FUNCTION__, o_port);
        }
      } else if ((turn_params.listener.addrs_number * 2) == turn_params.listener.services_number) {
        if (o_port == turn_params.listener_port) {
          svc_idx = match * 2;
        } else if (o_port == get_alt_listener_port()) {
          svc_idx = match * 2 + 1;
        } else {
          TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "%s: Wrong origin port(2): %hu\n", __FUNCTION__, o_port);
        }
      } else {
        TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "%s: Wrong listener setup\n", __FUNCTION__);
      }
      if (svc_idx < turn_params.listener.services_number && turn_params.listener.udp_services &&
          turn_params.listener.udp_services[svc_idx] &&
          turn_params.listener.udp_services[svc_idx][relay_thread_index]) {
        found = 1;
        turn_udp_send_message_from(turn_params.listener.udp_services[svc_idx][relay_thread_index], mm.m.tc.nbh,
                                   &mm.m.tc.destination, &mm.m.tc.origin);
      }
    }

    if (!found) {
      char saddr[MAX_IOA_ADDR_STRING];
      addr_to_string(&mm.m.tc.origin, saddr);
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "%s: Cannot find local source %s\n", __FUNCTION__, saddr);
    }

    ioa_network_buffer_delete(turn_params.listener.ioa_eng, mm.m.tc.nbh);
    mm.m.tc.nbh = NULL;
  }
}

static void setup_listener(void) {
  super_memory_t *sm = new_super_memory_region();

  turn_params.listener.tp = turnipports_create(sm, turn_params.min_port, turn_params.max_port);

  turn_params.listener.event_base = turn_event_base_new();

  TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "IO method: %s\n", event_base_get_method(turn_params.listener.event_base));

  turn_params.listener.ioa_eng = create_ioa_engine(
      sm, turn_params.listener.event_base, turn_params.listener.tp, turn_params.relay_ifname, turn_params.relays_number,
      turn_params.relay_addrs, turn_params.default_relays, turn_params.verbose
#if !defined(TURN_NO_HIREDIS)
      ,
      &turn_params.redis_statsdb
#endif
  );

  if (!turn_params.listener.ioa_eng) {
    exit(-1);
  }

  set_ssl_ctx(turn_params.listener.ioa_eng, &turn_params);
  turn_params.listener.rtcpmap = rtcp_map_create(turn_params.listener.ioa_eng);
  ioa_engine_set_rtcp_map(turn_params.listener.ioa_eng, turn_params.listener.rtcpmap);

  {
    struct bufferevent *pair[2];

    bufferevent_pair_new(turn_params.listener.event_base, TURN_BUFFEREVENTS_OPTIONS, pair);
    turn_params.listener.in_buf = pair[0];
    turn_params.listener.out_buf = pair[1];
    bufferevent_setcb(turn_params.listener.in_buf, listener_receive_message, NULL, NULL, &turn_params.listener);
    bufferevent_enable(turn_params.listener.in_buf, EV_READ);
  }

  if (turn_params.rfc5780 == true) {
    if (turn_params.listener.addrs_number < 2 || turn_params.external_ip) {
      turn_params.rfc5780 = false;
      TURN_LOG_FUNC(TURN_LOG_LEVEL_WARNING, "STUN CHANGE_REQUEST not supported: only one IP address is provided\n");
    } else {
      turn_params.listener.services_number = turn_params.listener.services_number * 2;
    }
  } else {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "RFC5780 disabled! /NAT behavior discovery/\n");
  }

  turn_params.listener.udp_services = (dtls_listener_relay_server_type ***)allocate_super_memory_engine(
      turn_params.listener.ioa_eng, sizeof(dtls_listener_relay_server_type **) * turn_params.listener.services_number);
  turn_params.listener.dtls_services = (dtls_listener_relay_server_type ***)allocate_super_memory_engine(
      turn_params.listener.ioa_eng, sizeof(dtls_listener_relay_server_type **) * turn_params.listener.services_number);

  turn_params.listener.aux_udp_services = (dtls_listener_relay_server_type ***)allocate_super_memory_engine(
      turn_params.listener.ioa_eng,
      (sizeof(dtls_listener_relay_server_type **) * turn_params.aux_servers_list.size) + sizeof(void *));
}

static void setup_barriers(void) {
  if (TURN_BARRIER_INIT(&barrier, barrier_count) != 0) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "barrier init: %s\n", strerror(errno));
  }
}

static void setup_socket_per_thread_udp_listener_servers(void) {
  size_t i = 0;
  size_t relayindex = 0;

  /* Wait for all relay threads to complete setup before accessing their state.
   * When relays run inline on the main thread (general_relay_servers_number == 0)
   * there is no separate thread to rendezvous with and the barrier is not
   * initialized, so the wait is skipped. */
  if (turn_params.general_relay_servers_number > 0) {
    TURN_BARRIER_WAIT(&relay_setup_barrier);
  }

  /* Aux UDP servers */
  for (i = 0; i < turn_params.aux_servers_list.size; i++) {

    const int index = i;

    if (!turn_params.no_udp || turn_params.dtls) {

      ioa_addr addr;
      char saddr[MAX_IOA_ADDR_STRING];
      addr_cpy(&addr, &turn_params.aux_servers_list.addrs[i]);
      const uint16_t port = addr_get_port(&addr);
      addr_to_string_no_port(&addr, saddr);

      turn_params.listener.aux_udp_services[index] = (dtls_listener_relay_server_type **)allocate_super_memory_engine(
          turn_params.listener.ioa_eng,
          sizeof(dtls_listener_relay_server_type *) * get_real_general_relay_servers_number());

      for (relayindex = 0; relayindex < get_real_general_relay_servers_number(); relayindex++) {
        turn_params.listener.aux_udp_services[index][relayindex] =
            create_dtls_listener_server(turn_params.listener_ifname, saddr, port, turn_params.sock_buf_size,
                                        turn_params.verbose, general_relay_servers[relayindex]->ioa_eng,
                                        &(general_relay_servers[relayindex]->server), !relayindex, NULL);
      }
    }
  }

  /* Main servers */
  for (i = 0; i < turn_params.listener.addrs_number; i++) {

    const int index = turn_params.rfc5780 ? i * 2 : i;

    /* UDP: */
    if (!turn_params.no_udp) {

      turn_params.listener.udp_services[index] = (dtls_listener_relay_server_type **)allocate_super_memory_engine(
          turn_params.listener.ioa_eng,
          sizeof(dtls_listener_relay_server_type *) * get_real_general_relay_servers_number());

      for (relayindex = 0; relayindex < get_real_general_relay_servers_number(); relayindex++) {
        turn_params.listener.udp_services[index][relayindex] = create_dtls_listener_server(
            turn_params.listener_ifname, turn_params.listener.addrs[i], turn_params.listener_port,
            turn_params.sock_buf_size, turn_params.verbose, general_relay_servers[relayindex]->ioa_eng,
            &(general_relay_servers[relayindex]->server), !relayindex, NULL);
      }

      if (turn_params.rfc5780) {

        turn_params.listener.udp_services[index + 1] = (dtls_listener_relay_server_type **)allocate_super_memory_engine(
            turn_params.listener.ioa_eng,
            sizeof(dtls_listener_relay_server_type *) * get_real_general_relay_servers_number());

        for (relayindex = 0; relayindex < get_real_general_relay_servers_number(); relayindex++) {
          turn_params.listener.udp_services[index + 1][relayindex] = create_dtls_listener_server(
              turn_params.listener_ifname, turn_params.listener.addrs[i], get_alt_listener_port(),
              turn_params.sock_buf_size, turn_params.verbose, general_relay_servers[relayindex]->ioa_eng,
              &(general_relay_servers[relayindex]->server), !relayindex, NULL);
        }
      }
    } else {
      turn_params.listener.udp_services[index] = NULL;
      if (turn_params.rfc5780) {
        turn_params.listener.udp_services[index + 1] = NULL;
      }
    }
    if (turn_params.dtls && (turn_params.no_udp || (turn_params.listener_port != turn_params.tls_listener_port))) {

      turn_params.listener.dtls_services[index] = (dtls_listener_relay_server_type **)allocate_super_memory_engine(
          turn_params.listener.ioa_eng,
          sizeof(dtls_listener_relay_server_type *) * get_real_general_relay_servers_number());

      for (relayindex = 0; relayindex < get_real_general_relay_servers_number(); relayindex++) {
        turn_params.listener.dtls_services[index][relayindex] = create_dtls_listener_server(
            turn_params.listener_ifname, turn_params.listener.addrs[i], turn_params.tls_listener_port,
            turn_params.sock_buf_size, turn_params.verbose, general_relay_servers[relayindex]->ioa_eng,
            &(general_relay_servers[relayindex]->server), !relayindex, NULL);
      }

      if (turn_params.rfc5780) {

        turn_params.listener.dtls_services[index + 1] =
            (dtls_listener_relay_server_type **)allocate_super_memory_engine(
                turn_params.listener.ioa_eng,
                sizeof(dtls_listener_relay_server_type *) * get_real_general_relay_servers_number());

        for (relayindex = 0; relayindex < get_real_general_relay_servers_number(); relayindex++) {
          turn_params.listener.dtls_services[index + 1][relayindex] = create_dtls_listener_server(
              turn_params.listener_ifname, turn_params.listener.addrs[i], get_alt_tls_listener_port(),
              turn_params.sock_buf_size, turn_params.verbose, general_relay_servers[relayindex]->ioa_eng,
              &(general_relay_servers[relayindex]->server), !relayindex, NULL);
        }
      }
    } else {
      turn_params.listener.dtls_services[index] = NULL;
      if (turn_params.rfc5780) {
        turn_params.listener.dtls_services[index + 1] = NULL;
      }
    }
  }
}

static void setup_tcp_listener_servers(ioa_engine_handle e, struct relay_server *relay_server) {
  size_t i = 0;

  tls_listener_relay_server_type **tcp_services = (tls_listener_relay_server_type **)allocate_super_memory_engine(
      e, sizeof(tls_listener_relay_server_type *) * turn_params.listener.services_number);
  tls_listener_relay_server_type **tls_services = (tls_listener_relay_server_type **)allocate_super_memory_engine(
      e, sizeof(tls_listener_relay_server_type *) * turn_params.listener.services_number);

  tls_listener_relay_server_type **aux_tcp_services = (tls_listener_relay_server_type **)allocate_super_memory_engine(
      e, sizeof(tls_listener_relay_server_type *) * turn_params.aux_servers_list.size + 1);

  /* Create listeners */

  /* Aux TCP servers */
  if (!turn_params.tcp_use_proxy && (!turn_params.no_tls || !turn_params.no_tcp)) {

    for (i = 0; i < turn_params.aux_servers_list.size; i++) {

      ioa_addr addr;
      char saddr[MAX_IOA_ADDR_STRING];
      addr_cpy(&addr, &turn_params.aux_servers_list.addrs[i]);
      const uint16_t port = addr_get_port(&addr);
      addr_to_string_no_port(&addr, saddr);

      aux_tcp_services[i] = create_tls_listener_server(turn_params.listener_ifname, saddr, port, turn_params.verbose, e,
                                                       send_socket_to_general_relay, relay_server);
    }
  }

  /* Main servers */
  for (i = 0; i < turn_params.listener.addrs_number; i++) {

    const int index = turn_params.rfc5780 ? i * 2 : i;

    /* TCP: */
    if (!turn_params.no_tcp) {
      tcp_services[index] =
          create_tls_listener_server(turn_params.listener_ifname, turn_params.listener.addrs[i],
                                     turn_params.tcp_use_proxy ? turn_params.tcp_proxy_port : turn_params.listener_port,
                                     turn_params.verbose, e, send_socket_to_general_relay, relay_server);
      if (turn_params.rfc5780) {
        tcp_services[index + 1] =
            turn_params.tcp_use_proxy
                ? NULL
                : create_tls_listener_server(turn_params.listener_ifname, turn_params.listener.addrs[i],
                                             get_alt_listener_port(), turn_params.verbose, e,
                                             send_socket_to_general_relay, relay_server);
      }
    } else {
      tcp_services[index] = NULL;
      if (turn_params.rfc5780) {
        tcp_services[index + 1] = NULL;
      }
    }
    if (!turn_params.no_tls && !turn_params.tcp_use_proxy &&
        (turn_params.no_tcp || (turn_params.listener_port != turn_params.tls_listener_port))) {
      tls_services[index] = create_tls_listener_server(turn_params.listener_ifname, turn_params.listener.addrs[i],
                                                       turn_params.tls_listener_port, turn_params.verbose, e,
                                                       send_socket_to_general_relay, relay_server);
      if (turn_params.rfc5780) {
        tls_services[index + 1] = create_tls_listener_server(turn_params.listener_ifname, turn_params.listener.addrs[i],
                                                             get_alt_tls_listener_port(), turn_params.verbose, e,
                                                             send_socket_to_general_relay, relay_server);
      }
    } else {
      tls_services[index] = NULL;
      if (turn_params.rfc5780) {
        tls_services[index + 1] = NULL;
      }
    }
  }
}

static int get_alt_addr(ioa_addr *addr, ioa_addr *alt_addr) {
  if (!addr || !turn_params.rfc5780 || (turn_params.listener.addrs_number < 2)) {
  } else {
    size_t index = 0xffff;
    size_t i = 0;
    uint16_t alt_port = 0;
    const uint16_t port = addr_get_port(addr);

    if (port == turn_params.listener_port) {
      alt_port = get_alt_listener_port();
    } else if (port == get_alt_listener_port()) {
      alt_port = turn_params.listener_port;
    } else if (port == turn_params.tls_listener_port) {
      alt_port = get_alt_tls_listener_port();
    } else if (port == get_alt_tls_listener_port()) {
      alt_port = turn_params.tls_listener_port;
    } else {
      return -1;
    }

    for (i = 0; i < turn_params.listener.addrs_number; i++) {
      if (turn_params.listener.encaddrs && turn_params.listener.encaddrs[i]) {
        if (addr->ss.sa_family == turn_params.listener.encaddrs[i]->ss.sa_family) {
          index = i;
          break;
        }
      }
    }
    if (index != 0xffff) {
      for (i = 0; i < turn_params.listener.addrs_number; i++) {
        const size_t ind = (index + i + 1) % turn_params.listener.addrs_number;
        if (turn_params.listener.encaddrs && turn_params.listener.encaddrs[ind]) {
          ioa_addr *caddr = turn_params.listener.encaddrs[ind];
          if (caddr->ss.sa_family == addr->ss.sa_family) {
            addr_cpy(alt_addr, caddr);
            addr_set_port(alt_addr, alt_port);
            return 0;
          }
        }
      }
    }
  }

  return -1;
}

static void run_events(struct event_base *eb, ioa_engine_handle e) {
  if (!eb && e) {
    eb = e->event_base;
  }

  if (!eb) {
    return;
  }

  struct timeval timeout;

  timeout.tv_sec = 5;
  timeout.tv_usec = 0;

  event_base_loopexit(eb, &timeout);

  event_base_dispatch(eb);
}

void run_listener_server(struct listener_server *ls) {
  unsigned int cycle = 0;
  while (!turn_params.stop_turn_server) {

#if !defined(TURN_NO_SYSTEMD)
    sd_notify(0, "READY=1");
#endif

    if (eve(turn_params.verbose)) {
      if ((cycle++ & 15) == 0) {
        TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "%s: cycle=%u\n", __FUNCTION__, cycle);
      }
    }

    if (turn_params.drain_turn_server && global_allocation_count <= turn_params.drain_min_allocations) {
      turn_params.stop_turn_server = true;
      TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO,
                    "Drain complete (%zu allocations remaining, threshold %zu), shutting down now...\n",
                    global_allocation_count, turn_params.drain_min_allocations);
    }

    run_events(ls->event_base, ls->ioa_eng);

    rollover_logfile();
  }

#if !defined(TURN_NO_SYSTEMD)
  sd_notify(0, "STOPPING=1");
#endif
}

static void setup_relay_server(struct relay_server *rs, ioa_engine_handle e, int to_set_rfc5780) {
  struct bufferevent *pair[2];

  if (e) {
    rs->event_base = e->event_base;
    rs->ioa_eng = e;
  } else {
    rs->event_base = turn_event_base_new();
    rs->ioa_eng = create_ioa_engine(rs->sm, rs->event_base, turn_params.listener.tp, turn_params.relay_ifname,
                                    turn_params.relays_number, turn_params.relay_addrs, turn_params.default_relays,
                                    turn_params.verbose
#if !defined(TURN_NO_HIREDIS)
                                    ,
                                    &turn_params.redis_statsdb
#endif
    );
    if (!rs->ioa_eng) {
      exit(-1);
    }
    set_ssl_ctx(rs->ioa_eng, &turn_params);
    ioa_engine_set_rtcp_map(rs->ioa_eng, turn_params.listener.rtcpmap);
  }

  bufferevent_pair_new(rs->event_base, TURN_BUFFEREVENTS_OPTIONS, pair);
  rs->in_buf = pair[0];
  rs->out_buf = pair[1];
  bufferevent_setcb(rs->in_buf, relay_receive_message, NULL, NULL, rs);
  bufferevent_enable(rs->in_buf, EV_READ);

  bufferevent_pair_new(rs->event_base, TURN_BUFFEREVENTS_OPTIONS, pair);
  rs->auth_in_buf = pair[0];
  rs->auth_out_buf = pair[1];
  bufferevent_setcb(rs->auth_in_buf, relay_receive_auth_message, NULL, NULL, rs);
  bufferevent_enable(rs->auth_in_buf, EV_READ);

  init_turn_server(
      &(rs->server), rs->id, turn_params.verbose, rs->ioa_eng, turn_params.ct, turn_params.fingerprint,
      DONT_FRAGMENT_SUPPORTED, start_user_check, check_new_allocation_quota, release_allocation_quota,
      turn_params.external_ip, &turn_params.check_origin, &turn_params.no_tcp_relay, &turn_params.no_udp_relay,
      &turn_params.stale_nonce, &turn_params.max_allocate_lifetime, &turn_params.channel_lifetime,
      &turn_params.permission_lifetime, &turn_params.stun_only, &turn_params.no_stun, turn_params.software_attribute,
      &turn_params.alternate_servers_list, &turn_params.tls_alternate_servers_list,
      &turn_params.tcp_alternate_servers_list, &turn_params.udp_alternate_servers_list, &turn_params.aux_servers_list,
      turn_params.udp_self_balance, &turn_params.no_multicast_peers, &turn_params.allow_loopback_peers,
      &turn_params.ip_whitelist, &turn_params.ip_blacklist, send_socket_to_relay, &turn_params.secure_stun,
      &turn_params.mobility, turn_params.server_relay, send_turn_session_info, turn_params.sock_buf_size, allocate_bps,
      turn_params.oauth, turn_params.oauth_server_name, turn_params.acme_redirect,
      turn_params.allocation_default_address_family, &turn_params.log_binding, &turn_params.stun_backward_compatibility,
      &turn_params.rfc5766_channel_numbers, &turn_params.respond_http_unsupported, turn_params.include_reason_string,
      &turn_params.ratelimit_unauthorized_mode, &turn_params.ratelimit_unauthorized_requests_per_sec);
  rs->server.no_even_port = turn_params.no_even_port;
  set_unauthenticated_401_metric_cbs(&(rs->server), prom_inc_unauthenticated_401_request,
                                     prom_inc_unauthenticated_401_response,
                                     prom_inc_unauthenticated_401_dropped_response);
  set_unauthenticated_reply_metric_cb(&(rs->server), prom_inc_unauthenticated_reply_verdict);
  set_auth_credential_failure_metric_cb(&(rs->server), prom_inc_auth_credential_failure);
  set_stateless_nonce(&(rs->server), &turn_params.stateless_nonce, turn_params.stateless_nonce_key,
                      sizeof(turn_params.stateless_nonce_key));
  turn_server_set_oauth_legacy_mac_key(&(rs->server), &turn_params.oauth_legacy_mac_key);
  if (to_set_rfc5780) {
    set_rfc5780(&(rs->server), get_alt_addr, send_message_from_listener_to_client);
  }

  setup_tcp_listener_servers(rs->ioa_eng, rs);

#if defined(__linux__)
  if (turn_params.multiplex_peer) {
    const uint16_t base = turn_params.multiplex_peer_base_port ? turn_params.multiplex_peer_base_port : 3480;
    if (init_multiplex_peer(rs->ioa_eng, (int)rs->id, base, turn_params.multiplex_peer_max_peers) == 0) {
      rs->server.multiplex_peer_mode = true;
    } else {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_WARNING,
                    "multiplex-peer init failed for thread %d – "
                    "this thread will use normal port allocation\n",
                    (int)rs->id);
    }
  }
#endif
}

static void *run_general_relay_thread(void *arg) {
  struct relay_server *rs = (struct relay_server *)arg;

  const int udp_reuses_the_same_relay_server = 1;

  const int we_need_rfc5780 = udp_reuses_the_same_relay_server && turn_params.rfc5780;

  ignore_sigpipe();

  setup_relay_server(rs, NULL, we_need_rfc5780);

  TURN_BARRIER_WAIT(&relay_setup_barrier);

  barrier_wait();

  while (!turn_params.stop_turn_server) {
    run_events(rs->event_base, rs->ioa_eng);
  }

  return arg;
}

static void setup_general_relay_servers(void) {
  size_t i = 0;

  if (turn_params.general_relay_servers_number > 0) {
    if (TURN_BARRIER_INIT(&relay_setup_barrier, (unsigned int)get_real_general_relay_servers_number() + 1) != 0) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "relay_setup_barrier init: %s\n", strerror(errno));
    }
  }

  for (i = 0; i < get_real_general_relay_servers_number(); i++) {

    if (turn_params.general_relay_servers_number == 0) {
      general_relay_servers[i] = (struct relay_server *)allocate_super_memory_engine(turn_params.listener.ioa_eng,
                                                                                     sizeof(struct relay_server));
      general_relay_servers[i]->id = (turnserver_id)i;
      general_relay_servers[i]->sm = NULL;
      setup_relay_server(general_relay_servers[i], turn_params.listener.ioa_eng, turn_params.rfc5780);
      general_relay_servers[i]->thr = pthread_self();
    } else {
      super_memory_t *sm = new_super_memory_region();
      general_relay_servers[i] = (struct relay_server *)allocate_super_memory_region(sm, sizeof(struct relay_server));
      general_relay_servers[i]->id = (turnserver_id)i;
      general_relay_servers[i]->sm = sm;
      if (pthread_create(&(general_relay_servers[i]->thr), NULL, run_general_relay_thread, general_relay_servers[i])) {
        TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "Cannot create relay thread: %s\n", strerror(errno));
        exit(-1);
      }
    }
  }
}

static volatile int run_auth_server_flag = 1;

static void *run_auth_server_thread(void *arg) {
  ignore_sigpipe();

  struct auth_server *as = (struct auth_server *)arg;

  const authserver_id id = as->id;

  if (id == 0) {

    reread_realms();
    update_white_and_black_lists();

    barrier_wait();

    while (run_auth_server_flag) {
#if defined(DB_TEST)
      run_db_test();
#endif
      /* Sleep in 1-second slices so shutdown_server is not stalled for
       * the full 5-second housekeeping period. */
      for (int slice = 0; slice < 5 && run_auth_server_flag; ++slice) {
        sleep(1);
      }
      if (!run_auth_server_flag) {
        break;
      }
      reread_realms();
      update_white_and_black_lists();
    }

  } else {

    /* No memset here: the static authserver[] array is already
     * zero-initialized, and wiping the struct from inside the thread
     * would destroy as->thr, which shutdown_server needs for
     * pthread_join. */
    as->event_base = turn_event_base_new();

    struct bufferevent *pair[2];

    bufferevent_pair_new(as->event_base, TURN_BUFFEREVENTS_OPTIONS, pair);
    as->in_buf = pair[0];
    as->out_buf = pair[1];
    bufferevent_setcb(as->in_buf, auth_server_receive_message, NULL, NULL, as);
    bufferevent_enable(as->in_buf, EV_READ);

#if !defined(TURN_NO_HIREDIS)
    as->rch = get_redis_async_connection(as->event_base, &turn_params.redis_statsdb, 1);
#endif

    barrier_wait();

    while (run_auth_server_flag) {
      if (!turn_params.no_auth_pings) {
        auth_ping(as->rch);
      }

      run_events(as->event_base, NULL);
    }
  }

  return arg;
}

static void setup_auth_server(struct auth_server *as) {
  if (pthread_create(&(as->thr), NULL, run_auth_server_thread, as)) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "Cannot create auth thread: %s\n", strerror(errno));
    exit(-1);
  }
}

static void *run_admin_server_thread(void *arg) {
  ignore_sigpipe();

  setup_admin_thread();

  barrier_wait();

  while (adminserver.event_base && !turn_params.stop_turn_server) {
    run_events(adminserver.event_base, NULL);
  }

  return arg;
}

static void setup_admin_server(void) {
  memset(&adminserver, 0, sizeof(struct admin_server));
  adminserver.listen_fd = -1;
  adminserver.verbose = turn_params.verbose;

  if (pthread_create(&(adminserver.thr), NULL, run_admin_server_thread, &adminserver)) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "Cannot create cli thread: %s\n", strerror(errno));
    exit(-1);
  }
}

void setup_server(void) {
#if defined(WINDOWS)
  evthread_use_windows_threads();
#else
  evthread_use_pthreads();
#endif

  authserver_number = 1 + (authserver_id)(turn_params.cpus / 2);

  if (turn_params.use_auth_secret_with_timestamp && !turn_params.oauth &&
      get_secrets_list_size(&turn_params.default_users_db.ram_db.static_auth_secrets) > 0) {
    /* All auth is handled inline on relay threads — only need
     * 1 housekeeping thread + 1 fallback worker. */
    authserver_number = MIN_AUTHSERVER_NUMBER_INLINE;
  } else if (authserver_number < MIN_AUTHSERVER_NUMBER) {
    authserver_number = MIN_AUTHSERVER_NUMBER;
  }

  /* relay threads plus auth threads plus main listener thread */
  /* plus admin thread */
  /* udp address listener thread(s) will start later */
  barrier_count = turn_params.general_relay_servers_number + authserver_number + 1 + 1;

#if defined(__linux__)
  if (turn_params.multiplex_peer) {
    const uint16_t base = turn_params.multiplex_peer_base_port ? turn_params.multiplex_peer_base_port : 3480;
    const uint32_t n = (uint32_t)get_real_general_relay_servers_number();
    const uint32_t top = (uint32_t)base + n * 2u - 1u;
    TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "multiplex-peer: %u thread(s), port range %u-%u (IPv4+IPv6 per thread)\n",
                  (unsigned)n, (unsigned)base, (unsigned)top);
    if (top > 65535) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR,
                    "multiplex-peer: port range %u-%u exceeds 65535. "
                    "Reduce relay-threads or lower --multiplex-peer-port.\n",
                    (unsigned)base, (unsigned)top);
      exit(1);
    }
  }
#endif

  setup_listener();
  allocate_relay_addrs_ports();
  setup_barriers();
  setup_general_relay_servers();
  TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "Total relay threads: %d\n", (int)get_real_general_relay_servers_number());

#ifdef TURN_HAVE_EBPF
  turn_ebpf_init();
#endif
  setup_socket_per_thread_udp_listener_servers();
#ifdef TURN_HAVE_EBPF
  turn_ebpf_ready();
#endif
  {
    const int tot = get_real_general_relay_servers_number();
    if (tot) {
      int i;
      for (i = 0; i < tot; i++) {
        if (!(general_relay_servers[i])) {
          TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "General server %d is not initialized !\n", (int)i);
        }
      }
    }
  }

  {
    authserver_id sn = 0;
    for (sn = 0; sn < authserver_number; ++sn) {
      authserver[sn].id = sn;
      setup_auth_server(&(authserver[sn]));
    }
    TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "Total auth threads: %d\n", authserver_number);
  }

  setup_admin_server();

  barrier_wait();
}

typedef struct {
  ur_map_key_type *ids;
  size_t count;
} shutdown_session_ids;

static bool collect_shutdown_session_id(ur_map_key_type key, ur_map_value_type value, void *arg) {
  UNUSED_ARG(value);
  shutdown_session_ids *sessions = (shutdown_session_ids *)arg;
  sessions->ids[sessions->count++] = key;
  return false;
}

/* Snapshot keys because closing an allocation can recursively close a mobility
 * session. Looking each key up again avoids retaining pointers to freed peers. */
static void drain_relay_sessions(turn_turnserver *server) {
  if (!server || !server->sessions_map) {
    return;
  }
  const size_t count = ur_map_size(server->sessions_map);
  if (!count) {
    return;
  }
  shutdown_session_ids sessions = {.ids = turn_calloc(count, sizeof(*sessions.ids))};
  ur_map_foreach_arg(server->sessions_map, collect_shutdown_session_id, &sessions);
  for (size_t i = 0; i < sessions.count; ++i) {
    ur_map_value_type value = 0;
    if (ur_map_get(server->sessions_map, sessions.ids[i], &value) && value) {
      shutdown_client_connection(server, (ts_ur_super_session *)value, 1, "Server shutdown");
    }
  }
  free(sessions.ids);
  if (ur_map_size(server->sessions_map)) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "Could not drain every relay session during shutdown\n");
  }
}

/* Bufferevent pairs can retain messages after their worker loops stop. The
 * sender transferred ownership when it enqueued each complete message. */
static void discard_queued_relay_messages(struct evbuffer *queue) {
  if (!queue) {
    return;
  }
  evbuffer_unfreeze(queue, 1);
  struct message_to_relay message;
  while (evbuffer_get_length(queue) >= sizeof(message)) {
    if (evbuffer_remove(queue, &message, sizeof(message)) != sizeof(message)) {
      break;
    }
    switch (message.t) {
    case RMT_SOCKET:
    case RMT_MOBILE_SOCKET:
      ioa_network_buffer_delete(NULL, message.m.sm.nd.nbh);
      IOA_CLOSE_SOCKET(message.m.sm.s);
      break;
    case RMT_CB_SOCKET:
      ioa_network_buffer_delete(NULL, message.m.cb_sm.nd.nbh);
      IOA_CLOSE_SOCKET(message.m.cb_sm.s);
      break;
    case RMT_CANCEL_SESSION:
    case RMT_UNKNOWN:
      break;
    }
  }
  if (evbuffer_get_length(queue)) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "Incomplete relay message during shutdown\n");
  }
}

static void discard_queued_auth_messages(struct evbuffer *queue) {
  if (!queue) {
    return;
  }
  evbuffer_unfreeze(queue, 1);
  struct auth_message *message = NULL;
  while (evbuffer_get_length(queue) >= sizeof(message)) {
    if (evbuffer_remove(queue, &message, sizeof(message)) != sizeof(message)) {
      break;
    }
    if (message) {
      ioa_network_buffer_delete(NULL, message->in_buffer.nbh);
      free(message);
    }
  }
  if (evbuffer_get_length(queue)) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "Incomplete authentication message during shutdown\n");
  }
}

void shutdown_server(void) {
  run_auth_server_flag = 0; /* turn_params.stop_turn_server is already true */

  /* Wake every dispatching event loop immediately instead of waiting for
   * its 5-second loopexit tick. Safe cross-thread because
   * evthread_use_pthreads() was called in setup_server. */
  if (turn_params.general_relay_servers_number > 0) {
    for (size_t i = 0; i < get_real_general_relay_servers_number(); i++) {
      if (general_relay_servers[i] && general_relay_servers[i]->event_base) {
        event_base_loopbreak(general_relay_servers[i]->event_base);
      }
    }
  }
  /* Auth server 0 is the housekeeping thread: it has no event base and
   * exits via run_auth_server_flag within its 1-second sleep slice. */
  for (authserver_id sn = 1; sn < authserver_number; ++sn) {
    if (authserver[sn].event_base) {
      event_base_loopbreak(authserver[sn].event_base);
    }
  }
  if (adminserver.event_base) {
    event_base_loopbreak(adminserver.event_base);
  }

  /* Join all worker threads so none of them can be inside an OpenSSL
   * call when main returns and OPENSSL_cleanup runs from atexit
   * (https://github.com/coturn/coturn/issues/1633). When
   * general_relay_servers_number == 0 the relay servers run inline on
   * this thread (thr == pthread_self()), so joining would deadlock. */
  if (turn_params.general_relay_servers_number > 0) {
    for (size_t i = 0; i < get_real_general_relay_servers_number(); i++) {
      if (general_relay_servers[i]) {
        pthread_join(general_relay_servers[i]->thr, NULL);
      }
    }
  }
  for (authserver_id sn = 0; sn < authserver_number; ++sn) {
    pthread_join(authserver[sn].thr, NULL);
  }
  pthread_join(adminserver.thr, NULL);
#ifdef TURN_HAVE_EBPF
  turn_ebpf_shutdown();
#endif

  for (size_t i = 0; i < get_real_general_relay_servers_number(); ++i) {
    if (general_relay_servers[i]) {
      struct relay_server *rs = general_relay_servers[i];
      discard_queued_relay_messages(bufferevent_get_output(rs->out_buf));
      discard_queued_relay_messages(bufferevent_get_input(rs->in_buf));
      discard_queued_auth_messages(bufferevent_get_output(rs->auth_out_buf));
      discard_queued_auth_messages(bufferevent_get_input(rs->auth_in_buf));
      drain_relay_sessions(&rs->server);
    }
  }
  for (authserver_id sn = 1; sn < authserver_number; ++sn) {
    if (authserver[sn].out_buf) {
      discard_queued_auth_messages(bufferevent_get_output(authserver[sn].out_buf));
    }
    if (authserver[sn].in_buf) {
      discard_queued_auth_messages(bufferevent_get_input(authserver[sn].in_buf));
    }
  }

  const uint32_t pending_udp = turn_udp_pending_count();
  TURN_LOG_FUNC(pending_udp ? TURN_LOG_LEVEL_ERROR : TURN_LOG_LEVEL_INFO,
                "Temporary UDP reservations after shutdown: %u\n", pending_udp);

  TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "All worker threads joined\n");
}

void init_listener(void) { memset(&turn_params.listener, 0, sizeof(struct listener_server)); }

void enable_drain_mode(void) {
  // Tell each turn_server we are draining
  for (size_t i = 0; i < get_real_general_relay_servers_number(); i++) {
    if (general_relay_servers[i]) {
      general_relay_servers[i]->server.is_draining = true;
    }
  }
  turn_params.drain_turn_server = true;
}
///////////////////////////////
