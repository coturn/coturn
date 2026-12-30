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

#include "ns_turn_server.h"

#include "../apps/relay/ns_ioalib_impl.h"
#include "ns_turn_allocation.h"
#include "ns_turn_ioalib.h"
#include "ns_turn_maps.h"
#include "ns_turn_msg_defs.h" // for STUN_ATTRIBUTE_NONCE
#include "ns_turn_ratelimit.h"
#include "ns_turn_utils.h"

#include "apputils.h" // for turn_random, base64_decode

#include <stdbool.h> // for bool, false
#include <stdio.h>   // for snprintf
#include <stdlib.h>  // for free, malloc, calloc, realloc
#include <string.h>  // for memcpy, strlen, strcmp

#include <openssl/crypto.h>
#include <openssl/sha.h>

///////////////////////////////////////////

#define FUNCSTART                                                                                                      \
  if (server && eve(server->verbose))                                                                                  \
  TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "%s:%d:start\n", __FUNCTION__, __LINE__)
#define FUNCEND                                                                                                        \
  if (server && eve(server->verbose))                                                                                  \
  TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "%s:%d:end\n", __FUNCTION__, __LINE__)

////////////////////////////////////////////////

static inline int get_family(int stun_family, ioa_engine_handle e, ioa_socket_handle client_socket) {
  switch (stun_family) {
  case STUN_ATTRIBUTE_REQUESTED_ADDRESS_FAMILY_VALUE_IPV4:
    return AF_INET;
    break;
  case STUN_ATTRIBUTE_REQUESTED_ADDRESS_FAMILY_VALUE_IPV6:
    return AF_INET6;
    break;
  case STUN_ATTRIBUTE_REQUESTED_ADDRESS_FAMILY_VALUE_DEFAULT:
    if (e->default_relays && get_ioa_socket_address_family(client_socket) == AF_INET6) {
      return AF_INET6;
    } else {
      return AF_INET;
    }
  default:
    return AF_INET;
  };
}

/* A token's limit is an absolute time, not a duration to grant again on Refresh. */
static turn_time_t oauth_remaining_lifetime(const ts_ur_super_session *ss) {
  if (!ss->oauth) {
    return 0;
  }
  const uint64_t now = (uint64_t)time(NULL);
  if (ss->oauth_expiration_time <= now) {
    return 0;
  }
  const uint64_t remaining = ss->oauth_expiration_time - now;
  return remaining > UINT32_MAX ? UINT32_MAX : (turn_time_t)remaining;
}

static bool oauth_token_hash(ioa_network_buffer_handle nbh, uint8_t hash[SHA256_DIGEST_LENGTH]) {
  stun_attr_ref token = stun_attr_get_first_covered_by_type_str(
      ioa_network_buffer_data(nbh), ioa_network_buffer_get_size(nbh), STUN_ATTRIBUTE_OAUTH_ACCESS_TOKEN);
  if (!token || stun_attr_get_len(token) <= 0) {
    return false;
  }
  return SHA256(stun_attr_get_value(token), (size_t)stun_attr_get_len(token), hash) != NULL;
}

static bool oauth_lookup_matches_request(const ts_ur_super_session *ss, const stun_tid *tid,
                                         ioa_network_buffer_handle nbh) {
  uint8_t hash[SHA256_DIGEST_LENGTH] = {0};
  return ss->oauth_lookup_done && stun_tid_equals(&ss->oauth_lookup_tid, tid) && oauth_token_hash(nbh, hash) &&
         CRYPTO_memcmp(ss->oauth_lookup_token_hash, hash, sizeof(hash)) == 0;
}

/* RFC 8656 Section 3: XOR-RELAYED-ADDRESS carries the relayed transport address,
 * an address on the server itself. An external IP of a different family is not
 * that address, so it can only stand in for a relay of its own family. */
static void turn_set_xor_relayed_addr(turn_turnserver *server, ioa_addr *xor_relayed_addr,
                                      const ioa_addr *relayed_addr) {
  if (server->external_ip_set && (server->external_ip.ss.sa_family == relayed_addr->ss.sa_family)) {
    addr_cpy(xor_relayed_addr, &(server->external_ip));
    addr_set_port(xor_relayed_addr, addr_get_port(relayed_addr));
  } else {
    addr_cpy(xor_relayed_addr, relayed_addr);
  }
}

////////////////////////////////////////////////

const char *get_version(turn_turnserver *server) {
  if (server && server->software_attribute) {
    return (const char *)TURN_SOFTWARE;
  } else {
    return (const char *)"None";
  }
}

static void maybe_add_software_attribute(turn_turnserver *server, ioa_network_buffer_handle nbh) {
  if (server->software_attribute) {
    const char *software = get_version(server);
    size_t fsz = strlen(get_version(server));
    size_t len = ioa_network_buffer_get_size(nbh);
    stun_attr_add_str(ioa_network_buffer_data(nbh), &len, STUN_ATTRIBUTE_SOFTWARE, (const uint8_t *)software, fsz);
    ioa_network_buffer_set_size(nbh, len);
  }
}

/* An OAuth session is keyed by its token's 160-bit mac_key; get_user_key() rejects any other length. */
static size_t turn_auth_hmackey_size(const turn_turnserver *server, bool oauth) {
  if (oauth) {
    return turn_oauth_hmackey_size(SHA1SIZEBYTES, SHATYPE_DEFAULT,
                                   server->oauth_legacy_mac_key && *(server->oauth_legacy_mac_key));
  }
  return get_hmackey_size(SHATYPE_DEFAULT);
}

static size_t turn_session_hmackey_size(const turn_turnserver *server, const ts_ur_super_session *ss) {
  return turn_auth_hmackey_size(server, ss->oauth);
}

/* Upper bound for temporary UDP state, also honoring shorter configured watchdogs. */
#define TURN_UDP_PENDING_TIMEOUT 15
int TURN_MAX_ALLOCATE_TIMEOUT = 60;
int TURN_MAX_ALLOCATE_TIMEOUT_STUN_ONLY = 3;
int TURN_DTLS_HALF_OPEN_TIMEOUT = 10;

static inline void log_method(ts_ur_super_session *ss, const char *method, int err_code, const uint8_t *reason) {
  if (ss) {
    if (!method) {
      method = "unknown";
    }
    if (!err_code) {
      if (ss->origin[0]) {
        TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO,
                      "origin <%s> realm <%s> user <%s>: incoming packet %s processed, success (session %018llu)\n",
                      (const char *)(ss->origin), (const char *)(ss->realm_options.name), (const char *)(ss->username),
                      method, (unsigned long long)(ss->id));
      } else {
        TURN_LOG_FUNC(
            TURN_LOG_LEVEL_INFO, "realm <%s> user <%s>: incoming packet %s processed, success (session %018llu)\n",
            (const char *)(ss->realm_options.name), (const char *)(ss->username), method, (unsigned long long)(ss->id));
      }
    } else {
      if (!reason) {
        reason = get_default_reason(err_code);
      }
      if (ss->origin[0]) {
        TURN_LOG_FUNC(
            TURN_LOG_LEVEL_INFO,
            "origin <%s> realm <%s> user <%s>: incoming packet %s processed, error %d: %s (session %018llu)\n",
            (const char *)(ss->origin), (const char *)(ss->realm_options.name), (const char *)(ss->username), method,
            err_code, reason, (unsigned long long)(ss->id));
      } else {
        TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO,
                      "realm <%s> user <%s>: incoming packet %s processed, error %d: %s (session %018llu)\n",
                      (const char *)(ss->realm_options.name), (const char *)(ss->username), method, err_code, reason,
                      (unsigned long long)(ss->id));
      }
    }
  }
}

///////////////////////////////////////////

static int attach_socket_to_session(turn_turnserver *server, ioa_socket_handle s, ts_ur_super_session *ss);

/* RFC 8016 mobility handoff helpers (defined near handle_turn_refresh). */
static ts_ur_super_session *mobile_complete_transition(turn_turnserver *server, ts_ur_super_session *pending_ss);
static void mobile_abort_transition(turn_turnserver *server, ts_ur_super_session *orig_ss);
static void client_to_be_allocated_timeout_handler(ioa_engine_handle e, void *arg);

static int check_stun_auth(turn_turnserver *server, ts_ur_super_session *ss, stun_tid *tid, int *resp_constructed,
                           int *err_code, const uint8_t **reason, ioa_net_data *in_buffer,
                           ioa_network_buffer_handle nbh, uint16_t method, int *message_integrity, int *postpone_reply,
                           int can_resume);

static int create_relay_connection(turn_turnserver *server, ts_ur_super_session *ss, uint32_t lifetime,
                                   int address_family, uint8_t transport, int even_port, uint64_t in_reservation_token,
                                   uint64_t *out_reservation_token, int *err_code, const uint8_t **reason,
                                   accept_cb acb);

static int refresh_relay_connection(turn_turnserver *server, ts_ur_super_session *ss, uint32_t lifetime, int even_port,
                                    uint64_t in_reservation_token, uint64_t *out_reservation_token, int *err_code,
                                    int family);

static int write_client_connection(turn_turnserver *server, ts_ur_super_session *ss, ioa_network_buffer_handle nbh,
                                   int ttl, int tos);

static void tcp_peer_accept_connection(ioa_socket_handle s, void *arg);

static int read_client_connection(turn_turnserver *server, ts_ur_super_session *ss, ioa_net_data *in_buffer,
                                  int can_resume, int count_usage);

static int need_stun_authentication(turn_turnserver *server, ts_ur_super_session *ss);

/////////////////// timer //////////////////////////

static void turn_server_sweep_timed_events(turn_turnserver *server);

static void timer_timeout_handler(ioa_engine_handle e, void *arg) {
  UNUSED_ARG(e);
  if (arg) {
    turn_turnserver *server = (turn_turnserver *)arg;
    server->ctime = turn_time();
    turn_server_sweep_timed_events(server);
  }
}

turn_time_t get_turn_server_time(turn_turnserver *server) {
  if (server) {
    return server->ctime;
  }
  return turn_time();
}

/////////////////// quota //////////////////////

static bool quota_acquire(ts_ur_super_session *ss, uint8_t *username) {
  turn_turnserver *server = ss->server;
  allocation_quota_t *q = &ss->quota;
  if (q->charged || !server->chquotacb) {
    return true;
  }
  if (server->ct == TURN_CREDENTIALS_LONG_TERM && !ss->origin_set) {
    return false;
  }
  if (server->chquotacb(username, ss->oauth, (uint8_t *)ss->realm_options.name) < 0) {
    return false;
  }
  STRCPY(q->username, username);
  STRCPY(q->realm, ss->realm_options.name);
  q->oauth = ss->oauth;
  q->charged = true;
  return true;
}

static void quota_release(ts_ur_super_session *ss) {
  turn_turnserver *server = ss->server;
  allocation_quota_t *q = &ss->quota;
  if (q->charged && server->raqcb) {
    q->charged = false;
    server->raqcb(q->username, q->oauth, q->realm);
  }
}

static void dec_bps(ts_ur_super_session *ss) {
  if (ss && ss->server) {

    if (ss->bps) {
      if (((turn_turnserver *)ss->server)->allocate_bps_func) {
        ((turn_turnserver *)ss->server)->allocate_bps_func(ss->bps, 0);
      }
      ss->bps = 0;
    }
  }
}

/////////////////// server lists ///////////////////

void init_turn_server_addrs_list(turn_server_addrs_list_t *l) {
  if (l) {
    l->addrs = NULL;
    l->size = 0;
    TURN_MUTEX_INIT(&(l->m));
  }
}

/////////////////// RFC 5780 ///////////////////////

void set_rfc5780(turn_turnserver *server, get_alt_addr_cb cb, send_message_cb smcb) {
  if (server) {
    if (!cb || !smcb) {
      server->rfc5780 = 0;
      server->alt_addr_cb = NULL;
      server->sm_cb = NULL;
    } else {
      server->rfc5780 = 1;
      server->alt_addr_cb = cb;
      server->sm_cb = smcb;
    }
  }
}

static int is_rfc5780(turn_turnserver *server) {
  if (!server) {
    return 0;
  }

  return ((server->rfc5780) && (server->alt_addr_cb));
}

static int get_other_address(turn_turnserver *server, ts_ur_super_session *ss, ioa_addr *alt_addr) {
  if (is_rfc5780(server) && ss && ss->client_socket) {
    const int ret = server->alt_addr_cb(get_local_addr_from_ioa_socket(ss->client_socket), alt_addr);
    return ret;
  }

  return -1;
}

static int send_turn_message_to(turn_turnserver *server, ioa_network_buffer_handle nbh, ioa_addr *response_origin,
                                ioa_addr *response_destination) {
  if (is_rfc5780(server) && nbh && response_origin && response_destination) {
    return server->sm_cb(server->e, nbh, response_origin, response_destination);
  }

  return -1;
}

/////////////////// Peer addr check /////////////////////////////

static int good_peer_addr(turn_turnserver *server, const char *realm, ioa_addr *peer_addr, turnsession_id session_id) {
#define CHECK_REALM(r)                                                                                                 \
  if ((r)[0] && realm && realm[0] && strcmp((r), realm))                                                               \
  continue

  const turnserver_id server_id = (turnserver_id)(session_id / TURN_SESSION_ID_FACTOR);
  if (server && peer_addr) {
    if (*(server->no_multicast_peers) && ioa_addr_is_multicast(peer_addr)) {
      return 0;
    }
    if (!*(server->allow_loopback_peers) && ioa_addr_is_loopback(peer_addr)) {
      return 0;
    }
    if (ioa_addr_is_zero(peer_addr)) {
      return 0;
    }
    /* Secure default: never relay to link-local / unique-local / site-local
     * scopes (incl. the 169.254.169.254 cloud metadata service), regardless of
     * denied-peer-ip. An IPv4 denied-peer-ip range cannot even express an IPv6
     * internal target, so this closes the native-IPv6 SSRF path to internal
     * services such as a ULA-hosted database. */
    if (ioa_addr_is_internal_deny_default(peer_addr)) {
      char saddr[MAX_IOA_ADDR_STRING] = "";
      addr_to_string_no_port(peer_addr, saddr);
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR,
                    "A peer IP %s denied: link-local/unique-local/site-local scope is not a "
                    "permitted relay peer in server %d (session %018llu)\n",
                    saddr, server_id, (unsigned long long)session_id);
      return 0;
    }

    if (server->ip_whitelist) {
      // White listing of addr ranges
      for (int i = server->ip_whitelist->ranges_number - 1; i >= 0; --i) {
        CHECK_REALM(server->ip_whitelist->rs[i].realm);
        if (ioa_addr_in_range(&(server->ip_whitelist->rs[i].enc), peer_addr)) {
          return 1;
        }
      }
    }

    {
      ioa_lock_whitelist(server->e);

      const ip_range_list_t *wl = ioa_get_whitelist(server->e);
      if (wl) {
        // White listing of addr ranges
        for (int i = wl->ranges_number - 1; i >= 0; --i) {
          CHECK_REALM(wl->rs[i].realm);
          if (ioa_addr_in_range(&(wl->rs[i].enc), peer_addr)) {
            ioa_unlock_whitelist(server->e);
            return 1;
          }
        }
      }

      ioa_unlock_whitelist(server->e);
    }

    if (server->ip_blacklist) {
      // Black listing of addr ranges
      for (int i = server->ip_blacklist->ranges_number - 1; i >= 0; --i) {
        CHECK_REALM(server->ip_blacklist->rs[i].realm);
        if (ioa_addr_in_range(&(server->ip_blacklist->rs[i].enc), peer_addr)) {
          char saddr[MAX_IOA_ADDR_STRING] = "";
          addr_to_string_no_port(peer_addr, saddr);
          TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "A peer IP %s denied in the range: %s in server %d (session %018llu)\n",
                        saddr, server->ip_blacklist->rs[i].str, server_id, (unsigned long long)session_id);
          return 0;
        }
      }
    }

    {
      ioa_lock_blacklist(server->e);

      const ip_range_list_t *bl = ioa_get_blacklist(server->e);
      if (bl) {
        // Black listing of addr ranges
        for (int i = bl->ranges_number - 1; i >= 0; --i) {
          CHECK_REALM(bl->rs[i].realm);
          if (ioa_addr_in_range(&(bl->rs[i].enc), peer_addr)) {
            /* The list is replaced and freed by the refresh thread once the lock is released. */
            char srange[sizeof(bl->rs[i].str)] = "";
            STRCPY(srange, bl->rs[i].str);
            ioa_unlock_blacklist(server->e);
            char saddr[MAX_IOA_ADDR_STRING] = "";
            addr_to_string_no_port(peer_addr, saddr);
            TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "A peer IP %s denied in the range= %s in server %d (session %018llu)\n",
                          saddr, srange, server_id, (unsigned long long)session_id);
            return 0;
          }
        }
      }

      ioa_unlock_blacklist(server->e);
    }
  }

#undef CHECK_REALM

  return 1;
}

/////////////////// Allocation //////////////////////////////////

allocation *get_allocation_ss(ts_ur_super_session *ss) { return &(ss->alloc); }

static inline relay_endpoint_session *get_relay_session_ss(ts_ur_super_session *ss, int family) {
  return get_relay_session(&(ss->alloc), family);
}

static inline ioa_socket_handle get_relay_socket_ss(ts_ur_super_session *ss, int family) {
  return get_relay_socket(&(ss->alloc), family);
}

static bool is_multiplex_peer_udp_relay(turn_turnserver *server, ioa_socket_handle relay_s) {
  if (!server || !server->multiplex_peer_mode || !relay_s || get_ioa_socket_type(relay_s) != UDP_SOCKET) {
    return false;
  }

  return relay_s == mp_get_socket(server->e, get_ioa_socket_address_family(relay_s));
}

static int register_multiplex_peer(turn_turnserver *server, ts_ur_super_session *ss, const ioa_addr *peer_addr,
                                   int *err_code, const uint8_t **reason) {
  if (!server || !ss || !peer_addr || addr_get_port(peer_addr) == 0) {
    return 0;
  }

  ioa_socket_handle relay_s = get_relay_socket_ss(ss, peer_addr->ss.sa_family);
  if (!is_multiplex_peer_udp_relay(server, relay_s)) {
    return 0;
  }

  const int ret = mp_register_peer(server->e, peer_addr, ss);
  if (ret == MP_REGISTER_LIMIT) {
    if (err_code) {
      *err_code = 508;
    }
    if (reason) {
      *reason = (const uint8_t *)"Too many peer endpoints for this allocation";
    }
    return -1;
  }
  if (ret < 0) {
    if (err_code) {
      *err_code = 400;
    }
    if (reason) {
      *reason = (const uint8_t *)"Peer address already used by another multiplex-peer allocation";
    }
    return -1;
  }

  return 0;
}

/////////// Session info ///////

void turn_session_info_clean(struct turn_session_info *tsi) {
  if (tsi) {
    if (tsi->extra_peers_data) {
      free(tsi->extra_peers_data);
    }
    memset(tsi, 0, sizeof(struct turn_session_info));
  }
}

void turn_session_info_add_peer(struct turn_session_info *tsi, ioa_addr *peer) {
  if (!tsi || !peer) {
    return;
  }

  for (size_t i = 0; i < tsi->main_peers_size; ++i) {
    if (addr_eq(peer, &(tsi->main_peers_data[i].addr))) {
      return;
    }
  }

  if (tsi->main_peers_size < TURN_MAIN_PEERS_ARRAY_SIZE) {
    addr_cpy(&(tsi->main_peers_data[tsi->main_peers_size].addr), peer);
    addr_to_string(&(tsi->main_peers_data[tsi->main_peers_size].addr),
                   tsi->main_peers_data[tsi->main_peers_size].saddr);
    tsi->main_peers_size += 1;
    return;
  }

  if (tsi->extra_peers_data) {
    for (size_t sz = 0; sz < tsi->extra_peers_size; ++sz) {
      if (addr_eq(peer, &(tsi->extra_peers_data[sz].addr))) {
        return;
      }
    }
  }

  addr_data *pTmp = (addr_data *)turn_realloc(tsi->extra_peers_data, (tsi->extra_peers_size + 1) * sizeof(addr_data));
  tsi->extra_peers_data = pTmp;
  addr_cpy(&(tsi->extra_peers_data[tsi->extra_peers_size].addr), peer);
  addr_to_string(&(tsi->extra_peers_data[tsi->extra_peers_size].addr),
                 tsi->extra_peers_data[tsi->extra_peers_size].saddr);
  tsi->extra_peers_size += 1;
}

struct tsi_arg {
  addr_data *peers;
  size_t size;
  size_t capacity;
  ioa_addr *addr;
};

static void tsi_collect_peer(struct tsi_arg *ta, const ioa_addr *peer) {
  if (ta->size == ta->capacity) {
    ta->capacity = ta->capacity ? ta->capacity * 2 : 32;
    ta->peers = (addr_data *)turn_realloc(ta->peers, ta->capacity * sizeof(*ta->peers));
  }
  addr_cpy(&ta->peers[ta->size].addr, peer);
  addr_to_string(&ta->peers[ta->size].addr, ta->peers[ta->size].saddr);
  ++ta->size;
}

static int tsi_peer_compare(const void *left, const void *right) {
  return strcmp(((const addr_data *)left)->saddr, ((const addr_data *)right)->saddr);
}

static bool turn_session_info_foreachcb(ur_map_key_type key, ur_map_value_type value, void *arg) {
  UNUSED_ARG(value);

  const int port = (int)key;
  struct tsi_arg *ta = (struct tsi_arg *)arg;
  if (port && ta && ta->addr) {
    ioa_addr a;
    addr_cpy(&a, ta->addr);
    addr_set_port(&a, port);
    tsi_collect_peer(ta, &a);
  }
  return false;
}

int turn_session_info_copy_from(struct turn_session_info *tsi, ts_ur_super_session *ss) {
  int ret = -1;

  if (tsi && ss) {
    tsi->id = ss->id;
    tsi->bps = ss->bps;
    tsi->start_time = ss->start_time;
    tsi->valid = is_allocation_valid(&(ss->alloc)) && !(ss->to_be_closed) && (ss->quota.charged);
    if (tsi->valid) {
      if (ss->alloc.relay_sessions[ALLOC_IPV4_INDEX].s) {
        tsi->expiration_time = ss->alloc.relay_sessions[ALLOC_IPV4_INDEX].expiration_time;
        if (ss->alloc.relay_sessions[ALLOC_IPV6_INDEX].s) {
          if (turn_time_before(tsi->expiration_time, ss->alloc.relay_sessions[ALLOC_IPV6_INDEX].expiration_time)) {
            tsi->expiration_time = ss->alloc.relay_sessions[ALLOC_IPV6_INDEX].expiration_time;
          }
        }
      } else if (ss->alloc.relay_sessions[ALLOC_IPV6_INDEX].s) {
        tsi->expiration_time = ss->alloc.relay_sessions[ALLOC_IPV6_INDEX].expiration_time;
      }
      if (ss->client_socket) {
        tsi->client_protocol = get_ioa_socket_type(ss->client_socket);
        addr_cpy(&(tsi->local_addr_data.addr), get_local_addr_from_ioa_socket(ss->client_socket));
        addr_to_string(&(tsi->local_addr_data.addr), tsi->local_addr_data.saddr);
        addr_cpy(&(tsi->remote_addr_data.addr), get_remote_addr_from_ioa_socket(ss->client_socket));
        addr_to_string(&(tsi->remote_addr_data.addr), tsi->remote_addr_data.saddr);
      }
      {
        if (ss->alloc.relay_sessions[ALLOC_IPV4_INDEX].s) {
          tsi->peer_protocol = get_ioa_socket_type(ss->alloc.relay_sessions[ALLOC_IPV4_INDEX].s);
          if (ss->alloc.is_valid) {
            addr_cpy(&(tsi->relay_addr_data_ipv4.addr),
                     get_local_addr_from_ioa_socket(ss->alloc.relay_sessions[ALLOC_IPV4_INDEX].s));
            addr_to_string(&(tsi->relay_addr_data_ipv4.addr), tsi->relay_addr_data_ipv4.saddr);
          }
        }
        if (ss->alloc.relay_sessions[ALLOC_IPV6_INDEX].s) {
          tsi->peer_protocol = get_ioa_socket_type(ss->alloc.relay_sessions[ALLOC_IPV6_INDEX].s);
          if (ss->alloc.is_valid) {
            addr_cpy(&(tsi->relay_addr_data_ipv6.addr),
                     get_local_addr_from_ioa_socket(ss->alloc.relay_sessions[ALLOC_IPV6_INDEX].s));
            addr_to_string(&(tsi->relay_addr_data_ipv6.addr), tsi->relay_addr_data_ipv6.saddr);
          }
        }
      }
      STRCPY(tsi->username, ss->username);
      tsi->enforce_fingerprints = ss->enforce_fingerprints;
      STRCPY(tsi->tls_method, get_ioa_socket_tls_method(ss->client_socket));
      STRCPY(tsi->tls_cipher, get_ioa_socket_tls_cipher(ss->client_socket));
      STRCPY(tsi->realm, ss->realm_options.name);
      STRCPY(tsi->origin, ss->origin);

      if (ss->t_received_packets > ss->received_packets) {
        tsi->received_packets = ss->t_received_packets;
      } else {
        tsi->received_packets = ss->received_packets;
      }

      if (ss->t_sent_packets > ss->sent_packets) {
        tsi->sent_packets = ss->t_sent_packets;
      } else {
        tsi->sent_packets = ss->sent_packets;
      }

      if (ss->t_received_bytes > ss->received_bytes) {
        tsi->received_bytes = ss->t_received_bytes;
      } else {
        tsi->received_bytes = ss->received_bytes;
      }

      if (ss->t_sent_bytes > ss->sent_bytes) {
        tsi->sent_bytes = ss->t_sent_bytes;
      } else {
        tsi->sent_bytes = ss->sent_bytes;
      }

      if (ss->t_peer_received_packets > ss->peer_received_packets) {
        tsi->peer_received_packets = ss->t_peer_received_packets;
      } else {
        tsi->peer_received_packets = ss->peer_received_packets;
      }

      if (ss->t_peer_sent_packets > ss->peer_sent_packets) {
        tsi->peer_sent_packets = ss->t_peer_sent_packets;
      } else {
        tsi->peer_sent_packets = ss->peer_sent_packets;
      }

      if (ss->t_peer_received_bytes > ss->peer_received_bytes) {
        tsi->peer_received_bytes = ss->t_peer_received_bytes;
      } else {
        tsi->peer_received_bytes = ss->peer_received_bytes;
      }

      if (ss->t_peer_sent_bytes > ss->peer_sent_bytes) {
        tsi->peer_sent_bytes = ss->t_peer_sent_bytes;
      } else {
        tsi->peer_sent_bytes = ss->peer_sent_bytes;
      }

      {
        tsi->received_rate = ss->received_rate;
        tsi->sent_rate = ss->sent_rate;
        tsi->total_rate = tsi->received_rate + tsi->sent_rate;
        tsi->peer_received_rate = ss->peer_received_rate;
        tsi->peer_sent_rate = ss->peer_sent_rate;
        tsi->peer_total_rate = tsi->peer_received_rate + tsi->peer_sent_rate;
      }

      tsi->is_mobile = ss->is_mobile;

      struct tsi_arg peers = {0};

      {
        size_t i;
        for (i = 0; i < TURN_PERMISSION_HASHTABLE_SIZE; ++i) {

          turn_permission_array *parray = &(ss->alloc.addr_to_perm.table[i]);

          {
            size_t j;
            for (j = 0; j < TURN_PERMISSION_ARRAY_SIZE; ++j) {
              turn_permission_slot *slot = &(parray->main_slots[j]);
              if (slot->info.allocated) {
                tsi_collect_peer(&peers, &(slot->info.addr));
                peers.addr = &(slot->info.addr);
                lm_map_foreach_arg(&(slot->info.chns), turn_session_info_foreachcb, &peers);
              }
            }
          }

          {
            turn_permission_slot **slots = parray->extra_slots;
            if (slots) {
              const size_t sz = parray->extra_sz;
              size_t j;
              for (j = 0; j < sz; ++j) {
                turn_permission_slot *slot = slots[j];
                if (slot && slot->info.allocated) {
                  tsi_collect_peer(&peers, &(slot->info.addr));
                  peers.addr = &(slot->info.addr);
                  lm_map_foreach_arg(&(slot->info.chns), turn_session_info_foreachcb, &peers);
                }
              }
            }
          }
        }
      }

      {
        tcp_connection_list *tcl = &(ss->alloc.tcs);
        if (tcl->elems) {
          size_t i;
          const size_t sz = tcl->sz;
          for (i = 0; i < sz; ++i) {
            if (tcl->elems[i]) {
              tcp_connection *tc = tcl->elems[i];
              if (tc) {
                tsi_collect_peer(&peers, &(tc->peer_addr));
              }
            }
          }
        }
      }

      if (peers.size) {
        qsort(peers.peers, peers.size, sizeof(*peers.peers), tsi_peer_compare);
        size_t unique = 0;
        for (size_t i = 0; i < peers.size; ++i) {
          if (!unique || strcmp(peers.peers[i].saddr, peers.peers[unique - 1].saddr)) {
            peers.peers[unique++] = peers.peers[i];
          }
        }
        tsi->main_peers_size = unique < TURN_MAIN_PEERS_ARRAY_SIZE ? unique : TURN_MAIN_PEERS_ARRAY_SIZE;
        memcpy(tsi->main_peers_data, peers.peers, tsi->main_peers_size * sizeof(*peers.peers));
        tsi->extra_peers_size = unique - tsi->main_peers_size;
        if (tsi->extra_peers_size) {
          tsi->extra_peers_data = (addr_data *)turn_malloc(tsi->extra_peers_size * sizeof(*peers.peers));
          memcpy(tsi->extra_peers_data, peers.peers + tsi->main_peers_size,
                 tsi->extra_peers_size * sizeof(*peers.peers));
        }
      }
      free(peers.peers);
    }

    ret = 0;
  }

  return ret;
}

int report_turn_session_info(turn_turnserver *server, ts_ur_super_session *ss, int force_invalid) {
  if (server && ss && server->send_turn_session_info) {
    struct turn_session_info tsi;
    memset(&tsi, 0, sizeof(struct turn_session_info));
    if (turn_session_info_copy_from(&tsi, ss) < 0) {
      turn_session_info_clean(&tsi);
    } else {
      if (force_invalid) {
        tsi.valid = 0;
      }
      if (server->send_turn_session_info(&tsi) < 0) {
        turn_session_info_clean(&tsi);
      } else {
        return 0;
      }
    }
  }

  return -1;
}

/////////// SS /////////////////

static int mobile_id_to_string(mobile_id_t mid, char *dst, size_t dst_sz) {
  size_t output_length = 0;

  if (!dst) {
    return -1;
  }

  char *s = base64_encode((const unsigned char *)&mid, sizeof(mid), &output_length);

  if (!s) {
    return -1;
  }

  if (!output_length || (output_length + 1 > dst_sz)) {
    free(s);
    return -1;
  }

  memcpy(dst, s, output_length);

  free(s);

  dst[output_length] = 0;

  return (int)output_length;
}

static mobile_id_t string_to_mobile_id(char *src) {
  mobile_id_t mid = 0;

  if (src) {

    size_t output_length = 0;

    unsigned char *out = base64_decode(src, strlen(src), &output_length);

    if (out) {

      if (output_length == sizeof(mid)) {
        mid = *((mobile_id_t *)out);
      }

      free(out);
    }
  }

  return mid;
}

static mobile_id_t get_new_mobile_id(turn_turnserver *server) {
  mobile_id_t newid = 0;

  if (server && server->mobile_connections_map) {
    ur_map *map = server->mobile_connections_map;
    uint64_t sid = server->id;
    sid = sid << 56;
    do {
      newid = 0;
      while (!newid) {
        if (TURN_RANDOM_SIZE == sizeof(mobile_id_t)) {
          newid = (mobile_id_t)turn_random_number();
        } else {
          newid = (mobile_id_t)turn_random_number();
          newid = (newid << 32) + (mobile_id_t)turn_random_number();
        }
        if (!newid) {
          continue;
        }
        newid = newid & 0x00FFFFFFFFFFFFFFLL;
        if (!newid) {
          continue;
        }
        newid = newid | sid;
      }
    } while (ur_map_get(map, (ur_map_key_type)newid, NULL));
  }
  return newid;
}

static void put_session_into_mobile_map(ts_ur_super_session *ss) {
  if (ss && ss->server) {
    turn_turnserver *server = (turn_turnserver *)(ss->server);
    if (*(server->mobility) && server->mobile_connections_map) {
      if (!(ss->mobile_id)) {
        ss->mobile_id = get_new_mobile_id(server);
        mobile_id_to_string(ss->mobile_id, ss->s_mobile_id, sizeof(ss->s_mobile_id));
      }
      ur_map_put(server->mobile_connections_map, (ur_map_key_type)(ss->mobile_id), (ur_map_value_type)ss);
    }
  }
}

static void put_session_into_map(ts_ur_super_session *ss) {
  if (ss && ss->server) {
    turn_turnserver *server = (turn_turnserver *)(ss->server);
    if (!(ss->id)) {
      ss->id = (turnsession_id)((turnsession_id)server->id * TURN_SESSION_ID_FACTOR);
      ss->id += ++(server->session_id_counter);
      ss->start_time = server->ctime;
    }
    ur_map_put(server->sessions_map, (ur_map_key_type)(ss->id), (ur_map_value_type)ss);
    put_session_into_mobile_map(ss);
  }
}

static void delete_session_from_mobile_map(ts_ur_super_session *ss) {
  if (ss && ss->server && ss->mobile_id) {
    turn_turnserver *server = (turn_turnserver *)(ss->server);
    if (server->mobile_connections_map) {
      ur_map_del(server->mobile_connections_map, (ur_map_key_type)(ss->mobile_id), NULL);
    }
    ss->mobile_id = 0;
    ss->s_mobile_id[0] = 0;
  }
}

static void delete_session_from_map(ts_ur_super_session *ss) {
  if (ss && ss->server) {
    turn_turnserver *server = (turn_turnserver *)(ss->server);
    ur_map_del(server->sessions_map, (ur_map_key_type)(ss->id), NULL);
    delete_session_from_mobile_map(ss);
  }
}

static ts_ur_super_session *get_session_from_map(turn_turnserver *server, turnsession_id sid) {
  ts_ur_super_session *ss = NULL;
  if (server) {
    ur_map_value_type value = 0;
    if (ur_map_get(server->sessions_map, (ur_map_key_type)sid, &value) && value) {
      ss = (ts_ur_super_session *)value;
    }
  }
  return ss;
}

/* Check ownership on the relay thread. The admin session list is an asynchronous snapshot. */
static bool can_cancel_session(const ts_ur_super_session *ts, const admin_authorization_t *auth) {
  if (!auth) {
    return false;
  }
  if (auth->scope == ADMIN_SCOPE_GLOBAL) {
    return true;
  }
  return auth->scope == ADMIN_SCOPE_REALM && auth->realm[0] && is_allocation_valid(&ts->alloc) && !ts->to_be_closed &&
         ts->quota.charged && !strcmp(auth->realm, (const char *)ts->quota.realm) &&
         !strcmp(auth->realm, ts->realm_options.name);
}

void turn_cancel_session(turn_turnserver *server, turnsession_id sid, const admin_authorization_t *auth) {
  if (server) {
    ts_ur_super_session *ts = get_session_from_map(server, sid);
    if (ts && can_cancel_session(ts, auth)) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "Session to be forcefully canceled (session %018llu)\n",
                    (unsigned long long)sid);
      shutdown_client_connection(server, ts, 0, "Forceful shutdown");
    }
  }
}

static ts_ur_super_session *get_session_from_mobile_map(turn_turnserver *server, mobile_id_t mid) {
  ts_ur_super_session *ss = NULL;
  if (server && *(server->mobility) && server->mobile_connections_map && mid) {
    ur_map_value_type value = 0;
    if (ur_map_get(server->mobile_connections_map, (ur_map_key_type)mid, &value) && value) {
      ss = (ts_ur_super_session *)value;
    }
  }
  return ss;
}

static ts_ur_super_session *create_new_ss(turn_turnserver *server) {
  //
  // printf("%s: 111.111: session size=%lu\n",__FUNCTION__,(unsigned long)sizeof(ts_ur_super_session));
  //
  ts_ur_super_session *ss = (ts_ur_super_session *)turn_calloc(1, sizeof(ts_ur_super_session));
  ss->server = server;
  get_default_realm_options(&(ss->realm_options));
  put_session_into_map(ss);
  init_allocation(ss, &(ss->alloc), server->tcp_relay_connections);
  return ss;
}

static void delete_ur_map_ss(void *p, SOCKET_TYPE socket_type) {
  if (p) {
    ts_ur_super_session *ss = (ts_ur_super_session *)p;
    delete_session_from_map(ss);
    IOA_CLOSE_SOCKET(ss->client_socket);
    clear_allocation(get_allocation_ss(ss), socket_type);
    IOA_EVENT_DEL(ss->to_be_allocated_timeout_ev);
    free(p);
  }
}

/////////// clean all /////////////////////

static int turn_server_remove_all_from_ur_map_ss(ts_ur_super_session *ss, SOCKET_TYPE socket_type) {
  if (!ss) {
    return 0;
  } else {
    const int ret = 0;
    if (ss->client_socket) {
      clear_ioa_socket_session_if(ss->client_socket, ss);
    }
    if (get_relay_socket_ss(ss, AF_INET)) {
      clear_ioa_socket_session_if(get_relay_socket_ss(ss, AF_INET), ss);
    }
    if (get_relay_socket_ss(ss, AF_INET6)) {
      clear_ioa_socket_session_if(get_relay_socket_ss(ss, AF_INET6), ss);
    }
    delete_ur_map_ss(ss, socket_type);
    return ret;
  }
}

/////////////////////////////////////////////////////////////////

static void client_ss_channel_timeout_handler(ioa_engine_handle e, void *arg) {

  UNUSED_ARG(e);

  if (!arg) {
    return;
  }

  ch_info *chn = (ch_info *)arg;

  turn_channel_delete(chn);
}

static void client_ss_perm_timeout_handler(ioa_engine_handle e, void *arg) {

  UNUSED_ARG(e);

  if (!arg) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "!!! %s: empty permission to be cleaned\n", __FUNCTION__);
    return;
  }

  turn_permission_info *tinfo = (turn_permission_info *)arg;

  if (!(tinfo->allocated)) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "!!! %s: unallocated permission to be cleaned\n", __FUNCTION__);
    return;
  }

  if (!(tinfo->owner)) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "!!! %s: strange (2) permission to be cleaned\n", __FUNCTION__);
  }

  allocation *a = (allocation *)tinfo->owner;
  ts_ur_super_session *ss = a ? (ts_ur_super_session *)a->owner : NULL;
  turn_turnserver *server = ss ? (turn_turnserver *)ss->server : NULL;
  if (server && server->multiplex_peer_mode) {
    mp_deregister_permission_peers(server->e, &tinfo->addr, ss);
  }

  turn_permission_clean(tinfo);
}

///////////////////////////////////////////////////////////////////

static int update_turn_permission_lifetime(ts_ur_super_session *ss, turn_permission_info *tinfo,
                                           turn_time_t time_delta) {

  if (ss && tinfo && tinfo->owner) {

    turn_turnserver *server = (turn_turnserver *)(ss->server);

    if (server) {

      if (!time_delta) {
        time_delta = *(server->permission_lifetime);
      }
      tinfo->expiration_time = server->ctime + time_delta;

      /* Expiry is reaped lazily by the per-thread sweep in timer_timeout_handler();
       * touching the permission only needs to push its expiration_time forward. */

      if (server->verbose) {
        tinfo->verbose = true;
        tinfo->session_id = ss->id;
        char s[MAX_IOA_ADDR_STRING] = "";
        addr_to_string(&(tinfo->addr), s);
        TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "peer %s lifetime updated: %lu (session %018llu)\n", s,
                      (unsigned long)time_delta, (unsigned long long)ss->id);
      }

      return 0;
    }
  }
  return -1;
}

static int update_channel_lifetime(ts_ur_super_session *ss, ch_info *chn) {

  if (chn) {

    turn_permission_info *tinfo = (turn_permission_info *)(chn->owner);

    if (tinfo && tinfo->owner) {

      turn_turnserver *server = (turn_turnserver *)(ss->server);

      if (server) {

        if (update_turn_permission_lifetime(ss, tinfo, *(server->channel_lifetime)) < 0) {
          return -1;
        }

        chn->expiration_time = server->ctime + *(server->channel_lifetime);

        /* Channel expiry is reaped lazily by the per-thread sweep in
         * timer_timeout_handler(); just push its expiration_time forward. */

        return 0;
      }
    }
  }
  return -1;
}

//////////////// lazy expiry sweep ////////////////////////

/* Reap expired permissions and channels for a single allocation. This replaces
 * the former per-permission / per-channel libevent timers: update_*_lifetime()
 * only pushes expiration_time forward, and this sweep (driven once per second by
 * the per-thread timer_timeout_handler) tears down whatever has fallen past its
 * deadline. At high allocation counts this trades ~1M libevent min-heap nodes and
 * two heap ops per refresh for a bounded per-thread array walk. */
static void sweep_allocation_timed_events(turn_turnserver *server, allocation *a) {
  if (!a || !is_allocation_valid(a)) {
    return;
  }

  const turn_time_t ctime = server->ctime;

  /* Permissions first: cleaning a permission also tears down its channels, so
   * channels of an expired permission are already gone by the channel pass. */
  turn_permission_hashtable *pmap = allocation_get_turn_permission_hashtable(a);
  for (size_t i = 0; i < TURN_PERMISSION_HASHTABLE_SIZE; ++i) {
    turn_permission_array *parray = &(pmap->table[i]);
    for (size_t j = 0; j < TURN_PERMISSION_ARRAY_SIZE; ++j) {
      turn_permission_info *tinfo = &(parray->main_slots[j].info);
      if (tinfo->allocated && turn_time_before(tinfo->expiration_time, ctime)) {
        client_ss_perm_timeout_handler(server->e, tinfo);
      }
    }
    if (parray->extra_slots) {
      for (size_t j = 0; j < parray->extra_sz; ++j) {
        turn_permission_slot *slot = parray->extra_slots[j];
        if (slot && slot->info.allocated && turn_time_before(slot->info.expiration_time, ctime)) {
          client_ss_perm_timeout_handler(server->e, &(slot->info));
        }
      }
    }
  }

  /* Channels whose owning permission is still alive but whose own deadline passed. */
  ch_map *cmap = &(a->chns);
  for (size_t i = 0; i < CH_MAP_HASH_SIZE; ++i) {
    ch_map_array *carray = &(cmap->table[i]);
    for (size_t j = 0; j < CH_MAP_ARRAY_SIZE; ++j) {
      ch_info *chn = &(carray->main_chns[j]);
      if (chn->allocated && turn_time_before(chn->expiration_time, ctime)) {
        client_ss_channel_timeout_handler(server->e, chn);
      }
    }
    if (carray->extra_chns) {
      for (size_t j = 0; j < carray->extra_sz; ++j) {
        ch_info *chn = carray->extra_chns[j];
        if (chn && chn->allocated && turn_time_before(chn->expiration_time, ctime)) {
          client_ss_channel_timeout_handler(server->e, chn);
        }
      }
    }
  }
}

static bool sweep_session_cb(ur_map_key_type key, ur_map_value_type value, void *arg) {
  UNUSED_ARG(key);
  if (value) {
    ts_ur_super_session *ss = (ts_ur_super_session *)value;
    turn_turnserver *server = (turn_turnserver *)arg;
    /* RFC 8016: if a mobility handoff has been open past its deadline without the
     * client sending on the new path, abandon it — keep the allocation on the
     * old path and reap the pending session. Only marks sessions to_be_closed /
     * clears links, so it is safe during map iteration. */
    if (ss->mobile_pending_resume && !turn_time_before(server->ctime, ss->mobile_transition_deadline)) {
      mobile_abort_transition(server, ss);
    }
    sweep_allocation_timed_events(server, get_allocation_ss(ss));
  }
  return false; /* keep iterating all sessions */
}

static void turn_server_sweep_timed_events(turn_turnserver *server) {
  if (server && server->sessions_map) {
    ur_map_foreach_arg(server->sessions_map, sweep_session_cb, server);
  }
}

/////////////// TURN ///////////////////////////

#define SKIP_ATTRIBUTES                                                                                                \
  case STUN_ATTRIBUTE_OAUTH_ACCESS_TOKEN:                                                                              \
  case STUN_ATTRIBUTE_PRIORITY:                                                                                        \
  case STUN_ATTRIBUTE_FINGERPRINT:                                                                                     \
  case STUN_ATTRIBUTE_MESSAGE_INTEGRITY:                                                                               \
    break;                                                                                                             \
  case STUN_ATTRIBUTE_USERNAME:                                                                                        \
  case STUN_ATTRIBUTE_REALM:                                                                                           \
  case STUN_ATTRIBUTE_NONCE:                                                                                           \
  case STUN_ATTRIBUTE_ORIGIN:                                                                                          \
    sar = stun_attr_get_next_covered_str(ioa_network_buffer_data(in_buffer->nbh),                                      \
                                         ioa_network_buffer_get_size(in_buffer->nbh), sar);                            \
    continue

static uint8_t get_transport_value(const uint8_t *value) {
  if ((value[0] == STUN_ATTRIBUTE_TRANSPORT_UDP_VALUE) || (value[0] == STUN_ATTRIBUTE_TRANSPORT_TCP_VALUE)) {
    return value[0];
  }
  return 0;
}

static int handle_turn_allocate(turn_turnserver *server, ts_ur_super_session *ss, stun_tid *tid, int *resp_constructed,
                                int *err_code, const uint8_t **reason, uint16_t *unknown_attrs, uint16_t *ua_num,
                                ioa_net_data *in_buffer, ioa_network_buffer_handle nbh) {

  int err_code4 = 0;
  int err_code6 = 0;

  allocation *alloc = get_allocation_ss(ss);

  if (is_allocation_valid(alloc)) {

    if (!stun_tid_equals(tid, &(alloc->tid))) {
      *err_code = 437;
      *reason = (const uint8_t *)"Wrong TID";
    } else {
      size_t len = ioa_network_buffer_get_size(nbh);
      ioa_addr xor_relayed_addr1, *pxor_relayed_addr1 = NULL;
      ioa_addr xor_relayed_addr2, *pxor_relayed_addr2 = NULL;
      ioa_addr *relayed_addr1 = get_local_addr_from_ioa_socket(get_relay_socket_ss(ss, AF_INET));
      ioa_addr *relayed_addr2 = get_local_addr_from_ioa_socket(get_relay_socket_ss(ss, AF_INET6));

      if (get_relay_session_failure(alloc, AF_INET)) {
        addr_set_any(&xor_relayed_addr1);
        pxor_relayed_addr1 = &xor_relayed_addr1;
      } else if (relayed_addr1) {
        turn_set_xor_relayed_addr(server, &xor_relayed_addr1, relayed_addr1);
        pxor_relayed_addr1 = &xor_relayed_addr1;
      }

      if (get_relay_session_failure(alloc, AF_INET6)) {
        addr_set_any(&xor_relayed_addr2);
        pxor_relayed_addr2 = &xor_relayed_addr2;
      } else if (relayed_addr2) {
        turn_set_xor_relayed_addr(server, &xor_relayed_addr2, relayed_addr2);
        pxor_relayed_addr2 = &xor_relayed_addr2;
      }

      if (pxor_relayed_addr1 || pxor_relayed_addr2) {
        uint32_t lifetime = 0;
        if (pxor_relayed_addr1) {
          lifetime = (get_relay_session(alloc, pxor_relayed_addr1->ss.sa_family)->expiration_time - server->ctime);
        } else if (pxor_relayed_addr2) {
          lifetime = (get_relay_session(alloc, pxor_relayed_addr2->ss.sa_family)->expiration_time - server->ctime);
        }
        stun_set_allocate_response_str(ioa_network_buffer_data(nbh), &len, tid, pxor_relayed_addr1, pxor_relayed_addr2,
                                       get_remote_addr_from_ioa_socket(ss->client_socket), lifetime,
                                       *(server->max_allocate_lifetime), 0, NULL, 0, ss->s_mobile_id,
                                       server->include_reason_string);
        ioa_network_buffer_set_size(nbh, len);
        *resp_constructed = 1;
      }
    }

  } else {

    uint8_t transport = 0;
    turn_time_t lifetime = 0;
    bool lifetime_seen = false;
    bool mobility_ticket_seen = false;
    int even_port = -1;
    int dont_fragment = 0;
    uint64_t in_reservation_token = 0;
    int af4 = 0;
    int af6 = 0;
    uint8_t username[STUN_MAX_USERNAME_SIZE + 1] = "\0";
    size_t ulen = 0;
    bool username_seen = false;
    band_limit_t bps = 0;
    band_limit_t max_bps = 0;

    stun_attr_ref sar =
        stun_attr_get_first_str(ioa_network_buffer_data(in_buffer->nbh), ioa_network_buffer_get_size(in_buffer->nbh));
    while (sar && (!(*err_code)) && (*ua_num < MAX_NUMBER_OF_UNKNOWN_ATTRS)) {

      const int attr_type = stun_attr_get_type(sar);

      if (attr_type == STUN_ATTRIBUTE_USERNAME && !username_seen) {
        username_seen = true;
        const uint8_t *value = stun_attr_get_value(sar);
        if (value) {
          ulen = stun_attr_get_len(sar);
          if (ulen >= sizeof(username)) {
            *err_code = 400;
            *reason = (const uint8_t *)"User name is too long";
            break;
          }
          memcpy(username, value, ulen);
          username[ulen] = 0;
          if (!is_secure_string(username, 1)) {
            TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "%s: wrong username: %s\n", __FUNCTION__, (char *)username);
            username[0] = 0;
            *err_code = 400;
            break;
          }
        }
      }

      switch (attr_type) {
        SKIP_ATTRIBUTES;
      case STUN_ATTRIBUTE_NEW_BANDWIDTH:
        bps = stun_attr_get_bandwidth(sar);
        break;
      case STUN_ATTRIBUTE_MOBILITY_TICKET:
        if (mobility_ticket_seen) {
          break;
        }
        mobility_ticket_seen = true;
        if (!(*(server->mobility))) {
          *err_code = 405;
          *reason = (const uint8_t *)"Mobility Forbidden";
        } else if (stun_attr_get_len(sar) != 0) {
          *err_code = 400;
          *reason = (const uint8_t *)"Wrong Mobility Field";
        } else {
          ss->is_mobile = 1;
        }
        break;
      case STUN_ATTRIBUTE_REQUESTED_TRANSPORT: {
        if (stun_attr_get_len(sar) != 4) {
          *err_code = 400;
          *reason = (const uint8_t *)"Wrong Transport Field";
        } else if (transport) {
          *err_code = 400;
          *reason = (const uint8_t *)"Duplicate Transport Fields";
        } else {
          const uint8_t *value = stun_attr_get_value(sar);
          if (value) {
            transport = get_transport_value(value);
            if (!transport) {
              *err_code = 442;
            }
            if ((transport == STUN_ATTRIBUTE_TRANSPORT_TCP_VALUE) && *(server->no_tcp_relay)) {
              *err_code = 442;
              *reason = (const uint8_t *)"TCP Transport is not allowed by the TURN Server configuration";
            } else if ((transport == STUN_ATTRIBUTE_TRANSPORT_UDP_VALUE) && *(server->no_udp_relay)) {
              *err_code = 442;
              *reason = (const uint8_t *)"UDP Transport is not allowed by the TURN Server configuration";
            } else if (ss->client_socket) {
              const SOCKET_TYPE cst = get_ioa_socket_type(ss->client_socket);
              if ((transport == STUN_ATTRIBUTE_TRANSPORT_TCP_VALUE) && !is_stream_socket(cst)) {
                *err_code = 400;
                *reason = (const uint8_t *)"Wrong Transport Data";
              } else {
                ss->is_tcp_relay = (transport == STUN_ATTRIBUTE_TRANSPORT_TCP_VALUE);
              }
            }
          } else {
            *err_code = 400;
            *reason = (const uint8_t *)"Wrong Transport Data";
          }
        }
      } break;
      case STUN_ATTRIBUTE_DONT_FRAGMENT:
        dont_fragment = 1;
        if (!(server->dont_fragment)) {
          unknown_attrs[(*ua_num)++] = nswap16(attr_type);
        }
        break;
      case STUN_ATTRIBUTE_LIFETIME: {
        if (lifetime_seen) {
          break;
        }
        lifetime_seen = true;
        if (stun_attr_get_len(sar) != 4) {
          *err_code = 400;
          *reason = (const uint8_t *)"Wrong Lifetime Field";
        } else {
          const uint8_t *value = stun_attr_get_value(sar);
          if (!value) {
            *err_code = 400;
            *reason = (const uint8_t *)"Wrong Lifetime Data";
          } else {
            lifetime = turn_read_u32(value);
          }
        }
      } break;
      case STUN_ATTRIBUTE_EVEN_PORT: {
        if (in_reservation_token) {
          *err_code = 400;
          *reason = (const uint8_t *)"Even Port and Reservation Token cannot be used together";
        } else {
          even_port = stun_attr_get_even_port(sar);
          if (even_port) {
            if (af4 && af6) {
              *err_code = 400;
              *reason = (const uint8_t *)"Even Port cannot be used with Dual Allocation";
            }
          }
        }
      } break;
      case STUN_ATTRIBUTE_RESERVATION_TOKEN: {
        const int len = stun_attr_get_len(sar);
        if (len != 8) {
          *err_code = 400;
          *reason = (const uint8_t *)"Wrong Format of Reservation Token";
        } else if (af4 || af6) {
          *err_code = 400;
          *reason = (const uint8_t *)"Address family attribute can not be used with reservation token request";
        } else {
          if (even_port >= 0) {
            *err_code = 400;
            *reason = (const uint8_t *)"Reservation Token cannot be used in this request with even port";
          } else if (in_reservation_token) {
            *err_code = 400;
            *reason = (const uint8_t *)"Reservation Token cannot be used in this request";
          } else {
            in_reservation_token = stun_attr_get_reservation_token_value(sar);
          }
        }
      } break;
      case STUN_ATTRIBUTE_ADDITIONAL_ADDRESS_FAMILY:
        if (even_port > 0) {
          *err_code = 400;
          *reason = (const uint8_t *)"Even Port cannot be used with Dual Allocation";
          break;
        }
        /* Falls through. */
      case STUN_ATTRIBUTE_REQUESTED_ADDRESS_FAMILY: {
        if (in_reservation_token) {
          *err_code = 400;
          *reason = (const uint8_t *)"Address family attribute can not be used with reservation token request";
        } else if (af4 || af6) {
          *err_code = 400;
          *reason = (const uint8_t *)"Extra address family attribute can not be used in the request";
        } else {
          const int af_req = stun_get_requested_address_family(sar);
          switch (af_req) {
          case STUN_ATTRIBUTE_REQUESTED_ADDRESS_FAMILY_VALUE_IPV4:
            if (attr_type == STUN_ATTRIBUTE_ADDITIONAL_ADDRESS_FAMILY) {
              *err_code = 400;
              *reason = (const uint8_t *)"Invalid value of the additional address family attribute";
            } else {
              af4 = af_req;
            }
            break;
          case STUN_ATTRIBUTE_REQUESTED_ADDRESS_FAMILY_VALUE_IPV6:
            if (attr_type == STUN_ATTRIBUTE_ADDITIONAL_ADDRESS_FAMILY) {
              af4 = STUN_ATTRIBUTE_REQUESTED_ADDRESS_FAMILY_VALUE_IPV4;
            }
            af6 = af_req;
            break;
          default:
            *err_code = 440;
          }
        }
      } break;
      default:
        if (attr_type >= 0x0000 && attr_type <= 0x7FFF) {
          unknown_attrs[(*ua_num)++] = nswap16(attr_type);
        }
      };
      sar = stun_attr_get_next_covered_str(ioa_network_buffer_data(in_buffer->nbh),
                                           ioa_network_buffer_get_size(in_buffer->nbh), sar);
    }

    if (!transport) {

      *err_code = 400;
      if (!(*reason)) {
        *reason = (const uint8_t *)"Transport field missed or wrong";
      }

    } else if (*ua_num > 0) {

      *err_code = 420;

    } else if (*err_code) {

      ;

    } else if ((transport == STUN_ATTRIBUTE_TRANSPORT_TCP_VALUE) &&
               (dont_fragment || in_reservation_token || (even_port != -1))) {

      *err_code = 400;
      if (!(*reason)) {
        *reason = (const uint8_t *)"Request parameters are incompatible with TCP transport";
      }

    } else if (server->is_draining) {
      *err_code = 403;
      *reason = (const uint8_t *)"Server is draining, then will shutdown, please try another server";
    } else if (af4 && af6 && server->external_ip_set) {
      /* RFC 8656 section 7.2: address rewriting prevents a dual allocation,
       * but neither family is unsupported. Return 508 instead of 440. */
      *err_code = 508;
      *reason = (const uint8_t *)"Dual allocation cannot be supported in the current server configuration";
    } else if (af4 && af6 && even_port > 0) {
      *err_code = 400;
      *reason = (const uint8_t *)"Even Port cannot be used with Dual Allocation";
    } else if (server->no_even_port && even_port >= 0) {
      *err_code = 508;
      *reason = (const uint8_t *)"EVEN-PORT is disabled";
    } else {

      if (*(server->mobility)) {
        if (!(ss->is_mobile)) {
          delete_session_from_mobile_map(ss);
        }
      }

      lifetime =
          stun_adjust_allocate_lifetime(lifetime, *(server->max_allocate_lifetime), oauth_remaining_lifetime(ss));
      uint64_t out_reservation_token = 0;

      const bool had_quota = ss->quota.charged;
      const bool had_bps = ss->bps != 0;
      if (!quota_acquire(ss, username)) {

        *err_code = 486;

      } else {

        STRCPY(ss->username, username);
        if (server->allocate_bps_func) {
          max_bps = ss->realm_options.perf_options.max_bps;
          if (max_bps && (!bps || (bps && (bps > max_bps)))) {
            bps = max_bps;
          }
          if (bps && (ss->bps == 0)) {
            ss->bps = server->allocate_bps_func(bps, 1);
            if (!(ss->bps)) {
              *err_code = 486;
              *reason = (const uint8_t *)"Allocation Bandwidth Quota Reached";
            }
          }
        }

        if (af4) {
          af4 = STUN_ATTRIBUTE_REQUESTED_ADDRESS_FAMILY_VALUE_IPV4;
        }
        if (af6) {
          af6 = STUN_ATTRIBUTE_REQUESTED_ADDRESS_FAMILY_VALUE_IPV6;
        }

        if (!(*err_code)) {
          if (!af4 && !af6) {
            switch (server->allocation_default_address_family) {
            case ALLOCATION_DEFAULT_ADDRESS_FAMILY_KEEP:
              switch (get_ioa_socket_address_family(ss->client_socket)) {
              case AF_INET6:
                af6 = STUN_ATTRIBUTE_REQUESTED_ADDRESS_FAMILY_VALUE_IPV6;
                break;
              case AF_INET:
              default:
                af4 = STUN_ATTRIBUTE_REQUESTED_ADDRESS_FAMILY_VALUE_IPV4;
                break;
              }
              break;
            case ALLOCATION_DEFAULT_ADDRESS_FAMILY_IPV6:
              af6 = STUN_ATTRIBUTE_REQUESTED_ADDRESS_FAMILY_VALUE_IPV6;
              break;
            case ALLOCATION_DEFAULT_ADDRESS_FAMILY_IPV4:
              /* no break */
              /* Falls through. */
            default:
              af4 = STUN_ATTRIBUTE_REQUESTED_ADDRESS_FAMILY_VALUE_IPV4;
              break;
            }
          }
          if (!af4 && af6) {
            const int af6res =
                create_relay_connection(server, ss, lifetime, af6, transport, even_port, in_reservation_token,
                                        &out_reservation_token, err_code, reason, tcp_peer_accept_connection);
            if (af6res < 0) {
              if (!(*err_code)) {
                *err_code = 437;
              }
            }
          } else if (af4 && !af6) {
            const int af4res =
                create_relay_connection(server, ss, lifetime, af4, transport, even_port, in_reservation_token,
                                        &out_reservation_token, err_code, reason, tcp_peer_accept_connection);
            if (af4res < 0) {
              if (!(*err_code)) {
                *err_code = 437;
              }
            }
          } else {
            const uint8_t *reason4 = NULL;
            const uint8_t *reason6 = NULL;
            {
              const int af4res =
                  create_relay_connection(server, ss, lifetime, af4, transport, even_port, in_reservation_token,
                                          &out_reservation_token, &err_code4, &reason4, tcp_peer_accept_connection);
              if (af4res < 0) {
                if (!err_code4) {
                  err_code4 = 440;
                }
              }
            }
            {
              const int af6res =
                  create_relay_connection(server, ss, lifetime, af6, transport, even_port, in_reservation_token,
                                          &out_reservation_token, &err_code6, &reason6, tcp_peer_accept_connection);
              if (af6res < 0) {
                if (!err_code6) {
                  err_code6 = 440;
                }
              }
            }

            if (err_code4 && err_code6) {
              if (reason4) {
                *err_code = err_code4;
                *reason = reason4;
              } else if (reason6) {
                *err_code = err_code6;
                *reason = reason6;
              } else {
                *err_code = err_code4;
              }
            } else if (err_code4 || err_code6) {
              /* Only partial success needs a placeholder on retransmit. */
              set_relay_session_failure(alloc, err_code4 ? AF_INET : AF_INET6);
            }
          }
        }

        if (*err_code) {

          /* Roll back only this attempt. A successful single-family fallback
           * in a dual allocation reaches the success branch below. */
          if (!had_bps) {
            dec_bps(ss);
          }
          if (!had_quota) {
            quota_release(ss);
          }
          if (!(*reason)) {
            *reason = (const uint8_t *)"Cannot create relay endpoint(s)";
          }

        } else {

          if (get_ioa_socket_type(ss->client_socket) == UDP_SOCKET) {
            /* Restore the normal recurring watchdog interval on promotion. */
            if (TURN_MAX_ALLOCATE_TIMEOUT > TURN_UDP_PENDING_TIMEOUT) {
              turn_session_refresh_to_be_allocated_timeout(ss);
            }
            ss->udp_challenge_pending = false;
            turn_udp_pending_release(&ss->client_socket->udp_pending_slot);
          }
          set_allocation_valid(alloc, 1);

          stun_tid_cpy(&(alloc->tid), tid);

          size_t len = ioa_network_buffer_get_size(nbh);

          ioa_addr xor_relayed_addr1, *pxor_relayed_addr1 = NULL;
          ioa_addr xor_relayed_addr2, *pxor_relayed_addr2 = NULL;
          ioa_addr *relayed_addr1 = get_local_addr_from_ioa_socket(get_relay_socket_ss(ss, AF_INET));
          ioa_addr *relayed_addr2 = get_local_addr_from_ioa_socket(get_relay_socket_ss(ss, AF_INET6));

          if (get_relay_session_failure(alloc, AF_INET)) {
            addr_set_any(&xor_relayed_addr1);
            pxor_relayed_addr1 = &xor_relayed_addr1;
          } else if (relayed_addr1) {
            turn_set_xor_relayed_addr(server, &xor_relayed_addr1, relayed_addr1);
            pxor_relayed_addr1 = &xor_relayed_addr1;
          }

          if (get_relay_session_failure(alloc, AF_INET6)) {
            addr_set_any(&xor_relayed_addr2);
            pxor_relayed_addr2 = &xor_relayed_addr2;
          } else if (relayed_addr2) {
            turn_set_xor_relayed_addr(server, &xor_relayed_addr2, relayed_addr2);
            pxor_relayed_addr2 = &xor_relayed_addr2;
          }

          if (pxor_relayed_addr1 || pxor_relayed_addr2) {

            stun_set_allocate_response_str(ioa_network_buffer_data(nbh), &len, tid, pxor_relayed_addr1,
                                           pxor_relayed_addr2, get_remote_addr_from_ioa_socket(ss->client_socket),
                                           lifetime, *(server->max_allocate_lifetime), 0, NULL, out_reservation_token,
                                           ss->s_mobile_id, server->include_reason_string);

            if (ss->bps) {
              stun_attr_add_bandwidth_str(ioa_network_buffer_data(nbh), &len, ss->bps);
            }

            ioa_network_buffer_set_size(nbh, len);
            *resp_constructed = 1;

            turn_report_allocation_set(&(ss->alloc), lifetime, 0);
          }
        }
      }
    }
  }

  if (!(*resp_constructed)) {

    if (!(*err_code)) {
      *err_code = 437;
    }

    size_t len = ioa_network_buffer_get_size(nbh);
    stun_set_allocate_response_str(ioa_network_buffer_data(nbh), &len, tid, NULL, NULL, NULL, 0,
                                   *(server->max_allocate_lifetime), *err_code, *reason, 0, ss->s_mobile_id,
                                   server->include_reason_string);
    ioa_network_buffer_set_size(nbh, len);
    *resp_constructed = 1;
  }

  if (*resp_constructed && !(*err_code)) {
    if (err_code4) {
      size_t len = ioa_network_buffer_get_size(nbh);
      stun_attr_add_address_error_code(ioa_network_buffer_data(nbh), &len,
                                       STUN_ATTRIBUTE_REQUESTED_ADDRESS_FAMILY_VALUE_IPV4, err_code4);
      ioa_network_buffer_set_size(nbh, len);
    }
    if (err_code6) {
      size_t len = ioa_network_buffer_get_size(nbh);
      stun_attr_add_address_error_code(ioa_network_buffer_data(nbh), &len,
                                       STUN_ATTRIBUTE_REQUESTED_ADDRESS_FAMILY_VALUE_IPV6, err_code6);
      ioa_network_buffer_set_size(nbh, len);
    }
  }

  return 0;
}

/* A mobility handoff can update credentials. The allocation retains its
 * original realm and quota charge even when the OAuth key id changes. */
static void copy_auth_parameters(ts_ur_super_session *orig_ss, ts_ur_super_session *ss) {
  if (orig_ss && ss) {
    memcpy(ss->nonce, orig_ss->nonce, sizeof(ss->nonce));
    ss->nonce_expiration_time = orig_ss->nonce_expiration_time;
    memcpy(ss->username, orig_ss->username, sizeof(ss->username));
    ss->hmackey_set = orig_ss->hmackey_set;
    memcpy(ss->hmackey, orig_ss->hmackey, sizeof(ss->hmackey));
    ss->oauth = orig_ss->oauth;
    memcpy(ss->origin, orig_ss->origin, sizeof(ss->origin));
    ss->origin_set = orig_ss->origin_set;
    memcpy(ss->pwd, orig_ss->pwd, sizeof(ss->pwd));
    ss->oauth_expiration_time = orig_ss->oauth_expiration_time;
  }
}

/* RFC 8016 graceful dual-5-tuple mobility handoff.
 *
 * A mobility resume does not hard-switch the allocation onto the new client
 * path at REFRESH time. Instead the allocation stays on the original session
 * (peer->client keeps flowing to the old 5-tuple) and the resuming session is
 * kept alive and linked as "pending". The allocation is promoted onto the new
 * socket on the first client->peer datagram (Send indication / ChannelData) on
 * the new path, or aborted back to the old path if a bounded deadline elapses
 * with no such datagram. See docs/mobility-rfc8016.md. */

/* Seconds to keep the dual-5-tuple transition open waiting for the client to
 * send on the new path before conservatively abandoning it (keeping the old
 * path). The RFC-conformant trigger is the client's first Send/ChannelData on
 * the new 5-tuple, which in practice arrives well within this window. */
#define MOBILITY_TRANSITION_TIMEOUT (30)

/* Link a resuming session (new client path) to its allocation session and open
 * the transition window. orig_ss keeps the allocation and the old client
 * socket; pending_ss keeps the new client socket and is kept alive for the
 * window (its un-allocated watchdog is disarmed and its stray mobile-map entry
 * removed, since it owns no allocation of its own). */
static void mobile_begin_transition(turn_turnserver *server, ts_ur_super_session *orig_ss,
                                    ts_ur_super_session *pending_ss) {
  /* At most one pending resume per allocation. If a transition is already open,
   * fully tear down the previous pending session before opening the new one.
   * Otherwise chained resumes from fresh 5-tuples would overwrite the single
   * backlink below and orphan every superseded pending session: each has had its
   * un-allocated watchdog disarmed and, once orig_ss->mobile_pending_resume no
   * longer names it, is unreachable by the transition-deadline sweep, so it
   * stays allocated indefinitely. This runs in REFRESH packet context (not the
   * session-map sweep), so a synchronous shutdown is safe; it also clears
   * orig_ss->mobile_pending_resume via shutdown's transition-unlink path. */
  if (orig_ss->mobile_pending_resume) {
    ts_ur_super_session *stale_ss = get_session_from_map(server, orig_ss->mobile_pending_resume);
    if (stale_ss) {
      shutdown_client_connection(server, stale_ss, 1, "superseded by newer mobility resume");
    }
    orig_ss->mobile_pending_resume = 0;
    orig_ss->mobile_transition_deadline = 0;
  }

  /* A pending session must never itself be resumable. */
  delete_session_from_mobile_map(pending_ss);
  /* Do not let the un-allocated watchdog reap the pending session; it owns no
   * allocation until (and unless) it is promoted. */
  IOA_EVENT_DEL(pending_ss->to_be_allocated_timeout_ev);

  orig_ss->mobile_pending_resume = pending_ss->id;
  orig_ss->mobile_transition_deadline = server->ctime + MOBILITY_TRANSITION_TIMEOUT;
  pending_ss->mobile_resume_target = orig_ss->id;

  if (server->verbose) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO,
                  "mobility handoff started: dual-5-tuple transition to session %018llu (session %018llu)\n",
                  (unsigned long long)pending_ss->id, (unsigned long long)orig_ss->id);
  }
}

/* Promote the allocation onto the pending session's new client socket: move the
 * socket into the original allocation session, close the old client socket
 * (discarding the old 5-tuple), tear down the now-spent pending session, and
 * return the allocation session (now living on the new path). Returns NULL on
 * failure or if the allocation session no longer exists. */
static ts_ur_super_session *mobile_complete_transition(turn_turnserver *server, ts_ur_super_session *pending_ss) {
  ts_ur_super_session *orig_ss = get_session_from_map(server, pending_ss->mobile_resume_target);

  /* Clear the link regardless of outcome so we never promote twice. */
  const turnsession_id pending_id = pending_ss->id;
  pending_ss->mobile_resume_target = 0;
  if (!orig_ss) {
    return NULL;
  }
  /* Promote only if this session is still the allocation's current pending
   * resume. A superseded pending session (its transition was replaced by a
   * newer resume) must not clear the allocation's live transition state or
   * steal a socket move that belongs to the current pending session. */
  if (orig_ss->mobile_pending_resume != pending_id) {
    return NULL;
  }
  orig_ss->mobile_pending_resume = 0;
  orig_ss->mobile_transition_deadline = 0;

  ioa_socket_handle s = detach_ioa_socket(pending_ss->client_socket);
  pending_ss->to_be_closed = true;
  if (!s) {
    return NULL;
  }

  if (attach_socket_to_session(server, s, orig_ss) < 0) {
    if (orig_ss->client_socket != s) {
      IOA_CLOSE_SOCKET(s);
    }
    return NULL;
  }

  turn_udp_pending_release(&s->udp_pending_slot);

  /* Carry the resuming session's (refreshed) auth context onto the allocation
   * session; both hold the same owner credentials after the resume. The
   * allocation's quota charge stays with this session under the identity that
   * took it, so a rotated OAuth key id is never re-charged here. */
  if (pending_ss->hmackey_set) {
    copy_auth_parameters(pending_ss, orig_ss);
  }

  TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO,
                "mobility handoff completed: allocation moved to new client path (session %018llu)\n",
                (unsigned long long)orig_ss->id);

  return orig_ss;
}

/* Abandon a transition that timed out (or whose pending session died): keep the
 * allocation on the original/old path and reap the pending session. */
static void mobile_abort_transition(turn_turnserver *server, ts_ur_super_session *orig_ss) {
  ts_ur_super_session *pending_ss = get_session_from_map(server, orig_ss->mobile_pending_resume);
  if (pending_ss && pending_ss->mobile_resume_target == orig_ss->id) {
    pending_ss->to_be_closed = true;
    /* An abandoned pending client may sit idle forever (it never sends on the new
     * path), and to_be_closed is only observed when a packet next arrives on the
     * session's socket. The pending's un-allocated watchdog was disarmed when the
     * transition opened, so re-arm it to reap the session from timer context. This
     * only schedules a timer, so it is safe during the map-iterating sweep (the
     * shutdown happens later, from the timer handler, not here). */
    ioa_timer_handle reap_timer =
        set_ioa_timer(server->e, 1, 0, client_to_be_allocated_timeout_handler, pending_ss, 0, "mobile_pending_reap");
    if (!reap_timer) {
      /* Keep the expired link so the next sweep can retry. Otherwise an idle
       * pending socket has neither a watchdog nor a reachable transition. */
      return;
    }
    IOA_EVENT_DEL(pending_ss->to_be_allocated_timeout_ev);
    pending_ss->to_be_allocated_timeout_ev = reap_timer;
    pending_ss->mobile_resume_target = 0;
  }
  orig_ss->mobile_pending_resume = 0;
  orig_ss->mobile_transition_deadline = 0;
}

static int handle_turn_refresh(turn_turnserver *server, ts_ur_super_session *ss, stun_tid *tid, int *resp_constructed,
                               int *err_code, const uint8_t **reason, uint16_t *unknown_attrs, uint16_t *ua_num,
                               ioa_net_data *in_buffer, ioa_network_buffer_handle nbh, int message_integrity,
                               int *no_response, int can_resume) {

  allocation *a = get_allocation_ss(ss);
  int af4c = 0;
  int af6c = 0;
  int af4 = 0;
  int af6 = 0;
  {
    int i;
    for (i = 0; i < ALLOC_PROTOCOLS_NUMBER; ++i) {
      if (a->relay_sessions[i].s && !ioa_socket_tobeclosed(a->relay_sessions[i].s)) {
        const int family = get_ioa_socket_address_family(a->relay_sessions[i].s);
        if (AF_INET == family) {
          af4c = 1;
        } else if (AF_INET6 == family) {
          af6c = 1;
        }
      }
    }
  }

  if (!is_allocation_valid(a) && !(*(server->mobility))) {

    *err_code = 437;
    *reason = (const uint8_t *)"Invalid allocation";

  } else {

    turn_time_t lifetime = 0;
    int to_delete = 0;
    mobile_id_t mid = 0;
    char smid[sizeof(ss->s_mobile_id)] = "\0";
    bool ticket_seen = false;
    bool lifetime_seen = false;

    stun_attr_ref sar =
        stun_attr_get_first_str(ioa_network_buffer_data(in_buffer->nbh), ioa_network_buffer_get_size(in_buffer->nbh));
    while (sar && (!(*err_code)) && (*ua_num < MAX_NUMBER_OF_UNKNOWN_ATTRS)) {
      const int attr_type = stun_attr_get_type(sar);
      switch (attr_type) {
        SKIP_ATTRIBUTES;
      case STUN_ATTRIBUTE_MOBILITY_TICKET: {
        if (ticket_seen) {
          break;
        }
        ticket_seen = true;
        if (!(*(server->mobility))) {
          *err_code = 405;
          *reason = (const uint8_t *)"Mobility forbidden";
        } else {
          const int smid_len = stun_attr_get_len(sar);
          if (smid_len > 0 && (((size_t)smid_len) < sizeof(smid))) {
            const uint8_t *smid_val = stun_attr_get_value(sar);
            if (smid_val) {
              memcpy(smid, smid_val, (size_t)smid_len);
              smid[smid_len] = '\0';
              mid = string_to_mobile_id(smid);
              if (is_allocation_valid(a) && (mid != ss->old_mobile_id)) {
                *err_code = 400;
                *reason =
                    (const uint8_t *)"Mobility ticket cannot be used for a stable, already established allocation";
              }
            }
          } else {
            *err_code = 400;
            *reason = (const uint8_t *)"Mobility ticket has wrong length";
          }
        }
      } break;
      case STUN_ATTRIBUTE_LIFETIME: {
        if (lifetime_seen) {
          break;
        }
        lifetime_seen = true;
        if (stun_attr_get_len(sar) != 4) {
          *err_code = 400;
          *reason = (const uint8_t *)"Wrong Lifetime field format";
        } else {
          const uint8_t *value = stun_attr_get_value(sar);
          if (!value) {
            *err_code = 400;
            *reason = (const uint8_t *)"Wrong lifetime field data";
          } else {
            lifetime = turn_read_u32(value);
            if (!lifetime) {
              to_delete = 1;
            }
          }
        }
      } break;
      case STUN_ATTRIBUTE_ADDITIONAL_ADDRESS_FAMILY: /* deprecated, for backward compatibility with older versions of
                                                        TURN-bis */
      case STUN_ATTRIBUTE_REQUESTED_ADDRESS_FAMILY: {
        const int af_req = stun_get_requested_address_family(sar);
        {
          int is_err = 0;
          switch (af_req) {
          case STUN_ATTRIBUTE_REQUESTED_ADDRESS_FAMILY_VALUE_IPV4:
            if (!af4c) {
              is_err = 1;
            } else {
              af4 = 1;
            }
            break;
          case STUN_ATTRIBUTE_REQUESTED_ADDRESS_FAMILY_VALUE_IPV6:
            if (!af6c) {
              is_err = 1;
            } else {
              af6 = 1;
            }
            break;
          default:
            is_err = 1;
          }

          if (is_err) {
            *err_code = 443;
            *reason = (const uint8_t *)"Peer Address Family Mismatch (1)";
          }
        }
      } break;
      default:
        if (attr_type >= 0x0000 && attr_type <= 0x7FFF) {
          unknown_attrs[(*ua_num)++] = nswap16(attr_type);
        }
      };
      sar = stun_attr_get_next_covered_str(ioa_network_buffer_data(in_buffer->nbh),
                                           ioa_network_buffer_get_size(in_buffer->nbh), sar);
    }

    if (*ua_num > 0) {

      *err_code = 420;

    } else if (*err_code) {

      ;

    } else if (!is_allocation_valid(a)) {

      if (mid && smid[0]) {

        const turnserver_id tsid = ((0xFF00000000000000LL) & mid) >> 56;

        if (tsid != server->id) {

          if (server->send_socket_to_relay) {
            ioa_socket_handle new_s = detach_ioa_socket(ss->client_socket);
            if (new_s) {
              if (server->send_socket_to_relay(tsid, mid, tid, new_s, message_integrity, RMT_MOBILE_SOCKET, in_buffer,
                                               can_resume) < 0) {
                *err_code = 400;
                *reason = (const uint8_t *)"Wrong mobile ticket";
              } else {
                *no_response = 1;
              }
            } else {
              *err_code = 500;
              *reason = (const uint8_t *)"Cannot create new socket";
              return -1;
            }
          } else {
            *err_code = 500;
            *reason = (const uint8_t *)"Server send socket procedure is not set";
          }

          ss->to_be_closed = true;

        } else {

          ts_ur_super_session *orig_ss = get_session_from_mobile_map(server, mid);
          if (!orig_ss || orig_ss->to_be_closed || ioa_socket_tobeclosed(orig_ss->client_socket)) {
            /* RFC 8016: an unusable/unknown ticket is an Allocation Mismatch. */
            *err_code = 437;
            *reason = (const uint8_t *)"Allocation Mismatch";
          } else if (orig_ss == ss) {
            *err_code = 437;
            *reason = (const uint8_t *)"Invalid allocation";
          } else if (!(orig_ss->is_mobile)) {
            *err_code = 500;
            *reason = (const uint8_t *)"Software error: invalid mobile allocation";
          } else if (orig_ss->client_socket == ss->client_socket) {
            *err_code = 500;
            *reason = (const uint8_t *)"Software error: invalid mobile client socket (orig)";
          } else if (!(ss->client_socket)) {
            *err_code = 500;
            *reason = (const uint8_t *)"Software error: invalid mobile client socket (new)";
          } else {

            // Check security:
            int postpone_reply = 0;

            // A mobility resume must be authorized by the ORIGINAL allocation's
            // owner. Unconditionally adopt the original session's credentials so
            // that check_stun_auth() below verifies this REFRESH's
            // MESSAGE-INTEGRITY (and USERNAME/REALM) against the original owner's
            // key. Gating this on the resuming session being unauthenticated let
            // an already-authenticated session be validated against its own
            // credentials rather than the resumed allocation's owner.
            // The allocation keeps its single quota unit through the mobility
            // grace period, so drop any charge this resuming session holds and
            // do not charge it again.
            if (!oauth_lookup_matches_request(ss, tid, in_buffer->nbh)) {
              quota_release(ss);
              ss->realm_options = orig_ss->realm_options;
              copy_auth_parameters(orig_ss, ss);
            }

            if (check_stun_auth(server, ss, tid, resp_constructed, err_code, reason, in_buffer, nbh,
                                STUN_METHOD_REFRESH, &message_integrity, &postpone_reply, can_resume) < 0) {
              if (!(*err_code)) {
                *err_code = 401;
              }
            }

            if (postpone_reply) {
              ss->udp_auth_pending = get_ioa_socket_type(ss->client_socket) == UDP_SOCKET;
              *no_response = 1;

            } else if (!(*err_code)) {

              // Session transfer:

              if (to_delete) {
                lifetime = 0;
              } else {
                lifetime = stun_adjust_allocate_lifetime(lifetime, *(server->max_allocate_lifetime),
                                                         oauth_remaining_lifetime(ss));
              }

              if (af4c && refresh_relay_connection(server, orig_ss, lifetime, 0, 0, 0, err_code, AF_INET) < 0) {

                if (!(*err_code)) {
                  *err_code = 437;
                  *reason = (const uint8_t *)"Cannot refresh relay connection (internal error)";
                }

              } else if (af6c && refresh_relay_connection(server, orig_ss, lifetime, 0, 0, 0, err_code, AF_INET6) < 0) {

                if (!(*err_code)) {
                  *err_code = 437;
                  *reason = (const uint8_t *)"Cannot refresh relay connection (internal error)";
                }

              } else {

                // RFC 8016 graceful handoff: keep the allocation on orig_ss so
                // peer->client traffic keeps flowing to the old 5-tuple, and open
                // a dual-5-tuple transition rather than hard-switching now. The
                // allocation is promoted onto this new socket on the client's
                // first Send/ChannelData on the new path (see read_client_connection),
                // or abandoned back to the old path after a bounded deadline (see
                // the per-session sweep).

                // Rotate the mobility ticket (the new ticket MUST differ from the
                // old) and re-key orig_ss in the mobile map under the new id.
                delete_session_from_mobile_map(orig_ss);
                put_session_into_mobile_map(orig_ss);
                orig_ss->old_mobile_id = mid;

                mobile_begin_transition(server, orig_ss, ss);

                turn_report_allocation_set(&(orig_ss->alloc), lifetime, 1);

                // Build the REFRESH success response carrying the new ticket. It
                // is sent on the resuming session's new socket (ss is left as the
                // pending session), so the roaming client learns the allocation
                // survived the move.
                nbh = ioa_network_buffer_allocate(server->e);
                size_t len = ioa_network_buffer_get_size(nbh);

                stun_init_success_response_str(STUN_METHOD_REFRESH, ioa_network_buffer_data(nbh), &len, tid);
                uint32_t lt = nswap32(lifetime);

                stun_attr_add_str(ioa_network_buffer_data(nbh), &len, STUN_ATTRIBUTE_LIFETIME, (const uint8_t *)&lt, 4);
                ioa_network_buffer_set_size(nbh, len);

                stun_attr_add_str(ioa_network_buffer_data(nbh), &len, STUN_ATTRIBUTE_MOBILITY_TICKET,
                                  (uint8_t *)orig_ss->s_mobile_id, strlen(orig_ss->s_mobile_id));
                ioa_network_buffer_set_size(nbh, len);

                maybe_add_software_attribute(server, nbh);

                if (message_integrity) {
                  size_t ilen = ioa_network_buffer_get_size(nbh);
                  turn_attr_add_integrity_key_len_str(server->ct, ioa_network_buffer_data(nbh), &ilen, ss->hmackey,
                                                      turn_session_hmackey_size(server, ss), ss->pwd, SHATYPE_DEFAULT);
                  ioa_network_buffer_set_size(nbh, ilen);
                }

                if ((server->fingerprint) || ss->enforce_fingerprints) {
                  size_t flen = ioa_network_buffer_get_size(nbh);
                  if (!stun_attr_add_fingerprint_str(ioa_network_buffer_data(nbh), &flen)) {
                    *err_code = 500;
                    ioa_network_buffer_delete(server->e, nbh);
                    return -1;
                  }
                  ioa_network_buffer_set_size(nbh, flen);
                }

                *no_response = 1;

                return write_client_connection(server, ss, nbh, TTL_IGNORE, TOS_IGNORE);
              }
            }

            report_turn_session_info(server, orig_ss, 0);
          }
        }
      } else {
        *err_code = 437;
        *reason = (const uint8_t *)"Invalid allocation";
      }

    } else {

      if (to_delete) {
        lifetime = 0;
      } else {
        lifetime =
            stun_adjust_allocate_lifetime(lifetime, *(server->max_allocate_lifetime), oauth_remaining_lifetime(ss));
      }

      if (!af4 && !af6) {
        af4 = af4c;
        af6 = af6c;
      }

      if (af4 && refresh_relay_connection(server, ss, lifetime, 0, 0, 0, err_code, AF_INET) < 0) {

        if (!(*err_code)) {
          *err_code = 437;
          *reason = (const uint8_t *)"Cannot refresh relay connection (internal error)";
        }

      } else if (af6 && refresh_relay_connection(server, ss, lifetime, 0, 0, 0, err_code, AF_INET6) < 0) {

        if (!(*err_code)) {
          *err_code = 437;
          *reason = (const uint8_t *)"Cannot refresh relay connection (internal error)";
        }

      } else {

        turn_report_allocation_set(&(ss->alloc), lifetime, 1);

        size_t len = ioa_network_buffer_get_size(nbh);
        stun_init_success_response_str(STUN_METHOD_REFRESH, ioa_network_buffer_data(nbh), &len, tid);

        if (ss->s_mobile_id[0]) {
          stun_attr_add_str(ioa_network_buffer_data(nbh), &len, STUN_ATTRIBUTE_MOBILITY_TICKET,
                            (uint8_t *)ss->s_mobile_id, strlen(ss->s_mobile_id));
          ioa_network_buffer_set_size(nbh, len);
        }

        uint32_t lt = nswap32(lifetime);
        stun_attr_add_str(ioa_network_buffer_data(nbh), &len, STUN_ATTRIBUTE_LIFETIME, (const uint8_t *)&lt, 4);

        ioa_network_buffer_set_size(nbh, len);

        *resp_constructed = 1;
      }
    }
  }

  if (!no_response) {
    if (!(*resp_constructed)) {

      if (!(*err_code)) {
        *err_code = 437;
      }

      size_t len = ioa_network_buffer_get_size(nbh);
      stun_init_error_response_str(STUN_METHOD_REFRESH, ioa_network_buffer_data(nbh), &len, *err_code, *reason, tid,
                                   server->include_reason_string);
      ioa_network_buffer_set_size(nbh, len);

      *resp_constructed = 1;
    }
  }

  return 0;
}

/* RFC 6062 ==>> */

static void tcp_deliver_delayed_buffer(unsent_buffer *ub, ioa_socket_handle s, ts_ur_super_session *ss,
                                       ioa_engine_handle e) {
  if (ub && s && ub->sz && ss) {
    ioa_network_buffer_handle nbh = ioa_network_buffer_allocate(e);
    memcpy(ioa_network_buffer_data(nbh), ub->data, ub->sz);
    ioa_network_buffer_set_size(nbh, ub->sz);
    const int ret = send_data_from_ioa_socket_nbh(s, NULL, nbh, TTL_IGNORE, TOS_IGNORE, NULL);
    if (ret < 0) {
      set_ioa_socket_tobeclosed(s);
    } else {
      ++(ss->sent_packets);
      ss->sent_bytes += ub->sz;
      turn_report_session_usage(ss, 0);
    }
    clear_unsent_buffer(ub);
  }
}

static void tcp_peer_input_handler(ioa_socket_handle s, int event_type, ioa_net_data *in_buffer, void *arg,
                                   int can_resume) {
  if (!(event_type & IOA_EV_READ) || !arg) {
    return;
  }

  UNUSED_ARG(s);
  UNUSED_ARG(can_resume);

  tcp_connection *tc = (tcp_connection *)arg;
  ts_ur_super_session *ss = NULL;
  allocation *a = (allocation *)tc->owner;
  if (a) {
    ss = (ts_ur_super_session *)a->owner;
  }

  if ((tc->state != TC_STATE_READY) || !(tc->client_s)) {
    if (!add_unsent_buffer(&(tc->ub_to_client), ioa_network_buffer_data(in_buffer->nbh),
                           ioa_network_buffer_get_size(in_buffer->nbh))) {
      set_ioa_socket_tobeclosed(s);
    }
    return;
  }

  ioa_network_buffer_handle nbh = in_buffer->nbh;
  in_buffer->nbh = NULL;

  const uint32_t bytes = (uint32_t)ioa_network_buffer_get_size(nbh);

  if (ss) {
    ++(ss->peer_received_packets);
    ss->peer_received_bytes += bytes;
  }

  const int ret = send_data_from_ioa_socket_nbh(tc->client_s, NULL, nbh, TTL_IGNORE, TOS_IGNORE, NULL);
  if (ret < 0) {
    set_ioa_socket_tobeclosed(s);
  } else if (ss) {
    ++(ss->sent_packets);
    ss->sent_bytes += bytes;
  }

  if (ss) {
    turn_report_session_usage(ss, 0);
  }
}

static void tcp_client_input_handler_rfc6062data(ioa_socket_handle s, int event_type, ioa_net_data *in_buffer,
                                                 void *arg, int can_resume) {
  if (!(event_type & IOA_EV_READ) || !arg) {
    return;
  }

  UNUSED_ARG(s);
  UNUSED_ARG(can_resume);

  tcp_connection *tc = (tcp_connection *)arg;
  ts_ur_super_session *ss = NULL;
  allocation *a = (allocation *)tc->owner;
  if (a) {
    ss = (ts_ur_super_session *)a->owner;
  }

  if (tc->state != TC_STATE_READY) {
    return;
  }

  if (!(tc->peer_s)) {
    return;
  }

  ioa_network_buffer_handle nbh = in_buffer->nbh;
  in_buffer->nbh = NULL;

  const uint32_t bytes = (uint32_t)ioa_network_buffer_get_size(nbh);
  if (ss) {
    ++(ss->received_packets);
    ss->received_bytes += bytes;
  }

  int skip = 0;
  const int ret = send_data_from_ioa_socket_nbh(tc->peer_s, NULL, nbh, TTL_IGNORE, TOS_IGNORE, &skip);
  if (ret < 0) {
    set_ioa_socket_tobeclosed(s);
  }

  if (!skip && ss) {
    ++(ss->peer_sent_packets);
    ss->peer_sent_bytes += bytes;
  }

  if (ss) {
    turn_report_session_usage(ss, 0);
  }
}

static void tcp_conn_bind_timeout_handler(ioa_engine_handle e, void *arg) {
  UNUSED_ARG(e);
  if (arg) {
    tcp_connection *tc = (tcp_connection *)arg;
    delete_tcp_connection(tc);
  }
}

static void tcp_peer_connection_completed_callback(int success, void *arg) {
  if (arg) {
    tcp_connection *tc = (tcp_connection *)arg;
    allocation *a = (allocation *)(tc->owner);
    ts_ur_super_session *ss = (ts_ur_super_session *)(a->owner);
    turn_turnserver *server = (turn_turnserver *)(ss->server);
    int err_code = 0;

    IOA_EVENT_DEL(tc->peer_conn_timeout);

    ioa_network_buffer_handle nbh = ioa_network_buffer_allocate(server->e);
    size_t len = ioa_network_buffer_get_size(nbh);

    if (success) {
      if (register_callback_on_ioa_socket(server->e, tc->peer_s, IOA_EV_READ, tcp_peer_input_handler, tc, 1) < 0) {
        TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "%s: cannot set TCP peer data input callback\n", __FUNCTION__);
        success = 0;
        err_code = 500;
      }
    }

    if (success) {
      tc->state = TC_STATE_PEER_CONNECTED;
      stun_init_success_response_str(STUN_METHOD_CONNECT, ioa_network_buffer_data(nbh), &len, &(tc->tid));
      stun_attr_add_str(ioa_network_buffer_data(nbh), &len, STUN_ATTRIBUTE_CONNECTION_ID, (const uint8_t *)&(tc->id),
                        4);

      IOA_EVENT_DEL(tc->conn_bind_timeout);
      tc->conn_bind_timeout = set_ioa_timer(server->e, TCP_CONN_BIND_TIMEOUT, 0, tcp_conn_bind_timeout_handler, tc, 0,
                                            "tcp_conn_bind_timeout_handler");

    } else {
      tc->state = TC_STATE_FAILED;
      if (!err_code) {
        err_code = 447;
      }
      {
        char ls[MAX_IOA_ADDR_STRING] = "";
        char rs[MAX_IOA_ADDR_STRING] = "";
        ioa_addr *laddr = get_local_addr_from_ioa_socket(ss->client_socket);
        if (laddr) {
          addr_to_string(laddr, ls);
        }
        addr_to_string(&(tc->peer_addr), rs);
        TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "%s: failure to connect from %s to %s\n", __FUNCTION__, ls, rs);
      }
      stun_init_error_response_str(STUN_METHOD_CONNECT, ioa_network_buffer_data(nbh), &len, err_code, NULL, &(tc->tid),
                                   server->include_reason_string);
    }

    ioa_network_buffer_set_size(nbh, len);

    if (need_stun_authentication(server, ss)) {
      turn_attr_add_integrity_key_len_str(server->ct, ioa_network_buffer_data(nbh), &len, ss->hmackey,
                                          turn_session_hmackey_size(server, ss), ss->pwd, SHATYPE_DEFAULT);
      ioa_network_buffer_set_size(nbh, len);
    }

    write_client_connection(server, ss, nbh, TTL_IGNORE, TOS_IGNORE);

    if (!success) {
      delete_tcp_connection(tc);
    }
    /* test */
    else if (0) {
      int i = 0;
      for (i = 0; i < 22; i++) {
        ioa_network_buffer_handle nbh_test = ioa_network_buffer_allocate(server->e);
        size_t len_test = ioa_network_buffer_get_size(nbh_test);
        uint8_t *data = ioa_network_buffer_data(nbh_test);
        const char *data_test = "111.111.111.111.111";
        len_test = strlen(data_test);
        memcpy(data, data_test, len_test);
        ioa_network_buffer_set_size(nbh_test, len_test);
        send_data_from_ioa_socket_nbh(tc->peer_s, NULL, nbh_test, TTL_IGNORE, TOS_IGNORE, NULL);
      }
    }
  }
}

static void tcp_peer_conn_timeout_handler(ioa_engine_handle e, void *arg) {
  UNUSED_ARG(e);

  tcp_peer_connection_completed_callback(0, arg);
}

static int tcp_start_connection_to_peer(turn_turnserver *server, ts_ur_super_session *ss, stun_tid *tid, allocation *a,
                                        ioa_addr *peer_addr, int *err_code, const uint8_t **reason) {
  FUNCSTART;

  if (!server || !ss) {
    *err_code = 500;
    *reason = (const uint8_t *)"Server error: empty session";
    FUNCEND;
    return -1;
  }

  if (!peer_addr) {
    *err_code = 500;
    *reason = (const uint8_t *)"Server error: empty peer addr";
    FUNCEND;
    return -1;
  }

  if (!get_relay_socket(a, peer_addr->ss.sa_family)) {
    *err_code = 500;
    *reason = (const uint8_t *)"Server error: no relay connection created";
    FUNCEND;
    return -1;
  }

  tcp_connection *tc = get_tcp_connection_by_peer(a, peer_addr);
  if (tc) {
    *err_code = 446;
    FUNCEND;
    return -1;
  }

  tc = create_tcp_connection(server->id, a, tid, peer_addr, err_code);
  if (!tc) {
    if (!(*err_code)) {
      *err_code = 500;
      *reason = (const uint8_t *)"Server error: TCP connection object creation failed";
    }
    FUNCEND;
    return -1;
  } else if (*err_code) {
    delete_tcp_connection(tc);
    FUNCEND;
    return -1;
  }

  IOA_EVENT_DEL(tc->peer_conn_timeout);
  tc->peer_conn_timeout = set_ioa_timer(server->e, TCP_PEER_CONN_TIMEOUT, 0, tcp_peer_conn_timeout_handler, tc, 0,
                                        "tcp_peer_conn_timeout_handler");

  ioa_socket_handle tcs = ioa_create_connecting_tcp_relay_socket(get_relay_socket(a, peer_addr->ss.sa_family),
                                                                 peer_addr, tcp_peer_connection_completed_callback, tc);
  if (!tcs) {
    delete_tcp_connection(tc);
    *err_code = 500;
    *reason = (const uint8_t *)"Server error: TCP relay socket for connection cannot be created";
    FUNCEND;
    return -1;
  }

  set_ioa_socket_buf_size(tcs, server->sock_buf_size);

  tc->state = TC_STATE_CLIENT_TO_PEER_CONNECTING;
  if (tc->peer_s != tcs) {
    IOA_CLOSE_SOCKET(tc->peer_s);
    tc->peer_s = tcs;
  }
  set_ioa_socket_sub_session(tc->peer_s, tc);

  FUNCEND;
  return 0;
}

static void tcp_peer_accept_connection(ioa_socket_handle s, void *arg) {
  if (s) {

    if (!arg) {
      close_ioa_socket(s);
      return;
    }

    ts_ur_super_session *ss = (ts_ur_super_session *)arg;
    turn_turnserver *server = (turn_turnserver *)(ss->server);

    if (!server) {
      close_ioa_socket(s);
      return;
    }

    FUNCSTART;

    allocation *a = &(ss->alloc);
    ioa_addr *peer_addr = get_remote_addr_from_ioa_socket(s);
    if (!peer_addr) {
      close_ioa_socket(s);
      FUNCEND;
      return;
    }

    tcp_connection *tc = get_tcp_connection_by_peer(a, peer_addr);
    if (tc) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "%s: peer data socket with this address already exist\n", __FUNCTION__);
      if (tc->peer_s != s) {
        close_ioa_socket(s);
      }
      FUNCEND;
      return;
    }

    if (!good_peer_addr(server, ss->realm_options.name, peer_addr, ss->id)) {
      char saddr[MAX_IOA_ADDR_STRING] = "";
      addr_to_string(peer_addr, saddr);
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "%s: an attempt to connect from a peer with forbidden address: %s\n",
                    __FUNCTION__, saddr);
      close_ioa_socket(s);
      FUNCEND;
      return;
    }

    if (!can_accept_tcp_connection_from_peer(a, peer_addr, server->server_relay)) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "%s: peer has no permission to connect\n", __FUNCTION__);
      close_ioa_socket(s);
      FUNCEND;
      return;
    }

    stun_tid tid;
    memset(&tid, 0, sizeof(stun_tid));
    int err_code = 0;
    tc = create_tcp_connection(server->id, a, &tid, peer_addr, &err_code);
    if (!tc) {
      if (err_code == 508) {
        TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "%s: TCP connection limit reached\n", __FUNCTION__);
      } else {
        TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "%s: cannot create TCP connection\n", __FUNCTION__);
      }
      close_ioa_socket(s);
      FUNCEND;
      return;
    }

    tc->state = TC_STATE_PEER_CONNECTED;
    tc->peer_s = s;

    set_ioa_socket_session(s, ss);
    set_ioa_socket_sub_session(s, tc);
    set_ioa_socket_buf_size(s, server->sock_buf_size);

    if (register_callback_on_ioa_socket(server->e, s, IOA_EV_READ, tcp_peer_input_handler, tc, 1) < 0) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "%s: cannot set TCP peer data input callback\n", __FUNCTION__);
      IOA_CLOSE_SOCKET(tc->peer_s);
      tc->state = TC_STATE_UNKNOWN;
      FUNCEND;
      return;
    }

    IOA_EVENT_DEL(tc->conn_bind_timeout);
    tc->conn_bind_timeout = set_ioa_timer(server->e, TCP_CONN_BIND_TIMEOUT, 0, tcp_conn_bind_timeout_handler, tc, 0,
                                          "tcp_conn_bind_timeout_handler");

    ioa_network_buffer_handle nbh = ioa_network_buffer_allocate(server->e);
    size_t len = ioa_network_buffer_get_size(nbh);

    stun_init_indication_str(STUN_METHOD_CONNECTION_ATTEMPT, ioa_network_buffer_data(nbh), &len);
    stun_attr_add_str(ioa_network_buffer_data(nbh), &len, STUN_ATTRIBUTE_CONNECTION_ID, (const uint8_t *)&(tc->id), 4);
    stun_attr_add_addr_str(ioa_network_buffer_data(nbh), &len, STUN_ATTRIBUTE_XOR_PEER_ADDRESS, peer_addr);

    ioa_network_buffer_set_size(nbh, len);

    maybe_add_software_attribute(server, nbh);

    if ((server->fingerprint) || ss->enforce_fingerprints) {
      size_t len = ioa_network_buffer_get_size(nbh);
      stun_attr_add_fingerprint_str(ioa_network_buffer_data(nbh), &len);
      ioa_network_buffer_set_size(nbh, len);
    }

    write_client_connection(server, ss, nbh, TTL_IGNORE, TOS_IGNORE);

    FUNCEND;
  }
}

static int handle_turn_connect(turn_turnserver *server, ts_ur_super_session *ss, stun_tid *tid, int *err_code,
                               const uint8_t **reason, uint16_t *unknown_attrs, uint16_t *ua_num,
                               ioa_net_data *in_buffer) {

  FUNCSTART;
  ioa_addr peer_addr;
  int peer_found = 0;
  addr_set_any(&peer_addr);
  allocation *a = get_allocation_ss(ss);

  if (!(ss->is_tcp_relay)) {
    *err_code = 403;
    *reason = (const uint8_t *)"Connect cannot be used with UDP relay";
  } else if (!is_allocation_valid(a)) {
    *err_code = 437;
  } else {

    stun_attr_ref sar =
        stun_attr_get_first_str(ioa_network_buffer_data(in_buffer->nbh), ioa_network_buffer_get_size(in_buffer->nbh));
    while (sar && (!(*err_code)) && (*ua_num < MAX_NUMBER_OF_UNKNOWN_ATTRS)) {
      const int attr_type = stun_attr_get_type(sar);
      switch (attr_type) {
        SKIP_ATTRIBUTES;
      case STUN_ATTRIBUTE_XOR_PEER_ADDRESS: {
        if (peer_found) {
          break;
        }
        if (!stun_attr_get_addr_str(ioa_network_buffer_data(in_buffer->nbh),
                                    ioa_network_buffer_get_size(in_buffer->nbh), sar, &peer_addr, NULL)) {
          *err_code = 400;
          *reason = (const uint8_t *)"Bad Peer Address";
        } else {
          if (!get_relay_socket(a, peer_addr.ss.sa_family)) {
            *err_code = 443;
            *reason = (const uint8_t *)"Peer Address Family Mismatch (2)";
          }

          peer_found = 1;
        }
        break;
      }
      default:
        if (attr_type >= 0x0000 && attr_type <= 0x7FFF) {
          unknown_attrs[(*ua_num)++] = nswap16(attr_type);
        }
      };
      sar = stun_attr_get_next_covered_str(ioa_network_buffer_data(in_buffer->nbh),
                                           ioa_network_buffer_get_size(in_buffer->nbh), sar);
    }

    if (*ua_num > 0) {

      *err_code = 420;

    } else if (*err_code) {

      ;

    } else if (!peer_found) {

      *err_code = 400;
      *reason = (const uint8_t *)"Where is Peer Address ?";

    } else {
      if (!good_peer_addr(server, ss->realm_options.name, &peer_addr, ss->id)) {
        *err_code = 403;
        *reason = (const uint8_t *)"Forbidden IP";
      } else {
        tcp_start_connection_to_peer(server, ss, tid, a, &peer_addr, err_code, reason);
      }
    }
  }

  FUNCEND;
  return 0;
}

static int handle_turn_connection_bind(turn_turnserver *server, ts_ur_super_session *ss, stun_tid *tid,
                                       int *resp_constructed, int *err_code, const uint8_t **reason,
                                       uint16_t *unknown_attrs, uint16_t *ua_num, ioa_net_data *in_buffer,
                                       ioa_network_buffer_handle nbh, int message_integrity, int can_resume) {

  allocation *a = get_allocation_ss(ss);

  const uint16_t method = STUN_METHOD_CONNECTION_BIND;

  if (ss->to_be_closed) {

    *err_code = 400;

  } else if (is_allocation_valid(a)) {

    *err_code = 400;
    *reason = (const uint8_t *)"CONNECTION_BIND cannot be issued after allocation";

  } else if (!is_stream_socket(get_ioa_socket_type(ss->client_socket))) {

    *err_code = 400;
    *reason = (const uint8_t *)"CONNECTION_BIND only possible with TCP/TLS";

  } else {
    tcp_connection_id id = 0;
    bool id_seen = false;

    stun_attr_ref sar =
        stun_attr_get_first_str(ioa_network_buffer_data(in_buffer->nbh), ioa_network_buffer_get_size(in_buffer->nbh));
    while (sar && (!(*err_code)) && (*ua_num < MAX_NUMBER_OF_UNKNOWN_ATTRS)) {
      const int attr_type = stun_attr_get_type(sar);
      switch (attr_type) {
        SKIP_ATTRIBUTES;
      case STUN_ATTRIBUTE_CONNECTION_ID: {
        if (id_seen) {
          break;
        }
        id_seen = true;
        if (stun_attr_get_len(sar) != 4) {
          *err_code = 400;
          *reason = (const uint8_t *)"Wrong Connection ID field format";
        } else {
          const uint8_t *value = stun_attr_get_value(sar);
          if (!value) {
            *err_code = 400;
            *reason = (const uint8_t *)"Wrong Connection ID field data";
          } else {
            memcpy(&id, value, sizeof(id)); // AS-IS encoding, no conversion to/from network byte order
          }
        }
      } break;
      default:
        if (attr_type >= 0x0000 && attr_type <= 0x7FFF) {
          unknown_attrs[(*ua_num)++] = nswap16(attr_type);
        }
      };
      sar = stun_attr_get_next_covered_str(ioa_network_buffer_data(in_buffer->nbh),
                                           ioa_network_buffer_get_size(in_buffer->nbh), sar);
    }

    if (*ua_num > 0) {

      *err_code = 420;

    } else if (*err_code) {

      ;

    } else {
      if (server->send_socket_to_relay) {
        const turnserver_id sid = (id & 0xFF000000) >> 24;
        ioa_socket_handle s = ss->client_socket;
        if (s && !ioa_socket_tobeclosed(s)) {
          ioa_socket_handle new_s = detach_ioa_socket(s);
          if (new_s) {
            if (server->send_socket_to_relay(sid, id, tid, new_s, message_integrity, RMT_CB_SOCKET, in_buffer,
                                             can_resume) < 0) {
              *err_code = 400;
              *reason = (const uint8_t *)"Wrong connection id";
            }
          } else {
            *err_code = 500;
          }
        } else {
          *err_code = 500;
        }
      } else {
        *err_code = 500;
      }
      ss->to_be_closed = true;
    }
  }

  if (!(*resp_constructed) && ss->client_socket && !ioa_socket_tobeclosed(ss->client_socket)) {

    if (!(*err_code)) {
      *err_code = 437;
    }

    size_t len = ioa_network_buffer_get_size(nbh);
    stun_init_error_response_str(method, ioa_network_buffer_data(nbh), &len, *err_code, *reason, tid,
                                 server->include_reason_string);
    ioa_network_buffer_set_size(nbh, len);

    *resp_constructed = 1;
  }

  return 0;
}

int turnserver_accept_tcp_client_data_connection(turn_turnserver *server, tcp_connection_id tcid, stun_tid *tid,
                                                 ioa_socket_handle s, int message_integrity, ioa_net_data *in_buffer,
                                                 int can_resume) {
  if (!server) {
    return -1;
  }

  FUNCSTART;

  tcp_connection *tc = NULL;
  ts_ur_super_session *ss = NULL;

  int err_code = 0;
  const uint8_t *reason = NULL;

  ioa_socket_handle s_to_delete = s;

  if (tcid && tid && s) {

    tc = get_tcp_connection_by_id(server->tcp_relay_connections, tcid);
    ioa_network_buffer_handle nbh = ioa_network_buffer_allocate(server->e);
    int resp_constructed = 0;
    if (!tc || (tc->state == TC_STATE_READY) || (tc->client_s)) {
      err_code = 400;
    } else {
      allocation *a = (allocation *)(tc->owner);
      if (!a || !(a->owner)) {
        err_code = 500;
      } else {
        ss = (ts_ur_super_session *)(a->owner);

        if (ss->to_be_closed || ioa_socket_tobeclosed(ss->client_socket)) {
          err_code = 404;
        } else {
          // Check security:
          int postpone_reply = 0;
          check_stun_auth(server, ss, tid, &resp_constructed, &err_code, &reason, in_buffer, nbh,
                          STUN_METHOD_CONNECTION_BIND, &message_integrity, &postpone_reply, can_resume);

          if (postpone_reply) {

            ioa_network_buffer_delete(server->e, nbh);
            return 0;

          } else if (!err_code) {
            tc->state = TC_STATE_READY;
            tc->client_s = s;
            s_to_delete = NULL;
            set_ioa_socket_session(s, ss);
            set_ioa_socket_sub_session(s, tc);
            set_ioa_socket_app_type(s, TCP_CLIENT_DATA_SOCKET);
            if (register_callback_on_ioa_socket(server->e, s, IOA_EV_READ, tcp_client_input_handler_rfc6062data, tc,
                                                1) < 0) {
              TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "%s: cannot set TCP client data input callback\n", __FUNCTION__);
              err_code = 500;
            } else {
              IOA_EVENT_DEL(tc->conn_bind_timeout);
            }
          }
        }
      }
    }

    if (tc) {
      get_and_clean_tcp_connection_by_id(server->tcp_relay_connections, tcid);
    }

    if (!resp_constructed) {
      if (!err_code) {
        size_t len = ioa_network_buffer_get_size(nbh);
        stun_init_success_response_str(STUN_METHOD_CONNECTION_BIND, ioa_network_buffer_data(nbh), &len, tid);
        ioa_network_buffer_set_size(nbh, len);
      } else {
        size_t len = ioa_network_buffer_get_size(nbh);
        stun_init_error_response_str(STUN_METHOD_CONNECTION_BIND, ioa_network_buffer_data(nbh), &len, err_code, NULL,
                                     tid, server->include_reason_string);
        ioa_network_buffer_set_size(nbh, len);
      }
    }

    maybe_add_software_attribute(server, nbh);

    if (message_integrity && ss) {
      size_t len = ioa_network_buffer_get_size(nbh);
      turn_attr_add_integrity_key_len_str(server->ct, ioa_network_buffer_data(nbh), &len, ss->hmackey,
                                          turn_session_hmackey_size(server, ss), ss->pwd, SHATYPE_DEFAULT);
      ioa_network_buffer_set_size(nbh, len);
    }

    if ((server->fingerprint) || (ss && (ss->enforce_fingerprints))) {
      size_t len = ioa_network_buffer_get_size(nbh);
      stun_attr_add_fingerprint_str(ioa_network_buffer_data(nbh), &len);
      ioa_network_buffer_set_size(nbh, len);
    }

    if (server->verbose) {
      log_method(ss, "CONNECTION_BIND", err_code, reason);
    }

    if (ss && !err_code) {
      send_data_from_ioa_socket_nbh(s, NULL, nbh, TTL_IGNORE, TOS_IGNORE, NULL);
      tcp_deliver_delayed_buffer(&(tc->ub_to_client), s, ss, server->e);
      IOA_CLOSE_SOCKET(s_to_delete);
      FUNCEND;
      return 0;
    } else {
      /* Just to set the necessary structures for the packet sending: */
      if (register_callback_on_ioa_socket(server->e, s, IOA_EV_READ, NULL, NULL, 1) < 0) {
        TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "%s: cannot set TCP tmp client data input callback\n", __FUNCTION__);
        ioa_network_buffer_delete(server->e, nbh);
      } else {
        send_data_from_ioa_socket_nbh(s, NULL, nbh, TTL_IGNORE, TOS_IGNORE, NULL);
      }
    }
  }

  IOA_CLOSE_SOCKET(s_to_delete);

  FUNCEND;
  return -1;
}

/* <<== RFC 6062 */

static int handle_turn_channel_bind(turn_turnserver *server, ts_ur_super_session *ss, stun_tid *tid,
                                    int *resp_constructed, int *err_code, const uint8_t **reason,
                                    uint16_t *unknown_attrs, uint16_t *ua_num, ioa_net_data *in_buffer,
                                    ioa_network_buffer_handle nbh) {

  FUNCSTART;
  uint16_t chnum = 0;
  ioa_addr peer_addr;
  addr_set_any(&peer_addr);
  allocation *a = get_allocation_ss(ss);
  int addr_found = 0;

  if (ss->is_tcp_relay) {
    *err_code = 403;
    *reason = (const uint8_t *)"Channel bind cannot be used with TCP relay";
  } else if (!is_allocation_valid(a)) {
    *err_code = 437;
    *reason = (const uint8_t *)"Allocation Mismatch";
  } else {

    stun_attr_ref sar =
        stun_attr_get_first_str(ioa_network_buffer_data(in_buffer->nbh), ioa_network_buffer_get_size(in_buffer->nbh));
    while (sar && (!(*err_code)) && (*ua_num < MAX_NUMBER_OF_UNKNOWN_ATTRS)) {
      const int attr_type = stun_attr_get_type(sar);
      switch (attr_type) {
        SKIP_ATTRIBUTES;
      case STUN_ATTRIBUTE_CHANNEL_NUMBER: {
        if (chnum) {
          chnum = 0;
          *err_code = 400;
          *reason = (const uint8_t *)"Channel number cannot be duplicated in this request";
          break;
        }
        chnum = stun_attr_get_channel_number(sar);
        if (!chnum) {
          *err_code = 400;
          *reason = (const uint8_t *)"Channel number cannot be zero in this request";
          break;
        }
      } break;
      case STUN_ATTRIBUTE_XOR_PEER_ADDRESS: {
        /* RFC 8489 Section 14: only the first occurrence of a repeated attribute needs
         * to be processed; duplicates may be ignored. Unlike CreatePermission, which
         * legitimately carries several peer addresses (RFC 8656 Section 9.2), a channel
         * binds to exactly one. */
        if (addr_found) {
          break;
        }

        stun_attr_get_addr_str(ioa_network_buffer_data(in_buffer->nbh), ioa_network_buffer_get_size(in_buffer->nbh),
                               sar, &peer_addr, NULL);

        if (!get_relay_socket(a, peer_addr.ss.sa_family)) {
          *err_code = 443;
          *reason = (const uint8_t *)"Peer Address Family Mismatch (3)";
        }

        if (addr_get_port(&peer_addr) == 0) {
          *err_code = 400;
          *reason = (const uint8_t *)"Empty port number in channel bind request";
        } else {
          addr_found = 1;
        }

        break;
      }
      default:
        if (attr_type >= 0x0000 && attr_type <= 0x7FFF) {
          unknown_attrs[(*ua_num)++] = nswap16(attr_type);
        }
      };
      sar = stun_attr_get_next_covered_str(ioa_network_buffer_data(in_buffer->nbh),
                                           ioa_network_buffer_get_size(in_buffer->nbh), sar);
    }

    if (*ua_num > 0) {

      *err_code = 420;

    } else if (*err_code) {

      ;

    } else if (!chnum || addr_any(&peer_addr) || !addr_found) {

      *err_code = 400;
      *reason = (const uint8_t *)"Bad channel bind request";

    } else if (!STUN_VALID_CHANNEL_BIND(chnum) && !(*server->rfc5766_channel_numbers && STUN_VALID_CHANNEL(chnum))) {

      *err_code = 400;
      *reason = (const uint8_t *)"Bad channel number";

    } else {

      ch_info *chn = allocation_get_ch_info(a, chnum);
      turn_permission_info *tinfo = NULL;

      if (chn) {
        if (!addr_eq(&peer_addr, &(chn->peer_addr))) {
          *err_code = 400;
          *reason = (const uint8_t *)"You cannot use the same channel number with different peer";
        } else {
          tinfo = (turn_permission_info *)(chn->owner);
          if (!tinfo) {
            *err_code = 500;
            *reason = (const uint8_t *)"Wrong permission info";
          } else {
            if (!addr_eq_no_port(&peer_addr, &(tinfo->addr))) {
              *err_code = 500;
              *reason = (const uint8_t *)"Wrong permission info and peer addr combination";
            } else if (chn->port != addr_get_port(&peer_addr)) {
              *err_code = 500;
              *reason = (const uint8_t *)"Wrong port number";
            }
          }
        }

      } else {

        chn = allocation_get_ch_info_by_peer_addr(a, &peer_addr);
        if (chn) {
          *err_code = 400;
          *reason = (const uint8_t *)"You cannot use the same peer with different channel number";
        } else {
          if (!good_peer_addr(server, ss->realm_options.name, &peer_addr, ss->id)) {
            *err_code = 403;
            *reason = (const uint8_t *)"Forbidden IP";
          } else {
            chn = allocation_get_new_ch_info(a, chnum, &peer_addr);
            if (!chn) {
              *err_code = 500;
              *reason = (const uint8_t *)"Cannot find channel data";
            } else {
              tinfo = (turn_permission_info *)(chn->owner);
              if (!tinfo) {
                *err_code = 500;
                *reason = (const uint8_t *)"Wrong turn permission info";
              }
            }
          }
        }
      }

      if (!(*err_code) && chn && tinfo) {

        if (update_channel_lifetime(ss, chn) < 0) {
          *err_code = 500;
          *reason = (const uint8_t *)"Cannot update channel lifetime (internal error)";
        } else if (register_multiplex_peer(server, ss, &peer_addr, err_code, reason) < 0) {
          ;
        } else {
          size_t len = ioa_network_buffer_get_size(nbh);
          stun_set_channel_bind_response_str(ioa_network_buffer_data(nbh), &len, tid, 0, NULL,
                                             server->include_reason_string);
          ioa_network_buffer_set_size(nbh, len);
          *resp_constructed = 1;

          if (!(ss->is_mobile)) {
            if (get_ioa_socket_type(ss->client_socket) == UDP_SOCKET ||
                get_ioa_socket_type(ss->client_socket) == TCP_SOCKET ||
                get_ioa_socket_type(ss->client_socket) == SCTP_SOCKET) {
              if (get_ioa_socket_type(get_relay_socket(&(ss->alloc), peer_addr.ss.sa_family)) == UDP_SOCKET) {
                chn->kernel_channel = CREATE_TURN_CHANNEL_KERNEL(
                    chn->chnum, get_ioa_socket_address_family(ss->client_socket), peer_addr.ss.sa_family,
                    (get_ioa_socket_type(ss->client_socket) == UDP_SOCKET ? IPPROTO_UDP : IPPROTO_TCP),
                    &(get_remote_addr_from_ioa_socket(ss->client_socket)->ss),
                    &(get_local_addr_from_ioa_socket(ss->client_socket)->ss),
                    &(get_local_addr_from_ioa_socket(get_relay_socket(&(ss->alloc), peer_addr.ss.sa_family))),
                    &(get_remote_addr_from_ioa_socket(get_relay_socket(&(ss->alloc), peer_addr.ss.sa_family))));
              }
            }
          }
        }
      }
    }
  }

  FUNCEND;
  return 0;
}

static int handle_turn_binding(turn_turnserver *server, ts_ur_super_session *ss, stun_tid *tid, int *resp_constructed,
                               int *err_code, const uint8_t **reason, uint16_t *unknown_attrs, uint16_t *ua_num,
                               ioa_net_data *in_buffer, ioa_network_buffer_handle nbh, int *origin_changed,
                               ioa_addr *response_origin, int *dest_changed, ioa_addr *response_destination,
                               uint32_t cookie, int old_stun) {

  FUNCSTART;
  bool change_ip = false;
  bool change_port = false;
  int padding = 0;
  int response_port_present = 0;
  uint16_t response_port = 0;
  const SOCKET_TYPE st = get_ioa_socket_type(ss->client_socket);
  int use_reflected_from = 0;

  /* Every incoming Binding request is counted here, exactly once; the matching
   * response/error is counted where the reply is actually sent out. */
  stun_report_binding(ss, STUN_PROMETHEUS_METRIC_TYPE_REQUEST);

  if (!(ss->client_socket)) {
    return -1;
  }

  *origin_changed = 0;
  *dest_changed = 0;

  stun_attr_ref sar =
      stun_attr_get_first_str(ioa_network_buffer_data(in_buffer->nbh), ioa_network_buffer_get_size(in_buffer->nbh));
  while (sar && (!(*err_code)) && (*ua_num < MAX_NUMBER_OF_UNKNOWN_ATTRS)) {
    const int attr_type = stun_attr_get_type(sar);
    switch (attr_type) {
    case OLD_STUN_ATTRIBUTE_PASSWORD:
      SKIP_ATTRIBUTES;
    case STUN_ATTRIBUTE_CHANGE_REQUEST:
      /*
       * This fix allows the client program from the Stuntman source to make STUN binding requests
       * to this server.
       *
       * It was provided by  John Selbie, from STUNTMAN project:
       *
       * "Here's the gist of the change. Stuntman comes with a STUN client library
       * and client program. The client program displays the mapped IP address and
       * port if it gets back a successful binding response.
       * It also interops with JSTUN, a Java implementation of STUN.
       * However, the JSTUN server refuses to respond to any binding request that
       * doesn't have a CHANGE-REQUEST attribute in it.
       * ... workaround is for the client to make a request with an empty CHANGE-REQUEST
       * attribute (neither the ip or port bit are set)."
       *
       */
      stun_attr_get_change_request_str(sar, &change_ip, &change_port);
      if ((!is_rfc5780(server)) && (change_ip || change_port)) {
        *err_code = 420;
        *reason = (const uint8_t *)"Unknown attribute: TURN server was configured without RFC 5780 support";
        break;
      }
      if (change_ip || change_port) {
        if (st != UDP_SOCKET) {
          *err_code = 400;
          *reason = (const uint8_t *)"Wrong request: applicable only to UDP protocol";
        }
      }
      break;
    case STUN_ATTRIBUTE_PADDING:
      if (response_port_present) {
        *err_code = 400;
        *reason = (const uint8_t *)"Wrong request format: you cannot use PADDING and RESPONSE_PORT together";
      } else if ((st != UDP_SOCKET) && (st != DTLS_SOCKET)) {
        *err_code = 400;
        *reason = (const uint8_t *)"Wrong request: padding applicable only to UDP and DTLS protocols";
      } else {
        padding = 1;
      }
      break;
    case STUN_ATTRIBUTE_RESPONSE_PORT:
      if (padding) {
        *err_code = 400;
        *reason = (const uint8_t *)"Wrong request format: you cannot use PADDING and RESPONSE_PORT together";
      } else if (st != UDP_SOCKET) {
        *err_code = 400;
        *reason = (const uint8_t *)"Wrong request: applicable only to UDP protocol";
      } else {
        const int rp = stun_attr_get_response_port_str(sar);
        if (rp >= 0) {
          response_port_present = 1;
          response_port = (uint16_t)rp;
        } else {
          *err_code = 400;
          *reason = (const uint8_t *)"Wrong response port format";
        }
      }
      break;
    case OLD_STUN_ATTRIBUTE_RESPONSE_ADDRESS:
      if (old_stun) {
        use_reflected_from = 1;
        stun_attr_get_addr_str(ioa_network_buffer_data(in_buffer->nbh), ioa_network_buffer_get_size(in_buffer->nbh),
                               sar, response_destination, response_destination);
      }
      break;
    default:
      if (attr_type >= 0x0000 && attr_type <= 0x7FFF) {
        unknown_attrs[(*ua_num)++] = nswap16(attr_type);
      }
    };
    sar = stun_attr_get_next_covered_str(ioa_network_buffer_data(in_buffer->nbh),
                                         ioa_network_buffer_get_size(in_buffer->nbh), sar);
  }

  if (*ua_num > 0) {
    *err_code = 420;
  } else if (!(*err_code) && ss->client_socket && get_remote_addr_from_ioa_socket(ss->client_socket)) {

    size_t len = ioa_network_buffer_get_size(nbh);
    if (stun_set_binding_response_str(ioa_network_buffer_data(nbh), &len, tid,
                                      get_remote_addr_from_ioa_socket(ss->client_socket), 0, NULL, cookie, old_stun,
                                      *server->stun_backward_compatibility, server->include_reason_string)) {

      addr_cpy(response_origin, get_local_addr_from_ioa_socket(ss->client_socket));

      *resp_constructed = 1;

      if (old_stun && use_reflected_from) {
        stun_attr_add_addr_str(ioa_network_buffer_data(nbh), &len, OLD_STUN_ATTRIBUTE_REFLECTED_FROM,
                               get_remote_addr_from_ioa_socket(ss->client_socket));
      }

      if (is_rfc5780(server) && (ss->client_socket)) {

        ioa_addr other_address;

        if (get_other_address(server, ss, &other_address) == 0) {

          addr_cpy(response_destination, get_remote_addr_from_ioa_socket(ss->client_socket));

          if (change_ip) {
            *origin_changed = 1;
            if (change_port) {
              addr_cpy(response_origin, &other_address);
            } else {
              const uint16_t old_port = addr_get_port(response_origin);
              addr_cpy(response_origin, &other_address);
              addr_set_port(response_origin, old_port);
            }
          } else if (change_port) {
            *origin_changed = 1;
            addr_set_port(response_origin, addr_get_port(&other_address));
          }

          if (old_stun) {
            stun_attr_add_addr_str(ioa_network_buffer_data(nbh), &len, OLD_STUN_ATTRIBUTE_SOURCE_ADDRESS,
                                   response_origin);
            stun_attr_add_addr_str(ioa_network_buffer_data(nbh), &len, OLD_STUN_ATTRIBUTE_CHANGED_ADDRESS,
                                   &other_address);
          } else {
            stun_attr_add_addr_str(ioa_network_buffer_data(nbh), &len, STUN_ATTRIBUTE_RESPONSE_ORIGIN, response_origin);
            stun_attr_add_addr_str(ioa_network_buffer_data(nbh), &len, STUN_ATTRIBUTE_OTHER_ADDRESS, &other_address);
          }

          if (response_port_present) {
            *dest_changed = 1;
            addr_set_port(response_destination, (int)response_port);
          }

          if (padding) {
            int mtu = get_local_mtu_ioa_socket(ss->client_socket);
            if (mtu < 68) {
              mtu = 1500;
            }

            mtu = (mtu >> 2) << 2;
            stun_attr_add_padding_str(ioa_network_buffer_data(nbh), &len, (uint16_t)mtu);
          }
        }
      }
    }
    ioa_network_buffer_set_size(nbh, len);
  }

  FUNCEND;
  return 0;
}

static int handle_turn_send(turn_turnserver *server, ts_ur_super_session *ss, int *err_code, const uint8_t **reason,
                            uint16_t *unknown_attrs, uint16_t *ua_num, ioa_net_data *in_buffer) {

  FUNCSTART;

  ioa_addr peer_addr;
  const uint8_t *value = NULL;
  int len = -1;
  int addr_found = 0;
  int set_df = 0;

  addr_set_any(&peer_addr);
  allocation *a = get_allocation_ss(ss);

  if (!server) {
    return -1;
  }

  if (ss->is_tcp_relay) {
    *err_code = 403;
    *reason = (const uint8_t *)"Send cannot be used with TCP relay";
  } else if (is_allocation_valid(a) && (in_buffer->recv_ttl != 0)) {

    stun_attr_ref sar =
        stun_attr_get_first_str(ioa_network_buffer_data(in_buffer->nbh), ioa_network_buffer_get_size(in_buffer->nbh));
    while (sar && (!(*err_code)) && (*ua_num < MAX_NUMBER_OF_UNKNOWN_ATTRS)) {
      const int attr_type = stun_attr_get_type(sar);
      switch (attr_type) {
        SKIP_ATTRIBUTES;
      case STUN_ATTRIBUTE_DONT_FRAGMENT:
        if (!(server->dont_fragment)) {
          unknown_attrs[(*ua_num)++] = nswap16(attr_type);
        } else {
          set_df = 1;
        }
        break;
      case STUN_ATTRIBUTE_XOR_PEER_ADDRESS: {
        /* RFC 8489 Section 14: only the first occurrence of a repeated attribute needs
         * to be processed; duplicates may be ignored. */
        if (!addr_found) {
          addr_found = 1;
          stun_attr_get_addr_str(ioa_network_buffer_data(in_buffer->nbh), ioa_network_buffer_get_size(in_buffer->nbh),
                                 sar, &peer_addr, NULL);
        }
      } break;
      case STUN_ATTRIBUTE_DATA: {
        /* RFC 8489 Section 14: only the first occurrence of a repeated attribute needs
         * to be processed; duplicates may be ignored. */
        if (len < 0) {
          len = stun_attr_get_len(sar);
          value = stun_attr_get_value(sar);
        }
      } break;
      default:
        if (attr_type >= 0x0000 && attr_type <= 0x7FFF) {
          unknown_attrs[(*ua_num)++] = nswap16(attr_type);
        }
      };
      sar = stun_attr_get_next_covered_str(ioa_network_buffer_data(in_buffer->nbh),
                                           ioa_network_buffer_get_size(in_buffer->nbh), sar);
    }

    if (*err_code) {
      ;
    } else if (*ua_num > 0) {

      *err_code = 420;

    } else if (!addr_any(&peer_addr) && addr_get_port(&peer_addr) != 0 && len >= 0) {

      turn_permission_info *tinfo = NULL;

      if (!(server->server_relay)) {
        tinfo = allocation_get_permission(a, &peer_addr);
      }

      if (tinfo || (server->server_relay)) {

        if (register_multiplex_peer(server, ss, &peer_addr, err_code, reason) < 0) {
          return 0;
        }

        ioa_socket_handle relay_s = get_relay_socket_ss(ss, peer_addr.ss.sa_family);
        set_df_on_ioa_socket(relay_s, set_df);

        ioa_network_buffer_handle nbh = in_buffer->nbh;
        if (value && len > 0) {
          const uint16_t offset = (uint16_t)(value - ioa_network_buffer_data(nbh));
          ioa_network_buffer_add_offset_size(nbh, offset, 0, len);
        } else {
          len = 0;
          ioa_network_buffer_set_size(nbh, len);
        }
        ioa_network_buffer_header_init(nbh);
        int skip = 0;
        send_data_from_ioa_socket_nbh(relay_s, &peer_addr, nbh, in_buffer->recv_ttl - 1, in_buffer->recv_tos, &skip);
        if (!skip) {
          ++(ss->peer_sent_packets);
          ss->peer_sent_bytes += len;
          turn_report_session_usage(ss, 0);
        }
        in_buffer->nbh = NULL;
      }

    } else {
      *err_code = 400;
      *reason = (const uint8_t *)"No address found";
    }
  }

  FUNCEND;
  return 0;
}

static int update_permission(ts_ur_super_session *ss, ioa_addr *peer_addr) {

  if (!ss || !peer_addr) {
    return -1;
  }

  allocation *a = get_allocation_ss(ss);

  turn_permission_info *tinfo = allocation_get_permission(a, peer_addr);

  if (!tinfo) {
    tinfo = allocation_add_permission(a, peer_addr);
  }

  if (!tinfo) {
    return -1;
  }

  if (update_turn_permission_lifetime(ss, tinfo, 0) < 0) {
    return -1;
  }

  ch_info *chn = get_turn_channel(tinfo, peer_addr);
  if (chn) {
    if (update_channel_lifetime(ss, chn) < 0) {
      return -1;
    }
  }

  return 0;
}

static int handle_turn_create_permission(turn_turnserver *server, ts_ur_super_session *ss, stun_tid *tid,
                                         int *resp_constructed, int *err_code, const uint8_t **reason,
                                         uint16_t *unknown_attrs, uint16_t *ua_num, ioa_net_data *in_buffer,
                                         ioa_network_buffer_handle nbh) {

  int ret = -1;

  int addr_found = 0;

  UNUSED_ARG(server);

  allocation *a = get_allocation_ss(ss);

  if (is_allocation_valid(a)) {

    {
      stun_attr_ref sar =
          stun_attr_get_first_str(ioa_network_buffer_data(in_buffer->nbh), ioa_network_buffer_get_size(in_buffer->nbh));

      while (sar && (!(*err_code)) && (*ua_num < MAX_NUMBER_OF_UNKNOWN_ATTRS)) {

        const int attr_type = stun_attr_get_type(sar);

        switch (attr_type) {

          SKIP_ATTRIBUTES;

        case STUN_ATTRIBUTE_XOR_PEER_ADDRESS: {

          ioa_addr peer_addr;
          addr_set_any(&peer_addr);

          stun_attr_get_addr_str(ioa_network_buffer_data(in_buffer->nbh), ioa_network_buffer_get_size(in_buffer->nbh),
                                 sar, &peer_addr, NULL);

          if (!get_relay_socket(a, peer_addr.ss.sa_family)) {
            *err_code = 443;
            *reason = (const uint8_t *)"Peer Address Family Mismatch (4)";
          } else if (!good_peer_addr(server, ss->realm_options.name, &peer_addr, ss->id)) {
            *err_code = 403;
            *reason = (const uint8_t *)"Forbidden IP";
          } else {
            addr_found++;
          }
        } break;
        default:
          if (attr_type >= 0x0000 && attr_type <= 0x7FFF) {
            unknown_attrs[(*ua_num)++] = nswap16(attr_type);
          }
        };
        sar = stun_attr_get_next_covered_str(ioa_network_buffer_data(in_buffer->nbh),
                                             ioa_network_buffer_get_size(in_buffer->nbh), sar);
      }
    }

    if (*ua_num > 0) {

      *err_code = 420;

    } else if (*err_code) {

      ;

    } else if (!addr_found) {

      *err_code = 400;
      *reason = (const uint8_t *)"No address found";

    } else {

      stun_attr_ref sar =
          stun_attr_get_first_str(ioa_network_buffer_data(in_buffer->nbh), ioa_network_buffer_get_size(in_buffer->nbh));

      while (sar) {

        const int attr_type = stun_attr_get_type(sar);

        switch (attr_type) {

          SKIP_ATTRIBUTES;

        case STUN_ATTRIBUTE_XOR_PEER_ADDRESS: {

          ioa_addr peer_addr;
          addr_set_any(&peer_addr);

          stun_attr_get_addr_str(ioa_network_buffer_data(in_buffer->nbh), ioa_network_buffer_get_size(in_buffer->nbh),
                                 sar, &peer_addr, NULL);

          ioa_addr exact_peer_addr = {0};
          addr_cpy(&exact_peer_addr, &peer_addr);
          addr_set_port(&peer_addr, 0);
          if (update_permission(ss, &peer_addr) < 0) {
            *err_code = 500;
            *reason = (const uint8_t *)"Cannot update some permissions (critical server software error)";
          } else if (register_multiplex_peer(server, ss, &exact_peer_addr, err_code, reason) < 0) {
            ;
          }
        } break;
        default:;
        }

        sar = stun_attr_get_next_covered_str(ioa_network_buffer_data(in_buffer->nbh),
                                             ioa_network_buffer_get_size(in_buffer->nbh), sar);
      }

      if (*err_code == 0) {
        size_t len = ioa_network_buffer_get_size(nbh);
        stun_init_success_response_str(STUN_METHOD_CREATE_PERMISSION, ioa_network_buffer_data(nbh), &len, tid);
        ioa_network_buffer_set_size(nbh, len);

        ret = 0;
        *resp_constructed = 1;
      }
    }
  }

  return ret;
}

// AUTH ==>>

static int need_stun_authentication(turn_turnserver *server, ts_ur_super_session *ss) {
  UNUSED_ARG(ss);

  if (server) {
    switch (server->ct) {
    case TURN_CREDENTIALS_LONG_TERM:
      return 1;
    default:;
    };
  }

  return 0;
}

/* Fill `nonce` (at least NONCE_MAX_SIZE bytes) with the legacy random
 * challenge nonce: TURN_RANDOM_NONCE_LENGTH lowercase hex chars.
 *
 * Each snprintf is bounded by what is left of TURN_RANDOM_NONCE_SIZE, not of
 * the destination buffer: `%08lx` of a 64-bit draw is up to 16 chars and
 * `%04x` of a 32-bit draw is 8, so it is the bound that clips every write back
 * to the 16-char format. Bounding by the (larger) stateless-nonce buffer would
 * let those digits through and emit a 24-char nonce instead. */
static void generate_random_challenge_nonce(uint8_t *nonce) {
  if (TURN_RANDOM_SIZE == 8) {
    for (int i = 0; i < (NONCE_LENGTH_32BITS >> 1); i++) {
      uint8_t *s = nonce + 8 * i;
      const uint64_t rand = (uint64_t)turn_random_number();
      snprintf((char *)s, TURN_RANDOM_NONCE_SIZE - 8 * i, "%08lx", (unsigned long)rand);
    }
  } else {
    for (int i = 0; i < NONCE_LENGTH_32BITS; i++) {
      uint8_t *s = nonce + 4 * i;
      const uint32_t rand = (uint32_t)turn_random_number();
      snprintf((char *)s, TURN_RANDOM_NONCE_SIZE - 4 * i, "%04x", (unsigned int)rand);
    }
  }
}

static int create_challenge_response(ts_ur_super_session *ss, stun_tid *tid, int *resp_constructed, int *err_code,
                                     const uint8_t **reason, ioa_network_buffer_handle nbh, uint16_t method) {
  size_t len = ioa_network_buffer_get_size(nbh);
  const turn_turnserver *srv = (const turn_turnserver *)ss->server;
  stun_init_error_response_str(method, ioa_network_buffer_data(nbh), &len, *err_code, *reason, tid,
                               srv ? srv->include_reason_string : false);
  *resp_constructed = 1;
  /* strlen, not NONCE_MAX_SIZE - 1: the random nonce (TURN_RANDOM_NONCE_LENGTH
   * chars) and the stateless timestamp||MAC nonce
   * (TURN_STATELESS_NONCE_LENGTH) differ in length. */
  stun_attr_add_str(ioa_network_buffer_data(nbh), &len, STUN_ATTRIBUTE_NONCE, ss->nonce,
                    (int)strlen((char *)ss->nonce));
  char *realm = ss->realm_options.name;
  stun_attr_add_str(ioa_network_buffer_data(nbh), &len, STUN_ATTRIBUTE_REALM, (uint8_t *)realm,
                    (int)(strlen((char *)(realm))));

  if (ss->server) {
    turn_turnserver *server = (turn_turnserver *)ss->server;
    if (server->oauth) {
      const char *server_name = server->oauth_server_name;
      if (!(server_name && server_name[0])) {
        server_name = realm;
      }
      stun_attr_add_str(ioa_network_buffer_data(nbh), &len, STUN_ATTRIBUTE_THIRD_PARTY_AUTHORIZATION,
                        (const uint8_t *)(server_name), strlen(server_name));
    }
  }

  ioa_network_buffer_set_size(nbh, len);
  return 0;
}

/* The OAuth lookup has already verified integrity. Sign the rejection with
 * the presented key without installing it on the surviving allocation. */
static void reject_wrong_realm(turn_turnserver *server, ts_ur_super_session *ss, ioa_network_buffer_handle request,
                               uint16_t method, bool oauth, hmackey_t key, password_t pwd) {
  ioa_network_buffer_handle reply = ioa_network_buffer_allocate(server->e);
  if (!reply) {
    return;
  }
  stun_tid tid;
  const uint8_t *data = ioa_network_buffer_data(request);
  size_t len = ioa_network_buffer_get_size(request);
  stun_tid_from_message_str(data, len, &tid);
  const int error = method == STUN_METHOD_ALLOCATE ? 437 : 441;
  uint8_t *buf = ioa_network_buffer_data(reply);
  len = ioa_network_buffer_get_size(reply);
  stun_init_error_response_str(method, buf, &len, error, NULL, &tid, server->include_reason_string);
  ioa_network_buffer_set_size(reply, len);
  maybe_add_software_attribute(server, reply);
  len = ioa_network_buffer_get_size(reply);
  if (!turn_attr_add_integrity_key_len_str(server->ct, buf, &len, key, turn_auth_hmackey_size(server, oauth), pwd,
                                           SHATYPE_DEFAULT) ||
      ((server->fingerprint || ss->enforce_fingerprints) && !stun_attr_add_fingerprint_str(buf, &len))) {
    ioa_network_buffer_delete(server->e, reply);
    return;
  }
  ioa_network_buffer_set_size(reply, len);
  write_client_connection(server, ss, reply, TTL_IGNORE, TOS_IGNORE);
}

/* Decide after dispatch (including deferred authentication), when the reply
 * has been sent or discarded. Only a concrete continuation needs this tuple. */
static bool should_reap_unallocated_udp(const ts_ur_super_session *ss) {
  return ss && ss->client_socket && !ss->to_be_closed && !ioa_socket_tobeclosed(ss->client_socket) &&
         get_ioa_socket_type(ss->client_socket) == UDP_SOCKET && !is_allocation_valid(&ss->alloc) &&
         !ss->udp_auth_pending && !ss->udp_challenge_pending && !ss->mobile_resume_target;
}

static void finish_client_input(ts_ur_super_session *ss) {
  if (should_reap_unallocated_udp(ss)) {
    ss->to_be_closed = true;
  }
  if (ss->to_be_closed && ss->client_socket) {
    set_ioa_socket_tobeclosed(ss->client_socket);
  }
}

static void resume_processing_after_username_check(int success, turn_key_lookup_result key_lookup, int oauth,
                                                   uint64_t oauth_expiration_time, hmackey_t hmackey, password_t pwd,
                                                   turn_turnserver *server, uint64_t ctxkey, ioa_net_data *in_buffer,
                                                   uint8_t *realm) {

  if (server && in_buffer && in_buffer->nbh) {

    ts_ur_super_session *ss = get_session_from_map(server, (turnsession_id)ctxkey);
    if (ss && ss->client_socket) {
      ss->udp_auth_pending = false;
      ss->key_lookup_result = success ? TURN_KEY_LOOKUP_OK : key_lookup;

      if (server->oauth) {
        uint8_t hash[SHA256_DIGEST_LENGTH] = {0};
        if (oauth_token_hash(in_buffer->nbh, hash)) {
          stun_tid_from_message_str(ioa_network_buffer_data(in_buffer->nbh),
                                    ioa_network_buffer_get_size(in_buffer->nbh), &ss->oauth_lookup_tid);
          memcpy(ss->oauth_lookup_token_hash, hash, sizeof(hash));
          ss->oauth_lookup_done = true;
          ss->oauth_lookup_success = success != 0;
        }
      }

      /* Only a new Allocate may select a realm from its OAuth key. A mobility
       * Refresh runs on a temporary session already bound to the owner's realm. */
      const bool different_realm = success && realm && realm[0] && strcmp((char *)realm, ss->realm_options.name);
      const uint16_t method = different_realm ? stun_get_method_str(ioa_network_buffer_data(in_buffer->nbh),
                                                                    ioa_network_buffer_get_size(in_buffer->nbh))
                                              : 0;
      if (different_realm && (method != STUN_METHOD_ALLOCATE || is_allocation_valid(&ss->alloc) || ss->quota.charged)) {
        ss->oauth_lookup_done = false;
        reject_wrong_realm(server, ss, in_buffer->nbh, method, oauth, hmackey, pwd);
      } else {
        if (success) {
          memcpy(ss->hmackey, hmackey, sizeof(hmackey_t));
          ss->hmackey_set = 1;
          ss->oauth = oauth;
          ss->oauth_expiration_time = oauth_expiration_time;
          memcpy(ss->pwd, pwd, sizeof(password_t));
          if (different_realm) {
            get_realm_options_by_name((char *)realm, &ss->realm_options);
          }
        }
        read_client_connection(server, ss, in_buffer, 0, 0);
      }

      finish_client_input(ss);
      close_ioa_socket_after_processing_if_necessary(ss->client_socket);
    }
    /* The lookup owns the saved packet even if its session timed out while
     * authentication was in flight. */
    ioa_network_buffer_delete(server->e, in_buffer->nbh);
    in_buffer->nbh = NULL;
  }
}

static int check_stun_auth(turn_turnserver *server, ts_ur_super_session *ss, stun_tid *tid, int *resp_constructed,
                           int *err_code, const uint8_t **reason, ioa_net_data *in_buffer,
                           ioa_network_buffer_handle nbh, uint16_t method, int *message_integrity, int *postpone_reply,
                           int can_resume) {
  uint8_t usname[STUN_MAX_USERNAME_SIZE + 1];
  uint8_t nonce[STUN_MAX_NONCE_SIZE + 1];
  uint8_t realm[STUN_MAX_REALM_SIZE + 1];
  size_t alen = 0;

  if (!need_stun_authentication(server, ss)) {
    return 0;
  }

  bool new_nonce = false;

  {
    bool generate_new_nonce = false;
    if (ss->nonce[0] == 0) {
      generate_new_nonce = true;
      new_nonce = true;
    }

    if (*(server->stale_nonce)) {
      if (turn_time_before(ss->nonce_expiration_time, server->ctime)) {
        generate_new_nonce = true;
      }
    }

    if (generate_new_nonce) {

      bool need_random_nonce = true;

      if (turn_server_stateless_nonce_enabled(server)) {
        const ioa_addr *raddr = get_remote_addr_from_ioa_socket(ss->client_socket);
        if (raddr && turn_generate_stateless_nonce(server->stateless_nonce_key, server->stateless_nonce_key_size, raddr,
                                                   (uint32_t)server->ctime, (char *)ss->nonce, sizeof(ss->nonce))) {
          need_random_nonce = false;
        }
      }

      if (need_random_nonce) {
        generate_random_challenge_nonce(ss->nonce);
      }
      ss->nonce_expiration_time = server->ctime + *(server->stale_nonce);
    }
  }

  /* MESSAGE_INTEGRITY ATTR: */

  stun_attr_ref sar =
      stun_attr_get_first_by_type_str(ioa_network_buffer_data(in_buffer->nbh),
                                      ioa_network_buffer_get_size(in_buffer->nbh), STUN_ATTRIBUTE_MESSAGE_INTEGRITY);

  if (!sar) {
    *err_code = 401;
    return create_challenge_response(ss, tid, resp_constructed, err_code, reason, nbh, method);
  }

  {
    const int sarlen = stun_attr_get_len(sar);

    switch (sarlen) {
    case SHA1SIZEBYTES:
      break;
    case SHA256SIZEBYTES:
    case SHA384SIZEBYTES:
    case SHA512SIZEBYTES:
    default:
      *err_code = 401;
      return create_challenge_response(ss, tid, resp_constructed, err_code, reason, nbh, method);
    };
  }

  {

    /* REALM ATTR: */

    sar = stun_attr_get_first_covered_by_type_str(ioa_network_buffer_data(in_buffer->nbh),
                                                  ioa_network_buffer_get_size(in_buffer->nbh), STUN_ATTRIBUTE_REALM);

    if (!sar) {
      *err_code = 400;
      return -1;
    }

    alen = (size_t)stun_attr_get_len(sar);
    if (alen >= sizeof(realm)) {
      *err_code = 400;
      *reason = (const uint8_t *)"Realm is too long";
      return -1;
    }
    if (alen) {
      memcpy(realm, stun_attr_get_value(sar), alen);
    }
    realm[alen] = 0;

    if (!is_secure_string(realm, 0)) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "wrong realm: %s (session %018llu, %s)\n", (char *)realm,
                    (unsigned long long)(ss->id), __FUNCTION__);
      realm[0] = 0;
      *err_code = 400;
      return -1;
    }

    /* RFC 6062 Section 5.4: ConnectionBind carries the allocation's credentials,
     * so its REALM is checked against the session like every other method's. */
    if (strcmp((char *)realm, (char *)(ss->realm_options.name))) {
      if (!(ss->oauth)) {
        if (method == STUN_METHOD_ALLOCATE) {
          *err_code = 437;
          *reason = (const uint8_t *)"Allocation mismatch: wrong credentials: the realm value is incorrect";
        } else {
          *err_code = 441;
          *reason = (const uint8_t *)"Wrong credentials: the realm value is incorrect";
        }
        return -1;
      } else {
        memcpy(realm, ss->realm_options.name, sizeof(ss->realm_options.name));
      }
    }
  }

  /* USERNAME ATTR: */

  sar = stun_attr_get_first_covered_by_type_str(ioa_network_buffer_data(in_buffer->nbh),
                                                ioa_network_buffer_get_size(in_buffer->nbh), STUN_ATTRIBUTE_USERNAME);

  if (!sar) {
    *err_code = 400;
    return -1;
  }

  alen = (size_t)stun_attr_get_len(sar);
  if (alen >= sizeof(usname)) {
    *err_code = 400;
    *reason = (const uint8_t *)"User name is too long";
    return -1;
  }
  if (alen) {
    memcpy(usname, stun_attr_get_value(sar), alen);
  }
  usname[alen] = 0;

  if (!is_secure_string(usname, 1)) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "wrong username: %s (session %018llu, %s)\n", (char *)usname,
                  (unsigned long long)(ss->id), __FUNCTION__);
    usname[0] = 0;
    *err_code = 400;
    return -1;
  } else if (ss->username[0]) {
    if (strcmp((char *)ss->username, (char *)usname)) {
      if (ss->oauth) {
        /* Keep the current credentials until the token and its realm are verified. */
        if (!server->oauth || (method != STUN_METHOD_ALLOCATE && method != STUN_METHOD_REFRESH)) {
          ss->hmackey_set = 0;
          STRCPY(ss->username, usname);
        }
      } else {
        if (method == STUN_METHOD_ALLOCATE) {
          *err_code = 437;
          *reason = (const uint8_t *)"Allocation mismatch: wrong credentials";
        } else {
          *err_code = 441;
        }
        return -1;
      }
    }
  } else {
    STRCPY(ss->username, usname);
  }

  {
    /* NONCE ATTR: */

    sar = stun_attr_get_first_covered_by_type_str(ioa_network_buffer_data(in_buffer->nbh),
                                                  ioa_network_buffer_get_size(in_buffer->nbh), STUN_ATTRIBUTE_NONCE);

    if (!sar) {
      *err_code = 400;
      return -1;
    }

    alen = (size_t)stun_attr_get_len(sar);
    if (alen >= sizeof(nonce)) {
      *err_code = 400;
      *reason = (const uint8_t *)"Nonce is too long";
      return -1;
    }
    if (alen) {
      memcpy(nonce, stun_attr_get_value(sar), alen);
    }
    nonce[alen] = 0;

    /* Stale Nonce check: */

    if (new_nonce) {
      /* A fresh session has no nonce history. Without stateless nonces the
       * presented nonce cannot be valid (this session never issued one). With
       * them, the client may hold a nonce issued by the listener fast path or
       * by a since-closed challenge session: accept it if its MAC verifies for
       * this client address and its embedded issue timestamp is within the
       * nonce lifetime. */
      bool accepted = false;
      if (turn_server_stateless_nonce_enabled(server)) {
        if (!strcmp((char *)ss->nonce, (char *)nonce)) {
          accepted = true;
        } else {
          const ioa_addr *raddr = get_remote_addr_from_ioa_socket(ss->client_socket);
          uint32_t issued_at = 0;
          if (raddr && turn_check_stateless_nonce(server->stateless_nonce_key, server->stateless_nonce_key_size, raddr,
                                                  (uint32_t)server->ctime, turn_server_stateless_nonce_lifetime(server),
                                                  (const char *)nonce, &issued_at)) {
            STRCPY(ss->nonce, nonce);
            if (*(server->stale_nonce)) {
              /* Expire relative to the nonce's real issue time, matching what
               * the issuing challenge promised. */
              ss->nonce_expiration_time = (turn_time_t)issued_at + (turn_time_t)(*(server->stale_nonce));
            }
            accepted = true;
          }
        }
      }
      if (!accepted) {
        *err_code = 438;
        *reason = (const uint8_t *)"Wrong nonce";
        return create_challenge_response(ss, tid, resp_constructed, err_code, reason, nbh, method);
      }
    }

    if (strcmp((char *)ss->nonce, (char *)nonce)) {
      *err_code = 438;
      *reason = (const uint8_t *)"Stale nonce";
      return create_challenge_response(ss, tid, resp_constructed, err_code, reason, nbh, method);
    }
  }

  /* Allocate and Refresh must validate the presented OAuth token, including
   * after a MAC key has been cached on the session. The lookup is asynchronous;
   * its callback resumes this same packet once, identified by TID and token. */
  if (server->oauth && (method == STUN_METHOD_ALLOCATE || method == STUN_METHOD_REFRESH)) {
    const stun_attr_ref token = stun_attr_get_first_covered_by_type_str(ioa_network_buffer_data(in_buffer->nbh),
                                                                        ioa_network_buffer_get_size(in_buffer->nbh),
                                                                        STUN_ATTRIBUTE_OAUTH_ACCESS_TOKEN);
    if (ss->oauth || token) {
      if (!token || stun_attr_get_len(token) <= 0) {
        *err_code = 401;
        return create_challenge_response(ss, tid, resp_constructed, err_code, reason, nbh, method);
      }
      if (oauth_lookup_matches_request(ss, tid, in_buffer->nbh)) {
        ss->oauth_lookup_done = false;
        if (!ss->oauth_lookup_success) {
          *err_code = 401;
          return create_challenge_response(ss, tid, resp_constructed, err_code, reason, nbh, method);
        }
      } else {
        ss->oauth_lookup_done = false;
        if (can_resume) {
          (server->userkeycb)(server->id, server->ct, server->oauth, &(ss->oauth), usname, realm,
                              resume_processing_after_username_check, in_buffer, ss->id, postpone_reply);
          if (*postpone_reply) {
            return 0;
          }
        }
        *err_code = 401;
        return create_challenge_response(ss, tid, resp_constructed, err_code, reason, nbh, method);
      }
    }
  }
  if (ss->oauth && !oauth_remaining_lifetime(ss)) {
    *err_code = 401;
    return create_challenge_response(ss, tid, resp_constructed, err_code, reason, nbh, method);
  }

  /* Password */
  if (!(ss->hmackey_set) && (ss->pwd[0] == 0)) {
    if (can_resume) {
      (server->userkeycb)(server->id, server->ct, server->oauth, &(ss->oauth), usname, realm,
                          resume_processing_after_username_check, in_buffer, ss->id, postpone_reply);
      if (*postpone_reply) {
        return 0;
      }
    }

    switch (ss->key_lookup_result) {
    case TURN_KEY_LOOKUP_EXPIRED:
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR,
                    "credentials of user <%s> have expired (the time-limited username timestamp is in the past)\n",
                    (char *)usname);
      break;
    case TURN_KEY_LOOKUP_INTEGRITY_MISMATCH:
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR,
                    "credentials of user <%s> are wrong (message integrity does not match any auth secret)\n",
                    (char *)usname);
      break;
    default:
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "Cannot find credentials of user <%s>\n", (char *)usname);
      break;
    }
    if (server->auth_credential_failure_cb) {
      server->auth_credential_failure_cb(ss->key_lookup_result);
    }
    /* Reset so a later 401 that runs no fresh key lookup cannot report a stale cause. */
    ss->key_lookup_result = TURN_KEY_LOOKUP_NOT_FOUND;
    *err_code = 401;
    return create_challenge_response(ss, tid, resp_constructed, err_code, reason, nbh, method);
  }

  /* Check integrity */
  if (turn_check_message_integrity_by_key_len_str(
          server->ct, ioa_network_buffer_data(in_buffer->nbh), ioa_network_buffer_get_size(in_buffer->nbh), ss->hmackey,
          turn_session_hmackey_size(server, ss), ss->pwd, SHATYPE_DEFAULT) < 1) {

    if (can_resume) {
      (server->userkeycb)(server->id, server->ct, server->oauth, &(ss->oauth), usname, realm,
                          resume_processing_after_username_check, in_buffer, ss->id, postpone_reply);
      if (*postpone_reply) {
        return 0;
      }
    }

    TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "user %s credentials are incorrect (session %018llu, %s)\n", (char *)usname,
                  (unsigned long long)(ss->id), __FUNCTION__);
    if (server->auth_credential_failure_cb) {
      server->auth_credential_failure_cb(TURN_KEY_LOOKUP_INTEGRITY_MISMATCH);
    }
    *err_code = 401;
    return create_challenge_response(ss, tid, resp_constructed, err_code, reason, nbh, method);
  }

  if (ss->oauth && (method == STUN_METHOD_ALLOCATE || method == STUN_METHOD_REFRESH)) {
    STRCPY(ss->username, usname);
  }
  *message_integrity = 1;

  return 0;
}

//<<== AUTH

static void set_alternate_server(turn_server_addrs_list_t *asl, const ioa_addr *local_addr, size_t *counter,
                                 uint16_t method, stun_tid *tid, int *resp_constructed, int *err_code,
                                 const uint8_t **reason, ioa_network_buffer_handle nbh, const turn_turnserver *server) {
  if (asl && asl->size && local_addr) {

    size_t i;

    /* to prevent indefinite cycle: */

    for (i = 0; i < asl->size; ++i) {
      ioa_addr *addr = &(asl->addrs[i]);
      if (addr_eq(addr, local_addr)) {
        return;
      }
    }

    for (i = 0; i < asl->size; ++i) {
      if (*counter >= asl->size) {
        *counter = 0;
      }
      ioa_addr *addr = &(asl->addrs[*counter]);
      *counter += 1;
      if (addr->ss.sa_family == local_addr->ss.sa_family) {

        *err_code = 300;

        size_t len = ioa_network_buffer_get_size(nbh);
        stun_init_error_response_str(method, ioa_network_buffer_data(nbh), &len, *err_code, *reason, tid,
                                     server ? server->include_reason_string : false);
        *resp_constructed = 1;
        stun_attr_add_addr_str(ioa_network_buffer_data(nbh), &len, STUN_ATTRIBUTE_ALTERNATE_SERVER, addr);
        ioa_network_buffer_set_size(nbh, len);

        return;
      }
    }
  }
}

static void apply_origin_realm(ts_ur_super_session *ss, const realm_options_t *options) {
  if (strcmp(ss->realm_options.name, options->name) != 0) {
    /* A cached credential can only authenticate requests in its original realm. */
    ss->hmackey_set = 0;
    memset(ss->hmackey, 0, sizeof(ss->hmackey));
    memset(ss->pwd, 0, sizeof(ss->pwd));
  }
  ss->realm_options = *options;
}

static int handle_turn_command(turn_turnserver *server, ts_ur_super_session *ss, ioa_net_data *in_buffer,
                               ioa_network_buffer_handle nbh, int *resp_constructed, int can_resume) {

  stun_tid tid;
  int err_code = 0;
  const uint8_t *reason = NULL;
  int no_response = 0;
  int message_integrity = 0;

  if (!(ss->client_socket)) {
    return -1;
  }

  uint16_t unknown_attrs[MAX_NUMBER_OF_UNKNOWN_ATTRS] = {0};
  uint16_t ua_num = 0;
  const uint16_t method =
      stun_get_method_str(ioa_network_buffer_data(in_buffer->nbh), ioa_network_buffer_get_size(in_buffer->nbh));

  *resp_constructed = 0;

  stun_tid_from_message_str(ioa_network_buffer_data(in_buffer->nbh), ioa_network_buffer_get_size(in_buffer->nbh), &tid);

  if (stun_is_request_str(ioa_network_buffer_data(in_buffer->nbh), ioa_network_buffer_get_size(in_buffer->nbh))) {

    if ((method == STUN_METHOD_BINDING) && (*(server->no_stun))) {

      no_response = 1;
      if (server->verbose) {
        TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "STUN method 0x%x ignored (session %018llu, %s)\n", (unsigned int)method,
                      (unsigned long long)(ss->id), __FUNCTION__);
      }

    } else if ((method != STUN_METHOD_BINDING) && (*(server->stun_only))) {

      no_response = 1;
      if (server->verbose) {
        TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "STUN method 0x%x ignored (session %018llu, %s)\n", (unsigned int)method,
                      (unsigned long long)(ss->id), __FUNCTION__);
      }

    } else if ((method != STUN_METHOD_BINDING) || (*(server->secure_stun))) {

      if (method == STUN_METHOD_ALLOCATE) {

        allocation *a = get_allocation_ss(ss);
        if (is_allocation_valid(a)) {
          if (!stun_tid_equals(&(a->tid), &tid)) {
            err_code = 437;
            reason = (const uint8_t *)"Mismatched allocation: wrong transaction ID";
          }
        }

        if (!err_code) {
          const SOCKET_TYPE cst = get_ioa_socket_type(ss->client_socket);
          size_t *any_counter = &(server->as_counter);
          turn_server_addrs_list_t *asl = server->alternate_servers_list;

          /* UDP and DTLS clients share the UDP alternate-server list: DTLS is carried over UDP, and a
           * DTLS client redirected via ALTERNATE-SERVER keeps speaking DTLS to the new address. When the
           * UDP list is unset, DTLS falls through to the aux (self-balance) and TLS branches as before. */
          if (((cst == UDP_SOCKET) || (cst == DTLS_SOCKET)) && server->udp_alternate_servers_list &&
              server->udp_alternate_servers_list->size) {
            asl = server->udp_alternate_servers_list;
            any_counter = &(server->udp_as_counter);
          } else if ((cst == TCP_SOCKET) && server->tcp_alternate_servers_list &&
                     server->tcp_alternate_servers_list->size) {
            asl = server->tcp_alternate_servers_list;
            any_counter = &(server->tcp_as_counter);
          } else if (((cst == UDP_SOCKET) || (cst == DTLS_SOCKET)) && server->self_udp_balance &&
                     server->aux_servers_list && server->aux_servers_list->size) {
            asl = server->aux_servers_list;
            any_counter = &(server->as_counter);
          } else if (((cst == TLS_SOCKET) || (cst == DTLS_SOCKET) || (cst == TLS_SCTP_SOCKET)) &&
                     server->tls_alternate_servers_list && server->tls_alternate_servers_list->size) {
            asl = server->tls_alternate_servers_list;
            any_counter = &(server->tls_as_counter);
          }

          if (asl && asl->size) {
            TURN_MUTEX_LOCK(&(asl->m));
            set_alternate_server(asl, get_local_addr_from_ioa_socket(ss->client_socket), any_counter, method, &tid,
                                 resp_constructed, &err_code, &reason, nbh, server);
            TURN_MUTEX_UNLOCK(&(asl->m));
          }
        }
      }

      /* check that the realm is the same as in the original request */
      if (ss->origin_set) {
        stun_attr_ref sar = stun_attr_get_first_str(ioa_network_buffer_data(in_buffer->nbh),
                                                    ioa_network_buffer_get_size(in_buffer->nbh));

        bool origin_found = false;
        bool origin_seen = false;
        bool origin_nonempty = false;

        while (sar && !origin_seen) {
          if (stun_attr_get_type(sar) == STUN_ATTRIBUTE_ORIGIN) {
            origin_seen = true;
            const int sarlen = stun_attr_get_len(sar);
            if (sarlen > 0) {
              origin_nonempty = true;
              char *o = (char *)turn_malloc(sarlen + 1);
              memcpy(o, stun_attr_get_value(sar), sarlen);
              o[sarlen] = 0;
              char *corigin = (char *)turn_malloc(STUN_MAX_ORIGIN_SIZE + 1);
              corigin[0] = 0;
              if (get_canonic_origin(o, corigin, STUN_MAX_ORIGIN_SIZE) < 0) {
                TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "Wrong origin format: %s (session %018llu, %s)\n", o,
                              (unsigned long long)(ss->id), __FUNCTION__);
              }
              if (!strncmp(ss->origin, corigin, STUN_MAX_ORIGIN_SIZE)) {
                origin_found = true;
              }
              free(corigin);
              free(o);
            }
          }
          sar = stun_attr_get_next_covered_str(ioa_network_buffer_data(in_buffer->nbh),
                                               ioa_network_buffer_get_size(in_buffer->nbh), sar);
        }

        if (server->check_origin && *(server->check_origin)) {
          if (ss->origin[0]) {
            if (!origin_found) {
              err_code = 441;
              reason = (const uint8_t *)"The origin attribute does not match the initial session origin value";
              if (server->verbose) {
                // STUN_METHOD_STR_MAX=32
                char smethod[32];
                stun_method_str(method, smethod);
                log_method(ss, smethod, err_code, reason);
              }
            }
          } else if (origin_nonempty) {
            err_code = 441;
            reason = (const uint8_t *)"The origin attribute is empty, does not match the initial session origin value";
            if (server->verbose) {
              // STUN_METHOD_STR_MAX=32
              char smethod[32];
              stun_method_str(method, smethod);
              log_method(ss, smethod, err_code, reason);
            }
          }
        }
      }

      if (!err_code && !ss->origin_set && method == STUN_METHOD_ALLOCATE) {
        realm_options_t options = ss->realm_options;
        stun_attr_ref sar = stun_attr_get_first_str(ioa_network_buffer_data(in_buffer->nbh),
                                                    ioa_network_buffer_get_size(in_buffer->nbh));

        bool origin_seen = false;

        while (sar && !origin_seen) {
          if (stun_attr_get_type(sar) == STUN_ATTRIBUTE_ORIGIN) {
            origin_seen = true;
            const int sarlen = stun_attr_get_len(sar);
            if (sarlen > 0) {
              char *o = (char *)turn_malloc(sarlen + 1);
              memcpy(o, stun_attr_get_value(sar), sarlen);
              o[sarlen] = 0;
              char *corigin = (char *)turn_malloc(STUN_MAX_ORIGIN_SIZE + 1);
              corigin[0] = 0;
              if (get_canonic_origin(o, corigin, STUN_MAX_ORIGIN_SIZE) < 0) {
                TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "Wrong origin format: %s (session %018llu, %s)\n", o,
                              (unsigned long long)(ss->id), __FUNCTION__);
              }
              strncpy(ss->origin, corigin, STUN_MAX_ORIGIN_SIZE);
              free(corigin);
              free(o);
              get_realm_options_by_origin(ss->origin, &options);
            }
          }
          sar = stun_attr_get_next_covered_str(ioa_network_buffer_data(in_buffer->nbh),
                                               ioa_network_buffer_get_size(in_buffer->nbh), sar);
        }
        /* The lookup callback may have installed an OAuth key scoped to a
         * different realm. Preserve that pair only on replay of this request. */
        const bool oauth_replay = !can_resume && ss->oauth && ss->oauth_lookup_success &&
                                  oauth_lookup_matches_request(ss, &tid, in_buffer->nbh);
        if (!oauth_replay) {
          apply_origin_realm(ss, &options);
        }
        /* Note: ss->origin_set is intentionally NOT committed here. We pin the origin only
           after the request's MESSAGE-INTEGRITY validates (see post-auth block below). An
           unauthenticated first ALLOCATE could otherwise lock the session into a realm of
           the attacker's choice. Until auth succeeds, every request re-parses the origin. */
      }

      if (!err_code && !(*resp_constructed) && !no_response) {
        if (method == STUN_METHOD_CONNECTION_BIND) {
          ;
        } else if (!(*(server->mobility)) || (method != STUN_METHOD_REFRESH) ||
                   is_allocation_valid(get_allocation_ss(ss))) {
          int postpone_reply = 0;
          check_stun_auth(server, ss, &tid, resp_constructed, &err_code, &reason, in_buffer, nbh, method,
                          &message_integrity, &postpone_reply, can_resume);
          if (postpone_reply) {
            ss->udp_auth_pending =
                get_ioa_socket_type(ss->client_socket) == UDP_SOCKET && !is_allocation_valid(&ss->alloc);
            no_response = 1;
          }
          /* Pin origin only after the request was authenticated (MESSAGE-INTEGRITY validated). */
          if (!err_code && message_integrity && (method == STUN_METHOD_ALLOCATE)) {
            ss->origin_set = 1;
          }
        }
      }
    }

    if (!err_code && !(*resp_constructed) && !no_response) {

      switch (method) {

      case STUN_METHOD_ALLOCATE:

      {
        handle_turn_allocate(server, ss, &tid, resp_constructed, &err_code, &reason, unknown_attrs, &ua_num, in_buffer,
                             nbh);

        if (server->verbose) {
          log_method(ss, "ALLOCATE", err_code, reason);
        }

        break;
      }

      case STUN_METHOD_CONNECT:

        handle_turn_connect(server, ss, &tid, &err_code, &reason, unknown_attrs, &ua_num, in_buffer);

        if (server->verbose) {
          log_method(ss, "CONNECT", err_code, reason);
        }

        if (!err_code) {
          no_response = 1;
        }

        break;

      case STUN_METHOD_CONNECTION_BIND:

        handle_turn_connection_bind(server, ss, &tid, resp_constructed, &err_code, &reason, unknown_attrs, &ua_num,
                                    in_buffer, nbh, message_integrity, can_resume);

        if (server->verbose && err_code) {
          log_method(ss, "CONNECTION_BIND", err_code, reason);
        }

        break;

      case STUN_METHOD_REFRESH:

        handle_turn_refresh(server, ss, &tid, resp_constructed, &err_code, &reason, unknown_attrs, &ua_num, in_buffer,
                            nbh, message_integrity, &no_response, can_resume);

        if (server->verbose) {
          log_method(ss, "REFRESH", err_code, reason);
        }
        break;

      case STUN_METHOD_CHANNEL_BIND:

        handle_turn_channel_bind(server, ss, &tid, resp_constructed, &err_code, &reason, unknown_attrs, &ua_num,
                                 in_buffer, nbh);

        if (server->verbose) {
          log_method(ss, "CHANNEL_BIND", err_code, reason);
        }
        break;

      case STUN_METHOD_CREATE_PERMISSION:

        handle_turn_create_permission(server, ss, &tid, resp_constructed, &err_code, &reason, unknown_attrs, &ua_num,
                                      in_buffer, nbh);

        if (server->verbose) {
          log_method(ss, "CREATE_PERMISSION", err_code, reason);
        }
        break;

      case STUN_METHOD_BINDING:

      {
        int origin_changed = 0;
        ioa_addr response_origin;
        int dest_changed = 0;
        ioa_addr response_destination;

        handle_turn_binding(server, ss, &tid, resp_constructed, &err_code, &reason, unknown_attrs, &ua_num, in_buffer,
                            nbh, &origin_changed, &response_origin, &dest_changed, &response_destination, 0, 0);

        /* Padded replies reflect an unverified UDP source, including alternate-origin sends. */
        if (*resp_constructed && !err_code && !message_integrity && is_rfc5780(server) &&
            get_ioa_socket_type(ss->client_socket) == UDP_SOCKET &&
            stun_attr_get_first_covered_by_type_str(ioa_network_buffer_data(nbh), ioa_network_buffer_get_size(nbh),
                                                    STUN_ATTRIBUTE_PADDING) &&
            turn_server_unauthenticated_reply_suppressed(server, get_remote_addr_from_ioa_socket(ss->client_socket),
                                                         0)) {
          no_response = 1;
        }

        if (server->verbose && *(server->log_binding)) {
          log_method(ss, "BINDING", err_code, reason);
        }

        if (!no_response && *resp_constructed && !err_code && (origin_changed || dest_changed)) {

          if (server->verbose && *(server->log_binding)) {
            TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "RFC 5780 request successfully processed (session %018llu)\n",
                          (unsigned long long)(ss->id));
          }

          maybe_add_software_attribute(server, nbh);

          send_turn_message_to(server, nbh, &response_origin, &response_destination);
          stun_report_binding(ss, STUN_PROMETHEUS_METRIC_TYPE_RESPONSE);
          no_response = 1;
        }

        break;
      }
      default:
        TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "Unsupported STUN request received, method 0x%x (session %018llu)\n",
                      (unsigned int)method, (unsigned long long)(ss->id));
      };
    }

  } else if (stun_is_indication_str(ioa_network_buffer_data(in_buffer->nbh),
                                    ioa_network_buffer_get_size(in_buffer->nbh))) {

    no_response = 1;
    const int postpone = 0;

    if (!postpone && !err_code) {

      switch (method) {

      case STUN_METHOD_BINDING:
        // ICE ?
        break;

      case STUN_METHOD_SEND:

        handle_turn_send(server, ss, &err_code, &reason, unknown_attrs, &ua_num, in_buffer);

        if (eve(server->verbose)) {
          log_method(ss, "SEND", err_code, reason);
        }

        break;

      case STUN_METHOD_DATA:

        err_code = 403;

        if (eve(server->verbose)) {
          log_method(ss, "DATA", err_code, reason);
        }

        break;

      default:
        if (server->verbose) {
          TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "Unsupported STUN indication received: method 0x%x (session %018llu)\n",
                        (unsigned int)method, (unsigned long long)(ss->id));
        }
      }
    };

  } else {

    no_response = 1;

    if (server->verbose) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "Wrong STUN message received (session %018llu)\n",
                    (unsigned long long)(ss->id));
    }
  }

  if (ss->to_be_closed || !(ss->client_socket) || ioa_socket_tobeclosed(ss->client_socket)) {
    return 0;
  }

  if (ua_num > 0 && nbh) {

    err_code = 420;

    size_t len = ioa_network_buffer_get_size(nbh);
    stun_init_error_response_str(method, ioa_network_buffer_data(nbh), &len, err_code, NULL, &tid,
                                 server->include_reason_string);

    stun_attr_add_str(ioa_network_buffer_data(nbh), &len, STUN_ATTRIBUTE_UNKNOWN_ATTRIBUTES,
                      (const uint8_t *)unknown_attrs, (ua_num * 2));

    ioa_network_buffer_set_size(nbh, len);

    *resp_constructed = 1;
  }
  if (!err_code && !(*resp_constructed) && !no_response) {
    err_code = 400;
  }

  const bool udp_socket = get_ioa_socket_type(ss->client_socket) == UDP_SOCKET;
  if (err_code == 401 && !no_response && udp_socket) {
    if (server->unauthenticated_401_request_cb) {
      server->unauthenticated_401_request_cb();
    }
  }
  /* Charge 401 replies and unsigned preallocation errors. */
  if (err_code && !no_response && udp_socket &&
      (err_code == 401 || (!message_integrity && !is_allocation_valid(&ss->alloc)))) {
    if (turn_server_unauthenticated_reply_suppressed(server, get_remote_addr_from_ioa_socket(ss->client_socket),
                                                     err_code)) {
      no_response = 1;
    }
  }
  if (err_code == 401 && !no_response && udp_socket) {
    if (server->unauthenticated_401_response_cb) {
      server->unauthenticated_401_response_cb();
    }
  }

  if (!no_response) {

    if (!(*resp_constructed)) {

      if (!err_code) {
        err_code = 400;
      }

      size_t len = ioa_network_buffer_get_size(nbh);
      stun_init_error_response_str(method, ioa_network_buffer_data(nbh), &len, err_code, reason, &tid,
                                   server->include_reason_string);
      ioa_network_buffer_set_size(nbh, len);
      *resp_constructed = 1;
    }

    maybe_add_software_attribute(server, nbh);

    if (message_integrity) {
      size_t len = ioa_network_buffer_get_size(nbh);
      turn_attr_add_integrity_key_len_str(server->ct, ioa_network_buffer_data(nbh), &len, ss->hmackey,
                                          turn_session_hmackey_size(server, ss), ss->pwd, SHATYPE_DEFAULT);
      ioa_network_buffer_set_size(nbh, len);
    }

    if (method == STUN_METHOD_BINDING) {
      stun_report_binding(ss, err_code ? STUN_PROMETHEUS_METRIC_TYPE_ERROR : STUN_PROMETHEUS_METRIC_TYPE_RESPONSE);
    }

    if (err_code) {
      if (server->verbose) {
        log_method(ss, "message", err_code, reason);
      }
    }

  } else {
    *resp_constructed = 0;
  }

  /* A retry needs a stored nonce only if a stateful challenge was issued.
   * Merely generating a nonce during validation does not justify retention. */
  if (*resp_constructed && (err_code == 401 || err_code == 438) && ss->nonce[0] &&
      !turn_server_stateless_nonce_enabled(server) && get_ioa_socket_type(ss->client_socket) == UDP_SOCKET &&
      !is_allocation_valid(&ss->alloc)) {
    ss->udp_challenge_pending = true;
  }

  return 0;
}

static int handle_old_stun_command(turn_turnserver *server, ts_ur_super_session *ss, ioa_net_data *in_buffer,
                                   ioa_network_buffer_handle nbh, int *resp_constructed, uint32_t cookie) {

  stun_tid tid;
  int err_code = 0;
  const uint8_t *reason = NULL;
  int no_response = 0;

  uint16_t unknown_attrs[MAX_NUMBER_OF_UNKNOWN_ATTRS] = {0};
  uint16_t ua_num = 0;
  const uint16_t method =
      stun_get_method_str(ioa_network_buffer_data(in_buffer->nbh), ioa_network_buffer_get_size(in_buffer->nbh));

  *resp_constructed = 0;

  stun_tid_from_message_str(ioa_network_buffer_data(in_buffer->nbh), ioa_network_buffer_get_size(in_buffer->nbh), &tid);

  if (stun_is_request_str(ioa_network_buffer_data(in_buffer->nbh), ioa_network_buffer_get_size(in_buffer->nbh))) {

    if (method != STUN_METHOD_BINDING) {
      no_response = 1;
      if (server->verbose) {
        TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "%s: OLD STUN method 0x%x ignored\n", __FUNCTION__, (unsigned int)method);
      }
    }

    if (!err_code && !(*resp_constructed) && !no_response) {

      int origin_changed = 0;
      ioa_addr response_origin;
      int dest_changed = 0;
      ioa_addr response_destination;

      handle_turn_binding(server, ss, &tid, resp_constructed, &err_code, &reason, unknown_attrs, &ua_num, in_buffer,
                          nbh, &origin_changed, &response_origin, &dest_changed, &response_destination, cookie, 1);

      /* RFC 3489 Binding replies can reflect padded data from an unverified UDP source. */
      if (*resp_constructed && !err_code && is_rfc5780(server) &&
          get_ioa_socket_type(ss->client_socket) == UDP_SOCKET &&
          stun_attr_get_first_covered_by_type_str(ioa_network_buffer_data(nbh), ioa_network_buffer_get_size(nbh),
                                                  STUN_ATTRIBUTE_PADDING) &&
          turn_server_unauthenticated_reply_suppressed(server, get_remote_addr_from_ioa_socket(ss->client_socket), 0)) {
        no_response = 1;
      }

      if (server->verbose && *(server->log_binding)) {
        log_method(ss, "OLD BINDING", err_code, reason);
      }

      if (!no_response && *resp_constructed && !err_code && (origin_changed || dest_changed)) {

        if (server->verbose) {
          TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "RFC3489 CHANGE request successfully processed\n");
        }

        {
          const size_t oldsz = strlen(get_version(server));
          size_t newsz = (((oldsz) >> 2) + 1) << 2;
          uint8_t software[120] = {0};
          if (newsz > sizeof(software)) {
            newsz = sizeof(software);
          }
          memcpy(software, get_version(server), min(oldsz, sizeof(software)));
          size_t len = ioa_network_buffer_get_size(nbh);
          stun_attr_add_str(ioa_network_buffer_data(nbh), &len, OLD_STUN_ATTRIBUTE_SERVER, software, newsz);
          ioa_network_buffer_set_size(nbh, len);
        }

        send_turn_message_to(server, nbh, &response_origin, &response_destination);
        stun_report_binding(ss, STUN_PROMETHEUS_METRIC_TYPE_RESPONSE);

        no_response = 1;
      }
    }
  } else {

    no_response = 1;

    if (server->verbose) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "Wrong OLD STUN message received\n");
    }
  }

  if (ua_num > 0) {

    err_code = 420;

    size_t len = ioa_network_buffer_get_size(nbh);
    old_stun_init_error_response_str(method, ioa_network_buffer_data(nbh), &len, err_code, NULL, &tid, cookie,
                                     server->include_reason_string);

    stun_attr_add_str(ioa_network_buffer_data(nbh), &len, STUN_ATTRIBUTE_UNKNOWN_ATTRIBUTES,
                      (const uint8_t *)unknown_attrs, (ua_num * 2));

    ioa_network_buffer_set_size(nbh, len);

    *resp_constructed = 1;
  }

  if (!err_code && !(*resp_constructed) && !no_response) {
    err_code = 400;
  }
  if (err_code && !no_response && get_ioa_socket_type(ss->client_socket) == UDP_SOCKET &&
      !is_allocation_valid(&ss->alloc) &&
      turn_server_unauthenticated_reply_suppressed(server, get_remote_addr_from_ioa_socket(ss->client_socket),
                                                   err_code)) {
    no_response = 1;
  }

  if (!no_response) {

    if (!(*resp_constructed)) {

      if (!err_code) {
        err_code = 400;
      }

      size_t len = ioa_network_buffer_get_size(nbh);
      old_stun_init_error_response_str(method, ioa_network_buffer_data(nbh), &len, err_code, reason, &tid, cookie,
                                       server->include_reason_string);
      ioa_network_buffer_set_size(nbh, len);
      *resp_constructed = 1;
    }

    {
      const size_t oldsz = strlen(get_version(server));
      size_t newsz = (((oldsz) >> 2) + 1) << 2;
      uint8_t software[120] = {0};
      if (newsz > sizeof(software)) {
        newsz = sizeof(software);
      }
      memcpy(software, get_version(server), min(oldsz, sizeof(software)));
      size_t len = ioa_network_buffer_get_size(nbh);
      stun_attr_add_str(ioa_network_buffer_data(nbh), &len, OLD_STUN_ATTRIBUTE_SERVER, software, newsz);
      ioa_network_buffer_set_size(nbh, len);
    }

    if (method == STUN_METHOD_BINDING) {
      stun_report_binding(ss, err_code ? STUN_PROMETHEUS_METRIC_TYPE_ERROR : STUN_PROMETHEUS_METRIC_TYPE_RESPONSE);
    }

    if (err_code) {
      if (server->verbose) {
        log_method(ss, "OLD STUN message", err_code, reason);
      }
    }

  } else {
    *resp_constructed = 0;
  }

  return 0;
}

//////////////////////////////////////////////////////////////////

static int write_to_peerchannel(ts_ur_super_session *ss, uint16_t chnum, ioa_net_data *in_buffer) {

  int rc = 0;

  if (ss && (in_buffer->recv_ttl != 0)) {

    allocation *a = get_allocation_ss(ss);

    if (is_allocation_valid(a)) {

      ch_info *chn = allocation_get_ch_info(a, chnum);

      if (!chn) {
        return -1;
      }

      /* Cache relay socket and buffer-size lookups that were each called twice
       * per channel-data packet on the hot path. */
      ioa_socket_handle relay_s = get_relay_socket_ss(ss, chn->peer_addr.ss.sa_family);
      ioa_network_buffer_handle nbh = in_buffer->nbh;
      const size_t in_size = ioa_network_buffer_get_size(nbh);

      /* Channel packets are always sent with DF=0: */
      set_df_on_ioa_socket(relay_s, 0);

      ioa_network_buffer_add_offset_size(nbh, STUN_CHANNEL_HEADER_LENGTH, 0, in_size - STUN_CHANNEL_HEADER_LENGTH);

      ioa_network_buffer_header_init(nbh);

      int skip = 0;
      rc = send_data_from_ioa_socket_nbh(relay_s, &(chn->peer_addr), nbh, in_buffer->recv_ttl - 1, in_buffer->recv_tos,
                                         &skip);

      if (!skip && rc > -1) {
        ++(ss->peer_sent_packets);
        ss->peer_sent_bytes += in_size;
        turn_report_session_usage(ss, 0);
      }

      in_buffer->nbh = NULL;
    }
  }

  return rc;
}

static void client_input_handler(ioa_socket_handle s, int event_type, ioa_net_data *data, void *arg, int can_resume);
static void peer_input_handler(ioa_socket_handle s, int event_type, ioa_net_data *data, void *arg, int can_resume);

/////////////// Client actions /////////////////

int shutdown_client_connection(turn_turnserver *server, ts_ur_super_session *ss, int force, const char *reason) {

  FUNCSTART;

  if (!ss) {
    return -1;
  }

  if (!server) {
    return -1;
  }

  const SOCKET_TYPE socket_type = get_ioa_socket_type(ss->client_socket);

  turn_report_session_usage(ss, 1);

  allocation *alloc = get_allocation_ss(ss);
  if (!is_allocation_valid(alloc)) {
    force = 1;
  }

  /* A first-stage mobility close only suspends the session: it keeps the
   * allocation, relay socket, and mobility ticket alive for a later resume.
   * The allocation and bandwidth quota charge must stay held for as long as the
   * allocation remains resumable; releasing it here would let an authenticated
   * client disconnect and immediately re-allocate past --user-quota /
   * --total-quota. The charge is released only in the
   * final (2nd stage) teardown below. */
  if (!force && ss->is_mobile) {

    if (ss->client_socket && server->verbose) {

      char sraddr[MAX_IOA_ADDR_STRING] = "";
      char sladdr[MAX_IOA_ADDR_STRING] = "";
      addr_to_string(get_remote_addr_from_ioa_socket(ss->client_socket), sraddr);
      addr_to_string(get_local_addr_from_ioa_socket(ss->client_socket), sladdr);

      TURN_LOG_FUNC(
          TURN_LOG_LEVEL_INFO,
          "closed (1st stage), user <%s> realm <%s> origin <%s>, local %s, remote %s, reason: %s (session %018llu)\n",
          (char *)ss->username, (char *)ss->realm_options.name, (char *)ss->origin, sladdr, sraddr, reason,
          (unsigned long long)(ss->id));
    }

    IOA_CLOSE_SOCKET(ss->client_socket);

    FUNCEND;

    return 0;
  }

  /* Final teardown: the allocation is gone, so release its quota and bandwidth
   * charge now (a first-stage mobility close returned above without releasing). */
  quota_release(ss);
  dec_bps(ss);

  /* RFC 8016 mobility handoff: this session is being freed. If it is part of a
   * transition, unlink its peer so a surviving allocation session doesn't wait
   * on a dead pending resume (and vice versa). */
  if (ss->mobile_resume_target) {
    ts_ur_super_session *tgt = get_session_from_map(server, ss->mobile_resume_target);
    if (tgt && tgt->mobile_pending_resume == ss->id) {
      tgt->mobile_pending_resume = 0;
      tgt->mobile_transition_deadline = 0;
    }
    ss->mobile_resume_target = 0;
  }
  if (ss->mobile_pending_resume) {
    /* Final teardown is outside the session-map sweep. Close the pending
     * session now: it has no watchdog, and its original owner is going away. */
    ts_ur_super_session *pending_ss = get_session_from_map(server, ss->mobile_pending_resume);
    ss->mobile_pending_resume = 0;
    ss->mobile_transition_deadline = 0;
    if (pending_ss && pending_ss->mobile_resume_target == ss->id) {
      pending_ss->mobile_resume_target = 0;
      shutdown_client_connection(server, pending_ss, 1, "original allocation closed during mobility transition");
    }
  }

  if (eve(server->verbose)) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "closing session %p, client socket %p (socket session=%p)\n", ss,
                  ss->client_socket, get_ioa_socket_session(ss->client_socket));
  }

  if (server->disconnect) {
    server->disconnect(ss);
  }

  if (server->verbose) {

    char sraddr[MAX_IOA_ADDR_STRING] = "";
    char sladdr[MAX_IOA_ADDR_STRING] = "";
    addr_to_string(get_remote_addr_from_ioa_socket(ss->client_socket), sraddr);
    addr_to_string(get_local_addr_from_ioa_socket(ss->client_socket), sladdr);

    TURN_LOG_FUNC(
        TURN_LOG_LEVEL_INFO,
        "closed (2nd stage), user <%s> realm <%s> origin <%s>, local %s, remote %s, reason: %s (session %018llu)\n",
        (char *)ss->username, (char *)ss->realm_options.name, (char *)ss->origin, sladdr, sraddr, reason,
        (unsigned long long)(ss->id));
  }

  {
    if (server->multiplex_peer_mode) {
      /*
       * Remove all exact-peer demux entries for this session, then null out
       * shared socket pointers so IOA_CLOSE_SOCKET below is a no-op for them.
       */
      mp_deregister_session_peers(server->e, ss, 0);
      for (int af = AF_INET;; af = AF_INET6) {
        relay_endpoint_session *res = get_relay_session_ss(ss, af);
        if (res && res->s == mp_get_socket(server->e, af)) {
          res->s = NULL;
          res->owner = NULL;
        }
        if (af == AF_INET6) {
          break;
        }
      }
    }
    IOA_CLOSE_SOCKET(ss->client_socket);
    int i;
    for (i = 0; i < ALLOC_PROTOCOLS_NUMBER; ++i) {
      IOA_CLOSE_SOCKET(ss->alloc.relay_sessions[i].s);
    }
  }

  turn_server_remove_all_from_ur_map_ss(ss, socket_type);

  FUNCEND;

  return 0;
}

static void client_to_be_allocated_timeout_handler(ioa_engine_handle e, void *arg) {

  if (!arg) {
    return;
  }

  UNUSED_ARG(e);

  ts_ur_super_session *ss = (ts_ur_super_session *)arg;

  turn_turnserver *server = (turn_turnserver *)(ss->server);

  if (!server) {
    return;
  }

  FUNCSTART;

  int to_close = 0;

  ioa_socket_handle s = ss->client_socket;

  if (!s || ioa_socket_tobeclosed(s)) {
    to_close = 1;
  } else if (get_ioa_socket_type(s) == UDP_SOCKET && !is_allocation_valid(&ss->alloc)) {
    to_close = 1;
  } else {
    ioa_socket_handle rs4 = ss->alloc.relay_sessions[ALLOC_IPV4_INDEX].s;
    ioa_socket_handle rs6 = ss->alloc.relay_sessions[ALLOC_IPV6_INDEX].s;
    if ((!rs4 || ioa_socket_tobeclosed(rs4)) && (!rs6 || ioa_socket_tobeclosed(rs6))) {
      to_close = 1;
    } else if (ss->client_socket == NULL) {
      to_close = 1;
    } else if (!(ss->alloc.relay_sessions[ALLOC_IPV4_INDEX].lifetime_ev) &&
               !(ss->alloc.relay_sessions[ALLOC_IPV6_INDEX].lifetime_ev)) {
      to_close = 1;
    } else if (!(ss->to_be_allocated_timeout_ev)) {
      to_close = 1;
    }
  }

  if (to_close) {
    IOA_EVENT_DEL(ss->to_be_allocated_timeout_ev);
    shutdown_client_connection(server, ss, 1, "allocation watchdog determined stale session state");
  }

  FUNCEND;
}

static int write_client_connection(turn_turnserver *server, ts_ur_super_session *ss, ioa_network_buffer_handle nbh,
                                   int ttl, int tos) {

  FUNCSTART;

  if (!server) {
    return -1;
  }

  if (!(ss->client_socket)) {
    ioa_network_buffer_delete(server->e, nbh);
    FUNCEND;
    return -1;
  } else {

    if (eve(server->verbose)) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "%s: prepare to write to s %p\n", __FUNCTION__, ss->client_socket);
    }

    /* send_data_from_ioa_socket_nbh() may release nbh, so take its size first. */
    const uint32_t bytes = (uint32_t)ioa_network_buffer_get_size(nbh);

    int skip = 0;
    const int ret = send_data_from_ioa_socket_nbh(ss->client_socket, NULL, nbh, ttl, tos, &skip);

    if (!skip && ret > -1) {
      ++(ss->sent_packets);
      ss->sent_bytes += bytes;
      turn_report_session_usage(ss, 0);
    }

    FUNCEND;
    return ret;
  }
}

static void client_ss_allocation_timeout_handler(ioa_engine_handle e, void *arg) {

  UNUSED_ARG(e);

  if (!arg) {
    return;
  }

  relay_endpoint_session *rsession = (relay_endpoint_session *)arg;

  if (!(rsession->s)) {
    return;
  }

  ts_ur_super_session *ss = get_ioa_socket_session(rsession->s);
  if (!ss && rsession->owner) {
    ss = (ts_ur_super_session *)rsession->owner;
  }

  if (!ss) {
    return;
  }

  allocation *a = get_allocation_ss(ss);

  turn_turnserver *server = (turn_turnserver *)(ss->server);

  if (!server) {
    clear_allocation(a, get_ioa_socket_type(ss->client_socket));
    return;
  }

  FUNCSTART;

  const int family = get_ioa_socket_address_family(rsession->s);

  if (is_multiplex_peer_udp_relay(server, rsession->s)) {
    mp_deregister_session_peers(server->e, ss, family);
    IOA_EVENT_DEL(rsession->lifetime_ev);
    rsession->s = NULL;
    rsession->owner = NULL;
  } else {
    set_allocation_family_invalid(a, family);
  }

  if (!get_relay_socket(a, AF_INET) && !get_relay_socket(a, AF_INET6)) {
    /* The relay is gone: this is final allocation expiry, even for a mobile
     * session. A first-stage mobility close would retain a dead allocation
     * and leave its pending transition socket alive. */
    shutdown_client_connection(server, ss, 1, "allocation timeout");
  }

  FUNCEND;
}

static int create_relay_connection(turn_turnserver *server, ts_ur_super_session *ss, uint32_t lifetime,
                                   int address_family, uint8_t transport, int even_port, uint64_t in_reservation_token,
                                   uint64_t *out_reservation_token, int *err_code, const uint8_t **reason,
                                   accept_cb acb) {

  if (server && ss && ss->client_socket && !ioa_socket_tobeclosed(ss->client_socket)) {

    allocation *a = get_allocation_ss(ss);
    relay_endpoint_session *newelem = NULL;
    ioa_socket_handle rtcp_s = NULL;
    const bool multiplex_peer_udp = server->multiplex_peer_mode && transport == STUN_ATTRIBUTE_TRANSPORT_UDP_VALUE;

    if (multiplex_peer_udp && in_reservation_token) {
      *err_code = 400;
      *reason = (const uint8_t *)"Reservation tokens are not supported with multiplex-peer";
      return -1;
    }

    if (in_reservation_token) {

      ioa_socket_handle s = NULL;

      if ((get_ioa_socket_from_reservation(server->e, in_reservation_token, &s) < 0) || !s ||
          ioa_socket_tobeclosed(s)) {

        IOA_CLOSE_SOCKET(s);
        *err_code = 508;
        *reason = (const uint8_t *)"Cannot find reserved socket";
        return -1;
      }

      const int family = get_ioa_socket_address_family(s);

      newelem = get_relay_session_ss(ss, family);

      if (newelem->s != s) {

        IOA_CLOSE_SOCKET(newelem->s);

        memset(newelem, 0, sizeof(relay_endpoint_session));
        newelem->s = s;
      }

      addr_debug_print(server->verbose, get_local_addr_from_ioa_socket(newelem->s), "Local relay addr (RTCP)");

    } else {
      const int family = get_family(address_family, server->e, ss->client_socket);

      newelem = get_relay_session_ss(ss, family);

      if (newelem->s == mp_get_socket(server->e, family)) {
        newelem->s = NULL;
      } else {
        IOA_CLOSE_SOCKET(newelem->s);
      }

      memset(newelem, 0, sizeof(relay_endpoint_session));
      newelem->s = NULL;

      const int res = create_relay_ioa_sockets(server->e, ss->client_socket, address_family, transport, even_port,
                                               &(newelem->s), &rtcp_s, out_reservation_token, err_code, reason, acb, ss,
                                               server->multiplex_peer_mode);
      if (res < 0) {
        if (!(*err_code)) {
          *err_code = 508;
        }
        if (!(*reason)) {
          *reason = (const uint8_t *)"Cannot create socket";
        }
        if (multiplex_peer_udp && newelem->s == mp_get_socket(server->e, family)) {
          newelem->s = NULL;
        }
        IOA_CLOSE_SOCKET(newelem->s);
        IOA_CLOSE_SOCKET(rtcp_s);
        return -1;
      }
    }

    if (newelem->s) {
      set_ioa_socket_buf_size(newelem->s, server->sock_buf_size);
      newelem->owner = ss;
    }
    if (rtcp_s) {
      set_ioa_socket_buf_size(rtcp_s, server->sock_buf_size);
    }

    if (newelem->s == NULL) {
      IOA_CLOSE_SOCKET(rtcp_s);
      *err_code = 508;
      *reason = (const uint8_t *)"Cannot create relay socket";
      return -1;
    }

    if (rtcp_s) {
      if (out_reservation_token && *out_reservation_token) {
        /* OK */
      } else {
        IOA_CLOSE_SOCKET(newelem->s);
        IOA_CLOSE_SOCKET(rtcp_s);
        *err_code = 500;
        *reason = (const uint8_t *)"Wrong reservation tokens (internal error)";
        return -1;
      }
    }

    /* RFC6156: do not use DF when IPv6 is involved: */
    if ((get_ioa_socket_address_family(newelem->s) == AF_INET6) ||
        (get_ioa_socket_address_family(ss->client_socket) == AF_INET6)) {
      set_do_not_use_df(newelem->s);
    }

    if (get_ioa_socket_type(newelem->s) != TCP_SOCKET && !multiplex_peer_udp) {
      if (register_callback_on_ioa_socket(server->e, newelem->s, IOA_EV_READ, peer_input_handler, ss, 0) < 0) {
        IOA_CLOSE_SOCKET(newelem->s);
        IOA_CLOSE_SOCKET(rtcp_s);
        *err_code = 500;
        *reason = (const uint8_t *)"Wrong initialization (internal error)";
        return -1;
      }
    }

    if (lifetime < 1) {
      lifetime = STUN_DEFAULT_ALLOCATE_LIFETIME;
    } else if (lifetime > (uint32_t) * (server->max_allocate_lifetime)) {
      lifetime = (uint32_t) * (server->max_allocate_lifetime);
    }

    ioa_timer_handle ev = set_ioa_timer(server->e, lifetime, 0, client_ss_allocation_timeout_handler, newelem, 0,
                                        "client_ss_allocation_timeout_handler");
    set_allocation_lifetime_ev(a, server->ctime + lifetime, ev, get_ioa_socket_address_family(newelem->s));

    if (!multiplex_peer_udp) {
      set_ioa_socket_session(newelem->s, ss);
    }
  }

  return 0;
}

static int refresh_relay_connection(turn_turnserver *server, ts_ur_super_session *ss, uint32_t lifetime, int even_port,
                                    uint64_t in_reservation_token, uint64_t *out_reservation_token, int *err_code,
                                    int family) {

  UNUSED_ARG(even_port);
  UNUSED_ARG(in_reservation_token);
  UNUSED_ARG(out_reservation_token);
  UNUSED_ARG(err_code);

  allocation *a = get_allocation_ss(ss);

  if (server && ss && is_allocation_valid(a)) {

    if (lifetime < 1) {
      lifetime = 1;
    }

    ioa_timer_handle ev =
        set_ioa_timer(server->e, lifetime, 0, client_ss_allocation_timeout_handler, get_relay_session(a, family), 0,
                      "refresh_client_ss_allocation_timeout_handler");

    set_allocation_lifetime_ev(a, server->ctime + lifetime, ev, family);

    return 0;

  } else {
    return -1;
  }
}

static bool turn_should_report_request(uint16_t method, bool is_request) {
  if (!is_request) {
    return false;
  }
  return method == STUN_METHOD_ALLOCATE || method == STUN_METHOD_REFRESH || method == STUN_METHOD_CREATE_PERMISSION ||
         method == STUN_METHOD_CHANNEL_BIND || method == STUN_METHOD_CONNECT || method == STUN_METHOD_CONNECTION_BIND;
}

static int read_client_connection(turn_turnserver *server, ts_ur_super_session *ss, ioa_net_data *in_buffer,
                                  int can_resume, int count_usage) {

  FUNCSTART;

  if (!server || !ss || !in_buffer || !(ss->client_socket) || ss->to_be_closed ||
      ioa_socket_tobeclosed(ss->client_socket)) {
    FUNCEND;
    return -1;
  }

  /* RFC 8016 mobility handoff: this is the client's first packet on the new
   * 5-tuple after a resume. Complete the transition now — promote the allocation
   * onto this socket and process the packet against the allocation session.
   * Peer->client relayed traffic stayed on the old 5-tuple up to this point
   * (make-before-break); the client's activity here is what ends that window
   * (RFC 8016 uses the first Send/ChannelData as the trigger — we also promote
   * on control requests such as CreatePermission/ChannelBind so they are served
   * by the allocation rather than the pending session). */
  if (ss->mobile_resume_target) {
    ts_ur_super_session *promoted = mobile_complete_transition(server, ss);
    if (promoted) {
      ss = promoted;
    }
  }

  const int ret = (int)ioa_network_buffer_get_size(in_buffer->nbh);
  if (ret < 0) {
    FUNCEND;
    return -1;
  }
  /* Cross-TU helper that just reads buf->len; cache once and reuse instead of
   * calling four times per packet. */
  const size_t orig_blen = (size_t)ret;

  if (count_usage) {
    ++(ss->received_packets);
    ss->received_bytes += (uint32_t)orig_blen;
    turn_report_session_usage(ss, 0);
  }

  if (eve(server->verbose)) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "%s: data.buffer=%p, data.len=%ld\n", __FUNCTION__,
                  ioa_network_buffer_data(in_buffer->nbh), (long)orig_blen);
  }

  uint16_t chnum = 0;
  uint32_t old_stun_cookie = 0;

  size_t blen = orig_blen;
  const SOCKET_TYPE st = get_ioa_socket_type(ss->client_socket);
  const SOCKET_APP_TYPE sat = get_ioa_socket_app_type(ss->client_socket);
  const int is_padding_mandatory = is_stream_socket(st);

  if (sat == HTTP_CLIENT_SOCKET) {

    if (server->verbose) {
      ((char *)ioa_network_buffer_data(in_buffer->nbh))[ioa_network_buffer_get_size(in_buffer->nbh)] = 0;
      TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "%s: HTTP connection input: %s\n", __FUNCTION__,
                    (char *)ioa_network_buffer_data(in_buffer->nbh));
    }

    handle_http_echo(ss->client_socket);

  } else if (sat == HTTPS_CLIENT_SOCKET) {

    //???

  } else if (stun_is_channel_message_str(ioa_network_buffer_data(in_buffer->nbh), &blen, &chnum,
                                         is_padding_mandatory)) {

    if (ss->is_tcp_relay) {
      // Forbidden
      FUNCEND;
      return -1;
    }

    int rc = 0;

    if (blen <= orig_blen) {
      ioa_network_buffer_set_size(in_buffer->nbh, blen);
      rc = write_to_peerchannel(ss, chnum, in_buffer);
    }

    if (eve(server->verbose)) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "%s: wrote to peer %d bytes\n", __FUNCTION__, (int)rc);
    }

    FUNCEND;
    return 0;

  } else if (stun_is_command_message_full_check_str(ioa_network_buffer_data(in_buffer->nbh),
                                                    ioa_network_buffer_get_size(in_buffer->nbh), false,
                                                    &(ss->enforce_fingerprints))) {

    int resp_constructed = 0;

    const uint16_t method =
        stun_get_method_str(ioa_network_buffer_data(in_buffer->nbh), ioa_network_buffer_get_size(in_buffer->nbh));

    const int is_indication =
        stun_is_indication_str(ioa_network_buffer_data(in_buffer->nbh), ioa_network_buffer_get_size(in_buffer->nbh));
    const bool is_request =
        stun_is_request_str(ioa_network_buffer_data(in_buffer->nbh), ioa_network_buffer_get_size(in_buffer->nbh));

    /* Indications never produce a response, so skip the response buffer allocation. */
    ioa_network_buffer_handle nbh = is_indication ? NULL : ioa_network_buffer_allocate(server->e);

    handle_turn_command(server, ss, in_buffer, nbh, &resp_constructed, can_resume);

    if (turn_should_report_request(method, is_request)) {
      report_turn_session_info(server, ss, 0);
    }

    if (ss->to_be_closed || ioa_socket_tobeclosed(ss->client_socket)) {
      FUNCEND;
      ioa_network_buffer_delete(server->e, nbh);
      return 0;
    }

    if (resp_constructed) {

      if ((server->fingerprint) || ss->enforce_fingerprints) {
        size_t len = ioa_network_buffer_get_size(nbh);
        if (!stun_attr_add_fingerprint_str(ioa_network_buffer_data(nbh), &len)) {
          FUNCEND;
          ioa_network_buffer_delete(server->e, nbh);
          return -1;
        }
        ioa_network_buffer_set_size(nbh, len);
      }

      const int ret = write_client_connection(server, ss, nbh, TTL_IGNORE, TOS_IGNORE);

      FUNCEND;
      return ret;
    } else {
      ioa_network_buffer_delete(server->e, nbh);
      return 0;
    }

  } else if (old_stun_is_command_message_str(ioa_network_buffer_data(in_buffer->nbh),
                                             ioa_network_buffer_get_size(in_buffer->nbh), &old_stun_cookie) &&
             !(*(server->no_stun)) && *(server->rfc3489_compatibility)) {

    ioa_network_buffer_handle nbh = ioa_network_buffer_allocate(server->e);
    int resp_constructed = 0;

    handle_old_stun_command(server, ss, in_buffer, nbh, &resp_constructed, old_stun_cookie);

    if (resp_constructed) {

      const int ret = write_client_connection(server, ss, nbh, TTL_IGNORE, TOS_IGNORE);

      FUNCEND;
      return ret;
    } else {
      ioa_network_buffer_delete(server->e, nbh);
      return 0;
    }
  } else {
    const SOCKET_TYPE st = get_ioa_socket_type(ss->client_socket);
    if (is_stream_socket(st)) {
      if (is_http((char *)ioa_network_buffer_data(in_buffer->nbh), ioa_network_buffer_get_size(in_buffer->nbh))) {

        const char *proto = st == TLS_SOCKET ? "HTTPS" : "HTTP";

        if ((st == TCP_SOCKET) && (try_acme_redirect((char *)ioa_network_buffer_data(in_buffer->nbh),
                                                     ioa_network_buffer_get_size(in_buffer->nbh), server->acme_redirect,
                                                     ss->client_socket) == 0)) {
          ss->to_be_closed = true;
          return 0;
        } else if (*server->web_admin_listen_on_workers) {
          if (st == TLS_SOCKET) {
            set_ioa_socket_app_type(ss->client_socket, HTTPS_CLIENT_SOCKET);
            TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "%s: %s (%s %s) request: %zu\n", __FUNCTION__, proto,
                          get_ioa_socket_cipher(ss->client_socket), get_ioa_socket_ssl_method(ss->client_socket),
                          ioa_network_buffer_get_size(in_buffer->nbh));
            if (server->send_https_socket) {
              TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "%s socket to be detached: %p, st=%d, sat=%d\n", __FUNCTION__,
                            ss->client_socket, get_ioa_socket_type(ss->client_socket),
                            get_ioa_socket_app_type(ss->client_socket));
              ioa_socket_handle new_s = detach_ioa_socket(ss->client_socket);
              if (new_s) {
                TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "%s new detached socket: %p, st=%d, sat=%d\n", __FUNCTION__, new_s,
                              get_ioa_socket_type(new_s), get_ioa_socket_app_type(new_s));
                server->send_https_socket(new_s);
              }
              ss->to_be_closed = true;
            }
          } else {
            set_ioa_socket_app_type(ss->client_socket, HTTP_CLIENT_SOCKET);
            if (server->verbose) {
              TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "%s: %s request: %zu\n", __FUNCTION__, proto,
                            ioa_network_buffer_get_size(in_buffer->nbh));
            }
            handle_http_echo(ss->client_socket);
          }
          return 0;
        } else if (*server->respond_http_unsupported) {
          /* Our incoming connection is HTTP, but we are not serving the
           * admin site. Return a 400 response. */
          if (st == TLS_SOCKET) {
            TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "%s: %s (%s %s) returning 400 response: %zu\n", __FUNCTION__, proto,
                          get_ioa_socket_cipher(ss->client_socket), get_ioa_socket_ssl_method(ss->client_socket),
                          ioa_network_buffer_get_size(in_buffer->nbh));
            set_ioa_socket_app_type(ss->client_socket, HTTPS_CLIENT_SOCKET);
          } else {
            TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "%s: %s returning 400 response", __FUNCTION__, proto);
          }

          ioa_network_buffer_handle nbh_http = ioa_network_buffer_allocate(ss->client_socket->e);

          /* HTTP content */
          char *content = "HTTP not supported.\n";

          /* Measure length of content */
          const int content_length = strlen(content);

          /* Construct full response */
          char buffer[1024];
          snprintf(buffer, sizeof(buffer),
                   "HTTP/1.1 400 %s Not supported\r\nConnection: close\r\nContent-Type: "
                   "text/plain\r\nContent-Length: %d\r\n\r\n%s",
                   proto, content_length, content);

          ioa_network_buffer_set_size(nbh_http, strlen(buffer));
          memcpy(ioa_network_buffer_data(nbh_http), buffer, strlen(buffer));
          if (send_data_from_ioa_socket_nbh(ss->client_socket, NULL, nbh_http, TTL_IGNORE, TOS_IGNORE, NULL) < 0) {
            ss->to_be_closed = true;
          } else {
            turn_close_ioa_socket_after_flush(ss->client_socket);
          }
          return 0;
        } else {
          ss->to_be_closed = true;
          return 0;
        }
      }
    }
  }

  // Unrecognized message received, ignore it

  FUNCEND;
  return -1;
}

static int attach_socket_to_session(turn_turnserver *server, ioa_socket_handle s, ts_ur_super_session *ss) {

  int ret = -1;
  FUNCSTART;

  if (s && server && ss && !ioa_socket_tobeclosed(s)) {

    if (ss->client_socket != s) {

      /* Keep the allocation on its old socket until the new one is ready.
       * On failure the caller closes s and releases its pending slot. */
      if (register_callback_on_ioa_socket(server->e, s, IOA_EV_READ, client_input_handler, ss, 0) < 0) {
        return -1;
      }

      IOA_CLOSE_SOCKET(ss->client_socket);
      ss->client_socket = s;
      set_ioa_socket_session(s, ss);
    }

    ret = 0;
  }

  FUNCEND;
  return ret;
}

void turn_session_refresh_to_be_allocated_timeout(ts_ur_super_session *ss) {
  if (!ss || !ss->server || ss->to_be_closed) {
    return;
  }
  if (is_allocation_valid(&(ss->alloc))) {
    return;
  }

  turn_turnserver *server = (turn_turnserver *)ss->server;
  int at = TURN_MAX_ALLOCATE_TIMEOUT;
  if (*(server->stun_only)) {
    at = TURN_MAX_ALLOCATE_TIMEOUT_STUN_ONLY;
  }

  /* Keep the previous watchdog until its replacement is armed. */
  ioa_timer_handle next = set_ioa_timer(server->e, at, 0, client_to_be_allocated_timeout_handler, ss, 1,
                                        "client_to_be_allocated_timeout_handler");
  if (next) {
    IOA_EVENT_DEL(ss->to_be_allocated_timeout_ev);
    ss->to_be_allocated_timeout_ev = next;
  }
}

static int udp_pending_timeout(int configured) {
  return configured > 0 && configured < TURN_UDP_PENDING_TIMEOUT ? configured : TURN_UDP_PENDING_TIMEOUT;
}

int open_client_connection_session(turn_turnserver *server, struct socket_message *sm) {
  int ret = 0;
  FUNCSTART;
  if (!server) {
    return -1;
  }

  if (!(sm->s)) {
    return -1;
  }

  ts_ur_super_session *ss = create_new_ss(server);

  ss->client_socket = sm->s;

  if (register_callback_on_ioa_socket(server->e, ss->client_socket, IOA_EV_READ, client_input_handler, ss, 0) < 0) {
    ret = -1;
  }

  set_ioa_socket_session(ss->client_socket, ss);

  const bool udp = get_ioa_socket_type(ss->client_socket) == UDP_SOCKET;
  int at = TURN_MAX_ALLOCATE_TIMEOUT;
  if (*(server->stun_only)) {
    at = TURN_MAX_ALLOCATE_TIMEOUT_STUN_ONLY;
  } else if (ss->client_socket->dtls_half_open) {
    at = TURN_DTLS_HALF_OPEN_TIMEOUT;
  }

  if (udp) {
    at = udp_pending_timeout(at);
  }
  ss->to_be_allocated_timeout_ev = set_ioa_timer(server->e, at, 0, client_to_be_allocated_timeout_handler, ss, 1,
                                                 "client_to_be_allocated_timeout_handler");
  if (udp && (ret < 0 || !ss->to_be_allocated_timeout_ev || !sm->nd.nbh)) {
    /* Consume the socket like ordinary initial-packet teardown. The caller
     * still owns any unread network buffer. */
    shutdown_client_connection(server, ss, 1, "UDP session setup failed");
    sm->s = NULL;
    return 0;
  }

  if (sm->nd.nbh) {
    client_input_handler(ss->client_socket, IOA_EV_READ, &(sm->nd), ss, sm->can_resume);
    ioa_network_buffer_delete(server->e, sm->nd.nbh);
    sm->nd.nbh = NULL;

    /* The initial packet may have scheduled this brand-new session for
     * teardown (e.g. a stateless-nonce auth challenge, issue #1999). Nothing
     * later on this code path would reap it, so do it here; otherwise the
     * session would linger until the to-be-allocated timeout. */
    if ((ret == 0) && (ss->to_be_closed || ioa_socket_tobeclosed(ss->client_socket))) {
      shutdown_client_connection(server, ss, 0, "initial packet processing");
      FUNCEND;
      return 0;
    }
  }

  FUNCEND;

  return ret;
}

/////////////// io handlers ///////////////////

void turn_peer_input_handler(ioa_socket_handle s, int event_type, ioa_net_data *data, void *arg, int can_resume) {
  peer_input_handler(s, event_type, data, arg, can_resume);
}

static void peer_input_handler(ioa_socket_handle s, int event_type, ioa_net_data *in_buffer, void *arg,
                               int can_resume) {

  if (!(event_type & IOA_EV_READ) || !arg) {
    return;
  }

  if (in_buffer->recv_ttl == 0) {
    return;
  }

  UNUSED_ARG(can_resume);

  if (!s || ioa_socket_tobeclosed(s)) {
    return;
  }

  ts_ur_super_session *ss = (ts_ur_super_session *)arg;

  if (!ss) {
    return;
  }

  if (ss->to_be_closed) {
    return;
  }

  if (!(ss->client_socket) || ioa_socket_tobeclosed(ss->client_socket)) {
    return;
  }

  turn_turnserver *server = (turn_turnserver *)(ss->server);

  if (!server) {
    return;
  }

  relay_endpoint_session *elem = get_relay_session_ss(ss, get_ioa_socket_address_family(s));
  if (elem->s == NULL) {
    return;
  }

  const int offset = STUN_CHANNEL_HEADER_LENGTH;

  const int ilen =
      min((int)ioa_network_buffer_get_size(in_buffer->nbh), (int)(ioa_network_buffer_get_capacity_udp() - offset));
  if (ilen < 0) {
    return;
  }

  ++(ss->peer_received_packets);
  ss->peer_received_bytes += ilen;
  turn_report_session_usage(ss, 0);

  allocation *a = get_allocation_ss(ss);
  if (!is_allocation_valid(a)) {
    return;
  }

  uint16_t chnum = 0;

  ioa_network_buffer_handle nbh = NULL;

  turn_permission_info *tinfo = allocation_get_permission(a, &(in_buffer->src_addr));
  if (tinfo) {
    chnum = get_turn_channel_number(tinfo, &(in_buffer->src_addr));
  } else if (!(server->server_relay)) {
    return;
  }

  if (chnum) {

    size_t len = (size_t)(ilen);

    nbh = in_buffer->nbh;

    ioa_network_buffer_add_offset_size(nbh, 0, STUN_CHANNEL_HEADER_LENGTH,
                                       ioa_network_buffer_get_size(nbh) + STUN_CHANNEL_HEADER_LENGTH);

    ioa_network_buffer_header_init(nbh);

    const SOCKET_TYPE st = get_ioa_socket_type(ss->client_socket);
    const int do_padding = is_stream_socket(st);

    stun_init_channel_message_str(chnum, ioa_network_buffer_data(nbh), &len, len, do_padding);
    ioa_network_buffer_set_size(nbh, len);
    in_buffer->nbh = NULL;
    if (eve(server->verbose)) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "%s: send channel 0x%x\n", __FUNCTION__, (int)(chnum));
    }
  } else {

    size_t len = 0;

    nbh = ioa_network_buffer_allocate(server->e);
    stun_init_indication_str(STUN_METHOD_DATA, ioa_network_buffer_data(nbh), &len);
    stun_attr_add_str(ioa_network_buffer_data(nbh), &len, STUN_ATTRIBUTE_DATA, ioa_network_buffer_data(in_buffer->nbh),
                      (size_t)ilen);
    stun_attr_add_addr_str(ioa_network_buffer_data(nbh), &len, STUN_ATTRIBUTE_XOR_PEER_ADDRESS, &(in_buffer->src_addr));
    ioa_network_buffer_set_size(nbh, len);

    maybe_add_software_attribute(server, nbh);

    if ((server->fingerprint) || ss->enforce_fingerprints) {
      size_t len = ioa_network_buffer_get_size(nbh);
      stun_attr_add_fingerprint_str(ioa_network_buffer_data(nbh), &len);
      ioa_network_buffer_set_size(nbh, len);
    }
  }
  if (eve(server->verbose)) {
    uint16_t *t = (uint16_t *)ioa_network_buffer_data(nbh);
    TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "Send data: 0x%x\n", (int)(nswap16(t[0])));
  }

  write_client_connection(server, ss, nbh, in_buffer->recv_ttl - 1, in_buffer->recv_tos);
}

static void client_input_handler(ioa_socket_handle s, int event_type, ioa_net_data *data, void *arg, int can_resume) {

  if (!arg) {
    return;
  }

  UNUSED_ARG(s);
  UNUSED_ARG(event_type);

  ts_ur_super_session *ss = (ts_ur_super_session *)arg;

  turn_turnserver *server = (turn_turnserver *)ss->server;

  if (!server) {
    return;
  }

  if (ss->client_socket != s) {
    return;
  }

  /* One outstanding lookup per unallocated tuple. Retransmissions must
   * not replace pending credentials or restart the watchdog. */
  if (ss->udp_auth_pending) {
    return;
  }

  read_client_connection(server, ss, data, can_resume, 1);
  finish_client_input(ss);
}

///////////////////////////////////////////////////////////

void init_turn_server(turn_turnserver *server, turnserver_id id, int verbose, ioa_engine_handle e,
                      turn_credential_type ct, int fingerprint, dont_fragment_option_t dont_fragment,
                      get_user_key_cb userkeycb, check_new_allocation_quota_cb chquotacb,
                      release_allocation_quota_cb raqcb, ioa_addr *external_ip, bool *check_origin, bool *no_tcp_relay,
                      bool *no_udp_relay, vintp stale_nonce, vintp max_allocate_lifetime, vintp channel_lifetime,
                      vintp permission_lifetime, bool *stun_only, bool *no_stun, bool software_attribute,
                      bool *web_admin_listen_on_workers, turn_server_addrs_list_t *alternate_servers_list,
                      turn_server_addrs_list_t *tls_alternate_servers_list,
                      turn_server_addrs_list_t *tcp_alternate_servers_list,
                      turn_server_addrs_list_t *udp_alternate_servers_list, turn_server_addrs_list_t *aux_servers_list,
                      int self_udp_balance, bool *no_multicast_peers, bool *allow_loopback_peers,
                      ip_range_list_t *ip_whitelist, ip_range_list_t *ip_blacklist,
                      send_socket_to_relay_cb send_socket_to_relay, bool *secure_stun, bool *mobility, int server_relay,
                      send_turn_session_info_cb send_turn_session_info, send_https_socket_cb send_https_socket,
                      int sock_buf_size, allocate_bps_cb allocate_bps_func, int oauth, const char *oauth_server_name,
                      const char *acme_redirect, ALLOCATION_DEFAULT_ADDRESS_FAMILY allocation_default_address_family,
                      bool *log_binding, bool *stun_backward_compatibility, bool *rfc5766_channel_numbers,
                      bool *rfc3489_compatibility, bool *respond_http_unsupported, bool include_reason_string,
                      turn_ratelimit_mode *ratelimit_unauthorized_mode, vintp ratelimit_unauthorized_requests_per_sec) {

  if (!server) {
    return;
  }

  memset(server, 0, sizeof(turn_turnserver));

  server->e = e;
  server->id = id;
  server->ctime = turn_time();
  server->session_id_counter = 0;
  server->sessions_map = ur_map_create();
  server->tcp_relay_connections = ur_map_create();
  server->ct = ct;
  server->userkeycb = userkeycb;
  server->chquotacb = chquotacb;
  server->raqcb = raqcb;
  server->no_multicast_peers = no_multicast_peers;
  server->allow_loopback_peers = allow_loopback_peers;
  server->secure_stun = secure_stun;
  server->mobility = mobility;
  server->server_relay = server_relay;
  server->send_turn_session_info = send_turn_session_info;
  server->send_https_socket = send_https_socket;
  server->sock_buf_size = sock_buf_size;
  server->oauth = oauth;
  if (oauth) {
    server->oauth_server_name = oauth_server_name;
  }
  if (mobility) {
    server->mobile_connections_map = ur_map_create();
  }
  server->acme_redirect = acme_redirect;

  server->check_origin = check_origin;
  server->no_tcp_relay = no_tcp_relay;
  server->no_udp_relay = no_udp_relay;

  server->alternate_servers_list = alternate_servers_list;
  server->tls_alternate_servers_list = tls_alternate_servers_list;
  server->tcp_alternate_servers_list = tcp_alternate_servers_list;
  server->udp_alternate_servers_list = udp_alternate_servers_list;
  server->aux_servers_list = aux_servers_list;
  server->self_udp_balance = self_udp_balance;

  server->stale_nonce = stale_nonce;
  server->max_allocate_lifetime = max_allocate_lifetime;
  server->channel_lifetime = channel_lifetime;
  server->permission_lifetime = permission_lifetime;
  server->stun_only = stun_only;
  server->no_stun = no_stun;
  server->software_attribute = software_attribute;
  server->web_admin_listen_on_workers = web_admin_listen_on_workers;

  server->dont_fragment = dont_fragment;
  server->fingerprint = fingerprint;
  if (external_ip) {
    addr_cpy(&(server->external_ip), external_ip);
    server->external_ip_set = 1;
  }

  server->verbose = verbose;

  server->ip_whitelist = ip_whitelist;
  server->ip_blacklist = ip_blacklist;

  server->send_socket_to_relay = send_socket_to_relay;

  server->allocate_bps_func = allocate_bps_func;

  server->allocation_default_address_family = allocation_default_address_family;

  set_ioa_timer(server->e, 1, 0, timer_timeout_handler, server, 1, "timer_timeout_handler");

  server->log_binding = log_binding;

  server->stun_backward_compatibility = stun_backward_compatibility;

  server->rfc5766_channel_numbers = rfc5766_channel_numbers;

  server->rfc3489_compatibility = rfc3489_compatibility;

  server->respond_http_unsupported = respond_http_unsupported;

  server->include_reason_string = include_reason_string;

  server->is_draining = false;

  server->ratelimit_unauthorized_mode = ratelimit_unauthorized_mode;
  server->ratelimit_unauthorized_requests_per_sec = ratelimit_unauthorized_requests_per_sec;
}

ioa_engine_handle turn_server_get_engine(turn_turnserver *s) {
  if (s) {
    return s->e;
  }
  return NULL;
}

void set_disconnect_cb(turn_turnserver *server, int (*disconnect)(ts_ur_super_session *)) {
  server->disconnect = disconnect;
}

void set_unauthenticated_401_metric_cbs(turn_turnserver *server, unauthenticated_401_metric_cb request_cb,
                                        unauthenticated_401_metric_cb response_cb,
                                        unauthenticated_401_metric_cb dropped_response_cb) {
  if (server) {
    server->unauthenticated_401_request_cb = request_cb;
    server->unauthenticated_401_response_cb = response_cb;
    server->unauthenticated_401_dropped_response_cb = dropped_response_cb;
  }
}

void set_unauthenticated_reply_metric_cb(turn_turnserver *server, unauthenticated_reply_metric_cb cb) {
  if (server) {
    server->unauthenticated_reply_cb = cb;
  }
}

bool turn_server_unauthenticated_reply_suppressed(turn_turnserver *server, const ioa_addr *src, int err_code) {
  const turn_ratelimit_mode mode =
      server->ratelimit_unauthorized_mode ? *(server->ratelimit_unauthorized_mode) : TURN_RATELIMIT_OFF;
  turn_ratelimit_verdict verdict = TURN_RATELIMIT_SENT;

  if (mode != TURN_RATELIMIT_OFF && src) {
    const uint32_t limit = (uint32_t) * (server->ratelimit_unauthorized_requests_per_sec);
    bool first_drop = false;
    bool first_collision = false;
    if (ratelimit_consume_address(src, limit, &first_drop, &first_collision)) {
      verdict = (mode == TURN_RATELIMIT_ENFORCE) ? TURN_RATELIMIT_SUPPRESSED : TURN_RATELIMIT_WOULD_SUPPRESS;
    }

    if (first_drop || first_collision) {
      char raddr[INET6_ADDRSTRLEN + 1] = {0};
      addr_to_string_no_port(src, raddr);
      if (first_collision) {
        TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO,
                      "401 rate-limit bucket collision from %s, sharing active bucket budget for this window\n", raddr);
      }
      if (first_drop && verdict == TURN_RATELIMIT_WOULD_SUPPRESS) {
        TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO,
                      "unauthorized-response rate-limit would suppress from %s (error %d, limit %u/s), observe mode: "
                      "responses still sent for this window\n",
                      raddr, err_code, limit);
      } else if (first_drop && err_code == 401) {
        TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "401 rate-limit exceeded from %s, suppressing responses for this window\n",
                      raddr);
      } else if (first_drop) {
        TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO,
                      "unauthorized-response rate-limit exceeded from %s (error %d), suppressing responses for this "
                      "window\n",
                      raddr, err_code);
      }
    }
  }

  if (verdict == TURN_RATELIMIT_SUPPRESSED && err_code == 401 && server->unauthenticated_401_dropped_response_cb) {
    server->unauthenticated_401_dropped_response_cb();
  }
  if (server->unauthenticated_reply_cb) {
    server->unauthenticated_reply_cb(err_code, verdict);
  }
  return verdict == TURN_RATELIMIT_SUPPRESSED;
}

void set_auth_credential_failure_metric_cb(turn_turnserver *server, auth_credential_failure_metric_cb cb) {
  if (server) {
    server->auth_credential_failure_cb = cb;
  }
}

void set_stateless_nonce(turn_turnserver *server, bool *enabled, const uint8_t *key, size_t key_size) {
  if (server) {
    server->stateless_nonce = enabled;
    server->stateless_nonce_key = key;
    server->stateless_nonce_key_size = key_size;
  }
}

void turn_server_set_oauth_legacy_mac_key(turn_turnserver *server, bool *enabled) {
  if (server) {
    server->oauth_legacy_mac_key = enabled;
  }
}

bool turn_server_stateless_nonce_enabled(const turn_turnserver *server) {
  return server && server->stateless_nonce && *(server->stateless_nonce) && server->stateless_nonce_key &&
         server->stateless_nonce_key_size;
}

/* Maximum age of a presented stateless nonce. --stale-nonce=0 means "nonce
 * never goes stale" for an established session, but validating a nonce on a
 * fresh session still needs a finite bound, so fall back to the protocol
 * default. */
turn_time_t turn_server_stateless_nonce_lifetime(const turn_turnserver *server) {
  if (server && server->stale_nonce && (*(server->stale_nonce) > 0)) {
    return (turn_time_t)(*(server->stale_nonce));
  }
  return (turn_time_t)STUN_DEFAULT_NONCE_EXPIRATION_TIME;
}

//////////////////////////////////////////////////////////////////
