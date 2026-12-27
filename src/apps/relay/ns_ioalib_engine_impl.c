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

#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include "ns_turn_khash.h"
#include "ns_turn_server.h"
#include "ns_turn_session.h"
#include "ns_turn_utils.h"
#include <errno.h>

#include "apputils.h"
#include "stun_buffer.h"

#include "ns_ioalib_impl.h"

#include "mainrelay.h"
#include "prom_server.h"

#if TLS_SUPPORTED
#include <event2/bufferevent_ssl.h>
#endif

#include <event2/listener.h>

#include "ns_turn_openssl.h"

#if !defined(TURN_NO_HIREDIS)
#include "hiredis_libevent2.h"
#endif

#if !defined(TURN_NO_SCTP) && defined(TURN_SCTP_INCLUDE)
#include TURN_SCTP_INCLUDE
#endif

#include "dbdrivers/dbdriver.h"

/* Compilation test:
#if defined(IP_RECVTTL)
#undef IP_RECVTTL
#endif
#if defined(IPV6_RECVHOPLIMIT)
#undef IPV6_RECVHOPLIMIT
#endif
#if defined(IP_RECVTOS)
#undef IP_RECVTOS
#endif
#if defined(IPV6_RECVTCLASS)
#undef IPV6_RECVTCLASS
#endif
*/

#define MAX_ERRORS_IN_UDP_BATCH (1024)
#define MAX_SOCKET_RECVMMSG_BATCH IOA_UDP_RECVMMSG_MAX_BATCH

#if !defined(_MSC_VER) && defined(CMSG_SPACE)
#if defined(IP_PKTINFO)
#define TURN_UDP_SEND_IPV4_PKTINFO_CMSG_SZ CMSG_SPACE(sizeof(struct in_pktinfo))
#elif defined(IP_SENDSRCADDR)
#define TURN_UDP_SEND_IPV4_PKTINFO_CMSG_SZ CMSG_SPACE(sizeof(struct in_addr))
#else
#define TURN_UDP_SEND_IPV4_PKTINFO_CMSG_SZ 0
#endif
#if defined(IPV6_PKTINFO)
#define TURN_UDP_SEND_IPV6_PKTINFO_CMSG_SZ CMSG_SPACE(sizeof(struct in6_pktinfo))
#else
#define TURN_UDP_SEND_IPV6_PKTINFO_CMSG_SZ 0
#endif
#define TURN_UDP_SEND_PKTINFO_CMSG_SZ                                                                                  \
  ((TURN_UDP_SEND_IPV4_PKTINFO_CMSG_SZ > TURN_UDP_SEND_IPV6_PKTINFO_CMSG_SZ) ? TURN_UDP_SEND_IPV4_PKTINFO_CMSG_SZ      \
                                                                             : TURN_UDP_SEND_IPV6_PKTINFO_CMSG_SZ)
#define TURN_UDP_SEND_PKTINFO_CMSG_ALLOC_SZ ((TURN_UDP_SEND_PKTINFO_CMSG_SZ) > 0 ? (TURN_UDP_SEND_PKTINFO_CMSG_SZ) : 1)
#endif

#if defined(__linux__) && defined(CMSG_SPACE)
#if defined(IP_RECVTTL) || defined(IP_TTL)
#define SOCKET_RECVMMSG_IPV4_TTL_CMSG_SZ CMSG_SPACE(sizeof(int))
#else
#define SOCKET_RECVMMSG_IPV4_TTL_CMSG_SZ 0
#endif
#if defined(IP_RECVTOS) || defined(IP_TOS)
#define SOCKET_RECVMMSG_IPV4_TOS_CMSG_SZ CMSG_SPACE(sizeof(int))
#else
#define SOCKET_RECVMMSG_IPV4_TOS_CMSG_SZ 0
#endif
#if defined(IPV6_RECVHOPLIMIT) || defined(IPV6_HOPLIMIT)
#define SOCKET_RECVMMSG_IPV6_TTL_CMSG_SZ CMSG_SPACE(sizeof(int))
#else
#define SOCKET_RECVMMSG_IPV6_TTL_CMSG_SZ 0
#endif
#if defined(IPV6_RECVTCLASS) || defined(IPV6_TCLASS)
#define SOCKET_RECVMMSG_IPV6_TOS_CMSG_SZ CMSG_SPACE(sizeof(int))
#else
#define SOCKET_RECVMMSG_IPV6_TOS_CMSG_SZ 0
#endif
#define SOCKET_RECVMMSG_IPV4_CMSG_SZ (SOCKET_RECVMMSG_IPV4_TTL_CMSG_SZ + SOCKET_RECVMMSG_IPV4_TOS_CMSG_SZ)
#define SOCKET_RECVMMSG_IPV6_CMSG_SZ (SOCKET_RECVMMSG_IPV6_TTL_CMSG_SZ + SOCKET_RECVMMSG_IPV6_TOS_CMSG_SZ)
#define SOCKET_RECVMMSG_CMSG_SZ                                                                                        \
  ((SOCKET_RECVMMSG_IPV4_CMSG_SZ > SOCKET_RECVMMSG_IPV6_CMSG_SZ) ? SOCKET_RECVMMSG_IPV4_CMSG_SZ                        \
                                                                 : SOCKET_RECVMMSG_IPV6_CMSG_SZ)
#define SOCKET_RECVMMSG_CMSG_ALLOC_SZ ((SOCKET_RECVMMSG_CMSG_SZ) > 0 ? (SOCKET_RECVMMSG_CMSG_SZ) : 1)
#endif

struct turn_sock_extended_err {
  uint32_t ee_errno; /* error number */
  uint8_t ee_origin; /* where the error originated */
  uint8_t ee_type;   /* type */
  uint8_t ee_code;   /* code */
  uint8_t ee_pad;    /* padding */
  uint32_t ee_info;  /* additional information */
  uint32_t ee_data;  /* other data */
  /* More data may follow */
};

#if defined(__linux__)
struct ioa_socket_recvmmsg_state {
  struct mmsghdr msgs[MAX_SOCKET_RECVMMSG_BATCH];
  struct iovec iovecs[MAX_SOCKET_RECVMMSG_BATCH];
  char cmsgs[MAX_SOCKET_RECVMMSG_BATCH][SOCKET_RECVMMSG_CMSG_ALLOC_SZ];
  ioa_addr src_addrs[MAX_SOCKET_RECVMMSG_BATCH];
  int ttls[MAX_SOCKET_RECVMMSG_BATCH];
  int toss[MAX_SOCKET_RECVMMSG_BATCH];
};
#endif

#define TRIAL_EFFORTS_TO_SEND (2)
#define MAX_SENDMMSG_BATCH (32)
#define MIN_SENDMMSG_BATCH (4)
#define MIN_UDP_GSO_BATCH (2)
#define MAX_UDP_GSO_DGRAM_SIZE (1472)

#if defined(__linux__)
#include <netinet/udp.h>
#ifndef UDP_SEGMENT
#define UDP_SEGMENT 103
#endif
#ifndef SOL_UDP
#define SOL_UDP 17
#endif
#endif

#define SSL_MAX_RENEG_NUMBER (3)

const int predef_timer_intervals[PREDEF_TIMERS_NUM] = {30,  60,  90,  120, 240, 300,  360,
                                                       540, 600, 700, 800, 900, 1800, 3600};

/************** Forward function declarations ******/

static int socket_readerr(evutil_socket_t fd, ioa_addr *orig_addr);

static void socket_input_handler(evutil_socket_t fd, short what, void *arg);
static void socket_output_handler_bev(struct bufferevent *bev, void *arg);
static void socket_input_handler_bev(struct bufferevent *bev, void *arg);
static void eventcb_bev(struct bufferevent *bev, short events, void *arg);

static int send_ssl_backlog_buffers(ioa_socket_handle s);

static int set_accept_cb(ioa_socket_handle s, accept_cb acb, void *arg);

static void close_socket_net_data(ioa_socket_handle s);

static void udp_sendmmsg_flush_before_socket_invalidation(ioa_socket_handle s);
#if DTLS_SUPPORTED
static void turn_bio_clear_pktinfo(BIO *bio);
#endif

#if defined(__linux__)
static int ensure_engine_recvmmsg_state(ioa_engine_handle e);
static int socket_udp_read_batch_recvmmsg(ioa_socket_handle s, int *last_len);
#endif

/************** Utils **************************/

static const int tcp_congestion_control = 1;

static int bufferevent_enabled(struct bufferevent *bufev, short flags) {
  return (bufferevent_get_enabled(bufev) & flags);
}

static bool uses_client_write_limit(ioa_socket_handle s) {
  return s->sat == CLIENT_SOCKET && (s->st == TCP_SOCKET || s->st == TLS_SOCKET);
}

/* Preserve the exclusive boundary without overflowing queued + incoming. */
static bool write_buffer_has_capacity(size_t queued, size_t incoming, size_t limit) {
  return queued < limit && incoming < limit - queued;
}

enum write_check { CHECK_RELAY_BACKPRESSURE, CHECK_CLIENT_WRITE };

static bool is_socket_writeable(ioa_socket_handle s, size_t sz, enum write_check check) {
  if (!s) {
    return false;
  }
  if (s->done || s->broken || s->tobeclosed || !s->bev) {
    return true;
  }
  if (s->st != TCP_SOCKET && s->st != TLS_SOCKET && s->st != SCTP_SOCKET && s->st != TLS_SCTP_SOCKET) {
    return true;
  }

  /* TCP relay data connections pause and resume reads instead of dropping
   * individual writes. Only apply their limit during backpressure checks. */
  const bool relay_data = s->sat == TCP_CLIENT_DATA_SOCKET || s->sat == TCP_RELAY_DATA_SOCKET;
  size_t limit;
  if (check == CHECK_RELAY_BACKPRESSURE) {
    if (!relay_data) {
      return true;
    }
    limit = BUFFEREVENT_MAX_TCP_TO_TCP_WRITE;
  } else {
    if (relay_data) {
      return true;
    }
    /* TURN control replies and relayed data share the client queue. */
    limit = uses_client_write_limit(s) ? turn_params.udp_to_tcp_write_limit : BUFFEREVENT_MAX_OTHER_WRITE;
  }

  struct evbuffer *out = bufferevent_get_output(s->bev);
  return !out || write_buffer_has_capacity(evbuffer_get_length(out), sz, limit);
}

static void log_socket_event(ioa_socket_handle s, const char *msg, int error) {
  if (s && (error || (s->e && s->e->verbose))) {
    if (!msg) {
      msg = "General socket event";
    }
    turnsession_id id = 0;
    {
      ts_ur_super_session *ss = s->session;
      if (ss) {
        id = ss->id;
      } else {
        return;
      }
    }

    TURN_LOG_LEVEL ll = TURN_LOG_LEVEL_INFO;
    if (error) {
      ll = TURN_LOG_LEVEL_ERROR;
    }

    UNUSED_ARG(ll);

    {
      char sraddr[MAX_IOA_ADDR_STRING] = "";
      char sladdr[MAX_IOA_ADDR_STRING] = "";
      addr_to_string(&(s->remote_addr), sraddr);
      addr_to_string(&(s->local_addr), sladdr);

      if (EVUTIL_SOCKET_ERROR()) {
        TURN_LOG_FUNC(ll, "socket event: %s: %s (local %s, remote %s) (session %018llu)\n", msg,
                      evutil_socket_error_to_string(EVUTIL_SOCKET_ERROR()), sladdr, sraddr, (unsigned long long)id);
      } else {
        TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "socket event: %s (local %s, remote %s) (session %018llu)\n", msg, sladdr,
                      sraddr, (unsigned long long)id);
      }
    }
  }
}

int set_df_on_ioa_socket(ioa_socket_handle s, int value) {
  if (!s) {
    return 0;
  }

  if (s->parent_s) {
    return 0;
  }

  if (s->do_not_use_df) {
    value = 0;
  }

  if (s->current_df_relay_flag != value) {
    s->current_df_relay_flag = value;
    return set_socket_df(s->fd, s->family, value);
  }

  return 0;
}

void set_do_not_use_df(ioa_socket_handle s) {
  if (s->parent_s) {
    return;
  }

  s->do_not_use_df = 1;
  s->current_df_relay_flag = 1;
  set_socket_df(s->fd, s->family, 0);
}

int set_ioa_socket_buf_size(ioa_socket_handle s, int sz) {
  if (!s || sz <= 0) {
    return 0;
  }
  return set_sock_buf_size(s->fd, sz);
}

/************** Buffer List ********************/

static int buffer_list_empty(stun_buffer_list *bufs) {
  if (bufs && bufs->head && bufs->tsz) {
    return 0;
  }
  return 1;
}

static stun_buffer_list_elem *get_elem_from_buffer_list(stun_buffer_list *bufs) {
  stun_buffer_list_elem *ret = NULL;

  if (bufs && bufs->head && bufs->tsz) {

    ret = bufs->head;
    bufs->head = ret->next;
    --bufs->tsz;
    if (bufs->tsz == 0) {
      bufs->tail = NULL;
    }

    ret->next = NULL;
    ret->buf.len = 0;
    ret->buf.offset = 0;
    ret->buf.coffset = 0;
  }

  return ret;
}

static void pop_elem_from_buffer_list(stun_buffer_list *bufs) {
  if (bufs && bufs->head && bufs->tsz) {

    stun_buffer_list_elem *ret = bufs->head;
    bufs->head = ret->next;
    --bufs->tsz;
    if (bufs->tsz == 0) {
      bufs->tail = NULL;
    }
    free(ret);
  }
}

static stun_buffer_list_elem *new_blist_elem(ioa_engine_handle e) {
  stun_buffer_list_elem *ret = get_elem_from_buffer_list(&(e->bufs));

  if (!ret) {
    ret = (stun_buffer_list_elem *)turn_malloc(sizeof(stun_buffer_list_elem));
  }

  if (ret) {
    ret->buf.len = 0;
    ret->buf.offset = 0;
    ret->buf.coffset = 0;
    ret->next = NULL;
  } else {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "%s: Cannot allocate memory for STUN buffer!\n", __FUNCTION__);
  }

  return ret;
}

static inline void add_elem_to_buffer_list(stun_buffer_list *bufs, stun_buffer_list_elem *buf_elem) {
  // We want a queue, so add to tail
  if (bufs->tail) {
    bufs->tail->next = buf_elem;
  } else {
    bufs->head = buf_elem;
  }
  buf_elem->next = NULL;
  bufs->tail = buf_elem;
  bufs->tsz += 1;
}

static void add_buffer_to_buffer_list(stun_buffer_list *bufs, char *buf, size_t len) {
  if (bufs && buf && (bufs->tsz < MAX_SOCKET_BUFFER_BACKLOG)) {
    stun_buffer_list_elem *buf_elem = (stun_buffer_list_elem *)turn_malloc(sizeof(stun_buffer_list_elem));
    memcpy(buf_elem->buf.buf, buf, len);
    buf_elem->buf.len = len;
    buf_elem->buf.offset = 0;
    buf_elem->buf.coffset = 0;
    add_elem_to_buffer_list(bufs, buf_elem);
  }
}

static void free_blist_elem(ioa_engine_handle e, stun_buffer_list_elem *buf_elem) {
  if (buf_elem) {
    if (e && (e->bufs.tsz < MAX_BUFFER_QUEUE_SIZE_PER_ENGINE)) {
      add_elem_to_buffer_list(&(e->bufs), buf_elem);
    } else {
      free(buf_elem);
    }
  }
}

#if !defined(_MSC_VER) && defined(CMSG_SPACE)
void ioa_parse_udp_recvmsg_cmsg(struct msghdr *msg, int *ttl, int *tos, ioa_addr *dst_addr, uint32_t *errcode) {

  recv_ttl_t recv_ttl = TTL_DEFAULT;
  recv_tos_t recv_tos = TOS_DEFAULT;
  struct cmsghdr *cmsgh = NULL;

  if (errcode) {
    *errcode = 0;
  }
  if (dst_addr) {
    addr_set_any(dst_addr);
  }

  for (cmsgh = CMSG_FIRSTHDR(msg); cmsgh != NULL; cmsgh = CMSG_NXTHDR(msg, cmsgh)) {
    const int l = cmsgh->cmsg_level;
    const int t = cmsgh->cmsg_type;

    switch (l) {
    case IPPROTO_IP:
      switch (t) {
#if defined(IP_RECVTTL) && !defined(__sparc_v9__)
      case IP_RECVTTL:
      case IP_TTL:
        recv_ttl = *((recv_ttl_t *)CMSG_DATA(cmsgh));
        break;
#endif
#if defined(IP_RECVTOS)
      case IP_RECVTOS:
      case IP_TOS:
        recv_tos = *((recv_tos_t *)CMSG_DATA(cmsgh));
        break;
#endif
#if defined(IP_PKTINFO)
      case IP_PKTINFO:
        if (dst_addr && cmsgh->cmsg_len >= CMSG_LEN(sizeof(struct in_pktinfo))) {
          struct in_pktinfo pktinfo = {0};
          memcpy(&pktinfo, CMSG_DATA(cmsgh), sizeof(pktinfo));
          /* Prefer IP header destination so VIP aliases work on BSD/macOS; fall back if non-unicast. */
          ioa_addr cand = {0};
          cand.s4.sin_family = AF_INET;
#if defined(TURN_HAS_SIN_LEN)
          cand.s4.sin_len = sizeof(struct sockaddr_in);
#endif
          cand.s4.sin_addr = pktinfo.ipi_addr;
          if (ioa_addr_is_zero(&cand) || ioa_addr_is_multicast(&cand)) {
            cand.s4.sin_addr = pktinfo.ipi_spec_dst;
          }
          if (!ioa_addr_is_zero(&cand) && !ioa_addr_is_multicast(&cand)) {
            *dst_addr = cand;
          }
        }
        break;
#elif defined(IP_RECVDSTADDR)
      case IP_RECVDSTADDR:
        if (dst_addr && cmsgh->cmsg_len >= CMSG_LEN(sizeof(struct in_addr))) {
          ioa_addr cand = {0};
          cand.s4.sin_family = AF_INET;
#if defined(TURN_HAS_SIN_LEN)
          cand.s4.sin_len = sizeof(struct sockaddr_in);
#endif
          memcpy(&cand.s4.sin_addr, CMSG_DATA(cmsgh), sizeof(cand.s4.sin_addr));
          if (!ioa_addr_is_zero(&cand) && !ioa_addr_is_multicast(&cand)) {
            *dst_addr = cand;
          }
        }
        break;
#endif
#if defined(IP_RECVERR)
      case IP_RECVERR: {
        struct turn_sock_extended_err *e = (struct turn_sock_extended_err *)CMSG_DATA(cmsgh);
        if (errcode) {
          *errcode = e->ee_errno;
        }
      } break;
#endif
      default:;
      };
      break;
    case IPPROTO_IPV6:
      switch (t) {
#if defined(IPV6_RECVHOPLIMIT) && !defined(__sparc_v9__)
      case IPV6_RECVHOPLIMIT:
      case IPV6_HOPLIMIT:
        recv_ttl = *((recv_ttl_t *)CMSG_DATA(cmsgh));
        break;
#endif
#if defined(IPV6_RECVTCLASS)
      case IPV6_RECVTCLASS:
      case IPV6_TCLASS:
        recv_tos = *((recv_tos_t *)CMSG_DATA(cmsgh));
        break;
#endif
#if defined(IPV6_PKTINFO)
      case IPV6_PKTINFO:
        if (dst_addr && cmsgh->cmsg_len >= CMSG_LEN(sizeof(struct in6_pktinfo))) {
          struct in6_pktinfo pktinfo6 = {0};
          memcpy(&pktinfo6, CMSG_DATA(cmsgh), sizeof(pktinfo6));
          ioa_addr cand = {0};
          cand.s6.sin6_family = AF_INET6;
#if defined(SIN6_LEN)
          cand.s6.sin6_len = sizeof(struct sockaddr_in6);
#endif
          cand.s6.sin6_addr = pktinfo6.ipi6_addr;
          if (IN6_IS_ADDR_LINKLOCAL(&pktinfo6.ipi6_addr)) {
            cand.s6.sin6_scope_id = pktinfo6.ipi6_ifindex;
          }
          if (!ioa_addr_is_zero(&cand) && !ioa_addr_is_multicast(&cand)) {
            *dst_addr = cand;
          }
        }
        break;
#endif
#if defined(IPV6_RECVERR)
      case IPV6_RECVERR: {
        struct turn_sock_extended_err *e = (struct turn_sock_extended_err *)CMSG_DATA(cmsgh);
        if (errcode) {
          *errcode = e->ee_errno;
        }
      } break;
#endif
      default:;
      };
      break;
    default:;
    };
  }

  if (ttl) {
    *ttl = recv_ttl;
    CORRECT_RAW_TTL(*ttl);
  }
  if (tos) {
    *tos = recv_tos;
    CORRECT_RAW_TOS(*tos);
  }
}
#endif

#if defined(__linux__)
void ioa_init_recvmmsg_hdr(struct mmsghdr *msg, struct iovec *iov, ioa_addr *src_addr, char *cmsg, size_t cmsg_len,
                           socklen_t slen, void *buf, size_t len) {
  if (!msg || !iov || !src_addr || !cmsg) {
    return;
  }

  memset(msg, 0, sizeof(*msg));
  memset(iov, 0, sizeof(*iov));

  addr_set_any(src_addr);

  iov->iov_base = buf;
  iov->iov_len = len;

  msg->msg_hdr.msg_name = src_addr;
  msg->msg_hdr.msg_namelen = slen;
  msg->msg_hdr.msg_iov = iov;
  msg->msg_hdr.msg_iovlen = 1;
  msg->msg_hdr.msg_control = cmsg;
  msg->msg_hdr.msg_controllen = cmsg_len;
  msg->msg_len = 0;
}
#endif

/************** ENGINE *************************/

void ioa_engine_record_packets(ioa_engine_handle e, uint32_t processed, uint32_t dropped) {
  if (!e) {
    return;
  }
  /* Lock-free: only ever touched by this engine's own relay thread. Flushed to
   * the shared prometheus counters once per second by timer_handler. */
  e->prom_packets_processed += processed;
  e->prom_packets_dropped += dropped;
}

#if defined(__linux__)
void ioa_engine_record_udp_recvmmsg_batch(ioa_engine_handle e, int rc) {
  if (!e || rc <= 0) {
    return;
  }

  unsigned int bucket = (unsigned int)rc;
  if (bucket > IOA_UDP_RECVMMSG_MAX_BATCH) {
    bucket = IOA_UDP_RECVMMSG_MAX_BATCH;
  }

  e->udp_recvmmsg_calls++;
  e->udp_recvmmsg_packets += (uint64_t)rc;
  e->udp_recvmmsg_hist[bucket]++;
}

void ioa_engine_record_udp_recvmmsg_wouldblock(ioa_engine_handle e) {
  if (e) {
    e->udp_recvmmsg_wouldblock++;
  }
}

void ioa_engine_record_udp_recvmmsg_unavailable(ioa_engine_handle e) {
  if (e) {
    e->udp_recvmmsg_unavailable++;
  }
}

void ioa_engine_record_udp_recvmmsg_no_buffer(ioa_engine_handle e) {
  if (e) {
    e->udp_recvmmsg_no_buffer++;
  }
}

static void maybe_log_udp_recvmmsg_stats(ioa_engine_handle e, turn_time_t now) {
  if (!turn_params.udp_recvmmsg_log || !e || (e->udp_recvmmsg_calls == e->udp_recvmmsg_last_report_calls) ||
      ((now - e->udp_recvmmsg_last_report_time) < 10)) {
    return;
  }

  e->udp_recvmmsg_last_report_calls = e->udp_recvmmsg_calls;
  e->udp_recvmmsg_last_report_time = now;

  TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO,
                "udp-recvmmsg stats: calls=%llu packets=%llu avg_batch=%.2f wouldblock=%llu unavailable=%llu "
                "no_buffer=%llu hist_1=%llu hist_2=%llu hist_3_4=%llu hist_5_8=%llu hist_9_16=%llu\n",
                (unsigned long long)e->udp_recvmmsg_calls, (unsigned long long)e->udp_recvmmsg_packets,
                e->udp_recvmmsg_calls ? ((double)e->udp_recvmmsg_packets / (double)e->udp_recvmmsg_calls) : 0.0,
                (unsigned long long)e->udp_recvmmsg_wouldblock, (unsigned long long)e->udp_recvmmsg_unavailable,
                (unsigned long long)e->udp_recvmmsg_no_buffer, (unsigned long long)e->udp_recvmmsg_hist[1],
                (unsigned long long)e->udp_recvmmsg_hist[2],
                (unsigned long long)(e->udp_recvmmsg_hist[3] + e->udp_recvmmsg_hist[4]),
                (unsigned long long)(e->udp_recvmmsg_hist[5] + e->udp_recvmmsg_hist[6] + e->udp_recvmmsg_hist[7] +
                                     e->udp_recvmmsg_hist[8]),
                (unsigned long long)(e->udp_recvmmsg_hist[9] + e->udp_recvmmsg_hist[10] + e->udp_recvmmsg_hist[11] +
                                     e->udp_recvmmsg_hist[12] + e->udp_recvmmsg_hist[13] + e->udp_recvmmsg_hist[14] +
                                     e->udp_recvmmsg_hist[15] + e->udp_recvmmsg_hist[16]));
}

void ioa_engine_record_udp_sendmmsg_flush(ioa_engine_handle e, unsigned int count, unsigned int gso_count) {
  if (!e || count == 0) {
    return;
  }

  unsigned int bucket = count;
  if (bucket > IOA_UDP_SENDMMSG_MAX_BATCH) {
    bucket = IOA_UDP_SENDMMSG_MAX_BATCH;
  }

  e->udp_sendmmsg_flushes++;
  e->udp_sendmmsg_datagrams += (uint64_t)count;
  e->udp_sendmmsg_hist[bucket]++;

  if (gso_count > 0) {
    e->udp_sendmmsg_gso_flushes++;
    e->udp_sendmmsg_gso_datagrams += (uint64_t)gso_count;
  }
}

static uint64_t udp_sendmmsg_hist_sum(const ioa_engine_handle e, unsigned int lo, unsigned int hi) {
  uint64_t s = 0;
  for (unsigned int i = lo; i <= hi && i <= IOA_UDP_SENDMMSG_MAX_BATCH; ++i) {
    s += e->udp_sendmmsg_hist[i];
  }
  return s;
}

static void maybe_log_udp_sendmmsg_stats(ioa_engine_handle e, turn_time_t now) {
  if (!turn_params.udp_sendmmsg_log || !e || (e->udp_sendmmsg_flushes == e->udp_sendmmsg_last_report_flushes) ||
      ((now - e->udp_sendmmsg_last_report_time) < 10)) {
    return;
  }

  e->udp_sendmmsg_last_report_flushes = e->udp_sendmmsg_flushes;
  e->udp_sendmmsg_last_report_time = now;

  const double avg_batch =
      e->udp_sendmmsg_flushes ? ((double)e->udp_sendmmsg_datagrams / (double)e->udp_sendmmsg_flushes) : 0.0;
  const double gso_frac =
      e->udp_sendmmsg_datagrams ? ((double)e->udp_sendmmsg_gso_datagrams / (double)e->udp_sendmmsg_datagrams) : 0.0;

  TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO,
                "udp-sendmmsg stats: flushes=%llu datagrams=%llu avg_batch=%.2f gso_flushes=%llu gso_datagrams=%llu "
                "gso_frac=%.3f hist_1=%llu hist_2=%llu hist_3_4=%llu hist_5_8=%llu hist_9_16=%llu hist_17_32=%llu\n",
                (unsigned long long)e->udp_sendmmsg_flushes, (unsigned long long)e->udp_sendmmsg_datagrams, avg_batch,
                (unsigned long long)e->udp_sendmmsg_gso_flushes, (unsigned long long)e->udp_sendmmsg_gso_datagrams,
                gso_frac, (unsigned long long)e->udp_sendmmsg_hist[1], (unsigned long long)e->udp_sendmmsg_hist[2],
                (unsigned long long)udp_sendmmsg_hist_sum(e, 3, 4), (unsigned long long)udp_sendmmsg_hist_sum(e, 5, 8),
                (unsigned long long)udp_sendmmsg_hist_sum(e, 9, 16),
                (unsigned long long)udp_sendmmsg_hist_sum(e, 17, 32));
}
#endif

/* Flush this engine's lock-free per-thread counters into the shared prometheus
 * counters as deltas. Called once per second from timer_handler so the global
 * prom_counter locks are hit ~1x/sec/thread instead of per batch. */
static void maybe_flush_prom_counters(ioa_engine_handle e) {
  if (!e) {
    return;
  }

  struct prom_udp_counter_deltas d = {0};
  d.write_dropped_packets = e->write_dropped_packets;
  d.write_dropped_bytes = e->write_dropped_bytes;
  e->write_dropped_packets = e->write_dropped_bytes = 0;
  if (d.write_dropped_packets && e->verbose) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO,
                  "TCP/TLS client write limit (%zu bytes): dropped %llu packets (%llu bytes) in the last interval\n",
                  turn_params.udp_to_tcp_write_limit, (unsigned long long)d.write_dropped_packets,
                  (unsigned long long)d.write_dropped_bytes);
  }
  if (!turn_params.prometheus) {
    return;
  }

  d.packets_processed = e->prom_packets_processed - e->prom_packets_processed_flushed;
  d.packets_dropped = e->prom_packets_dropped - e->prom_packets_dropped_flushed;
  e->prom_packets_processed_flushed = e->prom_packets_processed;
  e->prom_packets_dropped_flushed = e->prom_packets_dropped;

#if defined(__linux__)
  d.recvmmsg_calls = e->udp_recvmmsg_calls - e->udp_recvmmsg_calls_prom_flushed;
  d.recvmmsg_packets = e->udp_recvmmsg_packets - e->udp_recvmmsg_packets_prom_flushed;
  d.sendmmsg_flushes = e->udp_sendmmsg_flushes - e->udp_sendmmsg_flushes_prom_flushed;
  d.sendmmsg_datagrams = e->udp_sendmmsg_datagrams - e->udp_sendmmsg_datagrams_prom_flushed;
  d.sendmmsg_gso_datagrams = e->udp_sendmmsg_gso_datagrams - e->udp_sendmmsg_gso_datagrams_prom_flushed;
  e->udp_recvmmsg_calls_prom_flushed = e->udp_recvmmsg_calls;
  e->udp_recvmmsg_packets_prom_flushed = e->udp_recvmmsg_packets;
  e->udp_sendmmsg_flushes_prom_flushed = e->udp_sendmmsg_flushes;
  e->udp_sendmmsg_datagrams_prom_flushed = e->udp_sendmmsg_datagrams;
  e->udp_sendmmsg_gso_datagrams_prom_flushed = e->udp_sendmmsg_gso_datagrams;
#endif

  prom_flush_udp_counters(&d);

  /* Same once-per-second-per-thread flush for the 401 mitigation counters,
   * which accumulate lock-free in _Thread_local storage on the relay hot path. */
  prom_flush_401_counters();
}

static void timer_handler(ioa_engine_handle e, void *arg) {

  UNUSED_ARG(arg);

  const turn_time_t now = turn_time();
  turn_atomic_store_u32(&_log_time_value, now);

  e->jiffie = now;

  maybe_flush_prom_counters(e);

#if defined(__linux__)
  maybe_log_udp_recvmmsg_stats(e, now);
  maybe_log_udp_sendmmsg_stats(e, now);
#endif
}

ioa_engine_handle create_ioa_engine(super_memory_t *sm, struct event_base *eb, turnipports *tp,
                                    const char *relay_ifname, size_t relays_number, char **relay_addrs,
                                    int default_relays, int verbose
#if !defined(TURN_NO_HIREDIS)
                                    ,
                                    redis_stats_db_t *redis_stats_db
#endif
) {
  static int capabilities_checked = 0;

  if (!capabilities_checked) {
    capabilities_checked = 1;
#if !defined(CMSG_SPACE)
    TURN_LOG_FUNC(TURN_LOG_LEVEL_WARNING,
                  "On this platform, I am using alternative behavior of TTL/TOS according to RFC 5766.\n");
#endif
#if !defined(IP_RECVTTL) || !defined(IP_TTL)
    TURN_LOG_FUNC(TURN_LOG_LEVEL_WARNING,
                  "IPv4: On this platform, I am using alternative behavior of TTL according to RFC 5766.\n");
#endif
#if !defined(IPV6_RECVHOPLIMIT) || !defined(IPV6_HOPLIMIT)
    TURN_LOG_FUNC(TURN_LOG_LEVEL_WARNING,
                  "IPv6: On this platform, I am using alternative behavior of TTL (HOPLIMIT) according to RFC 6156.\n");
#endif
#if !defined(IP_RECVTOS) || !defined(IP_TOS)
    TURN_LOG_FUNC(TURN_LOG_LEVEL_WARNING,
                  "IPv4: On this platform, I am using alternative behavior of TOS according to RFC 5766.\n");
#endif
#if !defined(IPV6_RECVTCLASS) || !defined(IPV6_TCLASS)
    TURN_LOG_FUNC(TURN_LOG_LEVEL_WARNING,
                  "IPv6: On this platform, I am using alternative behavior of TRAFFIC CLASS according to RFC 6156.\n");
#endif
  }

  if (!relays_number || !relay_addrs || !tp) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "%s: Cannot create TURN engine\n", __FUNCTION__);
    return NULL;
  } else {
    ioa_engine_handle e = (ioa_engine_handle)allocate_super_memory_region(sm, sizeof(ioa_engine));

    e->sm = sm;
    e->default_relays = default_relays;
    e->verbose = verbose;
    e->tp = tp;
    if (eb) {
      e->event_base = eb;
      e->deallocate_eb = 0;
    } else {
      e->event_base = turn_event_base_new();
      e->deallocate_eb = 1;
    }

#if !defined(TURN_NO_HIREDIS)
    e->rch = get_redis_async_connection(e->event_base, redis_stats_db, 0);
#endif

    {
      int t;
      for (t = 0; t < PREDEF_TIMERS_NUM; ++t) {
        struct timeval duration;
        duration.tv_sec = predef_timer_intervals[t];
        duration.tv_usec = 0;
        const struct timeval *ptv = event_base_init_common_timeout(e->event_base, &duration);
        if (!ptv) {
          TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "FATAL: cannot create preferable timeval for %d secs (%d number)\n",
                        predef_timer_intervals[t], t);
          exit(-1);
        } else {
          memcpy(&(e->predef_timers[t]), ptv, sizeof(struct timeval));
          e->predef_timer_intervals[t] = predef_timer_intervals[t];
        }
      }
    }

    if (relay_ifname) {
      STRCPY(e->relay_ifname, relay_ifname);
    }
    {
      size_t i = 0;
      e->relay_addrs = (ioa_addr *)allocate_super_memory_region(sm, relays_number * sizeof(ioa_addr) + 8);
      for (i = 0; i < relays_number; i++) {
        if (make_ioa_addr((uint8_t *)relay_addrs[i], 0, &(e->relay_addrs[i])) < 0) {
          TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "Cannot add a relay address: %s\n", relay_addrs[i]);
        }
      }
      e->relays_number = relays_number;
    }
    e->relay_addr_counter = (unsigned short)turn_random_number();
    timer_handler(e, e);
    e->timer_ev = set_ioa_timer(e, 1, 0, timer_handler, e, 1, "timer_handler");
    return e;
  }
}

void ioa_engine_set_rtcp_map(ioa_engine_handle e, rtcp_map *rtcpmap) {
  if (e) {
    e->map_rtcp = rtcpmap;
  }
}

static const ioa_addr *ioa_engine_get_relay_addr(ioa_engine_handle e, ioa_socket_handle client_s, int address_family,
                                                 int *err_code) {
  if (e) {

    int family = AF_INET;
    if (address_family == STUN_ATTRIBUTE_REQUESTED_ADDRESS_FAMILY_VALUE_IPV6) {
      family = AF_INET6;
    }

    if (e->default_relays) {

      // No relay addrs defined - just return the client address if appropriate:

      ioa_addr *client_addr = get_local_addr_from_ioa_socket(client_s);
      if (client_addr) {
        switch (address_family) {
        case STUN_ATTRIBUTE_REQUESTED_ADDRESS_FAMILY_VALUE_IPV4:
          if (client_addr->ss.sa_family == AF_INET) {
            return client_addr;
          }
          break;
        case STUN_ATTRIBUTE_REQUESTED_ADDRESS_FAMILY_VALUE_IPV6:
          if (client_addr->ss.sa_family == AF_INET6) {
            return client_addr;
          }
          break;
        default:
          return client_addr;
        };
      }
    }

    if (e->relays_number > 0) {

      size_t i = 0;

      // Default recommended behavior:

      for (i = 0; i < e->relays_number; i++) {

        if (e->relay_addr_counter >= e->relays_number) {
          e->relay_addr_counter = 0;
        }
        ioa_addr *relay_addr = &(e->relay_addrs[e->relay_addr_counter++]);

        if (addr_any_no_port(relay_addr)) {
          get_a_local_relay(family, relay_addr);
        }

        switch (address_family) {
        case STUN_ATTRIBUTE_REQUESTED_ADDRESS_FAMILY_VALUE_DEFAULT:
        case STUN_ATTRIBUTE_REQUESTED_ADDRESS_FAMILY_VALUE_IPV4:
          if (relay_addr->ss.sa_family == AF_INET) {
            return relay_addr;
          }
          break;
        case STUN_ATTRIBUTE_REQUESTED_ADDRESS_FAMILY_VALUE_IPV6:
          if (relay_addr->ss.sa_family == AF_INET6) {
            return relay_addr;
          }
          break;
        default:;
        };
      }

      if (address_family == STUN_ATTRIBUTE_REQUESTED_ADDRESS_FAMILY_VALUE_DEFAULT) {

        // Fallback to "find whatever is available":

        if (e->relay_addr_counter >= e->relays_number) {
          e->relay_addr_counter = 0;
        }
        const ioa_addr *relay_addr = &(e->relay_addrs[e->relay_addr_counter++]);
        return relay_addr;
      }

      *err_code = 440;
    }
  }
  return NULL;
}

/******************** Timers ****************************/

static void timer_event_handler(evutil_socket_t fd, short what, void *arg) {
  timer_event *te = (timer_event *)arg;

  if (!te) {
    return;
  }

  UNUSED_ARG(fd);

  if (!(what & EV_TIMEOUT)) {
    return;
  }

  if (te->e && eve(te->e->verbose)) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "%s: timeout %p: %s\n", __FUNCTION__, te, te->txt);
  }

  ioa_timer_event_handler cb = te->cb;
  ioa_engine_handle e = te->e;
  void *ctx = te->ctx;

  cb(e, ctx);
}

ioa_timer_handle set_ioa_timer(ioa_engine_handle e, int secs, int ms, ioa_timer_event_handler cb, void *ctx,
                               int persist, const char *txt) {
  ioa_timer_handle ret = NULL;

  if (e && cb && secs > 0) {

    timer_event *te = (timer_event *)turn_malloc(sizeof(timer_event));

    int flags = EV_TIMEOUT;
    if (persist) {
      flags |= EV_PERSIST;
    }
    struct event *ev = event_new(e->event_base, -1, flags, timer_event_handler, te);
    if (!ev) {
      free(te);
      return NULL;
    }

    te->ctx = ctx;
    te->e = e;
    te->ev = ev;
    te->cb = cb;
    te->txt = turn_strdup(txt);

    struct timeval tv = {secs, ms * 1000};
    const struct timeval *interval = &tv;
    if (!ms) {
      for (int t = 0; t < PREDEF_TIMERS_NUM; ++t) {
        if (e->predef_timer_intervals[t] == secs) {
          interval = &e->predef_timers[t];
          break;
        }
      }
    }
    if (evtimer_add(ev, interval) < 0) {
      delete_ioa_timer(te);
      return NULL;
    }

    ret = te;
  }

  return ret;
}

void stop_ioa_timer(ioa_timer_handle th) {
  if (th) {
    timer_event *te = (timer_event *)th;
    EVENT_DEL(te->ev);
  }
}

void delete_ioa_timer(ioa_timer_handle th) {
  if (th) {
    stop_ioa_timer(th);
    timer_event *te = (timer_event *)th;
    if (te->txt) {
      free(te->txt);
      te->txt = NULL;
    }
    free(th);
  }
}

/************** SOCKETS HELPERS ***********************/

int ioa_socket_check_bandwidth(ioa_socket_handle s, ioa_network_buffer_handle nbh, int read) {
  if (s && (s->e) && nbh && ((s->sat == CLIENT_SOCKET) || (s->sat == RELAY_SOCKET) || (s->sat == RELAY_RTCP_SOCKET)) &&
      (s->session)) {

    const size_t sz = ioa_network_buffer_get_size(nbh);

    const band_limit_t max_bps = s->session->bps;

    if (max_bps < 1) {
      return 1;
    }

    struct traffic_bytes *traffic = &(s->data_traffic);

    if (s->sat == CLIENT_SOCKET) {
      uint8_t *buf = ioa_network_buffer_data(nbh);
      if (stun_is_command_message_str(buf, sz)) {
        const uint16_t method = stun_get_method_str(buf, sz);
        if ((method != STUN_METHOD_SEND) && (method != STUN_METHOD_DATA)) {
          traffic = &(s->control_traffic);
        }
      }
    }

    const band_limit_t bsz = (band_limit_t)sz;

    if (s->jiffie != s->e->jiffie) {

      s->jiffie = s->e->jiffie;
      traffic->jiffie_bytes_read = 0;
      traffic->jiffie_bytes_write = 0;

      if (bsz > max_bps) {
        return 0;
      } else {
        if (read) {
          traffic->jiffie_bytes_read = bsz;
        } else {
          traffic->jiffie_bytes_write = bsz;
        }
        return 1;
      }
    } else {
      band_limit_t nsz;
      if (read) {
        nsz = traffic->jiffie_bytes_read + bsz;
      } else {
        nsz = traffic->jiffie_bytes_write + bsz;
      }
      if (nsz > max_bps) {
        return 0;
      } else {
        if (read) {
          traffic->jiffie_bytes_read = nsz;
        } else {
          traffic->jiffie_bytes_write = nsz;
        }
        return 1;
      }
    }
  }

  return 1;
}

int get_ioa_socket_from_reservation(ioa_engine_handle e, uint64_t in_reservation_token, ioa_socket_handle *s) {
  if (e && in_reservation_token && s) {
    *s = rtcp_map_get(e->map_rtcp, in_reservation_token);
    if (*s) {
      return 0;
    }
  }
  return -1;
}

/* Socket options helpers ==>> */

static int set_socket_ttl(ioa_socket_handle s, int ttl) {
  /* A child shares its parent's fd, so the parent holds the one cache that
   * matches the kernel value; a per-child cache goes stale for everyone else. */
  if (s->parent_s) {
    s = s->parent_s;
  }

  if (s->default_ttl < 0) { // Unsupported
    return -1;
  }

  if (ttl < 0) {
    ttl = s->default_ttl;
  }

  CORRECT_RAW_TTL(ttl);

  if (ttl > s->default_ttl) {
    ttl = s->default_ttl;
  }

  /* Linux rejects IP_TTL outside 1..255; a relayed packet that arrived with
   * TTL 1 would otherwise ask for 0. */
  if (ttl < 1) {
    ttl = 1;
  }

  if (s->current_ttl != ttl) {
    const int ret = set_raw_socket_ttl(s->fd, s->family, ttl);
    s->current_ttl = ttl;
    return ret;
  }

  return 0;
}

static int set_socket_tos(ioa_socket_handle s, int tos) {
  if (s->parent_s) {
    s = s->parent_s;
  }

  if (s->default_tos < 0) { // Unsupported
    return -1;
  }

  if (tos < 0) {
    tos = s->default_tos;
  }

  CORRECT_RAW_TOS(tos);

  if (s->current_tos != tos) {
    const int ret = set_raw_socket_tos(s->fd, s->family, tos);
    s->current_tos = tos;
    return ret;
  }

  return 0;
}

int set_raw_socket_ttl_options(evutil_socket_t fd, int family) {
  if (family == AF_INET6) {
#if !defined(IPV6_RECVHOPLIMIT)
    UNUSED_ARG(fd);
#else
    int recv_ttl_on = 1;
    if (setsockopt(fd, IPPROTO_IPV6, IPV6_RECVHOPLIMIT, (const void *)&recv_ttl_on, sizeof(recv_ttl_on)) < 0) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "cannot set recvhoplimit: %s\n", strerror(errno));
    }
#endif
  } else {
#if !defined(IP_RECVTTL)
    UNUSED_ARG(fd);
#else
    int recv_ttl_on = 1;
    if (setsockopt(fd, IPPROTO_IP, IP_RECVTTL, (const void *)&recv_ttl_on, sizeof(recv_ttl_on)) < 0) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "cannot set recvttl: %s\n", strerror(errno));
    }
#endif
  }

  return 0;
}

int set_raw_socket_tos_options(evutil_socket_t fd, int family) {
  if (family == AF_INET6) {
#if !defined(IPV6_RECVTCLASS)
    UNUSED_ARG(fd);
#else
    int recv_tos_on = 1;
    if (setsockopt(fd, IPPROTO_IPV6, IPV6_RECVTCLASS, (const void *)&recv_tos_on, sizeof(recv_tos_on)) < 0) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "cannot set recvtclass: %s\n", strerror(errno));
    }
#endif
  } else {
#if !defined(IP_RECVTOS)
    UNUSED_ARG(fd);
#else
    int recv_tos_on = 1;
    if (setsockopt(fd, IPPROTO_IP, IP_RECVTOS, (const void *)&recv_tos_on, sizeof(recv_tos_on)) < 0) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "cannot set recvtos: %s\n", strerror(errno));
    }
#endif
  }

  return 0;
}

int set_socket_options_fd(evutil_socket_t fd, SOCKET_TYPE st, int family) {
  if (fd < 0) {
    return 0;
  }

  set_sock_buf_size(fd, UR_CLIENT_SOCK_BUF_SIZE);

  if (is_tcp_socket(st)) { /* <<== FREEBSD fix */
    struct linger so_linger;
    so_linger.l_onoff = 1;
    so_linger.l_linger = 0;
    if (setsockopt(fd, SOL_SOCKET, SO_LINGER, (const void *)&so_linger, sizeof(so_linger)) < 1) {
      // TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "setsolinger: %s\n", strerror(errno))
      ;
    }
  }

  socket_set_nonblocking(fd);

  if (!is_stream_socket(st)) {
    set_raw_socket_ttl_options(fd, family);
    set_raw_socket_tos_options(fd, family);

#ifdef IP_RECVERR
    if (family != AF_INET6) {
      int on = 0;
#ifdef TURN_IP_RECVERR
      on = 1;
#endif
      if (setsockopt(fd, IPPROTO_IP, IP_RECVERR, (const void *)&on, sizeof(on)) < 0) {
        TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "IP_RECVERR: %s\n", strerror(errno));
      }
    }
#endif

#ifdef IPV6_RECVERR
    if (family == AF_INET6) {
      int on = 0;
#ifdef TURN_IP_RECVERR
      on = 1;
#endif
      if (setsockopt(fd, IPPROTO_IPV6, IPV6_RECVERR, (const void *)&on, sizeof(on)) < 0) {
        TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "IPV6_RECVERR: %s\n", strerror(errno));
      }
    }
#endif

  } else {

    int flag = 1;

    if (is_tcp_socket(st)) {
      setsockopt(fd,                  /* socket affected */
                 IPPROTO_TCP,         /* set option at TCP level */
                 TCP_NODELAY,         /* name of option */
                 (const void *)&flag, /* value */
                 sizeof(int));        /* length of option value */
    } else {
#if defined(SCTP_NODELAY)
      setsockopt(fd,                  /* socket affected */
                 IPPROTO_SCTP,        /* set option at SCTP level */
                 SCTP_NODELAY,        /* name of option */
                 (const void *)&flag, /* value */
                 sizeof(int));        /* length of option value */
#endif
    }

    socket_tcp_set_keepalive(fd, st);
  }

  return 0;
}

static int turn_set_raw_socket_pktinfo_options(evutil_socket_t fd, int family) {
  if (fd < 0) {
    return 0;
  }
#if !defined(_MSC_VER) && defined(CMSG_SPACE)
  const int on = 1;
  int level = 0, opt = 0;
  const char *name = NULL;
  if (family == AF_INET6) {
#if defined(IPV6_RECVPKTINFO)
    level = IPPROTO_IPV6;
    opt = IPV6_RECVPKTINFO;
    name = "ipv6 recvpktinfo";
#endif
  } else if (family == AF_INET) {
#if defined(IP_PKTINFO)
    level = IPPROTO_IP;
    opt = IP_PKTINFO;
    name = "ip pktinfo";
#elif defined(IP_RECVDSTADDR)
    level = IPPROTO_IP;
    opt = IP_RECVDSTADDR;
    name = "ip recvdstaddr";
#endif
  }
  if (name && setsockopt(fd, level, opt, (const void *)&on, sizeof(on)) < 0) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "cannot set %s: %s\n", name, strerror(errno));
    return -1;
  }
#else
  UNUSED_ARG(family);
#endif
  return 0;
}

int set_socket_options(ioa_socket_handle s) {
  if (!s || (s->parent_s)) {
    return 0;
  }

  set_socket_options_fd(s->fd, s->st, s->family);

  /* Wildcard UDP listeners need packet destination metadata to reply from the request's destination IP. */
  if (!is_stream_socket(s->st) && (s->sat == LISTENER_SOCKET) && s->bound && addr_any_no_port(&(s->local_addr))) {
    turn_set_raw_socket_pktinfo_options(s->fd, s->family);
  }

  s->default_ttl = get_raw_socket_ttl(s->fd, s->family);
  s->current_ttl = s->default_ttl;

  s->default_tos = get_raw_socket_tos(s->fd, s->family);
  s->current_tos = s->default_tos;

  return 0;
}

/* <<== Socket options helpers */

ioa_socket_handle create_unbound_relay_ioa_socket(ioa_engine_handle e, int family, SOCKET_TYPE st,
                                                  SOCKET_APP_TYPE sat) {
  evutil_socket_t fd = -1;
  ioa_socket_handle ret = NULL;

  switch (st) {
  case UDP_SOCKET:
    fd = socket(family, RELAY_DGRAM_SOCKET_TYPE, RELAY_DGRAM_SOCKET_PROTOCOL);
    if (fd < 0) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "UDP socket: %s\n", strerror(errno));
      return NULL;
    }
    break;
  case TCP_SOCKET:
    fd = socket(family, RELAY_STREAM_SOCKET_TYPE, RELAY_STREAM_SOCKET_PROTOCOL);
    if (fd < 0) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "TCP socket: %s\n", strerror(errno));
      return NULL;
    }
    break;
  default:
    /* we do not support other sockets in the relay position */
    return NULL;
  }

  ret = (ioa_socket *)turn_calloc(1, sizeof(ioa_socket));

  ret->magic = SOCKET_MAGIC;

  ret->fd = fd;
  ret->family = family;
  ret->st = st;
  ret->sat = sat;
  if (sat == LISTENER_SOCKET) {
    /* The client listener is a shared fan-in socket: it receives datagrams from
     * many clients per wakeup, so it benefits from recvmmsg batching. */
    ret->udp_recvmmsg_eligible = true;
  }
  ret->e = e;

  set_socket_options(ret);

  return ret;
}

static int bind_ioa_socket(ioa_socket_handle s, const ioa_addr *local_addr, int reusable) {
  if (!s || (s->parent_s)) {
    return 0;
  }

  if (s && s->fd >= 0 && s->e && local_addr) {

    const int res = addr_bind(s->fd, local_addr, reusable, 1, s->st);
    if (res >= 0) {
      s->bound = 1;
      addr_cpy(&(s->local_addr), local_addr);
      if (addr_get_port(local_addr) == 0) {
        ioa_addr tmpaddr;
        addr_get_from_sock(s->fd, &tmpaddr);
        if (addr_any(&(s->local_addr))) {
          addr_cpy(&(s->local_addr), &tmpaddr);
        } else {
          addr_set_port(&(s->local_addr), addr_get_port(&tmpaddr));
        }
      }
      s->local_addr_known = 1;
      return 0;
    }
  }
  return -1;
}

/* ======================================================================
 * MULTIPLEX-PEER IMPLEMENTATION
 * ====================================================================== */

/*
 * UDP receive callback for the thread-local shared relay socket.
 *
 * Packets arriving here come from peers. Multiplex-peer assumes each peer
 * IP:port belongs to one client allocation, so the exact peer endpoint is
 * the routing key.
 */
static void mp_relay_input_handler(ioa_socket_handle s, int event_type, ioa_net_data *data, void *ctx, int can_resume) {
  ioa_engine_handle e = (ioa_engine_handle)ctx;
  if (!e || !data) {
    return;
  }

  ts_ur_super_session *ss = (ts_ur_super_session *)mp_peer_table_lookup(&e->mp_table, &data->src_addr);
  if (!ss || ss->to_be_closed) {
    return;
  }

  allocation *a = get_allocation_ss(ss);
  if (!is_allocation_valid(a)) {
    return;
  }

  turn_turnserver *server = (turn_turnserver *)ss->server;
  if ((!server || !server->server_relay) && !allocation_get_permission(a, &data->src_addr)) {
    return;
  }

  turn_peer_input_handler(s, event_type, data, ss, can_resume);
}

/*
 * Open a single UDP socket bound to relay_addr:port, optionally set
 * SO_REUSEPORT, register mp_relay_input_handler, and store the handle in
 * *sock_out. The REUSEPORT call is defensive (per-thread base+2i ports are
 * already unique, so no two threads ever try to share); skipping it on
 * platforms that don't define SO_REUSEPORT (Windows) is harmless.
 */
static int mp_open_socket(ioa_engine_handle e, const char *relay_addr, int af, uint16_t port,
                          ioa_socket_handle *sock_out) {
  ioa_addr addr = {0};
  if (make_ioa_addr((const uint8_t *)relay_addr, port, &addr) != 0) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "multiplex-peer: cannot parse relay addr '%s'\n", relay_addr);
    return -1;
  }

  ioa_socket_handle s = create_unbound_relay_ioa_socket(e, af, UDP_SOCKET, RELAY_SOCKET);
  if (!s) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "multiplex-peer: socket() failed for %s:%u\n", relay_addr, (unsigned)port);
    return -1;
  }

#if defined(SO_REUSEPORT)
  int opt = 1;
  setsockopt(s->fd, SOL_SOCKET, SO_REUSEPORT, &opt, sizeof(opt));
#endif

  if (bind_ioa_socket(s, &addr, /*is_tcp=*/0) < 0) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "multiplex-peer: bind() failed for %s:%u\n", relay_addr, (unsigned)port);
    IOA_CLOSE_SOCKET(s);
    return -1;
  }

  /* Size the shared relay socket per --sock-buf-size at startup. The
   * legacy per-allocation path applies this after each Allocate, but the
   * shared multiplex-peer socket would otherwise run with the kernel's
   * UDP rcvbuf default until the first allocate landed — and since the
   * socket carries every session on the thread, an undersized rcvbuf
   * here drops more inbound traffic at UdpRcvbufErrors than a single
   * legacy relay socket ever would. */
  set_ioa_socket_buf_size(s, turn_params.sock_buf_size);

  sock_bind_to_device(s->fd, (unsigned char *)e->relay_ifname);

  register_callback_on_ioa_socket(e, s, IOA_EV_READ, mp_relay_input_handler, (void *)e, /*clean_preexisting=*/0);

  *sock_out = s;
  TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "multiplex-peer: thread %d %s socket bound to %s:%u\n", e->relay_thread_id,
                af == AF_INET ? "IPv4" : "IPv6", relay_addr, (unsigned)port);
  return 0;
}

/* Called once per relay thread from setup_relay_server(). */
int init_multiplex_peer(ioa_engine_handle e, int thread_id, uint16_t base_port, size_t max_peers_per_session) {
  if (!e) {
    return -1;
  }

  mp_peer_table_init(&e->mp_table, max_peers_per_session);
  e->relay_thread_id = thread_id;

  /*
   * Port formula (no two threads clash):
   *   IPv4 = base_port + thread_id * 2
   *   IPv6 = base_port + thread_id * 2 + 1
   */
  const uint32_t port_v4_calc = (uint32_t)base_port + (uint32_t)thread_id * 2u;
  const uint32_t port_v6_calc = port_v4_calc + 1u;
  if (port_v6_calc > UINT16_MAX) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "multiplex-peer: calculated port range exceeds 65535\n");
    return -1;
  }

  const uint16_t port_v4 = (uint16_t)port_v4_calc;
  const uint16_t port_v6 = (uint16_t)port_v6_calc;

  e->mp_port_v4 = port_v4;
  e->mp_port_v6 = port_v6;

  for (size_t i = 0; i < e->relays_number; i++) {
    char ra_str[MAX_IOA_ADDR_STRING] = {0};
    addr_to_string_no_port(&e->relay_addrs[i], ra_str);
    int af = e->relay_addrs[i].ss.sa_family;

    if (af == AF_INET && !e->mp_sock_v4) {
      mp_open_socket(e, ra_str, AF_INET, port_v4, &e->mp_sock_v4);
    } else if (af == AF_INET6 && !e->mp_sock_v6) {
      mp_open_socket(e, ra_str, AF_INET6, port_v6, &e->mp_sock_v6);
    }
  }

  if (!e->mp_sock_v4 && !e->mp_sock_v6) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR,
                  "multiplex-peer: thread %d: no sockets opened – "
                  "check --relay-ip configuration\n",
                  thread_id);
    return -1;
  }

  /* The per-thread multiplex-peer relay sockets receive peer datagrams for every
   * session on the thread, so they are the relay-side sockets where recvmmsg
   * batching pays off. Mark them eligible here, once, rather than re-deriving it
   * on every read in socket_input_worker(). */
  if (e->mp_sock_v4) {
    e->mp_sock_v4->udp_recvmmsg_eligible = true;
  }
  if (e->mp_sock_v6) {
    e->mp_sock_v6->udp_recvmmsg_eligible = true;
  }

  e->mp_enabled = 1;
  return 0;
}

int mp_register_peer(ioa_engine_handle e, const ioa_addr *peer_addr, void *turn_session) {
  if (!e || !peer_addr || !turn_session) {
    return MP_REGISTER_CONFLICT;
  }

  if (addr_get_port(peer_addr) == 0) {
    return MP_REGISTER_OK;
  }

  return mp_peer_table_register(&e->mp_table, peer_addr, turn_session);
}

void mp_deregister_peer(ioa_engine_handle e, const ioa_addr *peer_addr, void *turn_session) {
  if (!e) {
    return;
  }
  mp_peer_table_deregister(&e->mp_table, peer_addr, turn_session);
}

void mp_deregister_permission_peers(ioa_engine_handle e, const ioa_addr *peer_addr, void *turn_session) {
  if (!e) {
    return;
  }
  mp_peer_table_deregister_ip(&e->mp_table, peer_addr, turn_session);
}

void mp_deregister_session_peers(ioa_engine_handle e, void *turn_session, int address_family) {
  if (!e) {
    return;
  }
  mp_peer_table_deregister_session(&e->mp_table, turn_session, address_family);
}

ioa_socket_handle mp_get_socket(ioa_engine_handle e, int af) {
  if (!e || !e->mp_enabled) {
    return NULL;
  }
  return (af == AF_INET6) ? e->mp_sock_v6 : e->mp_sock_v4;
}

static bool is_shared_multiplex_peer_socket(const ioa_socket_handle s) {
  return s && s->e && (s == s->e->mp_sock_v4 || s == s->e->mp_sock_v6);
}

uint16_t mp_get_port(ioa_engine_handle e, int af) {
  if (!e || !e->mp_enabled) {
    return 0;
  }
  return (af == AF_INET6) ? e->mp_port_v6 : e->mp_port_v4;
}

/*
 * Multiplex-peer allocation path.
 * Called from create_relay_ioa_sockets() when multiplex_peer_mode is set.
 */
static int create_relay_socket_multiplex_peer(ioa_engine_handle e, ioa_socket_handle client_s, int address_family,
                                              ioa_socket_handle *rtp_s, int *err_code, const uint8_t **reason) {
  int family;
  switch (address_family) {
  case STUN_ATTRIBUTE_REQUESTED_ADDRESS_FAMILY_VALUE_IPV6:
    family = AF_INET6;
    break;
  case STUN_ATTRIBUTE_REQUESTED_ADDRESS_FAMILY_VALUE_DEFAULT:
    family = (e->default_relays && get_ioa_socket_address_family(client_s) == AF_INET6) ? AF_INET6 : AF_INET;
    break;
  default:
    family = AF_INET;
    break;
  }
  ioa_socket_handle shared = mp_get_socket(e, family);
  if (!shared) {
    *err_code = 508;
    *reason = (const uint8_t *)"No multiplex-peer socket for requested address family";
    return -1;
  }

  *rtp_s = shared;
  return 0;
}

/* ======================================================================
 * END MULTIPLEX-PEER IMPLEMENTATION
 * ====================================================================== */

int create_relay_ioa_sockets(ioa_engine_handle e, ioa_socket_handle client_s, int address_family, uint8_t transport,
                             int even_port, ioa_socket_handle *rtp_s, ioa_socket_handle *rtcp_s,
                             uint64_t *out_reservation_token, int *err_code, const uint8_t **reason, accept_cb acb,
                             void *acbarg, bool multiplex_peer_mode) {
  if (multiplex_peer_mode && transport == STUN_ATTRIBUTE_TRANSPORT_UDP_VALUE) {
    if (even_port >= 0) {
      /* RFC 8656 par. 7.2: the request is well-formed but this configuration
       * cannot satisfy it, so 508 (Insufficient Capacity), not 400. */
      if (err_code) {
        *err_code = 508;
      }
      if (reason) {
        *reason = (const uint8_t *)"EVEN-PORT is not supported with multiplex-peer";
      }
      return -1;
    }
    if (rtcp_s) {
      *rtcp_s = NULL;
    }
    if (out_reservation_token) {
      *out_reservation_token = 0;
    }
    return create_relay_socket_multiplex_peer(e, client_s, address_family, rtp_s, err_code, reason);
  }
  /* original code unchanged below */

  *rtp_s = NULL;
  if (rtcp_s) {
    *rtcp_s = NULL;
  }

  turnipports *tp = e->tp;

  size_t iip = 0;

  for (iip = 0; iip < e->relays_number; ++iip) {
    ioa_addr relay_addr;
    const ioa_addr *ra = ioa_engine_get_relay_addr(e, client_s, address_family, err_code);
    if (ra) {
      addr_cpy(&relay_addr, ra);
    }

    if (*err_code) {
      if (*err_code == 440) {
        *reason = (const uint8_t *)"Unsupported address family";
      }
      return -1;
    }

    int rtcp_port = -1;

    IOA_CLOSE_SOCKET(*rtp_s);
    if (rtcp_s) {
      IOA_CLOSE_SOCKET(*rtcp_s);
    }

    ioa_addr rtcp_local_addr;
    addr_cpy(&rtcp_local_addr, &relay_addr);

    int i = 0;
    int port = 0;
    ioa_addr local_addr;
    addr_cpy(&local_addr, &relay_addr);
    for (i = 0; i < 0xFFFF; i++) {
      port = 0;
      rtcp_port = -1;
      if (even_port < 0) {
        port = turnipports_allocate(tp, transport, &relay_addr);
      } else {
        port = turnipports_allocate_even(tp, &relay_addr, even_port, out_reservation_token);
        if (port >= 0 && even_port > 0) {
          if (rtcp_s != NULL) {
            IOA_CLOSE_SOCKET(*rtcp_s);
          }
          *rtcp_s = create_unbound_relay_ioa_socket(e, relay_addr.ss.sa_family, UDP_SOCKET, RELAY_RTCP_SOCKET);
          if (*rtcp_s == NULL) {
            TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "socket: %s\n", strerror(errno));
            IOA_CLOSE_SOCKET(*rtp_s);
            addr_set_port(&local_addr, port);
            turnipports_release(tp, transport, &local_addr);
            rtcp_port = port + 1;
            addr_set_port(&rtcp_local_addr, rtcp_port);
            turnipports_release(tp, transport, &rtcp_local_addr);
            return -1;
          }
          sock_bind_to_device((*rtcp_s)->fd, (unsigned char *)e->relay_ifname);

          rtcp_port = port + 1;
          addr_set_port(&rtcp_local_addr, rtcp_port);
          if (bind_ioa_socket(*rtcp_s, &rtcp_local_addr, (transport == STUN_ATTRIBUTE_TRANSPORT_TCP_VALUE)) < 0) {
            addr_set_port(&local_addr, port);
            turnipports_release(tp, transport, &local_addr);
            turnipports_release(tp, transport, &rtcp_local_addr);
            rtcp_port = -1;
            IOA_CLOSE_SOCKET(*rtcp_s);
            continue;
          }
        }
      }
      if (port < 0) {
        IOA_CLOSE_SOCKET(*rtp_s);
        if (rtcp_s) {
          IOA_CLOSE_SOCKET(*rtcp_s);
        }
        rtcp_port = -1;
        break;
      } else {

        IOA_CLOSE_SOCKET(*rtp_s);

        *rtp_s = create_unbound_relay_ioa_socket(
            e, relay_addr.ss.sa_family, (transport == STUN_ATTRIBUTE_TRANSPORT_TCP_VALUE) ? TCP_SOCKET : UDP_SOCKET,
            RELAY_SOCKET);
        if (*rtp_s == NULL) {
          int rtcp_bound = 0;
          if (rtcp_s && *rtcp_s) {
            rtcp_bound = (*rtcp_s)->bound;
            IOA_CLOSE_SOCKET(*rtcp_s);
          }
          addr_set_port(&local_addr, port);
          turnipports_release(tp, transport, &local_addr);
          if (rtcp_port >= 0 && !rtcp_bound) {
            addr_set_port(&rtcp_local_addr, rtcp_port);
            turnipports_release(tp, transport, &rtcp_local_addr);
          }
          TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "socket: %s\n", strerror(errno));
          return -1;
        }

        sock_bind_to_device((*rtp_s)->fd, (unsigned char *)e->relay_ifname);

        addr_set_port(&local_addr, port);
        if (bind_ioa_socket(*rtp_s, &local_addr, (transport == STUN_ATTRIBUTE_TRANSPORT_TCP_VALUE)) >= 0) {
          break;
        } else {
          IOA_CLOSE_SOCKET(*rtp_s);
          int rtcp_bound = 0;
          if (rtcp_s && *rtcp_s) {
            rtcp_bound = (*rtcp_s)->bound;
            IOA_CLOSE_SOCKET(*rtcp_s);
          }
          addr_set_port(&local_addr, port);
          turnipports_release(tp, transport, &local_addr);
          if (rtcp_port >= 0 && !rtcp_bound) {
            addr_set_port(&rtcp_local_addr, rtcp_port);
            turnipports_release(tp, transport, &rtcp_local_addr);
          }
          rtcp_port = -1;
        }
      }
    }

    if (i >= 0xFFFF) {
      IOA_CLOSE_SOCKET(*rtp_s);
      if (rtcp_s) {
        IOA_CLOSE_SOCKET(*rtcp_s);
      }
    }

    if (*rtp_s) {
      addr_set_port(&local_addr, port);
      addr_debug_print(e->verbose, &local_addr, "Local relay addr");
      if (rtcp_s && *rtcp_s) {
        addr_set_port(&local_addr, port + 1);
        addr_debug_print(e->verbose, &local_addr, "Local reserved relay addr");
      }
      break;
    }
  }

  if (!(*rtp_s)) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "%s: no available ports 3\n", __FUNCTION__);
    IOA_CLOSE_SOCKET(*rtp_s);
    if (rtcp_s) {
      IOA_CLOSE_SOCKET(*rtcp_s);
    }
    return -1;
  }

  set_accept_cb(*rtp_s, acb, acbarg);

  if (rtcp_s && *rtcp_s && out_reservation_token && *out_reservation_token) {
    if (!rtcp_map_put(e->map_rtcp, *out_reservation_token, *rtcp_s)) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "%s: cannot update RTCP map\n", __FUNCTION__);
      IOA_CLOSE_SOCKET(*rtp_s);
      IOA_CLOSE_SOCKET(*rtcp_s);
      return -1;
    }
  }

  return 0;
}

/* RFC 6062 ==>> */

static void tcp_listener_input_handler(struct evconnlistener *l, evutil_socket_t fd, struct sockaddr *sa, int socklen,
                                       void *arg) {
  UNUSED_ARG(l);

  ioa_socket_handle list_s = (ioa_socket_handle)arg;

  ioa_addr client_addr;
  memcpy(&client_addr, sa, socklen);

  addr_debug_print(((list_s->e) && list_s->e->verbose), &client_addr, "tcp accepted from");

  ioa_socket_handle s = create_ioa_socket_from_fd(list_s->e, fd, NULL, TCP_SOCKET, TCP_RELAY_DATA_SOCKET, &client_addr,
                                                  &(list_s->local_addr));

  if (s) {
    if (list_s->acb) {
      list_s->acb(s, list_s->acbarg);
    } else {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "Do not know what to do with accepted TCP socket\n");
      close_ioa_socket(s);
    }
  } else {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "Cannot create ioa_socket from FD\n");
    socket_closesocket(fd);
  }
}

static int set_accept_cb(ioa_socket_handle s, accept_cb acb, void *arg) {
  if (!s || s->parent_s) {
    return -1;
  }

  if (s->st == TCP_SOCKET) {
    s->list_ev = evconnlistener_new(s->e->event_base, tcp_listener_input_handler, s, LEV_OPT_REUSEABLE, 1024, s->fd);
    if (!(s->list_ev)) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "%s: cannot start TCP listener\n", __FUNCTION__);
      return -1;
    }
    s->acb = acb;
    s->acbarg = arg;
  }
  return 0;
}

static void connect_eventcb(struct bufferevent *bev, short events, void *ptr) {
  UNUSED_ARG(bev);

  ioa_socket_handle ret = (ioa_socket_handle)ptr;
  if (ret) {
    connect_cb cb = ret->conn_cb;
    void *arg = ret->conn_arg;
    if (events & BEV_EVENT_CONNECTED) {
      ret->conn_cb = NULL;
      ret->conn_arg = NULL;
      BUFFEREVENT_FREE(ret->conn_bev);
      ret->connected = 1;
      if (cb) {
        cb(1, arg);
      }
    } else if (events & BEV_EVENT_ERROR) {
      /* An error occured while connecting. */
      ret->conn_cb = NULL;
      ret->conn_arg = NULL;
      BUFFEREVENT_FREE(ret->conn_bev);
      if (cb) {
        cb(0, arg);
      }
    }
  }
}

ioa_socket_handle ioa_create_connecting_tcp_relay_socket(ioa_socket_handle s, ioa_addr *peer_addr, connect_cb cb,
                                                         void *arg) {
  ioa_socket_handle ret = create_unbound_relay_ioa_socket(s->e, s->family, s->st, TCP_RELAY_DATA_SOCKET);

  if (!ret) {
    return NULL;
  }

  ioa_addr new_local_addr;
  addr_cpy(&new_local_addr, &(s->local_addr));

#if !defined(SO_REUSEPORT)
  /*
   * trick for OSes which do not support SO_REUSEPORT.
   * Section 5.2 of RFC 6062 will not work correctly
   * for those OSes (for example, Linux pre-3.9 kernel).
   */
#if !defined(__CYGWIN__) && !defined(__CYGWIN32__) && !defined(__CYGWIN64__)
  close_socket_net_data(s);
#else
  addr_set_port(&new_local_addr, 0);
#endif
#endif

  if (bind_ioa_socket(ret, &new_local_addr, 1) < 0) {
    IOA_CLOSE_SOCKET(ret);
    ret = NULL;
    goto ccs_end;
  }

  addr_cpy(&(ret->remote_addr), peer_addr);

  set_ioa_socket_session(ret, s->session);

  BUFFEREVENT_FREE(ret->conn_bev);

  ret->conn_bev = bufferevent_socket_new(ret->e->event_base, ret->fd, TURN_BUFFEREVENTS_OPTIONS);
  bufferevent_setcb(ret->conn_bev, NULL, NULL, connect_eventcb, ret);

  ret->conn_arg = arg;
  ret->conn_cb = cb;

  if (bufferevent_socket_connect(ret->conn_bev, (struct sockaddr *)peer_addr, get_ioa_addr_len(peer_addr)) < 0) {
    /* Error starting connection */
    set_ioa_socket_session(ret, NULL);
    IOA_CLOSE_SOCKET(ret);
    ret = NULL;
    goto ccs_end;
  }

ccs_end:

#if !defined(SO_REUSEPORT)
#if !defined(__CYGWIN__) && !defined(__CYGWIN32__) && !defined(__CYGWIN64__)
  /*
   * trick for OSes which do not support SO_REUSEPORT.
   * Section 5.2 of RFC 6062 will not work correctly
   * for those OSes (for example, Linux pre-3.9 kernel).
   */
  s->fd = socket(s->family, RELAY_STREAM_SOCKET_TYPE, RELAY_STREAM_SOCKET_PROTOCOL);
  if (s->fd < 0) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "TCP socket: %s\n", strerror(errno));
    if (ret) {
      set_ioa_socket_session(ret, NULL);
      IOA_CLOSE_SOCKET(ret);
      ret = NULL;
    }
  } else {
    set_socket_options(s);
    sock_bind_to_device(s->fd, (unsigned char *)s->e->relay_ifname);
    if (bind_ioa_socket(s, &new_local_addr, 1) < 0) {
      if (ret) {
        set_ioa_socket_session(ret, NULL);
        IOA_CLOSE_SOCKET(ret);
        ret = NULL;
      }
    } else {
      set_accept_cb(s, s->acb, s->acbarg);
    }
  }
#endif
#endif

  return ret;
}

/* <<== RFC 6062 */

void add_socket_to_parent(ioa_socket_handle parent_s, ioa_socket_handle s) {
  if (parent_s && s) {
    delete_socket_from_parent(s);
    s->parent_s = parent_s;
    s->fd = parent_s->fd;
  }
}

void delete_socket_from_parent(ioa_socket_handle s) {
  if (s && s->parent_s) {
    s->parent_s = NULL;
    s->fd = -1;
  }
}

void add_socket_to_map(ioa_socket_handle s, ur_addr_map *amap) {
  if (amap && s && (s->sockets_container != amap)) {
    delete_socket_from_map(s);
    ur_addr_map_del(amap, &(s->remote_addr), NULL);
    ur_addr_map_put(amap, &(s->remote_addr), (ur_addr_map_value_type)s);
    s->sockets_container = amap;
  }
}

void delete_socket_from_map(ioa_socket_handle s) {
  if (s && s->sockets_container) {

    ur_addr_map_del(s->sockets_container, &(s->remote_addr), NULL);
    s->sockets_container = NULL;
  }
}

ioa_socket_handle create_ioa_socket_from_fd(ioa_engine_handle e, ioa_socket_raw fd, ioa_socket_handle parent_s,
                                            SOCKET_TYPE st, SOCKET_APP_TYPE sat, const ioa_addr *remote_addr,
                                            const ioa_addr *local_addr) {
  ioa_socket_handle ret = NULL;

  if ((fd < 0) && !parent_s) {
    return NULL;
  }

  ret = (ioa_socket *)turn_calloc(1, sizeof(ioa_socket));

  ret->magic = SOCKET_MAGIC;
  ret->fd = fd;
  ret->st = st;
  ret->sat = sat;
  if (sat == LISTENER_SOCKET) {
    /* The client listener is a shared fan-in socket: it receives datagrams from
     * many clients per wakeup, so it benefits from recvmmsg batching. */
    ret->udp_recvmmsg_eligible = true;
  }
  ret->e = e;

  if (local_addr) {
    ret->family = local_addr->ss.sa_family;
    ret->bound = 1;
    addr_cpy(&(ret->local_addr), local_addr);
  }

  if (remote_addr) {
    ret->connected = 1;
    if (!(ret->family)) {
      ret->family = remote_addr->ss.sa_family;
    }
    addr_cpy(&(ret->remote_addr), remote_addr);
  }

  if (parent_s) {
    add_socket_to_parent(parent_s, ret);
    /* This socket shares the parent's fd, so IP_TTL/TOS is the same kernel-level
     * socket option: inherit the parent's known state instead of leaving these
     * zero-initialized, which floors every outgoing TTL to 1 (see set_socket_ttl). */
    ret->default_ttl = parent_s->default_ttl;
    ret->current_ttl = parent_s->current_ttl;
    ret->default_tos = parent_s->default_tos;
    ret->current_tos = parent_s->current_tos;
  } else {
    set_socket_options(ret);
  }

  return ret;
}

static void ssl_info_callback(SSL *ssl, int where, int ret) {
  UNUSED_ARG(ret);
  UNUSED_ARG(ssl);
  UNUSED_ARG(where);
}

typedef void (*ssl_info_callback_t)(const SSL *ssl, int type, int val);

static void set_socket_ssl(ioa_socket_handle s, SSL *ssl) {
  if (s && (s->ssl != ssl)) {
    if (s->ssl) {
      SSL_set_app_data(s->ssl, NULL);
      SSL_set_info_callback(s->ssl, (ssl_info_callback_t)NULL);
    }
    s->ssl = ssl;
    if (ssl) {
      SSL_set_app_data(ssl, s);
      SSL_set_info_callback(ssl, (ssl_info_callback_t)ssl_info_callback);
      SSL_set_options(ssl,
#if defined(SSL_OP_NO_RENEGOTIATION)
                      SSL_OP_NO_RENEGOTIATION
#else
#if defined(SSL3_FLAGS_NO_RENEGOTIATE_CIPHERS)
                      SSL3_FLAGS_NO_RENEGOTIATE_CIPHERS
#endif
#endif
      );
    }
  }
}

/* Only must be called for DTLS_SOCKET */
ioa_socket_handle create_ioa_socket_from_ssl(ioa_engine_handle e, ioa_socket_handle parent_s, SSL *ssl, SOCKET_TYPE st,
                                             SOCKET_APP_TYPE sat, const ioa_addr *remote_addr,
                                             const ioa_addr *local_addr) {
  if (!parent_s) {
    return NULL;
  }

  ioa_socket_handle ret = create_ioa_socket_from_fd(e, parent_s->fd, parent_s, st, sat, remote_addr, local_addr);

  if (ret) {
    set_socket_ssl(ret, ssl);
  }

  return ret;
}

static void close_socket_net_data(ioa_socket_handle s) {
  if (s) {
    EVENT_DEL(s->read_event);
    if (s->list_ev) {
      evconnlistener_free(s->list_ev);
      s->list_ev = NULL;
    }
    BUFFEREVENT_FREE(s->conn_bev);
    BUFFEREVENT_FREE(s->bev);

    if (s->ssl) {
      if (!s->broken) {
        if (!(SSL_get_shutdown(s->ssl) & SSL_SENT_SHUTDOWN)) {
          /*
           * SSL_RECEIVED_SHUTDOWN tells SSL_shutdown to act as if we had already
           * received a close notify from the other end.  SSL_shutdown will then
           * send the final close notify in reply.  The other end will receive the
           * close notify and send theirs.  By this time, we will have already
           * closed the socket and the other end's real close notify will never be
           * received.  In effect, both sides will think that they have completed a
           * clean shutdown and keep their sessions valid.  This strategy will fail
           * if the socket is not ready for writing, in which case this hack will
           * lead to an unclean shutdown and lost session on the other end.
           */
          SSL_set_shutdown(s->ssl, SSL_RECEIVED_SHUTDOWN);
          SSL_shutdown(s->ssl);
          log_socket_event(s, "SSL shutdown received, socket to be closed", 0);
        }
      }
      SSL_free(s->ssl);
    }

    if (s->fd >= 0) {
      socket_closesocket(s->fd);
      s->fd = -1;
    }
  }
}

void detach_socket_net_data(ioa_socket_handle s) {
  if (s) {
    EVENT_DEL(s->read_event);
    s->read_cb = NULL;
    s->read_ctx = NULL;
    if (s->list_ev) {
      evconnlistener_free(s->list_ev);
      s->list_ev = NULL;
    }
    s->acb = NULL;
    s->acbarg = NULL;
    BUFFEREVENT_FREE(s->conn_bev);
    s->conn_arg = NULL;
    s->conn_cb = NULL;
    BUFFEREVENT_FREE(s->bev);
  }
}

void close_ioa_socket(ioa_socket_handle s) {
  if (s) {

    if (s->magic != SOCKET_MAGIC) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "!!! %s wrong magic on socket: %p, st=%d, sat=%d\n", __FUNCTION__, s, s->st,
                    s->sat);
      return;
    }

    if (s->done) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "!!! %s double free on socket: %p, st=%d, sat=%d\n", __FUNCTION__, s, s->st,
                    s->sat);
      TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "!!! %s socket: %p was closed\n", __FUNCTION__, s);
      return;
    }

    /* Drain the thread-local sendmmsg/GSO batch while this socket and its
     * descriptor are still valid: a deferred flush would otherwise dereference
     * freed memory or write to a closed (possibly reused) fd. */
    udp_sendmmsg_flush_before_socket_invalidation(s);

    s->done = 1;

    turn_udp_pending_release(&s->udp_pending_slot);

    /* Release the DTLS half-open slot if this socket's handshake never finished.
     * Idempotent via the flag; a completed handshake already cleared it in the
     * listener's data path. */
    if (s->dtls_half_open) {
      s->dtls_half_open = false;
      turn_dtls_half_open_dec(&(s->remote_addr));
    }

    while (!buffer_list_empty(&(s->bufs))) {
      pop_elem_from_buffer_list(&(s->bufs));
    }

    ioa_network_buffer_delete(s->e, s->defer_nbh);

    if (s->bound && s->e && s->e->tp && ((s->sat == RELAY_SOCKET) || (s->sat == RELAY_RTCP_SOCKET))) {
      turnipports_release(
          s->e->tp, ((s->st == TCP_SOCKET) ? STUN_ATTRIBUTE_TRANSPORT_TCP_VALUE : STUN_ATTRIBUTE_TRANSPORT_UDP_VALUE),
          &(s->local_addr));
    }

    if (s->special_session) {
      free(s->special_session);
      s->special_session = NULL;
    }
    s->special_session_size = 0;

    delete_socket_from_map(s);
    delete_socket_from_parent(s);

    close_socket_net_data(s);

    if (s->session && s->session->client_socket == s) {
      // Detaching client socket from super session to prevent mem corruption
      // in case client_to_be_allocated_timeout_handler gets triggered
      s->session->client_socket = NULL;
    }

    s->session = NULL;
    s->sub_session = NULL;
    s->magic = 0;

    free(s);
  }
}

ioa_socket_handle detach_ioa_socket(ioa_socket_handle s) {
  ioa_socket_handle ret = NULL;

  if (!s) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "Detaching NULL socket\n");
  } else {
    if ((s->magic != SOCKET_MAGIC) || (s->done)) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "%s detach on bad socket: %p, st=%d, sat=%d. Closed.\n", __FUNCTION__, s,
                    s->st, s->sat);
      return ret;
    }
    if (s->tobeclosed) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "%s detach on tobeclosed socket: %p, st=%d, sat=%d\n", __FUNCTION__, s, s->st,
                    s->sat);
      return ret;
    }
    if (!(s->e)) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "%s detach on socket without engine: %p, st=%d, sat=%d\n", __FUNCTION__, s,
                    s->st, s->sat);
      return ret;
    }

    /* Detaching clears s->fd and s->parent_s, so any queued datagram would be
     * flushed to a descriptor this socket no longer owns. */
    udp_sendmmsg_flush_before_socket_invalidation(s);

    s->tobeclosed = 1;

    if (s->parent_s) {
      if ((s->st != UDP_SOCKET) && (s->st != DTLS_SOCKET)) {
        TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "%s detach on non-UDP child socket: %p, st=%d, sat=%d\n", __FUNCTION__, s,
                      s->st, s->sat);
        return ret;
      }
    }

    evutil_socket_t udp_fd = -1;

    if (s->parent_s) {
      udp_fd = socket(s->local_addr.ss.sa_family, CLIENT_DGRAM_SOCKET_TYPE, CLIENT_DGRAM_SOCKET_PROTOCOL);
      if (udp_fd < 0) {
        TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "%s: Cannot allocate new socket. Error: %s\n", __FUNCTION__,
                      strerror(errno));
        return ret;
      }
      if (sock_bind_to_device(udp_fd, (unsigned char *)(s->e->relay_ifname)) < 0) {
        TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "Cannot bind udp server socket to device %s\n",
                      (char *)(s->e->relay_ifname));
      }

      if (addr_bind(udp_fd, &(s->local_addr), 1, 1, UDP_SOCKET) < 0) {
        TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "Cannot bind new detached udp server socket to local addr\n");
        socket_closesocket(udp_fd);
        return ret;
      }

      int connect_err = 0;
      if (addr_connect(udp_fd, &(s->remote_addr), &connect_err) < 0) {
        TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "Cannot connect new detached udp server socket to remote addr\n");
        socket_closesocket(udp_fd);
        return ret;
      }
      set_raw_socket_ttl_options(udp_fd, s->local_addr.ss.sa_family);
      set_raw_socket_tos_options(udp_fd, s->local_addr.ss.sa_family);
    }

    detach_socket_net_data(s);

    while (!buffer_list_empty(&(s->bufs))) {
      pop_elem_from_buffer_list(&(s->bufs));
    }

    ioa_network_buffer_delete(s->e, s->defer_nbh);

    ret = (ioa_socket *)turn_calloc(1, sizeof(ioa_socket));
    if (!ret) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "%s: Cannot allocate new socket structure\n", __FUNCTION__);
      if (udp_fd >= 0) {
        socket_closesocket(udp_fd);
      }
      return ret;
    }

    memset(ret, 0, sizeof(ioa_socket));

    ret->magic = SOCKET_MAGIC;

    SSL *ssl = s->ssl;
    set_socket_ssl(s, NULL);
    set_socket_ssl(ret, ssl);
    ret->fd = s->fd;

    ret->family = get_ioa_socket_address_family(s);

    /* A mobility handoff transfers the reservation to the destination relay. */
    ret->udp_pending_slot = s->udp_pending_slot;
    s->udp_pending_slot = 0;
    ret->st = s->st;
    ret->sat = s->sat;
    ret->bound = s->bound;
    ret->local_addr_known = s->local_addr_known;
    addr_cpy(&(ret->local_addr), &(s->local_addr));
    ret->connected = s->connected;
    addr_cpy(&(ret->remote_addr), &(s->remote_addr));

    delete_socket_from_map(s);
    delete_socket_from_parent(s);

    if (udp_fd >= 0) {
      ret->fd = udp_fd;
      /* New fd: trust set_socket_options; do not copy a stale child TTL/TOS cache. */
      set_socket_options(ret);
#if DTLS_SUPPORTED
      if (ret->ssl) {
        BIO *wbio = SSL_get_wbio(ret->ssl);
        if (wbio) {
          BIO_set_fd(wbio, ret->fd, BIO_NOCLOSE);
          BIO_ctrl(wbio, BIO_CTRL_DGRAM_SET_CONNECTED, 0, &(ret->remote_addr));
          turn_bio_clear_pktinfo(wbio);
        }
      }
#endif
    } else {
      /* Same fd: keep the existing TTL/TOS cache. */
      ret->current_ttl = s->current_ttl;
      ret->default_ttl = s->default_ttl;
      ret->current_tos = s->current_tos;
      ret->default_tos = s->default_tos;
    }

    s->fd = -1;
  }

  return ret;
}

ts_ur_super_session *get_ioa_socket_session(ioa_socket_handle s) {
  if (s) {
    return s->session;
  }
  return NULL;
}

void set_ioa_socket_session(ioa_socket_handle s, ts_ur_super_session *ss) {
  if (s) {
    s->session = ss;
  }
}

void clear_ioa_socket_session_if(ioa_socket_handle s, void *ss) {
  if (s && ((void *)(s->session) == ss)) {
    s->session = NULL;
  }
}

tcp_connection *get_ioa_socket_sub_session(ioa_socket_handle s) {
  if (s) {
    return s->sub_session;
  }
  return NULL;
}

void set_ioa_socket_sub_session(ioa_socket_handle s, tcp_connection *tc) {
  if (s) {
    s->sub_session = tc;
  }
}

int get_ioa_socket_address_family(ioa_socket_handle s) {

  int first_time = 1;
beg:
  if (!(s && (s->magic == SOCKET_MAGIC) && !(s->done))) {
    return AF_INET;
  } else if (first_time && s->parent_s && (s != s->parent_s)) {
    first_time = 0;
    s = s->parent_s;
    goto beg;
  } else {
    return s->family;
  }
}

SOCKET_TYPE get_ioa_socket_type(ioa_socket_handle s) {
  if (s) {
    return s->st;
  }

  return UNKNOWN_SOCKET;
}

SOCKET_APP_TYPE get_ioa_socket_app_type(ioa_socket_handle s) {
  if (s) {
    return s->sat;
  }
  return UNKNOWN_APP_SOCKET;
}

void set_ioa_socket_app_type(ioa_socket_handle s, SOCKET_APP_TYPE sat) {
  if (s) {
    s->sat = sat;
  }
}

ioa_addr *get_local_addr_from_ioa_socket(ioa_socket_handle s) {
  if (s && (s->magic == SOCKET_MAGIC) && !(s->done)) {

    if (s->parent_s) {
      if (s->bound && !addr_any_no_port(&(s->local_addr)) && (addr_get_port(&(s->local_addr)) != 0)) {
        s->local_addr_known = 1;
        return &(s->local_addr);
      }
      s = s->parent_s;
    }

    if (s->local_addr_known) {
      return &(s->local_addr);
    } else if (s->bound && (addr_get_port(&(s->local_addr)) != 0)) {
      s->local_addr_known = 1;
      return &(s->local_addr);
    } else {
      ioa_addr tmpaddr;
      if (addr_get_from_sock(s->fd, &tmpaddr) == 0) {
        if (addr_get_port(&tmpaddr) != 0) {
          s->local_addr_known = 1;
          s->bound = 1;
          if (addr_any(&(s->local_addr))) {
            addr_cpy(&(s->local_addr), &tmpaddr);
          } else {
            addr_set_port(&(s->local_addr), addr_get_port(&tmpaddr));
          }
          return &(s->local_addr);
        }
        if (addr_any(&(s->local_addr))) {
          addr_cpy(&(s->local_addr), &tmpaddr);
        }
        return &(s->local_addr);
      }
    }
  }

  return NULL;
}

ioa_addr *get_remote_addr_from_ioa_socket(ioa_socket_handle s) {
  if (s && (s->magic == SOCKET_MAGIC) && !(s->done)) {

    if (s->connected) {
      return &(s->remote_addr);
    }
  }

  return NULL;
}

int get_local_mtu_ioa_socket(ioa_socket_handle s) {
  if (s) {
    if (s->parent_s) {
      s = s->parent_s;
    }

    return get_socket_mtu(s->fd, s->family, (s->e && eve(s->e->verbose)));
  }
  return -1;
}

/* Return: -1 error, 0 no application data, >0 decrypted length. */
int ssl_read(evutil_socket_t fd, SSL *ssl, ioa_network_buffer_handle nbh, int verbose) {
  int ret = 0;

  if (!ssl || !nbh) {
    return -1;
  }

  char *buffer = (char *)ioa_network_buffer_data(nbh);
  const int buf_size = (int)ioa_network_buffer_get_capacity_udp();
  const int read_len = (int)ioa_network_buffer_get_size(nbh);

  if (read_len < 1) {
    return -1;
  }

  char *new_buffer = buffer + buf_size;
  const int old_buffer_len = read_len;

  int len = 0;

  if (eve(verbose)) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "%s: before read...\n", __FUNCTION__);
  }

  BIO *wbio = SSL_get_wbio(ssl);
  if (wbio) {
    BIO_set_fd(wbio, fd, BIO_NOCLOSE);
  }

  BIO *rbio = BIO_new_mem_buf(buffer, old_buffer_len);
  BIO_set_mem_eof_return(rbio, -1);

#if defined LIBRESSL_VERSION_NUMBER && LIBRESSL_VERSION_NUMBER < 0x3040000fL
  ssl->rbio = rbio;
#else
  SSL_set0_rbio(ssl, rbio);
#endif

  const int if1 = SSL_is_init_finished(ssl);

  do {
    len = SSL_read(ssl, new_buffer, buf_size);
  } while (len < 0 && socket_eintr());

  const int if2 = SSL_is_init_finished(ssl);

  if (eve(verbose)) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "%s: after read: %d\n", __FUNCTION__, len);
  }

  if (SSL_get_shutdown(ssl)) {

    ret = -1;

  } else if (!if1 && if2) {

#if (OPENSSL_VERSION_NUMBER >= 0x30000000L)
    if (verbose && SSL_get1_peer_certificate(ssl)) {
#else
    if (verbose && SSL_get_peer_certificate(ssl)) {
#endif
      printf("\n------------------------------------------------------------\n");
      X509_NAME_print_ex_fp(stdout, X509_get_subject_name(SSL_get_peer_certificate(ssl)), 1, XN_FLAG_MULTILINE);
      printf("\n\n Cipher: %s\n", SSL_CIPHER_get_name(SSL_get_current_cipher(ssl)));
      printf("\n------------------------------------------------------------\n\n");
    }

    ret = 0;

  } else if (len < 0 && (socket_enobufs() || socket_eagain())) {
    if (eve(verbose)) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "%s: ENOBUFS/EAGAIN\n", __FUNCTION__);
    }
    ret = 0;
  } else {

    if (eve(verbose)) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "%s: read %d bytes\n", __FUNCTION__, (int)len);
    }

    if (len >= 0) {
      ret = len;
    } else {
      switch (SSL_get_error(ssl, len)) {
      case SSL_ERROR_NONE:
        //???
        ret = 0;
        break;
      case SSL_ERROR_WANT_READ:
        ret = 0;
        break;
      case SSL_ERROR_WANT_WRITE:
        ret = 0;
        break;
      case SSL_ERROR_ZERO_RETURN:
        ret = 0;
        break;
      case SSL_ERROR_SYSCALL: {
        const int err = socket_errno();
        if (handle_socket_error()) {
          ret = 0;
        } else {
          TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "TLS Socket read error: %d\n", err);
          ret = -1;
        }
        break;
      }
      case SSL_ERROR_SSL:
        if (verbose) {
          TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "SSL read error: ");
          /* ERR_error_string() demands a caller buffer of at least 256 bytes; the
           * _n form takes the size and truncates instead. */
          const int ssl_err = SSL_get_error(ssl, len);
          char errstr[256] = {0};
          ERR_error_string_n(ERR_get_error(), errstr, sizeof(errstr));
          TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "%s (%d)\n", errstr, ssl_err);
        }
        if (verbose) {
          TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "SSL connection closed.\n");
        }
        ret = -1;
        break;
      default:
        if (verbose) {
          TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "Unexpected error while reading!\n");
        }
        ret = -1;
      }
    }
  }

  if (ret > 0) {
    ioa_network_buffer_add_offset_size(nbh, (uint16_t)buf_size, 0, (size_t)ret);
  } else {
    /* Callers treat size>0 as TURN input; clear so undecrypted bytes are ignored. */
    ioa_network_buffer_set_size(nbh, 0);
  }
#if defined LIBRESSL_VERSION_NUMBER && LIBRESSL_VERSION_NUMBER < 0x3040000fL
  ssl->rbio = NULL;
  BIO_free(rbio);
#else
  SSL_set0_rbio(ssl, NULL);
#endif

  return ret;
}

static int socket_readerr(evutil_socket_t fd, ioa_addr *orig_addr) {
  if ((fd < 0) || !orig_addr) {
    return -1;
  }

#if defined(CMSG_SPACE) && defined(MSG_ERRQUEUE) && defined(IP_RECVERR)
#ifdef _MSC_VER
  // TODO: implement it!!!
  TURN_LOG_FUNC(TURN_LOG_LEVEL_WARNING, "The socket_readerr is not implement in _MSC_VER");
#else
  uint8_t ecmsg[TURN_CMSG_SZ + 1];
  const int flags = MSG_ERRQUEUE;
  int len = 0;

  struct msghdr msg;
  struct iovec iov;
  char buffer[65536];

  char *cmsg = (char *)ecmsg;

  msg.msg_control = cmsg;
  msg.msg_controllen = TURN_CMSG_SZ;
  /* CMSG_SPACE(sizeof(recv_ttl)+sizeof(recv_tos)) */

  msg.msg_name = orig_addr;
  msg.msg_namelen = (socklen_t)get_ioa_addr_len(orig_addr);
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  msg.msg_iov->iov_base = buffer;
  msg.msg_iov->iov_len = sizeof(buffer);
  msg.msg_flags = 0;

  int try_cycle = 0;

  do {

    do {
      len = recvmsg(fd, &msg, flags);
    } while (len < 0 && socket_eintr());

  } while ((len > 0) && (try_cycle++ < MAX_ERRORS_IN_UDP_BATCH));

#endif
#endif

  return 0;
}

int udp_recvfrom(evutil_socket_t fd, ioa_addr *orig_addr, const ioa_addr *like_addr, char *buffer, int buf_size,
                 int *ttl, int *tos, char *ecmsg, int flags, uint32_t *errcode, ioa_addr *dst_addr) {
  int len = 0;

  if (dst_addr) {
    addr_set_any(dst_addr);
  }

  if (fd < 0 || !orig_addr || !like_addr || !buffer) {
    return -1;
  }

  if (errcode) {
    *errcode = 0;
  }

  const int slen = get_ioa_addr_len(like_addr);
  int recv_ttl = TTL_DEFAULT;
  int recv_tos = TOS_DEFAULT;

#if defined(_MSC_VER) || !defined(CMSG_SPACE)
  do {
    len = recvfrom(fd, buffer, buf_size, flags, (struct sockaddr *)orig_addr, (socklen_t *)&slen);
  } while (len < 0 && socket_eintr());
  if (len < 0 && errcode) {
    *errcode = (uint32_t)socket_errno();
  }
#else
  struct msghdr msg;
  struct iovec iov;

  char *cmsg = (char *)ecmsg;

  msg.msg_control = cmsg;
  msg.msg_controllen = TURN_CMSG_SZ;
  /* CMSG_SPACE(sizeof(recv_ttl)+sizeof(recv_tos)) */

  msg.msg_name = orig_addr;
  msg.msg_namelen = (socklen_t)slen;
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  msg.msg_iov->iov_base = buffer;
  msg.msg_iov->iov_len = (size_t)buf_size;
  msg.msg_flags = 0;

#if defined(MSG_ERRQUEUE)
  int try_cycle = 0;
try_again:
#endif

  do {
    len = recvmsg(fd, &msg, flags);
  } while (len < 0 && socket_eintr());

#if defined(MSG_ERRQUEUE)

  if (flags & MSG_ERRQUEUE) {
    if ((len > 0) && (try_cycle++ < MAX_ERRORS_IN_UDP_BATCH)) {
      goto try_again;
    }
  }

  if ((len < 0) && (!(flags & MSG_ERRQUEUE))) {
    // Linux
    const int eflags = MSG_ERRQUEUE | MSG_DONTWAIT;
    uint32_t errcode1 = 0;
    udp_recvfrom(fd, orig_addr, like_addr, buffer, buf_size, ttl, tos, ecmsg, eflags, &errcode1, NULL);
    // try again...
    do {
      len = recvmsg(fd, &msg, flags);
    } while (len < 0 && socket_eintr());
  }
#endif

  if (len >= 0) {
    ioa_parse_udp_recvmsg_cmsg(&msg, &recv_ttl, &recv_tos, dst_addr, errcode);
    if (dst_addr && !addr_any_no_port(dst_addr)) {
      addr_set_port(dst_addr, addr_get_port(like_addr));
    }
  }

#endif

  *ttl = recv_ttl;

  CORRECT_RAW_TTL(*ttl);

  *tos = recv_tos;

  CORRECT_RAW_TOS(*tos);

  return len;
}

#if defined(__linux__)
static int ensure_engine_recvmmsg_state(ioa_engine_handle e) {
  if (!e) {
    return -1;
  }

  if (e->udp_recvmmsg_state) {
    return 0;
  }

  e->udp_recvmmsg_state = (struct ioa_socket_recvmmsg_state *)turn_calloc(1, sizeof(struct ioa_socket_recvmmsg_state));

  return 0;
}

static int socket_udp_read_batch_recvmmsg(ioa_socket_handle s, int *last_len) {
  if (last_len) {
    *last_len = -1;
  }

  if (!s || !s->e || !s->read_cb || s->ssl || !turn_params.udp_recvmmsg) {
    return 0;
  }

  ioa_engine_handle e = s->e;
  if (ensure_engine_recvmmsg_state(e) < 0) {
    return 0;
  }

  struct ioa_socket_recvmmsg_state *state = e->udp_recvmmsg_state;
  stun_buffer_list_elem *buf_elems[MAX_SOCKET_RECVMMSG_BATCH] = {0};
  unsigned int count = 0;

  for (count = 0; count < MAX_SOCKET_RECVMMSG_BATCH; ++count) {
    stun_buffer_list_elem *buf_elem = new_blist_elem(e);
    if (!buf_elem) {
      break;
    }
    buf_elems[count] = buf_elem;
    ioa_init_recvmmsg_hdr(&(state->msgs[count]), &(state->iovecs[count]), &(state->src_addrs[count]),
                          state->cmsgs[count], SOCKET_RECVMMSG_CMSG_SZ, (socklen_t)get_ioa_addr_len(&(s->local_addr)),
                          buf_elem->buf.buf, UDP_STUN_BUFFER_SIZE);
    state->ttls[count] = TTL_IGNORE;
    state->toss[count] = TOS_IGNORE;
  }

  if (count == 0) {
    ioa_engine_record_udp_recvmmsg_no_buffer(e);
    return 0;
  }

  const int rc = recvmmsg(s->fd, state->msgs, count, MSG_DONTWAIT, NULL);
  if (rc <= 0) {
    for (unsigned int i = 0; i < count; ++i) {
      free_blist_elem(e, buf_elems[i]);
      buf_elems[i] = NULL;
    }

    if (rc == 0) {
      ioa_engine_record_udp_recvmmsg_wouldblock(e);
      return 1;
    }

    if (rc < 0 && (errno == ENOSYS || errno == EINVAL || errno == EOPNOTSUPP)) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_WARNING,
                    "%s: recvmmsg() is unavailable on this system, disabling udp-recvmmsg fast path\n", __FUNCTION__);
      ioa_engine_record_udp_recvmmsg_unavailable(e);
      turn_params.udp_recvmmsg = false;
      return 0;
    }

    if (would_block()) {
      ioa_engine_record_udp_recvmmsg_wouldblock(e);
      return 1;
    }

    return 0;
  }

  ioa_engine_record_udp_recvmmsg_batch(e, rc);

  /* Wrap the per-datagram callbacks so that any sends triggered by them can
   * be coalesced via udp_sendmmsg / UDP-GSO. Without this, the relay-side
   * recvmmsg path issues one send syscall per delivered datagram. */
  udp_sendmmsg_batch_begin();

  for (int i = 0; i < rc; ++i) {
    stun_buffer_list_elem *buf_elem = buf_elems[i];
    ioa_net_data nd;
    const int msg_len = (int)state->msgs[i].msg_len;

    buf_elems[i] = NULL;

    ioa_parse_udp_recvmsg_cmsg(&(state->msgs[i].msg_hdr), &(state->ttls[i]), &(state->toss[i]), NULL, NULL);
    buf_elem->buf.len = (size_t)msg_len;

    if (!ioa_socket_check_bandwidth(s, (ioa_network_buffer_handle)buf_elem, 1)) {
      free_blist_elem(e, buf_elem);
      continue;
    }

    memset(&nd, 0, sizeof(nd));
    addr_cpy(&(nd.src_addr), &(state->src_addrs[i]));
    nd.nbh = (ioa_network_buffer_handle)buf_elem;
    nd.recv_ttl = state->ttls[i];
    nd.recv_tos = state->toss[i];

    s->read_cb(s, IOA_EV_READ, &nd, s->read_ctx, 1);

    if (nd.nbh) {
      free_blist_elem(e, buf_elem);
    }

    if (last_len) {
      *last_len = msg_len;
    }

    if ((s->magic != SOCKET_MAGIC) || s->done || s->tobeclosed) {
      break;
    }
  }

  udp_sendmmsg_batch_end();

  for (unsigned int i = 0; i < count; ++i) {
    if (buf_elems[i]) {
      free_blist_elem(e, buf_elems[i]);
      buf_elems[i] = NULL;
    }
  }

  return 1;
}
#endif

#if TLS_SUPPORTED

static TURN_TLS_TYPE check_tentative_tls(ioa_socket_raw fd) {
  TURN_TLS_TYPE ret = TURN_TLS_NO;

  char s[12];
  int len = 0;

  do {
    len = (int)recv(fd, s, sizeof(s), MSG_PEEK);
  } while (len < 0 && socket_eintr());

  if (len > 0 && ((size_t)len == sizeof(s))) {
    if ((s[0] == 22) && (s[1] == 3) && (s[5] == 1) && (s[9] == 3)) {
      const char max_supported = (char)(TURN_TLS_TOTAL - 2);
      if (s[10] > max_supported) {
        ret = TURN_TLS_v1_2; /* compatibility mode */
      } else {
        ret = (TURN_TLS_TYPE)(s[10] + 1);
      }
    } else if ((s[2] == 1) && (s[3] == 3)) {
      ret = TURN_TLS_v1_2; /* compatibility mode */
    }
  }

  return ret;
}
#endif

static size_t proxy_string_field(char *field, size_t max, uint8_t *buf, size_t index, size_t len) {
  size_t count = 0;
  while ((index < len) && (count < max)) {
    if ((0x20 == buf[index]) || (0x0D == buf[index])) {
      field[count] = 0x00;
      return ++index;
    }
    field[count++] = buf[index++];
  }
  return 0;
}

static ssize_t socket_parse_proxy_v1(ioa_socket_handle s, uint8_t *buf, size_t len) {
  if (len < 11) {
    return 0;
  }

  /* Check for proxy-v1 magic field */
  char magic[] = {0x50, 0x52, 0x4F, 0x58, 0x59, 0x20};
  if (memcmp(magic, buf, sizeof(magic))) {
    return -1;
  }

  /* Read family */
  char tcp4[] = {0x54, 0x43, 0x50, 0x34, 0x20};
  char tcp6[] = {0x54, 0x43, 0x50, 0x36, 0x20};
  int family;
  if (0 == memcmp(tcp4, &buf[6], sizeof(tcp4))) { /* IPv4 */
    family = AF_INET;
  } else if (0 == memcmp(tcp6, &buf[6], sizeof(tcp6))) { /* IPv6 */
    family = AF_INET6;
  } else {
    return -1;
  }

  char saddr[40];
  char daddr[40];
  char sport[6];
  char dport[6];

  size_t tlen = 11;
  /* Read source address */
  tlen = proxy_string_field(saddr, sizeof(saddr), buf, tlen, len);
  if (0 == tlen) {
    return -1;
  }

  /* Read dest address */
  tlen = proxy_string_field(daddr, sizeof(daddr), buf, tlen, len);
  if (0 == tlen) {
    return -1;
  }

  /* Read source port */
  tlen = proxy_string_field(sport, sizeof(sport), buf, tlen, len);
  if (0 == tlen) {
    return -1;
  }

  /* Read dest port */
  tlen = proxy_string_field(dport, sizeof(dport), buf, tlen, len);
  if (0 == tlen) {
    return -1;
  }

  /* Final line feed */
  if ((len <= tlen) || (0x0A != buf[tlen])) {
    return -1;
  }

  tlen++;

  const int sport_int = atoi(sport);
  const int dport_int = atoi(dport);
  if ((sport_int < 0) || (0xFFFF < sport_int)) {
    return -1;
  }
  if ((dport_int < 0) || (0xFFFF < dport_int)) {
    return -1;
  }

  if (AF_INET == family) {
    struct sockaddr_in remote, local;
    remote.sin_family = local.sin_family = AF_INET;
    if (1 != inet_pton(AF_INET, saddr, &remote.sin_addr.s_addr)) {
      return -1;
    }
    if (1 != inet_pton(AF_INET, daddr, &local.sin_addr.s_addr)) {
      return -1;
    }
    remote.sin_port = htons((uint16_t)sport_int);
    local.sin_port = htons((uint16_t)dport_int);

    addr_cpy4(&(s->local_addr), &local);
    addr_cpy4(&(s->remote_addr), &remote);

  } else {
    struct sockaddr_in6 remote, local;
    remote.sin6_family = local.sin6_family = AF_INET6;
    if (1 != inet_pton(AF_INET6, saddr, &remote.sin6_addr.s6_addr)) {
      return -1;
    }
    if (1 != inet_pton(AF_INET6, daddr, &local.sin6_addr.s6_addr)) {
      return -1;
    }
    remote.sin6_port = htons((uint16_t)sport_int);
    local.sin6_port = htons((uint16_t)dport_int);

    addr_cpy6(&(s->local_addr), &local);
    addr_cpy6(&(s->remote_addr), &remote);
  }
  return tlen;
}

static ssize_t socket_parse_proxy_v2(ioa_socket_handle s, uint8_t *buf, size_t len) {
  if (len < 16) {
    return 0;
  }

  /* Check for proxy-v2 magic field */
  char magic[] = {0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A};
  if (memcmp(magic, buf, sizeof(magic))) {
    return -1;
  }

  /* Check version */
  const uint8_t version = buf[12] >> 4;
  if (version != 2) {
    return -1;
  }

  /* Read data */
  const uint8_t command = buf[12] & 0xF;
  const uint8_t family = buf[13] >> 4;
  const uint8_t proto = buf[13] & 0xF;
  const size_t plen = ((size_t)buf[14] << 8) | buf[15];

  const size_t tlen = 16 + plen;
  if (len < tlen) {
    return 0;
  }

  /* A local connection is used by the proxy itself and does not carry a valid address */
  if (command == 0) {
    return tlen;
  }

  /* Accept only proxied TCP connections */
  if (command != 1 || proto != 1) {
    return -1;
  }

  /* Read the address */
  if (family == 1 && plen >= 12) { /* IPv4 */
    struct sockaddr_in remote, local;
    remote.sin_family = local.sin_family = AF_INET;
    memcpy(&remote.sin_addr.s_addr, &buf[16], 4);
    memcpy(&local.sin_addr.s_addr, &buf[20], 4);
    memcpy(&remote.sin_port, &buf[24], 2);
    memcpy(&local.sin_port, &buf[26], 2);

    addr_cpy4(&(s->local_addr), &local);
    addr_cpy4(&(s->remote_addr), &remote);

  } else if (family == 2 && plen >= 36) { /* IPv6 */
    struct sockaddr_in6 remote, local;
    remote.sin6_family = local.sin6_family = AF_INET6;
    memcpy(&remote.sin6_addr.s6_addr, &buf[16], 16);
    memcpy(&local.sin6_addr.s6_addr, &buf[32], 16);
    memcpy(&remote.sin6_port, &buf[48], 2);
    memcpy(&local.sin6_port, &buf[50], 2);

    addr_cpy6(&(s->local_addr), &local);
    addr_cpy6(&(s->remote_addr), &remote);

  } else {
    return -1;
  }

  return tlen;
}

static ssize_t socket_parse_proxy(ioa_socket_handle s, uint8_t *buf, size_t len) {
  ssize_t tlen = socket_parse_proxy_v2(s, buf, len);
  if (-1 == tlen) {
    tlen = socket_parse_proxy_v1(s, buf, len);
  }

  return tlen;
}

static int socket_input_worker(ioa_socket_handle s) {
  int len = 0;
  int ret = 0;
  size_t app_msg_len = 0;
  int ttl = TTL_IGNORE;
  int tos = TOS_IGNORE;
  ioa_addr remote_addr;

  int try_again = 0;
  int try_ok = 0;
  int try_cycle = 0;
  const int MAX_TRIES = 16;

  if (!s) {
    return 0;
  }

  if ((s->magic != SOCKET_MAGIC) || (s->done)) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "!!!%s on socket: %p, st=%d, sat=%d\n", __FUNCTION__, s, s->st, s->sat);
    TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "!!! %s socket: %p was closed\n", __FUNCTION__, s);
    return -1;
  }

  if (!(s->e)) {
    return 0;
  }

  if (s->tobeclosed) {
    return 0;
  }

  if (s->connected) {
    addr_cpy(&remote_addr, &(s->remote_addr));
  }

  if (tcp_congestion_control && s->sub_session && s->bev) {
    if (s == s->sub_session->client_s && (s->sub_session->peer_s)) {
      if (!is_socket_writeable(s->sub_session->peer_s, STUN_BUFFER_SIZE, CHECK_RELAY_BACKPRESSURE)) {
        if (bufferevent_enabled(s->bev, EV_READ)) {
          bufferevent_disable(s->bev, EV_READ);
        }
      }
    } else if (s == s->sub_session->peer_s && (s->sub_session->client_s)) {
      if (!is_socket_writeable(s->sub_session->client_s, STUN_BUFFER_SIZE, CHECK_RELAY_BACKPRESSURE)) {
        if (bufferevent_enabled(s->bev, EV_READ)) {
          bufferevent_disable(s->bev, EV_READ);
        }
      }
    }
  }

  if ((s->st == TLS_SOCKET) || (s->st == TLS_SCTP_SOCKET)) {
#if TLS_SUPPORTED
    SSL *ctx = bufferevent_openssl_get_ssl(s->bev);
    if (!ctx || SSL_get_shutdown(ctx)) {
      s->tobeclosed = 1;
      return 0;
    }
#endif
  } else if (s->st == DTLS_SOCKET) {
    if (!(s->ssl) || SSL_get_shutdown(s->ssl)) {
      s->tobeclosed = 1;
      return 0;
    }
  }

  if (!(s->e)) {
    return 0;
  }

  if (s->st == TENTATIVE_TCP_SOCKET) {
    EVENT_DEL(s->read_event);
#if TLS_SUPPORTED
    const TURN_TLS_TYPE tls_type = check_tentative_tls(s->fd);
    if (tls_type) {
      s->st = TLS_SOCKET;
      if (s->ssl) {
        TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "!!!%s on socket: %p, st=%d, sat=%d: ssl already exist\n", __FUNCTION__, s,
                      s->st, s->sat);
      }
      if (s->bev) {
        TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "!!!%s on socket: %p, st=%d, sat=%d: bev already exist\n", __FUNCTION__, s,
                      s->st, s->sat);
      }

      if (s->e->tls_ctx) {
        set_socket_ssl(s, SSL_new(s->e->tls_ctx));
      }

      if (s->ssl) {
        s->bev = bufferevent_openssl_socket_new(s->e->event_base, s->fd, s->ssl, BUFFEREVENT_SSL_ACCEPTING,
                                                TURN_BUFFEREVENTS_OPTIONS);
        bufferevent_setcb(s->bev, socket_input_handler_bev, socket_output_handler_bev, eventcb_bev, s);
        bufferevent_setwatermark(s->bev, EV_READ | EV_WRITE, 0, BUFFEREVENT_HIGH_WATERMARK);
        bufferevent_enable(s->bev, EV_READ | EV_WRITE); /* Start reading. */
      }
    } else
#endif // TLS_SUPPORTED
    {
      s->st = TCP_SOCKET;
      if (s->bev) {
        TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "!!!%s on socket: %p, st=%d, sat=%d: bev already exist\n", __FUNCTION__, s,
                      s->st, s->sat);
      }
      s->bev = bufferevent_socket_new(s->e->event_base, s->fd, TURN_BUFFEREVENTS_OPTIONS);
      bufferevent_setcb(s->bev, socket_input_handler_bev, socket_output_handler_bev, eventcb_bev, s);
      bufferevent_setwatermark(s->bev, EV_READ | EV_WRITE, 0, BUFFEREVENT_HIGH_WATERMARK);
      bufferevent_enable(s->bev, EV_READ | EV_WRITE); /* Start reading. */
    }
  } else if (s->st == TENTATIVE_SCTP_SOCKET) {
    EVENT_DEL(s->read_event);
#if TLS_SUPPORTED
    const TURN_TLS_TYPE tls_type = check_tentative_tls(s->fd);
    if (tls_type) {
      s->st = TLS_SCTP_SOCKET;
      if (s->ssl) {
        TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "!!!%s on socket: %p, st=%d, sat=%d: ssl already exist\n", __FUNCTION__, s,
                      s->st, s->sat);
      }
      if (s->bev) {
        TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "!!!%s on socket: %p, st=%d, sat=%d: bev already exist\n", __FUNCTION__, s,
                      s->st, s->sat);
      }
      if (s->e->tls_ctx) {
        set_socket_ssl(s, SSL_new(s->e->tls_ctx));
      }
      if (s->ssl) {
        s->bev = bufferevent_openssl_socket_new(s->e->event_base, s->fd, s->ssl, BUFFEREVENT_SSL_ACCEPTING,
                                                TURN_BUFFEREVENTS_OPTIONS);
        bufferevent_setcb(s->bev, socket_input_handler_bev, socket_output_handler_bev, eventcb_bev, s);
        bufferevent_setwatermark(s->bev, EV_READ | EV_WRITE, 0, BUFFEREVENT_HIGH_WATERMARK);
        bufferevent_enable(s->bev, EV_READ | EV_WRITE); /* Start reading. */
      }
    } else
#endif // TLS_SUPPORTED
    {
      s->st = SCTP_SOCKET;
      if (s->bev) {
        TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "!!!%s on socket: %p, st=%d, sat=%d: bev already exist\n", __FUNCTION__, s,
                      s->st, s->sat);
      }
      s->bev = bufferevent_socket_new(s->e->event_base, s->fd, TURN_BUFFEREVENTS_OPTIONS);
      bufferevent_setcb(s->bev, socket_input_handler_bev, socket_output_handler_bev, eventcb_bev, s);
      bufferevent_setwatermark(s->bev, EV_READ | EV_WRITE, 0, BUFFEREVENT_HIGH_WATERMARK);
      bufferevent_enable(s->bev, EV_READ | EV_WRITE); /* Start reading. */
    }
  }

try_start:

  if (!(s->e)) {
    return 0;
  }

  try_again = 0;
  try_ok = 0;

  stun_buffer_list_elem *buf_elem = new_blist_elem(s->e);
  len = -1;

  if (s->bev) { /* TCP & TLS  & SCTP & SCTP/TLS */
    struct evbuffer *inbuf = bufferevent_get_input(s->bev);
    if (inbuf) {
      ev_ssize_t blen = evbuffer_copyout(inbuf, buf_elem->buf.buf, STUN_BUFFER_SIZE);

      if (blen > 0) {
        int mlen = 0;

        if (blen > (ev_ssize_t)STUN_BUFFER_SIZE) {
          blen = (ev_ssize_t)STUN_BUFFER_SIZE;
        }

        if (s->st == TCP_SOCKET_PROXY) {
          const ssize_t tlen = socket_parse_proxy(s, buf_elem->buf.buf, blen);
          blen = 0;
          if (tlen < 0) {
            s->tobeclosed = 1;
            s->broken = 1;
            ret = -1;
            log_socket_event(s, "proxy protocol violated", 1);
          } else if (tlen > 0) {
            bufferevent_read(s->bev, buf_elem->buf.buf, tlen);

            blen = evbuffer_copyout(inbuf, buf_elem->buf.buf, STUN_BUFFER_SIZE);
            s->st = TCP_SOCKET;
          }
        }

        if (blen) {
          if (is_stream_socket(s->st) && ((s->sat == TCP_CLIENT_DATA_SOCKET) || (s->sat == TCP_RELAY_DATA_SOCKET))) {
            mlen = blen;
          } else {
            mlen = stun_get_message_len_str(buf_elem->buf.buf, blen, 1, &app_msg_len);
          }

          if (mlen > 0 && mlen <= (int)blen) {
            len = (int)bufferevent_read(s->bev, buf_elem->buf.buf, mlen);
            if (len < 0) {
              ret = -1;
              s->tobeclosed = 1;
              s->broken = 1;
              log_socket_event(s, "socket read failed, to be closed", 1);
            } else if ((s->st == TLS_SOCKET) || (s->st == TLS_SCTP_SOCKET)) {
#if TLS_SUPPORTED
              SSL *ctx = bufferevent_openssl_get_ssl(s->bev);
              if (!ctx || SSL_get_shutdown(ctx)) {
                ret = -1;
                s->tobeclosed = 1;
              }
#endif
            }
            if (ret != -1) {
              ret = len;
            }
          } else if (mlen == 0 || (mlen < 0 && (size_t)blen >= STUN_BUFFER_SIZE)) {
            /* Close rather than leave an unconsumable frame at the high watermark. */
            s->tobeclosed = 1;
            s->broken = 1;
            ret = -1;
            log_socket_event(s, "oversize or undecodable stream frame, to be closed", 1);
          }
        }
      } else if (blen < 0) {
        s->tobeclosed = 1;
        s->broken = 1;
        ret = -1;
        log_socket_event(s, "socket buffer copy failed, to be closed", 1);
      }
    } else {
      s->tobeclosed = 1;
      s->broken = 1;
      ret = -1;
      log_socket_event(s, "socket input failed, socket to be closed", 1);
    }

    if (len == 0) {
      len = -1;
    }
  } else if (s->fd >= 0) { /* UDP and DTLS */
#if defined(__linux__)
    /* udp_recvmmsg_eligible is set once at socket creation (shared fan-in
     * sockets only); no per-wakeup recomputation here. */
    if (turn_params.udp_recvmmsg && s->udp_recvmmsg_eligible && !s->ssl && s->read_cb) {
      int batch_len = -1;
      if (socket_udp_read_batch_recvmmsg(s, &batch_len)) {
        /* The recvmmsg fast path allocates its own per-datagram buffers
         * via new_blist_elem(). The `buf_elem` allocated above for the
         * legacy single-recv path is unused here -- return it to the
         * engine pool so it does not leak. Without this, every successful
         * batch leaks one 64KB stun_buffer_list_elem, which under sustained
         * load grows RSS by ~200 MB/sec/socket. */
        free_blist_elem(s->e, buf_elem);
        return batch_len;
      }
    }
#endif
    ret = udp_recvfrom(s->fd, &remote_addr, &(s->local_addr), (char *)(buf_elem->buf.buf), UDP_STUN_BUFFER_SIZE, &ttl,
                       &tos, s->e->cmsg, 0, NULL, NULL);
    len = ret;
    if (s->ssl && (len > 0)) { /* DTLS */
      send_ssl_backlog_buffers(s);
      buf_elem->buf.len = (size_t)len;
      ret = ssl_read(s->fd, s->ssl, (ioa_network_buffer_handle)buf_elem, (s->e ? s->e->verbose : TURN_VERBOSE_NONE));
      addr_cpy(&remote_addr, &(s->remote_addr));
      if (ret < 0) {
        len = -1;
        s->tobeclosed = 1;
        s->broken = 1;
        log_socket_event(s, "SSL read failed, to be closed", 0);
      } else {
        len = (int)ioa_network_buffer_get_size((ioa_network_buffer_handle)buf_elem);
      }
      if ((ret != -1) && (len > 0)) {
        try_again = 1;
      }
    } else { /* UDP */
      if (ret >= 0) {
        try_again = 1;
      }
    }
  } else {
    s->tobeclosed = 1;
    s->broken = 1;
    ret = -1;
    log_socket_event(s, "socket unknown error, to be closed", 1);
  }

  if ((ret != -1) && (len >= 0)) {

    if (app_msg_len) {
      buf_elem->buf.len = app_msg_len;
    } else {
      buf_elem->buf.len = len;
    }

    if (ioa_socket_check_bandwidth(s, buf_elem, 1)) {

      if (s->read_cb) {
        ioa_net_data nd;

        memset(&nd, 0, sizeof(ioa_net_data));
        addr_cpy(&(nd.src_addr), &remote_addr);
        nd.nbh = buf_elem;
        nd.recv_ttl = ttl;
        nd.recv_tos = tos;

        s->read_cb(s, IOA_EV_READ, &nd, s->read_ctx, 1);

        if (nd.nbh) {
          free_blist_elem(s->e, buf_elem);
        }

        buf_elem = NULL;

        try_ok = 1;

      } else {
        ioa_network_buffer_delete(s->e, s->defer_nbh);
        s->defer_nbh = buf_elem;
        buf_elem = NULL;
      }
    }
  }

  if (buf_elem) {
    free_blist_elem(s->e, buf_elem);
    buf_elem = NULL;
  }

  if (try_again && try_ok && !(s->done) && !(s->tobeclosed) && ((++try_cycle) < MAX_TRIES) && !(s->parent_s)) {
    goto try_start;
  }

  return len;
}

static void socket_input_handler(evutil_socket_t fd, short what, void *arg) {

  if (!(what & EV_READ)) {
    return;
  }

  if (!arg) {
    read_spare_buffer(fd);
    return;
  }

  ioa_socket_handle s = (ioa_socket_handle)arg;

  if (!s) {
    read_spare_buffer(fd);
    return;
  }

  if ((s->magic != SOCKET_MAGIC) || (s->done)) {
    read_spare_buffer(fd);
    TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "!!!%s on bad socket, ev=%d: %p, st=%d, sat=%d\n", __FUNCTION__, (int)what, s,
                  s->st, s->sat);
    TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "!!! %s socket: %p was closed\n", __FUNCTION__, s);
    return;
  }

  if (fd != s->fd) {
    read_spare_buffer(fd);
    return;
  }

  if (!ioa_socket_tobeclosed(s)) {
    socket_input_worker(s);
  } else {
    read_spare_buffer(fd);
  }

  if ((s->magic != SOCKET_MAGIC) || (s->done)) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "!!!%s (1) on socket, ev=%d: %p, st=%d, sat=%d\n", __FUNCTION__, (int)what, s,
                  s->st, s->sat);
    TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "!!! %s socket: %p was closed\n", __FUNCTION__, s);
    return;
  }

  close_ioa_socket_after_processing_if_necessary(s);
}

void close_ioa_socket_after_processing_if_necessary(ioa_socket_handle s) {
  if (s && ioa_socket_tobeclosed(s)) {
    /* Allocations and the engine retain this socket for the lifetime of the
     * relay thread. A failed send to one peer must not free it. */
    if (is_shared_multiplex_peer_socket(s)) {
      s->tobeclosed = 0;
      return;
    }

    if (s->special_session) {
      free(s->special_session);
      s->special_session = NULL;
    }
    s->special_session_size = 0;

    if (!(s->session) && !(s->sub_session)) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "%s https server socket closed: %p, st=%d, sat=%d\n", __FUNCTION__, s,
                    get_ioa_socket_type(s), get_ioa_socket_app_type(s));
      IOA_CLOSE_SOCKET(s);
      return;
    }

    switch (s->sat) {
    case TCP_CLIENT_DATA_SOCKET:
    case TCP_RELAY_DATA_SOCKET: {
      tcp_connection *tc = s->sub_session;
      if (tc) {
        s->sub_session = NULL;
        delete_tcp_connection(tc);
      }
    } break;
    default: {
      ts_ur_super_session *ss = s->session;
      if (ss) {
        turn_turnserver *server = (turn_turnserver *)ss->server;
        if (server) {
          shutdown_client_connection(server, ss, 0, "general");
        }
      }
    }
    }
  }
}

static void socket_output_handler_bev(struct bufferevent *bev, void *arg) {

  if (bev && arg) {
    ioa_socket_handle s = (ioa_socket_handle)arg;
    if (s->in_write) {
      return;
    }
    if (s->magic == SOCKET_MAGIC && !s->done && s->bev == bev && s->close_after_flush &&
        evbuffer_get_length(bufferevent_get_output(bev)) == 0) {
      s->tobeclosed = 1;
      close_ioa_socket_after_processing_if_necessary(s);
      return;
    }
  }

  if (tcp_congestion_control) {

    if (bev && arg) {

      ioa_socket_handle s = (ioa_socket_handle)arg;

      if (s->in_write) {
        return;
      }

      if ((s->magic != SOCKET_MAGIC) || (s->done) || (bev != s->bev)) {
        return;
      }

      if (s->tobeclosed) {
        if (bufferevent_enabled(bev, EV_READ)) {
          bufferevent_disable(bev, EV_READ);
        }
        return;
      }

      if (s->sub_session) {

        if (s == s->sub_session->client_s) {
          if (s->sub_session->peer_s && s->sub_session->peer_s->bev) {
            if (!bufferevent_enabled(s->sub_session->peer_s->bev, EV_READ)) {
              if (is_socket_writeable(s->sub_session->peer_s, STUN_BUFFER_SIZE, CHECK_RELAY_BACKPRESSURE)) {
                bufferevent_enable(s->sub_session->peer_s->bev, EV_READ);
                socket_input_handler_bev(s->sub_session->peer_s->bev, s->sub_session->peer_s);
              }
            }
          }
        } else if (s == s->sub_session->peer_s) {
          if (s->sub_session->client_s && s->sub_session->client_s->bev) {
            if (!bufferevent_enabled(s->sub_session->client_s->bev, EV_READ)) {
              if (is_socket_writeable(s->sub_session->client_s, STUN_BUFFER_SIZE, CHECK_RELAY_BACKPRESSURE)) {
                bufferevent_enable(s->sub_session->client_s->bev, EV_READ);
                socket_input_handler_bev(s->sub_session->client_s->bev, s->sub_session->client_s);
              }
            }
          }
        }
      }
    }
  }
}

static int read_spare_buffer_bev(struct bufferevent *bev) {
  if (bev) {
    char some_buffer[8192];
    bufferevent_read(bev, some_buffer, sizeof(some_buffer));
  }
  return 0;
}

static void socket_input_handler_bev(struct bufferevent *bev, void *arg) {

  if (bev) {

    if (!arg) {
      read_spare_buffer_bev(bev);
      return;
    }

    ioa_socket_handle s = (ioa_socket_handle)arg;

    if (bev != s->bev) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "!!! %s socket: %p: wrong bev\n", __FUNCTION__, s);
      read_spare_buffer_bev(bev);
      return;
    }

    if ((s->magic != SOCKET_MAGIC) || (s->done)) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "!!!%s on socket: %p, st=%d, sat=%d\n", __FUNCTION__, s, s->st, s->sat);
      TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "!!! %s socket: %p was closed\n", __FUNCTION__, s);
      read_spare_buffer_bev(bev);
      return;
    }

    {
      size_t cycle = 0;
      do {
        if (ioa_socket_tobeclosed(s)) {
          read_spare_buffer_bev(s->bev);
          break;
        }
        if (socket_input_worker(s) <= 0) {
          break;
        }
      } while ((cycle++ < 128) && (s->bev));
    }

    if ((s->magic != SOCKET_MAGIC) || (s->done)) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "!!!%s (1) on socket: %p, st=%d, sat=%d\n", __FUNCTION__, s, s->st, s->sat);
      TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "!!! %s socket: %p was closed\n", __FUNCTION__, s);
      return;
    }

    close_ioa_socket_after_processing_if_necessary(s);
  }
}

static void eventcb_bev(struct bufferevent *bev, short events, void *arg) {
  UNUSED_ARG(bev);

  if (events & BEV_EVENT_CONNECTED) {
    // Connect okay
  } else if (events & (BEV_EVENT_ERROR | BEV_EVENT_EOF)) {
    if (arg) {
      ioa_socket_handle s = (ioa_socket_handle)arg;

      if (!is_stream_socket(s->st)) {
        TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "!!! %s: socket type is wrong on the socket: %p, st=%d, sat=%d\n",
                      __FUNCTION__, s, s->st, s->sat);
        return;
      }

      if (s->magic != SOCKET_MAGIC) {
        TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "!!! %s: magic is wrong on the socket: %p, st=%d, sat=%d\n", __FUNCTION__, s,
                      s->st, s->sat);
        return;
      }

      if (s->done) {
        TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO,
                      "!!! %s: closed socket: %p (1): done=%d, fd=%d, br=%d, st=%d, sat=%d, tbc=%d\n", __FUNCTION__, s,
                      (int)s->done, (int)s->fd, s->broken, s->st, s->sat, s->tobeclosed);
        TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "!!! %s socket: %p was closed\n", __FUNCTION__, s);
        return;
      }

      if (events & BEV_EVENT_ERROR) {
        s->broken = 1;
      }

      s->tobeclosed = 1;

      if (s->special_session) {
        free(s->special_session);
        s->special_session = NULL;
      }
      s->special_session_size = 0;

      if (!(s->session) && !(s->sub_session)) {
        char sraddr[MAX_IOA_ADDR_STRING] = "";
        addr_to_string(&(s->remote_addr), sraddr);
        TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "%s https server socket closed: %p, st=%d, sat=%d, remote addr=%s\n",
                      __FUNCTION__, s, get_ioa_socket_type(s), get_ioa_socket_app_type(s), sraddr);
        IOA_CLOSE_SOCKET(s);
        return;
      }

      switch (s->sat) {
      case TCP_CLIENT_DATA_SOCKET:
      case TCP_RELAY_DATA_SOCKET: {
        tcp_connection *tc = s->sub_session;
        if (tc) {
          s->sub_session = NULL;
          delete_tcp_connection(tc);
        }
      } break;
      default: {
        ts_ur_super_session *ss = s->session;
        if (ss) {
          turn_turnserver *server = (turn_turnserver *)ss->server;
          if (server) {

            {
              char sraddr[MAX_IOA_ADDR_STRING] = "";
              addr_to_string(&(s->remote_addr), sraddr);
              if (events & BEV_EVENT_EOF) {
                if (server->verbose) {
                  TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "socket closed remotely: %s (%s socket, session %018llu)\n",
                                sraddr, socket_type_name(s->st), (unsigned long long)(ss->id));
                }
                if (s == ss->client_socket) {
                  char msg[256];
                  snprintf(msg, sizeof(msg) - 1, "%s connection closed by client (callback)", socket_type_name(s->st));
                  shutdown_client_connection(server, ss, 0, msg);
                } else if (s == ss->alloc.relay_sessions[ALLOC_IPV4_INDEX].s) {
                  char msg[256];
                  snprintf(msg, sizeof(msg) - 1, "%s connection closed by peer (ipv4 callback)",
                           socket_type_name(s->st));
                  shutdown_client_connection(server, ss, 0, msg);
                } else if (s == ss->alloc.relay_sessions[ALLOC_IPV6_INDEX].s) {
                  char msg[256];
                  snprintf(msg, sizeof(msg) - 1, "%s connection closed by peer (ipv6 callback)",
                           socket_type_name(s->st));
                  shutdown_client_connection(server, ss, 0, msg);
                } else {
                  char msg[256];
                  snprintf(msg, sizeof(msg) - 1, "%s connection closed by remote party (callback)",
                           socket_type_name(s->st));
                  shutdown_client_connection(server, ss, 0, msg);
                }
              } else if (events & BEV_EVENT_ERROR) {
                if (EVUTIL_SOCKET_ERROR()) {
                  TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "socket error: %s %s (%s socket, session %018llu)\n",
                                evutil_socket_error_to_string(EVUTIL_SOCKET_ERROR()), sraddr, socket_type_name(s->st),
                                (unsigned long long)(ss->id));
                } else if (server->verbose) {
                  TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "socket disconnected: %s (%s socket, session %018llu)\n", sraddr,
                                socket_type_name(s->st), (unsigned long long)(ss->id));
                }
                char msg[256];
                snprintf(msg, sizeof(msg) - 1, "%s socket buffer operation error (callback)", socket_type_name(s->st));
                shutdown_client_connection(server, ss, 0, msg);
              }
            }
          }
        }
      }
      };
    }
  }
}

static int ssl_send(ioa_socket_handle s, const char *buffer, int len, int verbose) {

  if (!s || !(s->ssl) || !buffer || (s->fd < 0)) {
    return -1;
  }

  SSL *ssl = s->ssl;

  if (eve(verbose)) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "%s: before write: buffer=%p, len=%d\n", __FUNCTION__, buffer, len);
  }

  if (s->parent_s) {
    /* Trick only for "children" sockets: */
    BIO *wbio = SSL_get_wbio(ssl);
    if (!wbio) {
      return -1;
    }
    const int fd = BIO_get_fd(wbio, 0);
    const int sfd = s->parent_s->fd;
    if (sfd >= 0) {
      if (fd != sfd) {
        BIO_set_fd(wbio, sfd, BIO_NOCLOSE);
      }
    }
  } else {
    BIO *wbio = SSL_get_wbio(ssl);
    if (!wbio) {
      return -1;
    }
    const int fd = BIO_get_fd(wbio, 0);
    if (fd != s->fd) {
      BIO_set_fd(wbio, s->fd, BIO_NOCLOSE);
    }
  }

  int rc = 0;
  int try_again = 1;

#if !defined(TURN_IP_RECVERR)
  try_again = 0;
#endif

try_start:

  do {
    rc = SSL_write(ssl, buffer, len);
  } while (rc < 0 && socket_eintr());

  if (eve(verbose)) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "%s: after write: %d\n", __FUNCTION__, rc);
  }

  if (rc < 0 && (socket_enobufs() || socket_eagain())) {
    if (eve(verbose)) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "%s: ENOBUFS/EAGAIN\n", __FUNCTION__);
    }
    return 0;
  }

  if (rc >= 0) {

    if (eve(verbose)) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "%s: wrote %d bytes\n", __FUNCTION__, (int)rc);
    }

    return rc;

  } else {

    if (eve(verbose)) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "%s: failure: rc=%d, err=%d\n", __FUNCTION__, (int)rc,
                    (int)SSL_get_error(ssl, rc));
    }

    switch (SSL_get_error(ssl, rc)) {
    case SSL_ERROR_NONE:
      //???
      if (eve(verbose)) {
        TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "wrote %d bytes\n", (int)rc);
      }
      return 0;
    case SSL_ERROR_WANT_WRITE:
      return 0;
    case SSL_ERROR_WANT_READ:
      return 0;
    case SSL_ERROR_SYSCALL: {
      const int err = socket_errno();
      if (!handle_socket_error()) {
        if (s->st == DTLS_SOCKET) {
          if (is_connreset()) {
            if (try_again) {
              BIO *wbio = SSL_get_wbio(ssl);
              if (wbio) {
                const int fd = BIO_get_fd(wbio, 0);
                if (fd >= 0) {
                  try_again = 0;
                  TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "DTLS Socket, tring to recover write operation...\n");
                  ioa_addr err_addr = {0};
                  addr_cpy(&err_addr, &(s->local_addr));
                  socket_readerr(fd, &err_addr);
                  goto try_start;
                }
              }
            }
          }
          TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "DTLS Socket lost packet... fine\n");
          return 0;
        }
        TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "DTLS Socket write error unrecoverable: %d; buffer=%p, len=%d, ssl=%p\n",
                      err, buffer, (int)len, ssl);
        return -1;
      } else {
        TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "DTLS Socket write error recoverable: %d\n", err);
        return 0;
      }
    }
    case SSL_ERROR_SSL:
      if (verbose) {
        TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "SSL write error: ");
        /* ERR_error_string() demands a caller buffer of at least 256 bytes; the
         * _n form takes the size and truncates instead. */
        const int ssl_err = SSL_get_error(ssl, rc);
        char errstr[256] = {0};
        ERR_error_string_n(ERR_get_error(), errstr, sizeof(errstr));
        TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "%s (%d)\n", errstr, ssl_err);
      }
      return -1;
    default:
      if (verbose) {
        TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "Unexpected error while writing!\n");
      }
      return -1;
    }
  }
}

static int send_ssl_backlog_buffers(ioa_socket_handle s) {
  int ret = 0;
  if (s) {
    stun_buffer_list_elem *buf_elem = s->bufs.head;
    while (buf_elem) {
      const int rc = ssl_send(s, (char *)buf_elem->buf.buf + buf_elem->buf.offset - buf_elem->buf.coffset,
                              (size_t)buf_elem->buf.len, (s->e ? s->e->verbose : TURN_VERBOSE_NONE));
      if (rc < 1) {
        break;
      }
      ++ret;
      pop_elem_from_buffer_list(&(s->bufs));
      buf_elem = s->bufs.head;
    }
  }

  return ret;
}

int is_connreset(void) {
  if (socket_econnreset() || socket_econnrefused()) {
    return 1;
  }
  return 0;
}

int would_block(void) { return socket_ewouldblock(); }

static const ioa_addr *turn_udp_send_src_addr(ioa_socket_handle s, const ioa_addr *explicit_src) {
  if (!s) {
    return NULL;
  }
  const ioa_socket_handle base_s = s->parent_s ? s->parent_s : s;
  if (!addr_any_no_port(&(base_s->local_addr))) {
    return NULL;
  }
  const ioa_addr *src = explicit_src;
  if ((!src || addr_any_no_port(src)) && s->parent_s && s->bound && !addr_any_no_port(&(s->local_addr))) {
    src = &(s->local_addr);
  }
  if (!src || addr_any_no_port(src) || (src->ss.sa_family != AF_INET && src->ss.sa_family != AF_INET6)) {
    return NULL;
  }
  const int base_family = base_s->family ? base_s->family : base_s->local_addr.ss.sa_family;
  return (base_family && src->ss.sa_family != base_family) ? NULL : src;
}

#if !defined(_MSC_VER) && defined(CMSG_SPACE)
static size_t turn_fill_udp_pktinfo_cmsg(struct cmsghdr *cm, const ioa_addr *src_addr) {
  if (!cm || !src_addr) {
    return 0;
  }
  if (src_addr->ss.sa_family == AF_INET) {
#if defined(IP_PKTINFO)
    struct in_pktinfo pktinfo = {0};
    /* Keep ipi_ifindex = 0 so the routing table selects the egress interface. */
    pktinfo.ipi_spec_dst = src_addr->s4.sin_addr;
    cm->cmsg_level = IPPROTO_IP;
    cm->cmsg_type = IP_PKTINFO;
    cm->cmsg_len = CMSG_LEN(sizeof(pktinfo));
    memcpy(CMSG_DATA(cm), &pktinfo, sizeof(pktinfo));
    return CMSG_SPACE(sizeof(pktinfo));
#elif defined(IP_SENDSRCADDR)
    struct in_addr saddr = src_addr->s4.sin_addr;
    cm->cmsg_level = IPPROTO_IP;
    cm->cmsg_type = IP_SENDSRCADDR;
    cm->cmsg_len = CMSG_LEN(sizeof(saddr));
    memcpy(CMSG_DATA(cm), &saddr, sizeof(saddr));
    return CMSG_SPACE(sizeof(saddr));
#endif
  } else if (src_addr->ss.sa_family == AF_INET6) {
#if defined(IPV6_PKTINFO)
    struct in6_pktinfo pktinfo6 = {0};
    pktinfo6.ipi6_addr = src_addr->s6.sin6_addr;
    if (IN6_IS_ADDR_LINKLOCAL(&pktinfo6.ipi6_addr)) {
      pktinfo6.ipi6_ifindex = src_addr->s6.sin6_scope_id;
    }
    cm->cmsg_level = IPPROTO_IPV6;
    cm->cmsg_type = IPV6_PKTINFO;
    cm->cmsg_len = CMSG_LEN(sizeof(pktinfo6));
    memcpy(CMSG_DATA(cm), &pktinfo6, sizeof(pktinfo6));
    return CMSG_SPACE(sizeof(pktinfo6));
#endif
  }
  return 0;
}

static void turn_attach_udp_pktinfo_cmsg(struct msghdr *mh, void *buf, size_t buf_len, const ioa_addr *src_addr) {
  memset(buf, 0, buf_len);
  mh->msg_control = buf;
  mh->msg_controllen = buf_len;
  const size_t clen = turn_fill_udp_pktinfo_cmsg(CMSG_FIRSTHDR(mh), src_addr);
  if (clen > 0) {
    mh->msg_controllen = clen;
  } else {
    mh->msg_control = NULL;
    mh->msg_controllen = 0;
  }
}

static int turn_udp_sendmsg_pktinfo(evutil_socket_t fd, const ioa_addr *dest_addr, const ioa_addr *src_addr,
                                    const char *buffer, int len) {
  if (fd < 0 || !buffer || len < 0) {
    return -1;
  }
  struct iovec iov = {.iov_base = (void *)(uintptr_t)buffer, .iov_len = (size_t)len};
  union {
    struct cmsghdr align;
    char buf[TURN_UDP_SEND_PKTINFO_CMSG_ALLOC_SZ];
  } cmsg_buf = {0};

  ioa_addr dst_copy = {0};
  struct msghdr mh = {.msg_iov = &iov, .msg_iovlen = 1};
  if (dest_addr) {
    addr_cpy(&dst_copy, dest_addr);
    mh.msg_name = &dst_copy;
    mh.msg_namelen = (socklen_t)get_ioa_addr_len(&dst_copy);
  }
  turn_attach_udp_pktinfo_cmsg(&mh, cmsg_buf.buf, sizeof(cmsg_buf.buf), src_addr);
  return (int)sendmsg(fd, &mh, 0);
}
#endif

#if DTLS_SUPPORTED
#if !defined(_MSC_VER) && defined(CMSG_SPACE)
static BIO_METHOD *turn_pktinfo_bio_method = NULL;
static pthread_once_t turn_pktinfo_bio_once = PTHREAD_ONCE_INIT;

static int turn_pktinfo_bio_create(BIO *b) {
  BIO_set_init(b, 1);
  BIO_set_data(b, NULL);
  return 1;
}

static int turn_pktinfo_bio_destroy(BIO *b) {
  if (!b) {
    return 0;
  }
  free(BIO_get_data(b));
  BIO_set_data(b, NULL);
  return 1;
}

static int turn_pktinfo_bio_read(BIO *b, char *out, int outl) {
  BIO *next = b ? BIO_next(b) : NULL;
  if (!next) {
    return -1;
  }
  const int rc = BIO_read(next, out, outl);
  BIO_clear_retry_flags(b);
  BIO_copy_next_retry(b);
  return rc;
}

static int turn_pktinfo_bio_write(BIO *b, const char *in, int inl) {
  if (!b || !in || inl <= 0) {
    return 0;
  }
  BIO *next = BIO_next(b);
  if (!next) {
    return -1;
  }
  const ioa_addr *src = (const ioa_addr *)BIO_get_data(b);
  ioa_addr peer = {0};
  if (src && !addr_any_no_port(src)) {
    const evutil_socket_t fd = (evutil_socket_t)BIO_get_fd(next, NULL);
    if (fd < 0) {
      return -1;
    }
    if (BIO_dgram_get_peer(next, &peer) > 0) {
      int rc = 0;
      do {
        errno = 0;
        rc = turn_udp_sendmsg_pktinfo(fd, &peer, src, in, inl);
      } while (rc < 0 && socket_eintr());
      BIO_clear_retry_flags(b);
      if (rc <= 0 && BIO_sock_should_retry(rc)) {
        BIO_set_retry_write(b);
      }
      return rc;
    }
  }
  const int rc = BIO_write(next, in, inl);
  BIO_clear_retry_flags(b);
  BIO_copy_next_retry(b);
  return rc;
}

static long turn_pktinfo_bio_ctrl(BIO *b, int cmd, long num, void *ptr) {
  if (!b) {
    return 0;
  }
  if (cmd == BIO_CTRL_PUSH || cmd == BIO_CTRL_POP) {
    return 1;
  }
  BIO *next = BIO_next(b);
  return next ? BIO_ctrl(next, cmd, num, ptr) : 0;
}

static void init_turn_pktinfo_bio_method(void) {
  BIO_METHOD *m = BIO_meth_new(BIO_TYPE_FILTER, "turn_pktinfo");
  if (!m) {
    return;
  }
  BIO_meth_set_read(m, turn_pktinfo_bio_read);
  BIO_meth_set_write(m, turn_pktinfo_bio_write);
  BIO_meth_set_ctrl(m, turn_pktinfo_bio_ctrl);
  BIO_meth_set_create(m, turn_pktinfo_bio_create);
  BIO_meth_set_destroy(m, turn_pktinfo_bio_destroy);
  turn_pktinfo_bio_method = m;
}
#endif

BIO *turn_bio_new_dgram_pktinfo(evutil_socket_t fd, const ioa_addr *src_addr) {
  BIO *dgram = BIO_new_dgram(fd, BIO_NOCLOSE);
  if (!dgram) {
    return NULL;
  }
#if !defined(_MSC_VER) && defined(CMSG_SPACE)
  if (src_addr && !addr_any_no_port(src_addr)) {
    pthread_once(&turn_pktinfo_bio_once, init_turn_pktinfo_bio_method);
    BIO *filter = turn_pktinfo_bio_method ? BIO_new(turn_pktinfo_bio_method) : NULL;
    if (filter) {
      ioa_addr *pinned = (ioa_addr *)turn_malloc(sizeof(ioa_addr));
      addr_cpy(pinned, src_addr);
      BIO_set_data(filter, pinned);
      BIO_push(filter, dgram);
      return filter;
    }
  }
#else
  UNUSED_ARG(src_addr);
#endif
  return dgram;
}

static void turn_bio_clear_pktinfo(BIO *bio) {
#if !defined(_MSC_VER) && defined(CMSG_SPACE)
  if (bio && BIO_method_type(bio) == BIO_TYPE_FILTER && BIO_method_name(bio) &&
      strcmp(BIO_method_name(bio), "turn_pktinfo") == 0) {
    free(BIO_get_data(bio));
    BIO_set_data(bio, NULL);
  }
#else
  UNUSED_ARG(bio);
#endif
}
#endif

#if defined(__linux__)
typedef struct udp_sendmmsg_batch_entry {
  ioa_socket_handle s;
  ioa_engine_handle e;
  evutil_socket_t fd;
  ioa_addr dest_addr;
  int has_dest_addr;
  ioa_addr src_addr;
  int has_src_addr;
  ioa_network_buffer_handle nbh;
  int len;
  struct iovec iov;
#if !defined(_MSC_VER) && defined(CMSG_SPACE)
  union {
    struct cmsghdr align;
    char buf[TURN_UDP_SEND_PKTINFO_CMSG_ALLOC_SZ];
  } cmsg_buf;
#endif
} udp_sendmmsg_batch_entry;

typedef struct udp_sendmmsg_batch_state {
  unsigned int depth;
  unsigned int count;
  evutil_socket_t fd;
  int ttl;
  int tos;
  /* GSO eligibility tracked while enqueuing: when true, all entries so far
   * share the same destination address and size, so the batch can be flushed
   * with one sendmsg + UDP_SEGMENT cmsg instead of N sendmsg-equivalents. */
  int gso_eligible;
  uint16_t gso_size;
  udp_sendmmsg_batch_entry entries[MAX_SENDMMSG_BATCH];
  /* Contiguous mmsghdr array passed straight to sendmmsg(), which requires a
   * packed array (stride sizeof(struct mmsghdr)). Each slot is filled at
   * enqueue time and points at the matching entry's stable iov/dest_addr, so
   * the flush path needs no per-call rebuild or copy. */
  struct mmsghdr msgs[MAX_SENDMMSG_BATCH];
} udp_sendmmsg_batch_state;

static _Thread_local udp_sendmmsg_batch_state udp_sendmmsg_batch = {0};

static evutil_socket_t udp_send_fd(ioa_socket_handle s) {
  if (!s) {
    return -1;
  }

  if (s->parent_s) {
    return s->parent_s->fd;
  }

  return s->fd;
}

/* Attempt to flush the batch as a single UDP-GSO sendmsg.
 * Returns the number of datagrams handed to the kernel (== state->count) on
 * success, or 0 if the GSO path is disabled / not eligible / not supported.
 * On EINVAL/ENOPROTOOPT the GSO flag is sticky-disabled to avoid retrying.
 */
static int udp_gso_attempt_flush(void) {
  udp_sendmmsg_batch_state *state = &udp_sendmmsg_batch;

  if (!turn_params.udp_gso || !state->gso_eligible || state->count < MIN_UDP_GSO_BATCH || state->gso_size == 0 ||
      state->gso_size > MAX_UDP_GSO_DGRAM_SIZE || state->fd < 0) {
    return 0;
  }

  struct iovec iov[MAX_SENDMMSG_BATCH];
  for (unsigned int i = 0; i < state->count; ++i) {
    iov[i].iov_base = ioa_network_buffer_data(state->entries[i].nbh);
    iov[i].iov_len = (size_t)state->entries[i].len;
  }

  union {
    struct cmsghdr align;
    char buf[CMSG_SPACE(sizeof(uint16_t)) + TURN_UDP_SEND_PKTINFO_CMSG_SZ];
  } cmsg_buf = {0};

  struct msghdr mh = {0};
  mh.msg_iov = iov;
  mh.msg_iovlen = state->count;
  if (state->entries[0].has_dest_addr) {
    mh.msg_name = &(state->entries[0].dest_addr);
    mh.msg_namelen = (socklen_t)get_ioa_addr_len(&(state->entries[0].dest_addr));
  }
  mh.msg_control = cmsg_buf.buf;
  mh.msg_controllen = sizeof(cmsg_buf.buf);

  size_t total_clen = 0;
  struct cmsghdr *cm = CMSG_FIRSTHDR(&mh);
  if (state->entries[0].has_src_addr) {
    const size_t pklen = turn_fill_udp_pktinfo_cmsg(cm, &(state->entries[0].src_addr));
    if (pklen > 0) {
      total_clen += pklen;
      cm = CMSG_NXTHDR(&mh, cm);
    }
  }
  if (!cm) {
    return 0;
  }
  cm->cmsg_level = SOL_UDP;
  cm->cmsg_type = UDP_SEGMENT;
  cm->cmsg_len = CMSG_LEN(sizeof(uint16_t));
  uint16_t seg = state->gso_size;
  memcpy(CMSG_DATA(cm), &seg, sizeof(seg));
  total_clen += CMSG_SPACE(sizeof(uint16_t));
  mh.msg_controllen = total_clen;

  ssize_t rc = 0;
  do {
    rc = sendmsg(state->fd, &mh, 0);
  } while (rc < 0 && socket_eintr());

  if (rc < 0) {
    if (errno == EINVAL || errno == ENOPROTOOPT || errno == EOPNOTSUPP) {
      /* Kernel/NIC does not support UDP_SEGMENT here. Disable to avoid
       * retrying on every flush; user can re-enable next process restart. */
      TURN_LOG_FUNC(TURN_LOG_LEVEL_WARNING, "UDP-GSO sendmsg failed (errno=%d), disabling --udp-gso for this process\n",
                    errno);
      turn_params.udp_gso = false;
    }
    return 0;
  }

  return (int)state->count;
}

static int udp_sendmmsg_flush(void) {
  udp_sendmmsg_batch_state *state = &udp_sendmmsg_batch;
  unsigned int sent = 0;
  unsigned int gso_sent = 0;
  const unsigned int batch_count = state->count;
  /* All entries in a thread-local batch share the relay thread's engine. */
  ioa_engine_handle stat_e = (batch_count > 0) ? state->entries[0].e : NULL;

  if (turn_params.udp_gso) {
    gso_sent = (unsigned int)udp_gso_attempt_flush();
    sent = gso_sent;
  }

  if (sent < state->count && (state->count - sent) < MIN_SENDMMSG_BATCH) {
    for (unsigned int i = sent; i < state->count; ++i) {
      udp_sendmmsg_batch_entry *entry = &(state->entries[i]);
      turn_udp_send_from(entry->s, entry->has_dest_addr ? &(entry->dest_addr) : NULL,
                         entry->has_src_addr ? &(entry->src_addr) : NULL,
                         (const char *)ioa_network_buffer_data(entry->nbh), entry->len);
    }

    sent = state->count;
  }

  /* state->msgs is already packed contiguously and was filled at enqueue
   * time, so it can be handed straight to sendmmsg() without any rebuild. */
  while (sent < state->count) {
    int rc = 0;

    do {
      rc = sendmmsg(state->fd, &(state->msgs[sent]), state->count - sent, 0);
    } while (rc < 0 && socket_eintr());

    if (rc <= 0) {
      break;
    }

    sent += (unsigned int)rc;
  }

  for (unsigned int i = sent; i < state->count; ++i) {
    udp_sendmmsg_batch_entry *entry = &(state->entries[i]);
    turn_udp_send_from(entry->s, entry->has_dest_addr ? &(entry->dest_addr) : NULL,
                       entry->has_src_addr ? &(entry->src_addr) : NULL,
                       (const char *)ioa_network_buffer_data(entry->nbh), entry->len);
  }

  for (unsigned int i = 0; i < state->count; ++i) {
    ioa_network_buffer_delete(state->entries[i].e, state->entries[i].nbh);
  }

  ioa_engine_record_udp_sendmmsg_flush(stat_e, batch_count, gso_sent);

  state->count = 0;
  state->fd = -1;
  state->ttl = TTL_IGNORE;
  state->tos = TOS_IGNORE;
  state->gso_eligible = 0;
  state->gso_size = 0;

  return (int)sent;
}

void udp_sendmmsg_batch_begin(void) {
  if (!turn_params.udp_sendmmsg) {
    return;
  }

  ++udp_sendmmsg_batch.depth;
}

void udp_sendmmsg_batch_end(void) {
  if (!turn_params.udp_sendmmsg || udp_sendmmsg_batch.depth == 0) {
    return;
  }

  --udp_sendmmsg_batch.depth;
  if (udp_sendmmsg_batch.depth == 0) {
    udp_sendmmsg_flush();
  }
}

static int udp_sendmmsg_enqueue(ioa_socket_handle s, const ioa_addr *dest_addr, ioa_network_buffer_handle nbh, int ttl,
                                int tos) {
  udp_sendmmsg_batch_state *state = &udp_sendmmsg_batch;
  const evutil_socket_t fd = udp_send_fd(s);

  if (!turn_params.udp_sendmmsg || state->depth == 0 || fd < 0 || !nbh) {
    return 0;
  }

  if (state->count > 0 && (state->fd != fd || state->ttl != ttl || state->tos != tos)) {
    udp_sendmmsg_flush();
  }

  if (state->count == MAX_SENDMMSG_BATCH) {
    udp_sendmmsg_flush();
  }

  if (state->count == 0) {
    state->fd = fd;
    state->ttl = ttl;
    state->tos = tos;
    state->gso_eligible = 1;
    state->gso_size = 0;
  }

  udp_sendmmsg_batch_entry *entry = &(state->entries[state->count]);
  memset(entry, 0, sizeof(*entry));
  entry->s = s;
  entry->e = s->e;
  entry->fd = fd;
  entry->nbh = nbh;
  entry->len = (int)ioa_network_buffer_get_size(nbh);
  entry->has_dest_addr = dest_addr != NULL;
  if (entry->has_dest_addr) {
    addr_cpy(&(entry->dest_addr), dest_addr);
  }
  const ioa_addr *src_addr = turn_udp_send_src_addr(s, NULL);
  entry->has_src_addr = src_addr != NULL;
  if (entry->has_src_addr) {
    addr_cpy(&(entry->src_addr), src_addr);
  }
  entry->iov.iov_base = ioa_network_buffer_data(nbh);
  entry->iov.iov_len = (size_t)entry->len;

  /* Fill the packed mmsghdr slot for this entry. msg_name/msg_iov/msg_control
   * point at the entry's own stable storage, which lives until flush. */
  struct mmsghdr *mh = &(state->msgs[state->count]);
  memset(mh, 0, sizeof(*mh));
  if (entry->has_dest_addr) {
    mh->msg_hdr.msg_name = &(entry->dest_addr);
    mh->msg_hdr.msg_namelen = (socklen_t)get_ioa_addr_len(&(entry->dest_addr));
  }
  mh->msg_hdr.msg_iov = &(entry->iov);
  mh->msg_hdr.msg_iovlen = 1;
#if !defined(_MSC_VER) && defined(CMSG_SPACE)
  if (entry->has_src_addr) {
    turn_attach_udp_pktinfo_cmsg(&(mh->msg_hdr), entry->cmsg_buf.buf, sizeof(entry->cmsg_buf.buf), &(entry->src_addr));
  }
#endif

  /* Maintain GSO eligibility: same dest, same src, same size, fits one segment. */
  if (state->gso_eligible) {
    if (entry->len <= 0 || entry->len > MAX_UDP_GSO_DGRAM_SIZE) {
      state->gso_eligible = 0;
    } else if (state->count == 0) {
      /* First entry — lock in the segment size, dest, and src. */
      state->gso_size = (uint16_t)entry->len;
    } else if ((uint16_t)entry->len != state->gso_size) {
      state->gso_eligible = 0;
    } else if (state->entries[0].has_dest_addr != entry->has_dest_addr) {
      state->gso_eligible = 0;
    } else if (entry->has_dest_addr && !addr_eq(&(entry->dest_addr), &(state->entries[0].dest_addr))) {
      state->gso_eligible = 0;
    } else if (state->entries[0].has_src_addr != entry->has_src_addr) {
      state->gso_eligible = 0;
    } else if (entry->has_src_addr &&
               (!addr_eq_no_port(&(entry->src_addr), &(state->entries[0].src_addr)) ||
                (entry->src_addr.ss.sa_family == AF_INET6 &&
                 entry->src_addr.s6.sin6_scope_id != state->entries[0].src_addr.s6.sin6_scope_id))) {
      state->gso_eligible = 0;
    }
  }

  ++state->count;

  return 1;
}

static void udp_sendmmsg_flush_if_pending(void) {
  if (udp_sendmmsg_batch.count > 0) {
    udp_sendmmsg_flush();
  }
}

static void udp_sendmmsg_flush_before_socket_options(ioa_socket_handle s, int ttl, int tos) {
  udp_sendmmsg_batch_state *state = &udp_sendmmsg_batch;

  if (state->count == 0) {
    return;
  }

  if (state->fd == udp_send_fd(s) && (state->ttl != ttl || state->tos != tos)) {
    udp_sendmmsg_flush();
  }
}

static void udp_sendmmsg_flush_before_socket_invalidation(ioa_socket_handle s) {
  udp_sendmmsg_batch_state *state = &udp_sendmmsg_batch;

  if (state->count == 0) {
    return;
  }

  /* sendmmsg()/GSO write to the cached fd, so a socket can invalidate the batch
   * without owning any entry: child sockets queue under their parent's fd. */
  if (state->fd == udp_send_fd(s)) {
    udp_sendmmsg_flush();
    return;
  }

  /* A detached socket no longer resolves to the batch fd, but its queued
   * entries still point at it. */
  for (unsigned int i = 0; i < state->count; ++i) {
    if (state->entries[i].s == s) {
      udp_sendmmsg_flush();
      return;
    }
  }
}
#else
void udp_sendmmsg_batch_begin(void) {}

void udp_sendmmsg_batch_end(void) {}

static int udp_sendmmsg_enqueue(ioa_socket_handle s, const ioa_addr *dest_addr, ioa_network_buffer_handle nbh, int ttl,
                                int tos) {
  UNUSED_ARG(s);
  UNUSED_ARG(dest_addr);
  UNUSED_ARG(nbh);
  UNUSED_ARG(ttl);
  UNUSED_ARG(tos);
  return 0;
}

static void udp_sendmmsg_flush_if_pending(void) {}

static void udp_sendmmsg_flush_before_socket_options(ioa_socket_handle s, int ttl, int tos) {
  UNUSED_ARG(s);
  UNUSED_ARG(ttl);
  UNUSED_ARG(tos);
}

static void udp_sendmmsg_flush_before_socket_invalidation(ioa_socket_handle s) { UNUSED_ARG(s); }
#endif

void turn_reset_socket_ttl_tos(ioa_socket_handle s) {
  if (!s) {
    return;
  }

  /* Datagrams already queued on this fd must leave with the TTL/TOS they were queued under. */
  udp_sendmmsg_flush_before_socket_options(s, TTL_IGNORE, TOS_IGNORE);
  set_socket_ttl(s, TTL_IGNORE);
  set_socket_tos(s, TOS_IGNORE);
}

#define TURN_UDP_EPERM_LOG_INTERVAL (60)

/* UDP datagrams dropped on EPERM since the last warning, summed across relay threads. */
static turn_atomic_u32 turn_udp_eperm_dropped = 0;
static turn_atomic_u32 turn_udp_eperm_last_log = 0;

static void turn_udp_eperm_drop(void) {
  turn_atomic_fetch_add_u32(&turn_udp_eperm_dropped, 1);

  const turn_time_t now = turn_time();
  const uint32_t last = turn_atomic_load_u32(&turn_udp_eperm_last_log);
  if ((last != 0) && ((turn_time_t)(now - last) < TURN_UDP_EPERM_LOG_INTERVAL)) {
    return;
  }
  /* Only the thread that wins the timestamp update reports. */
  if (!turn_atomic_cas_u32(&turn_udp_eperm_last_log, last, now)) {
    return;
  }

  uint32_t dropped = 0;
  do {
    dropped = turn_atomic_load_u32(&turn_udp_eperm_dropped);
  } while (!turn_atomic_cas_u32(&turn_udp_eperm_dropped, dropped, 0));
  if (dropped == 0) {
    return;
  }

  TURN_LOG_FUNC(TURN_LOG_LEVEL_WARNING,
                "UDP send failed with EPERM (local packet filter or conntrack): %lu datagram(s) dropped since the "
                "last report, sockets kept open\n",
                (unsigned long)dropped);
}

static int turn_udp_send_once(evutil_socket_t fd, const ioa_addr *dest_addr, const ioa_addr *src_addr,
                              const char *buffer, int len) {
#if !defined(_MSC_VER) && defined(CMSG_SPACE)
  if (src_addr) {
    return turn_udp_sendmsg_pktinfo(fd, dest_addr, src_addr, buffer, len);
  }
#else
  UNUSED_ARG(src_addr);
#endif

  if (dest_addr) {
    const int slen = get_ioa_addr_len(dest_addr);
    return (int)sendto(fd, buffer, len, 0, (const struct sockaddr *)dest_addr, (socklen_t)slen);
  }

  return (int)send(fd, buffer, len, 0);
}

int turn_udp_send_from(ioa_socket_handle s, const ioa_addr *dest_addr, const ioa_addr *explicit_src_addr,
                       const char *buffer, int len) {
  int rc = 0;
  evutil_socket_t fd = -1;

  if (!s) {
    return -1;
  }

  if (s->parent_s) {
    fd = s->parent_s->fd;
  } else {
    fd = s->fd;
  }

  if (fd >= 0) {
    const ioa_addr *src_addr = turn_udp_send_src_addr(s, explicit_src_addr);

    int try_again = 1;

    int cycle;

#if !defined(TURN_IP_RECVERR)
    try_again = 0;
#endif

  try_start:

    cycle = 0;

    do {
      rc = turn_udp_send_once(fd, dest_addr, src_addr, buffer, len);
    } while (((rc < 0) && socket_eintr()) || ((rc < 0) && is_connreset() && (++cycle < TRIAL_EFFORTS_TO_SEND)));

    if (rc < 0) {
      if (socket_enobufs() || socket_eagain()) {
        // Lost packet due to overload ... fine.
        rc = len;
      } else if (socket_eperm()) {
        // A conntrack insert clash on crossing first packets returns EPERM; drop the datagram, keep the socket.
        turn_udp_eperm_drop();
        rc = len;
      } else if (is_connreset()) {
        if (try_again) {
          try_again = 0;
          TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "UDP Socket, tring to recover write operation...\n");
          ioa_addr err_addr = {0};
          addr_cpy(&err_addr, &(s->local_addr));
          socket_readerr(fd, &err_addr);
          goto try_start;
        }
        // Lost packet - sent to nowhere... fine.
        rc = len;
      }
    }
  }

  return rc;
}

int udp_send(ioa_socket_handle s, const ioa_addr *dest_addr, const char *buffer, int len) {
  return turn_udp_send_from(s, dest_addr, NULL, buffer, len);
}

int send_data_from_ioa_socket_nbh(ioa_socket_handle s, ioa_addr *dest_addr, ioa_network_buffer_handle nbh, int ttl,
                                  int tos, int *skip) {
  int ret = -1;

  if (!s) {
    ioa_network_buffer_delete(NULL, nbh);
    return -1;
  }

  do {
    if (s->done || (s->fd == -1)) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_WARNING,
                    "!!! %s: (1) Trying to send data from closed socket: %p (1): done=%d, fd=%d, st=%d, sat=%d\n",
                    __FUNCTION__, s, (int)s->done, (int)s->fd, s->st, s->sat);
      TURN_LOG_FUNC(TURN_LOG_LEVEL_WARNING, "!!! %s socket: %p was closed\n", __FUNCTION__, s);
      break;
    }

    if (!nbh) {
      break; /* nothing to send */
    }

    if (!ioa_socket_check_bandwidth(s, nbh, 0)) {
      /* Bandwidth exhausted, we pretend everything is fine: */
      ret = (int)ioa_network_buffer_get_size(nbh);
      if (skip) {
        *skip = 1;
      }
      break;
    }

    if (ioa_socket_tobeclosed(s) || !s->e) {
      break;
    }

    /* A pending sendmmsg batch was queued under the previous ttl/tos and is
     * per-fd; drain it before we mutate socket options or switch transports. */
    udp_sendmmsg_flush_before_socket_options(s, ttl, tos);
    set_socket_ttl(s, ttl);
    set_socket_tos(s, tos);

    /* ---- TLS / bufferevent transport ---- */
    if (s->connected && s->bev) {
      udp_sendmmsg_flush_if_pending();

      if ((s->st == TLS_SOCKET) || (s->st == TLS_SCTP_SOCKET)) {
#if TLS_SUPPORTED
        SSL *ctx = bufferevent_openssl_get_ssl(s->bev);
        if (!ctx || SSL_get_shutdown(ctx)) {
          s->tobeclosed = 1;
          ret = 0;
        }
#endif
      }

      if (s->tobeclosed) {
        break;
      }

      ret = (int)ioa_network_buffer_get_size(nbh);

      if (tcp_congestion_control && !is_socket_writeable(s, (size_t)ret, CHECK_CLIENT_WRITE)) {
        /* As with a bandwidth drop, consume the buffer without reporting a send. */
        if (skip) {
          *skip = 1;
        }
        if (uses_client_write_limit(s)) {
          ++s->e->write_dropped_packets;
          s->e->write_dropped_bytes += (size_t)ret;
        }
        break;
      }

      s->in_write = 1;
      if (bufferevent_write(s->bev, ioa_network_buffer_data(nbh), ioa_network_buffer_get_size(nbh)) < 0) {
        ret = -1;
        TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "bufev send: %s\n", strerror(errno));
        log_socket_event(s, "socket write failed, to be closed", 1);
        s->tobeclosed = 1;
        s->broken = 1;
      }
      /*
      bufferevent_flush(s->bev,
                                      EV_READ|EV_WRITE,
                                      BEV_FLUSH);
                                      */
      s->in_write = 0;
      break;
    }

    /* ---- OpenSSL (DTLS) transport ---- */
    if (s->ssl) {
      udp_sendmmsg_flush_if_pending();
      send_ssl_backlog_buffers(s);
      ret = ssl_send(s, (char *)ioa_network_buffer_data(nbh), ioa_network_buffer_get_size(nbh),
                     (s->e ? s->e->verbose : TURN_VERBOSE_NONE));
      if (ret < 0) {
        s->tobeclosed = 1;
      } else if (ret == 0) {
        add_buffer_to_buffer_list(&(s->bufs), (char *)ioa_network_buffer_data(nbh), ioa_network_buffer_get_size(nbh));
      }
      break;
    }

    /* ---- plain UDP transport (sendmmsg-batchable) ---- */
    if (s->fd >= 0) {
      if (s->connected && !(s->parent_s)) {
        dest_addr = NULL; /* ignore dest_addr */
      } else if (!dest_addr) {
        dest_addr = &(s->remote_addr);
      }

      ret = (int)ioa_network_buffer_get_size(nbh);

      /* Coalesce into the per-thread sendmmsg batch. On success the batch takes
       * ownership of nbh (freed at flush), so clear our handle to suppress the
       * tail delete below. */
      if (udp_sendmmsg_enqueue(s, dest_addr, nbh, ttl, tos)) {
        nbh = NULL;
        break;
      }

      udp_sendmmsg_flush_if_pending();
      ret = udp_send(s, dest_addr, (char *)ioa_network_buffer_data(nbh), ioa_network_buffer_get_size(nbh));
      if (ret < 0) {
        /* A destination error cannot invalidate the per-thread shared relay. */
        if (!is_shared_multiplex_peer_socket(s)) {
          s->tobeclosed = 1;
        }
#if defined(EADDRNOTAVAIL)
        const int perr = socket_errno();
#endif
        TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "udp send: %s\n", strerror(errno));
#if defined(EADDRNOTAVAIL)
        if (dest_addr && (perr == EADDRNOTAVAIL)) {
          char sfrom[MAX_IOA_ADDR_STRING] = "";
          addr_to_string(&(s->local_addr), sfrom);
          char sto[MAX_IOA_ADDR_STRING] = "";
          addr_to_string(dest_addr, sto);
          TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "%s: network error: address unreachable from %s to %s\n", __FUNCTION__,
                        sfrom, sto);
        }
#endif
      }
      break;
    }

  } while (0);

  if (nbh) {
    ioa_network_buffer_delete(s->e, nbh);
  }

  return ret;
}

int send_data_from_ioa_socket_tcp(ioa_socket_handle s, const void *data, size_t sz) {
  int ret = -1;

  if (s && data) {

    if (s->done || (s->fd == -1) || ioa_socket_tobeclosed(s) || !(s->e)) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO,
                    "!!! %s: (1) Trying to send data from bad socket: %p (1): done=%d, fd=%d, st=%d, sat=%d\n",
                    __FUNCTION__, s, (int)s->done, (int)s->fd, s->st, s->sat);
      TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "!!! %s socket: %p was closed\n", __FUNCTION__, s);

    } else if (s->connected && s->bev) {
      if ((s->st == TLS_SOCKET) || (s->st == TLS_SCTP_SOCKET)) {
#if TLS_SUPPORTED
        SSL *ctx = bufferevent_openssl_get_ssl(s->bev);
        if (!ctx || SSL_get_shutdown(ctx)) {
          s->tobeclosed = 1;
          ret = 0;
        }
#endif
      }

      if (!(s->tobeclosed)) {

        ret = (int)sz;

        s->in_write = 1;
        if (bufferevent_write(s->bev, data, sz) < 0) {
          ret = -1;
          TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "bufev send: %s\n", strerror(errno));
          log_socket_event(s, "socket write failed, to be closed", 1);
          s->tobeclosed = 1;
          s->broken = 1;
        }
        s->in_write = 0;
      }
    }
  }

  return ret;
}

int send_str_from_ioa_socket_tcp(ioa_socket_handle s, const void *data) {
  if (data) {
    return send_data_from_ioa_socket_tcp(s, data, strlen((const char *)data));
  } else {
    return 0;
  }
}

int send_ulong_from_ioa_socket_tcp(ioa_socket_handle s, size_t data) {
  char str[129];
  snprintf(str, sizeof(str) - 1, "%lu", (unsigned long)data);

  return send_str_from_ioa_socket_tcp(s, str);
}

int register_callback_on_ioa_socket(ioa_engine_handle e, ioa_socket_handle s, int event_type, ioa_net_event_handler cb,
                                    void *ctx, int clean_preexisting) {
  if (s) {

    if (event_type & IOA_EV_READ) {

      if (e) {
        s->e = e;
      }

      if (s->e && !(s->parent_s)) {

        switch (s->st) {
        case DTLS_SOCKET:
        case UDP_SOCKET:
          if (s->read_event) {
            if (!clean_preexisting) {
              TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "%s: software error: buffer preset 1\n", __FUNCTION__);
              return -1;
            }
          } else {
            s->read_event = event_new(s->e->event_base, s->fd, EV_READ | EV_PERSIST, socket_input_handler, s);
            event_add(s->read_event, NULL);
          }
          break;
        case TENTATIVE_TCP_SOCKET:
        case TENTATIVE_SCTP_SOCKET:
          if (s->bev) {
            if (!clean_preexisting) {
              TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "%s: software error: buffer preset 2\n", __FUNCTION__);
              return -1;
            }
          } else if (s->read_event) {
            if (!clean_preexisting) {
              TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "%s: software error: buffer preset 3\n", __FUNCTION__);
              return -1;
            }
          } else {
            s->read_event = event_new(s->e->event_base, s->fd, EV_READ | EV_PERSIST, socket_input_handler, s);
            event_add(s->read_event, NULL);
          }
          break;
        case SCTP_SOCKET:
        case TCP_SOCKET:
        case TCP_SOCKET_PROXY:
          if (s->bev) {
            if (!clean_preexisting) {
              TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "%s: software error: buffer preset 4\n", __FUNCTION__);
              return -1;
            }
          } else {
#if TLS_SUPPORTED
            if ((s->sat != TCP_CLIENT_DATA_SOCKET) && (s->sat != TCP_RELAY_DATA_SOCKET) && check_tentative_tls(s->fd)) {
              s->tobeclosed = 1;
              return -1;
            }
#endif
            s->bev = bufferevent_socket_new(s->e->event_base, s->fd, TURN_BUFFEREVENTS_OPTIONS);
            bufferevent_setcb(s->bev, socket_input_handler_bev, socket_output_handler_bev, eventcb_bev, s);
            bufferevent_setwatermark(s->bev, EV_READ | EV_WRITE, 0, BUFFEREVENT_HIGH_WATERMARK);
            bufferevent_enable(s->bev, EV_READ | EV_WRITE); /* Start reading. */
          }
          break;
        case TLS_SCTP_SOCKET:
        case TLS_SOCKET:
          if (s->bev) {
            if (!clean_preexisting) {
              TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "%s: software error: buffer preset 5\n", __FUNCTION__);
              return -1;
            }
          } else {
#if TLS_SUPPORTED
            if (!(s->ssl)) {
              //??? how we can get to this point ???
              set_socket_ssl(s, SSL_new(e->tls_ctx));
              s->bev = bufferevent_openssl_socket_new(s->e->event_base, s->fd, s->ssl, BUFFEREVENT_SSL_ACCEPTING,
                                                      TURN_BUFFEREVENTS_OPTIONS);
            } else {
              s->bev = bufferevent_openssl_socket_new(s->e->event_base, s->fd, s->ssl, BUFFEREVENT_SSL_OPEN,
                                                      TURN_BUFFEREVENTS_OPTIONS);
            }
            bufferevent_setcb(s->bev, socket_input_handler_bev, socket_output_handler_bev, eventcb_bev, s);
            bufferevent_setwatermark(s->bev, EV_READ | EV_WRITE, 0, BUFFEREVENT_HIGH_WATERMARK);
            bufferevent_enable(s->bev, EV_READ | EV_WRITE); /* Start reading. */
#endif
          }
          break;
        default:
          TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "%s: software error: unknown socket type: %d\n", __FUNCTION__,
                        (int)(s->st));
          return -1;
        }
      }

      s->read_cb = cb;
      s->read_ctx = ctx;
      return 0;
    }
  }

  /* unsupported event or else */
  return -1;
}

int ioa_socket_tobeclosed(ioa_socket_handle s) {
  if (s) {
    if (s->magic != SOCKET_MAGIC) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "!!! %s: magic is wrong on the socket: %p, st=%d, sat=%d\n", __FUNCTION__, s,
                    s->st, s->sat);
      return 1;
    }

    if (s->done) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "!!! %s: check on already closed socket: %p, st=%d, sat=%d\n", __FUNCTION__, s,
                    s->st, s->sat);
      TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "!!! %s socket: %p was closed\n", __FUNCTION__, s);
      return 1;
    }
    if (s->tobeclosed) {
      return 1;
    } else if (s->broken) {
      s->tobeclosed = 1;
      log_socket_event(s, "socket broken", 0);
      return 1;
    } else if (s->fd < 0) {
      s->tobeclosed = 1;
      log_socket_event(s, "socket fd<0", 0);
      return 1;
    } else if (s->ssl) {
      if (SSL_get_shutdown(s->ssl)) {
        s->tobeclosed = 1;
        log_socket_event(s, "socket SSL shutdown", 0);
        return 1;
      }
    }
  }
  return 0;
}

void set_ioa_socket_tobeclosed(ioa_socket_handle s) {
  if (s) {
    s->tobeclosed = 1;
  }
}

void turn_close_ioa_socket_after_flush(ioa_socket_handle s) {
  if (s) {
    s->close_after_flush = true;
  }
}

/*
 * Network buffer functions
 */
ioa_network_buffer_handle ioa_network_buffer_allocate(ioa_engine_handle e) {
  stun_buffer_list_elem *buf_elem = new_blist_elem(e);
  buf_elem->buf.len = 0;
  buf_elem->buf.offset = 0;
  buf_elem->buf.coffset = 0;
  return buf_elem;
}

/* We do not use special header in this simple implementation */
void ioa_network_buffer_header_init(ioa_network_buffer_handle nbh) { UNUSED_ARG(nbh); }

void ioa_network_buffer_reset(ioa_network_buffer_handle nbh) {
  if (nbh) {
    stun_buffer_list_elem *buf_elem = (stun_buffer_list_elem *)nbh;
    buf_elem->buf.len = 0;
    buf_elem->buf.offset = 0;
    buf_elem->buf.coffset = 0;
  }
}

uint8_t *ioa_network_buffer_data(ioa_network_buffer_handle nbh) {
  stun_buffer_list_elem *buf_elem = (stun_buffer_list_elem *)nbh;
  return buf_elem->buf.buf + buf_elem->buf.offset - buf_elem->buf.coffset;
}

size_t ioa_network_buffer_get_size(ioa_network_buffer_handle nbh) {
  if (!nbh) {
    return 0;
  } else {
    stun_buffer_list_elem *buf_elem = (stun_buffer_list_elem *)nbh;
    return (size_t)(buf_elem->buf.len);
  }
}

size_t ioa_network_buffer_get_capacity(ioa_network_buffer_handle nbh) {
  if (!nbh) {
    return 0;
  } else {
    stun_buffer_list_elem *buf_elem = (stun_buffer_list_elem *)nbh;
    if (buf_elem->buf.offset < STUN_BUFFER_SIZE) {
      return (STUN_BUFFER_SIZE - buf_elem->buf.offset);
    }
    return 0;
  }
}

size_t ioa_network_buffer_get_capacity_udp(void) { return UDP_STUN_BUFFER_SIZE; }

void ioa_network_buffer_set_size(ioa_network_buffer_handle nbh, size_t len) {
  stun_buffer_list_elem *buf_elem = (stun_buffer_list_elem *)nbh;
  buf_elem->buf.len = (size_t)len;
}

void ioa_network_buffer_add_offset_size(ioa_network_buffer_handle nbh, uint16_t offset, uint8_t coffset, size_t len) {
  stun_buffer_list_elem *buf_elem = (stun_buffer_list_elem *)nbh;
  buf_elem->buf.len = (size_t)len;
  buf_elem->buf.offset += offset;
  buf_elem->buf.coffset += coffset;

  if ((buf_elem->buf.offset + buf_elem->buf.len - buf_elem->buf.coffset) >= sizeof(buf_elem->buf.buf) ||
      (buf_elem->buf.offset + sizeof(buf_elem->buf.channel) < buf_elem->buf.coffset)) {
    buf_elem->buf.coffset = 0;
    buf_elem->buf.len = 0;
    buf_elem->buf.offset = 0;
  }
}

uint16_t ioa_network_buffer_get_offset(ioa_network_buffer_handle nbh) {
  stun_buffer_list_elem *buf_elem = (stun_buffer_list_elem *)nbh;
  return buf_elem->buf.offset;
}

uint8_t ioa_network_buffer_get_coffset(ioa_network_buffer_handle nbh) {
  stun_buffer_list_elem *buf_elem = (stun_buffer_list_elem *)nbh;
  return buf_elem->buf.coffset;
}

void ioa_network_buffer_delete(ioa_engine_handle e, ioa_network_buffer_handle nbh) {
  stun_buffer_list_elem *buf_elem = (stun_buffer_list_elem *)nbh;
  free_blist_elem(e, buf_elem);
}

/////////// REPORTING STATUS /////////////////////

const char *get_ioa_socket_cipher(ioa_socket_handle s) {
  if (s && s->ssl) {
    return SSL_get_cipher(s->ssl);
  }
  return "no SSL";
}

const char *get_ioa_socket_ssl_method(ioa_socket_handle s) {
  if (s && s->ssl) {
    return turn_get_ssl_method(s->ssl, "UNKNOWN");
  }
  return "no SSL";
}

void stun_report_binding(void *a, STUN_PROMETHEUS_METRIC_TYPE type) {
#if !defined(TURN_NO_PROMETHEUS)
  UNUSED_ARG(a);
  switch (type) {
  case STUN_PROMETHEUS_METRIC_TYPE_REQUEST:
    prom_inc_stun_binding_request();
    break;
  case STUN_PROMETHEUS_METRIC_TYPE_RESPONSE:
    prom_inc_stun_binding_response();
    break;
  case STUN_PROMETHEUS_METRIC_TYPE_ERROR:
    prom_inc_stun_binding_error();
    break;
  default:
    break;
  }
#else
  UNUSED_ARG(a);
  UNUSED_ARG(type);
#endif
}

void turn_report_allocation_set(void *a, turn_time_t lifetime, int refresh) {
  if (a) {
    ts_ur_super_session *ss = (ts_ur_super_session *)(((allocation *)a)->owner);
    if (ss) {
      const char *status = "new";
      if (refresh) {
        status = "refreshed";
      }
      turn_turnserver *server = (turn_turnserver *)ss->server;
      if (server) {
        ioa_engine_handle e = turn_server_get_engine(server);
        if (e && e->verbose && ss->client_socket) {
          if (ss->client_socket->ssl) {
            TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO,
                          "allocation %s, realm=<%s>, username=<%s>, lifetime=%lu, cipher=%s, method=%s "
                          "(session %018llu)\n",
                          status, (char *)ss->realm_options.name, (char *)ss->username, (unsigned long)lifetime,
                          SSL_get_cipher(ss->client_socket->ssl),
                          turn_get_ssl_method(ss->client_socket->ssl, "UNKNOWN"), (unsigned long long)ss->id);
          } else {
            TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO,
                          "allocation %s, realm=<%s>, username=<%s>, lifetime=%lu (session %018llu)\n", status,
                          (char *)ss->realm_options.name, (char *)ss->username, (unsigned long)lifetime,
                          (unsigned long long)ss->id);
          }
        }
#if !defined(TURN_NO_HIREDIS)
        if (e && ss && ss->client_socket) {
          char key[1024];
          if (ss->realm_options.name[0]) {
            snprintf(key, sizeof(key), "turn/realm/%s/user/%s/allocation/%018llu/status", ss->realm_options.name,
                     (char *)ss->username, (unsigned long long)ss->id);
          } else {
            snprintf(key, sizeof(key), "turn/user/%s/allocation/%018llu/status", (char *)ss->username,
                     (unsigned long long)ss->id);
          }
          char saddr[MAX_IOA_ADDR_STRING] = "";
          char rsaddr[MAX_IOA_ADDR_STRING] = "";
          addr_to_string(get_local_addr_from_ioa_socket(ss->client_socket), saddr);
          addr_to_string(get_remote_addr_from_ioa_socket(ss->client_socket), rsaddr);
          const char *type = socket_type_name(get_ioa_socket_type(ss->client_socket));
          const char *ssl = ss->client_socket->ssl ? turn_get_ssl_method(ss->client_socket->ssl, "UNKNOWN") : "NONE";
          const char *cipher = ss->client_socket->ssl ? get_ioa_socket_cipher(ss->client_socket) : "NONE";
          send_message_to_redis(e->rch, "set", key, "%s lifetime=%lu, type=%s, local=%s, remote=%s, ssl=%s, cipher=%s",
                                status, (unsigned long)lifetime, type, saddr, rsaddr, ssl, cipher);
          send_message_to_redis(e->rch, "publish", key,
                                "%s lifetime=%lu, type=%s, local=%s, remote=%s, ssl=%s, cipher=%s", status,
                                (unsigned long)lifetime, type, saddr, rsaddr, ssl, cipher);
        }
#endif
        {
          if (!refresh) {
            ss->prom_alloc_socket_type = get_ioa_socket_type(ss->client_socket);
            ss->prom_alloc_family = get_ioa_socket_address_family(ss->client_socket);
            prom_inc_allocation(ss->prom_alloc_socket_type, ss->prom_alloc_family);
            increment_global_allocation_count();
          }
        }
      }
    }
  }
}

void turn_report_allocation_delete(void *a, SOCKET_TYPE socket_type) {
  if (a) {
    ts_ur_super_session *ss = (ts_ur_super_session *)(((allocation *)a)->owner);
    if (ss) {
      turn_turnserver *server = (turn_turnserver *)ss->server;
      if (server) {
        ioa_engine_handle e = turn_server_get_engine(server);
        if (e && e->verbose) {
          TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "allocation delete: realm=<%s>, username=<%s> (session %018llu)\n",
                        (char *)ss->realm_options.name, (char *)ss->username, (unsigned long long)ss->id);
        }
#if !defined(TURN_NO_HIREDIS)
        if (e) {
          char key[1024];
          if (ss->realm_options.name[0]) {
            snprintf(key, sizeof(key), "turn/realm/%s/user/%s/allocation/%018llu/status", ss->realm_options.name,
                     (char *)ss->username, (unsigned long long)ss->id);
          } else {
            snprintf(key, sizeof(key), "turn/user/%s/allocation/%018llu/status", (char *)ss->username,
                     (unsigned long long)ss->id);
          }
          send_message_to_redis(e->rch, "del", key, "");
          send_message_to_redis(e->rch, "publish", key, "deleted");

          // report total traffic usage for this allocation
          if (ss->realm_options.name[0]) {
            snprintf(key, sizeof(key), "turn/realm/%s/user/%s/allocation/%018llu/total_traffic", ss->realm_options.name,
                     (char *)ss->username, (unsigned long long)ss->id);
          } else {
            snprintf(key, sizeof(key), "turn/user/%s/allocation/%018llu/total_traffic", (char *)ss->username,
                     (unsigned long long)ss->id);
          }
          send_message_to_redis(e->rch, "publish", key,
                                "rcvp=%" PRIu64 ", rcvb=%" PRIu64 ", sentp=%" PRIu64 ", sentb=%" PRIu64,
                                ss->t_received_packets, ss->t_received_bytes, ss->t_sent_packets, ss->t_sent_bytes);
          if (ss->realm_options.name[0]) {
            snprintf(key, sizeof(key), "turn/realm/%s/user/%s/allocation/%018llu/total_traffic/peer",
                     ss->realm_options.name, (char *)ss->username, (unsigned long long)(ss->id));
          } else {
            snprintf(key, sizeof(key), "turn/user/%s/allocation/%018llu/total_traffic/peer", (char *)ss->username,
                     (unsigned long long)(ss->id));
          }
          send_message_to_redis(
              e->rch, "publish", key, "rcvp=%" PRIu64 ", rcvb=%" PRIu64 ", sentp=%" PRIu64 ", sentb=%" PRIu64,
              ss->t_peer_received_packets, ss->t_peer_received_bytes, ss->t_peer_sent_packets, ss->t_peer_sent_bytes);
        }
#endif
        {
          if (ss->realm_options.name[0]) {

            // Set prometheus traffic metrics
            prom_set_finished_traffic(ss->realm_options.name, (const char *)ss->username, ss->t_received_packets,
                                      ss->t_received_bytes, ss->t_sent_packets, ss->t_sent_bytes, false);
            prom_set_finished_traffic(ss->realm_options.name, (const char *)ss->username, ss->t_peer_received_packets,
                                      ss->t_peer_received_bytes, ss->t_peer_sent_packets, ss->t_peer_sent_bytes, true);
          } else {
            // Set prometheus traffic metrics
            prom_set_finished_traffic(NULL, (const char *)ss->username, ss->t_received_packets, ss->t_received_bytes,
                                      ss->t_sent_packets, ss->t_sent_bytes, false);
            prom_set_finished_traffic(NULL, (const char *)ss->username, ss->t_peer_received_packets,
                                      ss->t_peer_received_bytes, ss->t_peer_sent_packets, ss->t_peer_sent_bytes, true);
          }
          /* Teardown's socket_type can be UNKNOWN once the client socket is gone.
           * The gauge series was fixed when the allocation was created. */
          UNUSED_ARG(socket_type);
          prom_dec_allocation(ss->prom_alloc_socket_type, ss->prom_alloc_family);
          decrement_global_allocation_count();
        }
      }
    }
  }
}

void turn_report_session_usage(void *session, int force_invalid) {
  if (session) {
    ts_ur_super_session *ss = (ts_ur_super_session *)session;
    turn_turnserver *server = (turn_turnserver *)ss->server;
    if (server && (ss->received_packets || ss->sent_packets || force_invalid)) {
      ioa_engine_handle e = turn_server_get_engine(server);
      if (((ss->received_packets + ss->sent_packets + ss->peer_received_packets + ss->peer_sent_packets) & 4095) == 0 ||
          force_invalid) {
        if (e && e->verbose) {
          TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO,
                        "usage: realm=<%s>, username=<%s>, rp=%lu, rb=%lu, sp=%lu, sb=%lu (session %018llu)\n",
                        (char *)ss->realm_options.name, (char *)ss->username, (unsigned long)(ss->received_packets),
                        (unsigned long)(ss->received_bytes), (unsigned long)(ss->sent_packets),
                        (unsigned long)(ss->sent_bytes), (unsigned long long)(ss->id));
          TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO,
                        "peer usage: realm=<%s>, username=<%s>, rp=%" PRIu64 ", rb=%" PRIu64 ", sp=%" PRIu64
                        ", sb=%" PRIu64 " (session %018llu)\n",
                        (char *)ss->realm_options.name, (char *)ss->username, ss->peer_received_packets,
                        ss->peer_received_bytes, ss->peer_sent_packets, ss->peer_sent_bytes,
                        (unsigned long long)(ss->id));
        }
#if !defined(TURN_NO_HIREDIS)
        if (e) {
          char key[1024];
          if (ss->realm_options.name[0]) {
            snprintf(key, sizeof(key), "turn/realm/%s/user/%s/allocation/%018llu/traffic", ss->realm_options.name,
                     (char *)ss->username, (unsigned long long)(ss->id));
          } else {
            snprintf(key, sizeof(key), "turn/user/%s/allocation/%018llu/traffic", (char *)ss->username,
                     (unsigned long long)(ss->id));
          }
          send_message_to_redis(e->rch, "publish", key, "rcvp=%lu, rcvb=%lu, sentp=%lu, sentb=%lu",
                                (unsigned long)(ss->received_packets), (unsigned long)(ss->received_bytes),
                                (unsigned long)(ss->sent_packets), (unsigned long)(ss->sent_bytes));
          if (ss->realm_options.name[0]) {
            snprintf(key, sizeof(key), "turn/realm/%s/user/%s/allocation/%018llu/traffic/peer", ss->realm_options.name,
                     (char *)ss->username, (unsigned long long)(ss->id));
          } else {
            snprintf(key, sizeof(key), "turn/user/%s/allocation/%018llu/traffic/peer", (char *)ss->username,
                     (unsigned long long)(ss->id));
          }
          send_message_to_redis(
              e->rch, "publish", key, "rcvp=%" PRIu64 ", rcvb=%" PRIu64 ", sentp=%" PRIu64 ", sentb=%" PRIu64,
              ss->peer_received_packets, ss->peer_received_bytes, ss->peer_sent_packets, ss->peer_sent_bytes);
        }
#endif
        ss->t_received_packets += ss->received_packets;
        ss->t_received_bytes += ss->received_bytes;
        ss->t_sent_packets += ss->sent_packets;
        ss->t_sent_bytes += ss->sent_bytes;
        ss->t_peer_received_packets += ss->peer_received_packets;
        ss->t_peer_received_bytes += ss->peer_received_bytes;
        ss->t_peer_sent_packets += ss->peer_sent_packets;
        ss->t_peer_sent_bytes += ss->peer_sent_bytes;

        {
          turn_time_t ct = get_turn_server_time(server);
          if (ct != ss->start_time) {
            ct = ct - ss->start_time;
            ss->received_rate = (uint32_t)(ss->t_received_bytes / ct);
            ss->sent_rate = (uint32_t)(ss->t_sent_bytes / ct);
            ss->total_rate = ss->received_rate + ss->sent_rate;
            ss->peer_received_rate = (uint32_t)(ss->t_peer_received_bytes / ct);
            ss->peer_sent_rate = (uint32_t)(ss->t_peer_sent_bytes / ct);
            ss->peer_total_rate = ss->peer_received_rate + ss->peer_sent_rate;
          }
        }

        report_turn_session_info(server, ss, force_invalid);

        if (force_invalid) {
          const turn_dbdriver_t *dbd = get_dbdriver();
          if (dbd && dbd->report_usage) {
            dbd->report_usage(session);
          }
        }

        ss->received_packets = 0;
        ss->received_bytes = 0;
        ss->sent_packets = 0;
        ss->sent_bytes = 0;
        ss->peer_received_packets = 0;
        ss->peer_received_bytes = 0;
        ss->peer_sent_packets = 0;
        ss->peer_sent_bytes = 0;
      }
    }
  }
}

/////////////// SSL ///////////////////

const char *get_ioa_socket_tls_cipher(ioa_socket_handle s) {
  if (s && (s->ssl)) {
    return SSL_get_cipher(s->ssl);
  }
  return "";
}

const char *get_ioa_socket_tls_method(ioa_socket_handle s) {
  if (s && (s->ssl)) {
    return turn_get_ssl_method(s->ssl, "UNKNOWN");
  }
  return "";
}

///////////// Super Memory Region //////////////

#define TURN_SM_SIZE (1024 << 11)

struct _super_memory {
  char **super_memory;
  size_t *sm_allocated;
  size_t sm_total_sz;
  size_t sm_chunk;
  uint32_t id;
};

static void init_super_memory_region(super_memory_t *r) {
  if (r) {
    r->super_memory = (char **)turn_malloc(sizeof(char *));
    r->super_memory[0] = (char *)turn_calloc(1, TURN_SM_SIZE);
    r->sm_allocated = (size_t *)turn_malloc(sizeof(size_t));

    r->sm_allocated[0] = 0;

    r->sm_total_sz = TURN_SM_SIZE;
    r->sm_chunk = 0;

    while (r->id == 0) {
      r->id = (uint32_t)turn_random_number();
    }
  }
}

void init_super_memory(void) { ; }

super_memory_t *new_super_memory_region(void) {
  super_memory_t *r = (super_memory_t *)turn_calloc(1, sizeof(super_memory_t));
  init_super_memory_region(r);
  return r;
}

void *allocate_super_memory_region_func(super_memory_t *r, size_t size, const char *file, const char *func, int line) {
  UNUSED_ARG(file);
  UNUSED_ARG(func);
  UNUSED_ARG(line);

  void *ret = NULL;

  if (!r) {
    ret = turn_calloc(1, size);
    return ret;
  }

  size = ((size_t)((size + sizeof(void *)) / (sizeof(void *)))) * sizeof(void *);

  if (size >= TURN_SM_SIZE) {

    TURN_LOG_FUNC(
        TURN_LOG_LEVEL_INFO,
        "(%s:%s:%d): Size too large for super memory: region id = %u, chunk=%lu, total=%lu, allocated=%lu, want=%lu\n",
        file, func, line, (unsigned int)r->id, (unsigned long)r->sm_chunk, (unsigned long)r->sm_total_sz,
        (unsigned long)r->sm_allocated[r->sm_chunk], (unsigned long)size);

  } else {

    size_t i = 0;
    char *region = NULL;
    size_t *rsz = NULL;
    for (i = 0; i <= r->sm_chunk; ++i) {

      const size_t left = (size_t)r->sm_total_sz - r->sm_allocated[i];

      if (left < size + sizeof(void *)) {
        continue;
      } else {
        region = r->super_memory[i];
        rsz = r->sm_allocated + i;
        break;
      }
    }

    if (!region) {
      r->sm_chunk += 1;
      r->super_memory = (char **)turn_realloc(r->super_memory, (r->sm_chunk + 1) * sizeof(char *));
      r->super_memory[r->sm_chunk] = (char *)turn_calloc(1, TURN_SM_SIZE);
      r->sm_allocated = (size_t *)turn_realloc(r->sm_allocated, (r->sm_chunk + 1) * sizeof(size_t));
      r->sm_allocated[r->sm_chunk] = 0;
      region = r->super_memory[r->sm_chunk];
      rsz = r->sm_allocated + r->sm_chunk;
    }

    {
      char *ptr = region + *rsz;

      memset(ptr, 0, size);

      *rsz += size;

      ret = ptr;
    }
  }

  if (!ret) {
    ret = turn_calloc(1, size);
  }

  return ret;
}

void *allocate_super_memory_engine_func(ioa_engine_handle e, size_t size, const char *file, const char *func,
                                        int line) {
  if (e) {
    return allocate_super_memory_region_func(e->sm, size, file, func, line);
  }
  return allocate_super_memory_region_func(NULL, size, file, func, line);
}

//////////////////////////////////////////////////
