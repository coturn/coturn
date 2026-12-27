/* SPDX-License-Identifier: BSD-3-Clause
 * Unit tests for wildcard UDP/DTLS destination IP capture and source IP preservation.
 */

#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include <string.h>
#include <unity.h>

#include "ns_ioalib_engine_impl.c"

turn_params_t turn_params;
static ioa_engine eng;

void prom_flush_401_counters(void) {}
void prom_flush_udp_counters(const struct prom_udp_counter_deltas *d) { (void)d; }
void prom_set_finished_traffic(const char *r, const char *u, uint64_t rp, uint64_t rb, uint64_t sp, uint64_t sb,
                               bool p) {
  (void)r, (void)u, (void)rp, (void)rb, (void)sp, (void)sb, (void)p;
}
ioa_engine_handle turn_server_get_engine(turn_turnserver *s) { return (void)s, NULL; }
turn_time_t get_turn_server_time(turn_turnserver *s) { return (void)s, 0; }
int report_turn_session_info(turn_turnserver *s, ts_ur_super_session *ss, int f) {
  return (void)s, (void)ss, (void)f, 0;
}
const turn_dbdriver_t *get_dbdriver(void) { return NULL; }
void prom_dec_allocation(SOCKET_TYPE t, int f) { (void)t, (void)f; }
void decrement_global_allocation_count(void) {}

void setUp(void) {
  memset(&turn_params, 0, sizeof(turn_params));
  memset(&eng, 0, sizeof(eng));
}

void tearDown(void) {
  while (eng.bufs.tsz) {
    ioa_network_buffer_delete(NULL, ioa_network_buffer_allocate(&eng));
  }
  memset(&turn_params, 0, sizeof(turn_params));
}

static ioa_addr mkaddr(const char *ip, uint16_t port) {
  ioa_addr a = {0};
  TEST_ASSERT_EQUAL_INT(0, make_ioa_addr((const uint8_t *)ip, port, &a));
  return a;
}

static bool has_pktinfo_support(int family) {
#if !defined(_MSC_VER) && defined(CMSG_SPACE)
#if defined(IP_PKTINFO) || defined(IP_RECVDSTADDR)
  if (family == AF_INET) {
    return true;
  }
#endif
#if defined(IPV6_RECVPKTINFO) && defined(IPV6_PKTINFO)
  if (family == AF_INET6) {
    return true;
  }
#endif
#endif
  (void)family;
  return false;
}

static bool can_bind_v4(const char *ip) {
  evutil_socket_t fd = socket(AF_INET, SOCK_DGRAM, 0);
  if (fd < 0) {
    return false;
  }
  ioa_addr a = mkaddr(ip, 0);
  const bool ok = bind(fd, (const struct sockaddr *)&a, sizeof(a.s4)) == 0;
  socket_closesocket(fd);
  return ok;
}

static bool open_pair(int family, ioa_socket_handle *ls, evutil_socket_t *cfd, ioa_addr *cli, uint16_t *port) {
  evutil_socket_t lfd = socket(family, SOCK_DGRAM, 0);
  if (lfd < 0) {
    return false;
  }
  ioa_addr wild = mkaddr(family == AF_INET6 ? "::" : "0.0.0.0", 0), bound = {0}, cbind = mkaddr("127.0.0.1", 0);
  *ls = create_ioa_socket_from_fd(&eng, lfd, NULL, UDP_SOCKET, LISTENER_SOCKET, NULL, &wild);
  if (!*ls || addr_bind(lfd, &wild, 1, family == AF_INET, UDP_SOCKET) < 0) {
    close_ioa_socket(*ls);
    *ls = NULL;
    return false;
  }
  TEST_ASSERT_EQUAL_INT(0, addr_get_from_sock(lfd, &bound));
  *port = addr_get_port(&bound);
  addr_set_port(&((*ls)->local_addr), *port);
  *cfd = socket(AF_INET, SOCK_DGRAM, 0);
  TEST_ASSERT_TRUE(*cfd >= 0 && bind(*cfd, (const struct sockaddr *)&cbind, sizeof(cbind.s4)) == 0);
  TEST_ASSERT_EQUAL_INT(0, addr_get_from_sock(*cfd, cli));
  return true;
}

static void assert_recv(evutil_socket_t cfd, const void *want, size_t len, const ioa_addr *want_src) {
  char rbuf[64] = {0};
  ioa_addr src = {0};
  socklen_t slen = sizeof(src.s4);
  TEST_ASSERT_EQUAL_INT((int)len, (int)recvfrom(cfd, rbuf, sizeof(rbuf), 0, (struct sockaddr *)&src, &slen));
  TEST_ASSERT_EQUAL_MEMORY(want, rbuf, len);
  if (want_src) {
    TEST_ASSERT_TRUE(addr_eq(&src, want_src));
  }
}

static void roundtrip_vip(ioa_socket_handle ls, evutil_socket_t cfd, const ioa_addr *vip, ioa_addr *orig,
                          ioa_addr *dst) {
  char rbuf[32] = {0};
  int ttl = TTL_IGNORE, tos = TOS_IGNORE;
  TEST_ASSERT_EQUAL_INT(4, (int)sendto(cfd, "ping", 4, 0, (const struct sockaddr *)vip, sizeof(vip->s4)));
  TEST_ASSERT_EQUAL_INT(
      4, udp_recvfrom(ls->fd, orig, &(ls->local_addr), rbuf, sizeof(rbuf), &ttl, &tos, eng.cmsg, 0, NULL, dst));
  TEST_ASSERT_EQUAL_INT(4, turn_udp_send_from(ls, orig, dst, "pong", 4));
  assert_recv(cfd, "pong", 4, vip);
}

#if !defined(_MSC_VER) && defined(CMSG_SPACE)
static ioa_addr parse_cmsg_dst(int level, int type, const void *data, size_t len) {
  union {
    struct cmsghdr align;
    char buf[128];
  } cbuf = {0};
  struct msghdr mh = {.msg_control = cbuf.buf, .msg_controllen = CMSG_SPACE(len)};
  struct cmsghdr *cm = CMSG_FIRSTHDR(&mh);
  *cm = (struct cmsghdr){.cmsg_len = CMSG_LEN(len), .cmsg_level = level, .cmsg_type = type};
  memcpy(CMSG_DATA(cm), data, len);
  ioa_addr dst = {0};
  ioa_parse_udp_recvmsg_cmsg(&mh, NULL, NULL, &dst, NULL);
  return dst;
}
#endif

static void test_src_selection_and_cmsg_parse(void) {
  ioa_addr wild = mkaddr("0.0.0.0", 3478), vip = mkaddr("127.0.0.2", 3478), spec = mkaddr("127.0.0.1", 3478),
           rem = mkaddr("127.0.0.1", 50000);
  ioa_socket_handle wp =
      create_ioa_socket_from_fd(&eng, socket(AF_INET, SOCK_DGRAM, 0), NULL, UDP_SOCKET, LISTENER_SOCKET, NULL, &wild);
  ioa_socket_handle pinned = create_ioa_socket_from_fd(&eng, -1, wp, UDP_SOCKET, CLIENT_SOCKET, &rem, &vip);
  ioa_socket_handle unpinned = create_ioa_socket_from_fd(&eng, -1, wp, UDP_SOCKET, CLIENT_SOCKET, &rem, NULL);
  ioa_socket_handle sp =
      create_ioa_socket_from_fd(&eng, socket(AF_INET, SOCK_DGRAM, 0), NULL, UDP_SOCKET, LISTENER_SOCKET, NULL, &spec);
  ioa_socket_handle sc = create_ioa_socket_from_fd(&eng, -1, sp, UDP_SOCKET, CLIENT_SOCKET, &rem, &spec);

  TEST_ASSERT_TRUE(addr_eq(get_local_addr_from_ioa_socket(pinned), &vip) &&
                   addr_eq(turn_udp_send_src_addr(pinned, NULL), &vip));
  TEST_ASSERT_TRUE(addr_eq(get_local_addr_from_ioa_socket(unpinned), &wild) && !turn_udp_send_src_addr(unpinned, NULL));
  TEST_ASSERT_TRUE(!turn_udp_send_src_addr(sc, NULL) && !turn_udp_send_src_addr(sp, &vip));
  ioa_socket_handle all[] = {sc, sp, unpinned, pinned, wp};
  for (size_t i = 0; i < sizeof(all) / sizeof(all[0]); ++i) {
    close_ioa_socket(all[i]);
  }

#if !defined(_MSC_VER) && defined(CMSG_SPACE)
#if defined(IP_PKTINFO)
  struct in_pktinfo pkt = {.ipi_addr = vip.s4.sin_addr, .ipi_spec_dst = spec.s4.sin_addr};
  ioa_addr d4 = parse_cmsg_dst(IPPROTO_IP, IP_PKTINFO, &pkt, sizeof(pkt));
  TEST_ASSERT_TRUE(addr_eq_no_port(&d4, &vip));
  pkt.ipi_addr.s_addr = htonl(INADDR_BROADCAST);
  d4 = parse_cmsg_dst(IPPROTO_IP, IP_PKTINFO, &pkt, sizeof(pkt));
  TEST_ASSERT_TRUE(addr_eq_no_port(&d4, &spec));
#endif
#if defined(IPV6_PKTINFO)
  ioa_addr ll = mkaddr("fe80::1", 0);
  struct in6_pktinfo pkt6 = {.ipi6_addr = ll.s6.sin6_addr, .ipi6_ifindex = 7};
  ioa_addr d6 = parse_cmsg_dst(IPPROTO_IPV6, IPV6_PKTINFO, &pkt6, sizeof(pkt6));
  TEST_ASSERT_TRUE(addr_eq_no_port(&d6, &ll) && d6.s6.sin6_scope_id == 7);
#endif
#endif
}

static void test_wildcard_ipv4_batch_detach_and_dtls(void) {
  if (!has_pktinfo_support(AF_INET)) {
    TEST_IGNORE_MESSAGE("IPv4 packet-info support not compiled in");
  }
  if (!can_bind_v4("127.0.0.2") || !can_bind_v4("127.0.0.3")) {
    TEST_IGNORE_MESSAGE("127.0.0.2/127.0.0.3 not bindable");
  }
  ioa_socket_handle ls = NULL;
  evutil_socket_t cfd = -1;
  ioa_addr cli = {0}, orig = {0}, dst = {0}, dloc = {0};
  uint16_t port = 0;
  TEST_ASSERT_TRUE(open_pair(AF_INET, &ls, &cfd, &cli, &port));
  ioa_addr vip2 = mkaddr("127.0.0.2", port), vip3 = mkaddr("127.0.0.3", port);

  roundtrip_vip(ls, cfd, &vip2, &orig, &dst);
  TEST_ASSERT_TRUE(addr_eq(&orig, &cli) && addr_eq(&dst, &vip2));

  ioa_socket_handle c2 = create_ioa_socket_from_fd(&eng, -1, ls, UDP_SOCKET, CLIENT_SOCKET, &orig, &vip2);
  ioa_socket_handle c3 = create_ioa_socket_from_fd(&eng, -1, ls, UDP_SOCKET, CLIENT_SOCKET, &orig, &vip3);
#if defined(__linux__)
  turn_params.udp_sendmmsg = true;
  turn_params.udp_gso = true;
  /* Pass 0: same-VIP GSO coalescing; pass 1: mixed-VIP disables GSO and keeps per-entry source IP. */
  for (int pass = 0; pass < 2; ++pass) {
    const int n = pass ? 6 : 4;
    const uint64_t gso0 = eng.udp_sendmmsg_gso_flushes;
    udp_sendmmsg_batch_begin();
    for (int i = 0; i < n; ++i) {
      ioa_network_buffer_handle nbh = ioa_network_buffer_allocate(&eng);
      const char msg[8] = {(char)('a' + pass), (char)('0' + i)};
      memcpy(ioa_network_buffer_data(nbh), msg, sizeof(msg));
      ioa_network_buffer_set_size(nbh, sizeof(msg));
      TEST_ASSERT_EQUAL_INT(
          8, send_data_from_ioa_socket_nbh((pass && (i & 1)) ? c3 : c2, NULL, nbh, TTL_IGNORE, TOS_IGNORE, NULL));
    }
    udp_sendmmsg_batch_end();
    if (!pass && turn_params.udp_gso) {
      TEST_ASSERT_TRUE(eng.udp_sendmmsg_gso_flushes == 1 && eng.udp_sendmmsg_gso_datagrams == 4);
    } else if (pass) {
      TEST_ASSERT_EQUAL_UINT64(gso0, eng.udp_sendmmsg_gso_flushes);
    }
    for (int i = 0; i < n; ++i) {
      const char want[8] = {(char)('a' + pass), (char)('0' + i)};
      assert_recv(cfd, want, sizeof(want), (pass && (i & 1)) ? &vip3 : &vip2);
    }
  }
#endif
  ioa_socket_handle detached = detach_ioa_socket(c2);
  TEST_ASSERT_TRUE(detached && !addr_get_from_sock(detached->fd, &dloc) && addr_eq(&dloc, &vip2));
  close_ioa_socket(detached);
  close_ioa_socket(c3);
  close_ioa_socket(c2);

#if DTLS_SUPPORTED && !defined(_MSC_VER) && defined(CMSG_SPACE)
  BIO *plain = turn_bio_new_dgram_pktinfo(ls->fd, &(ls->local_addr));
  TEST_ASSERT_TRUE(plain && BIO_method_type(plain) != BIO_TYPE_FILTER);
  turn_bio_clear_pktinfo(plain);
  BIO_free_all(plain);

  SSL_CTX *ctx = SSL_CTX_new(DTLS_server_method());
  SSL *ssl = SSL_new(ctx);
  BIO *bio = turn_bio_new_dgram_pktinfo(ls->fd, &vip2);
  TEST_ASSERT_TRUE(bio && BIO_method_type(bio) == BIO_TYPE_FILTER &&
                   BIO_dgram_set_peer(bio, (struct sockaddr *)&cli) > 0);
  TEST_ASSERT_EQUAL_INT(4, BIO_write(bio, "dtls", 4));
  assert_recv(cfd, "dtls", 4, &vip2);
  char rbuf[16] = {0};
  TEST_ASSERT_EQUAL_INT(2, (int)sendto(cfd, "in", 2, 0, (const struct sockaddr *)&vip2, sizeof(vip2.s4)));
  TEST_ASSERT_TRUE(BIO_read(bio, rbuf, sizeof(rbuf)) == 2 && memcmp(rbuf, "in", 2) == 0);

  SSL_set_bio(ssl, BIO_new(BIO_s_mem()), bio);
  ioa_socket_handle dc = create_ioa_socket_from_ssl(&eng, ls, ssl, DTLS_SOCKET, CLIENT_SOCKET, &cli, &vip2);
  TEST_ASSERT_TRUE(dc && addr_eq(get_local_addr_from_ioa_socket(dc), &vip2) && BIO_get_data(SSL_get_wbio(ssl)));
  ioa_socket_handle dd = detach_ioa_socket(dc);
  TEST_ASSERT_TRUE(dd && !addr_get_from_sock(dd->fd, &dloc) && addr_eq(&dloc, &vip2) &&
                   !BIO_get_data(SSL_get_wbio(dd->ssl)));
  TEST_ASSERT_EQUAL_INT(2, BIO_write(SSL_get_wbio(dd->ssl), "fb", 2));
  assert_recv(cfd, "fb", 2, &vip2);
  close_ioa_socket(dd);
  close_ioa_socket(dc);
  SSL_CTX_free(ctx);
#endif
  close_ioa_socket(ls);
  socket_closesocket(cfd);
}

static void test_wildcard_ipv6_dualstack(void) {
  if (!has_pktinfo_support(AF_INET6)) {
    TEST_IGNORE_MESSAGE("IPv6 packet-info support not compiled in");
  }
  if (!can_bind_v4("127.0.0.2")) {
    TEST_IGNORE_MESSAGE("127.0.0.2 not bindable");
  }
  ioa_socket_handle ls = NULL;
  evutil_socket_t cfd = -1;
  ioa_addr cli = {0}, orig = {0}, dst = {0}, emb = {0};
  uint16_t port = 0;
  if (!open_pair(AF_INET6, &ls, &cfd, &cli, &port)) {
    TEST_IGNORE_MESSAGE("dual-stack [::] unavailable");
  }
  ioa_addr vip2 = mkaddr("127.0.0.2", port);
  roundtrip_vip(ls, cfd, &vip2, &orig, &dst);
  TEST_ASSERT_TRUE(dst.ss.sa_family == AF_INET6 && ioa_addr_get_embedded_ipv4(&dst, &emb) && addr_eq(&emb, &vip2));
  close_ioa_socket(ls);
  socket_closesocket(cfd);
}

int main(void) {
  UNITY_BEGIN();
  RUN_TEST(test_src_selection_and_cmsg_parse);
  RUN_TEST(test_wildcard_ipv4_batch_detach_and_dtls);
  RUN_TEST(test_wildcard_ipv6_dualstack);
  return UNITY_END();
}
