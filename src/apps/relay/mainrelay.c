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
#include <errno.h>

#include "dbdrivers/dbdriver.h"

#include "ns_turn_ratelimit.h"
#include "prom_server.h"
#include <assert.h>
#include <limits.h>

#if defined(WINDOWS)
#include <iphlpapi.h>

#define WORKING_BUFFER_SIZE 15000
#define MAX_TRIES 3
#endif

#ifdef _MSC_VER
volatile
#else
_Atomic
#endif
    size_t global_allocation_count = 0; // used for drain mode, to know when all allocations have gone away

////// TEMPORARY data //////////

static int use_lt_credentials = 0;
static int anon_credentials = 0;
// long term credential
static int use_ltc = 0;
// timelimited long term credential
static int use_tltc = 0;

////// ALPN //////////

char STUN_ALPN[128] = "stun.nat-discovery";
char TURN_ALPN[128] = "stun.turn";
char HTTP_ALPN[128] = "http/1.1";

////// TURNDB //////////////

#if defined(Q)
#undef Q
#endif

#define Q(x) #x

#if defined(QUOTE)
#undef QUOTE
#endif

#define QUOTE(x) Q(x)

#define DEFAULT_USERDB_FILE QUOTE(TURNDB)

//////TURN PARAMS STRUCTURE DEFINITION //////

#define DEFAULT_GENERAL_RELAY_SERVERS_NUMBER (1)

turn_params_t turn_params = {
    //////////////// OpenSSL group //////////////////////
    NULL,    /* tls_ctx */
    NULL,    /* dtls_ctx */
    DH_2066, /*dh_key_size*/

    "", /*cipher_list*/
    "", /*ec_curve_name*/

    "",                     /*ca_cert_file*/
    "",                     /*crl_file*/
    "turn_server_cert.pem", /*cert_file*/
    "turn_server_pkey.pem", /*pkey_file*/
    false,                  /*rpk_enabled*/
    "",                     /*tls_password*/
    "",                     /*dh_file*/

    false, /*enable_tlsv1*/
    false, /*enable_tlsv1_1*/
    false, /*no_tlsv1_2*/
           /*no_tls*/
#if !TLS_SUPPORTED
    true,
#else
    false,
#endif
    /* dtls: the DTLS listeners are opt-in, enabled with --dtls. */
    false,

    NULL,      /*tls_ctx_update_ev*/
    {0, NULL}, /*tls_mutex*/

    //////////////// Common params ////////////////////
    TURN_VERBOSE_NONE, /* verbose */
    false,             /* turn_daemon */
    false,             /* no_software_attribute */

    false, /* do_not_use_config_file */

    "/var/run/turnserver.pid", /* pidfile */
    "",                        /* acme_redirect */

    ////////////////  Listener server /////////////////

    DEFAULT_STUN_PORT,     /* listener_port*/
    DEFAULT_STUN_TLS_PORT, /* tls_listener_port */
    0,                     /* alt_listener_port */
    0,                     /* alt_tls_listener_port */
    false,                 /* tls_port_configured */
    0,                     /* tcp_proxy_port */
    false,                 /* rfc5780 */

    false, /* no_udp */
    false, /* no_tcp */
    false, /* tcp_use_proxy */

    false, /* no_tcp_relay */
    false, /* no_udp_relay */
    false, /* no_even_port */

    "", /*listener_ifname*/

    {""},                                                                     /*redis_statsdb*/
    false,                                                                    /*use_redis_statsdb*/
    {NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, 0, 0, NULL, NULL, NULL}, /*listener*/
    {NULL, 0},                                                                /*ip_whitelist*/
    {NULL, 0},                                                                /*ip_blacklist*/

    //////////////// Relay servers //////////////////////////////////
    LOW_DEFAULT_PORTS_BOUNDARY,  /*min_port*/
    HIGH_DEFAULT_PORTS_BOUNDARY, /*max_port*/

    false, /*check_origin*/

    false, /*no_multicast_peers*/
    false, /*allow_loopback_peers*/

    "",   /*relay_ifname*/
    0,    /*relays_number*/
    NULL, /*relay_addrs*/
    0,    /*default_relays*/

    NULL,                                 /*external_ip*/
    DEFAULT_GENERAL_RELAY_SERVERS_NUMBER, /*general_relay_servers_number*/
    false,                                /*relay_threads_configured*/
    UR_SERVER_SOCK_BUF_SIZE,
    UDP_TO_TCP_WRITE_LIMIT_DEFAULT,
    2048, /* udp_pending_session_limit */
    64,   /* udp_pending_session_per_source */

    ////////////// Auth server /////////////////////////////////////
    "",
    "",
    0,

    /////////////// AUX SERVERS ////////////////
    {NULL, 0, {0, NULL}}, /*aux_servers_list*/
    0,                    /*udp_self_balance*/

    /////////////// ALTERNATE SERVERS ////////////////
    {NULL, 0, {0, NULL}}, /*alternate_servers_list*/
    {NULL, 0, {0, NULL}}, /*tls_alternate_servers_list*/
    {NULL, 0, {0, NULL}}, /*tcp_alternate_servers_list*/
    {NULL, 0, {0, NULL}}, /*udp_alternate_servers_list*/

    /////////////// stop server ////////////////
    false, /*drain_turn_server*/
    0,     /*drain_min_allocations*/
    false, /*stop_turn_server*/

    /////////////// MISC PARAMS ////////////////
    false,                              /* stun_only */
    false,                              /* no_stun */
    false,                              /* secure_stun */
    0,                                  /* fingerprint */
    ':',                                /* rest_api_separator */
    STUN_DEFAULT_NONCE_EXPIRATION_TIME, /* stale_nonce */
    STUN_DEFAULT_MAX_ALLOCATE_LIFETIME, /* max_allocate_lifetime */
    STUN_DEFAULT_CHANNEL_LIFETIME,      /* channel_lifetime */
    STUN_DEFAULT_PERMISSION_LIFETIME,   /* permission_lifetime */
    false,                              /* mobility */
    TURN_CREDENTIALS_NONE,              /* ct */
    false,                              /* use_auth_secret_with_timestamp */
    0,                                  /* max_bps */
    0,                                  /* bps_capacity */
    0,                                  /* bps_capacity_allocated */
    0,                                  /* total_quota */
    0,                                  /* user_quota */
    false,                              /* prometheus disabled by default */
    DEFAULT_PROM_SERVER_PORT,           /* prometheus port */
    "",                                 /* prometheus address */
    {{0}},                              /* resolved prometheus address */
    "/metrics",                         /* prometheus path */
    false, /* prometheus username labelling disabled by default when prometheus is enabled */
    false, /* prometheus TLS (HTTPS) disabled by default */
    "",    /* prometheus cert file (defaults to --cert) */
    "",    /* prometheus key file (defaults to --pkey) */

    ///////////// Users DB //////////////
    {(TURN_USERDB_TYPE)0, {""}, {0, NULL, {NULL, 0}}},

    ///////////// CPUs //////////////////
    DEFAULT_CPUS_NUMBER,
    false, /* cpus_configured */

    ///////// Encryption /////////
    "",                                     /* secret_key_file */
    "",                                     /* secret_key */
    ALLOCATION_DEFAULT_ADDRESS_FAMILY_IPV4, /* allocation_default_address_family */
    false,                                  /* no_auth_pings */
    false,                                  /* no_dynamic_ip_list */
    false,                                  /* no_dynamic_realms */

    false, /* log_binding */
    false, /* stun_backward_compatibility */
    false, /* rfc5766_channel_numbers */
    false, /* respond_http_unsupported */
    false, /* drop_invalid_packets_log */
    false, /* ebpf_filter */
    false, /* ebpf_required */
    false, /* ebpf_observe_only */
    {0},   /* ebpf_deny_source_ports */
#if defined(__linux__)
    true,  /* udp_recvmmsg (on by default; disable with --udp-recvmmsg=false) */
    false, /* udp_recvmmsg_log */
    false, /* udp_sendmmsg (derived from multiplex_peer) */
    false, /* udp_sendmmsg_log */
    false, /* udp_gso */
#endif
    false, /* include_reason_string */
    false, /* multiplex_peer */
    0,     /* multiplex_peer_base_port */
    0,     /* multiplex_peer_max_peers */

    ///////// Ratelimit /////////
    TURN_RATELIMIT_OFF,                     /* unauthorized-ratelimit */
    RATELIMIT_DEFAULT_MAX_REQUESTS_PER_SEC, /* unauthorized-ratelimit-rps */

    ///////// Stateless nonce /////////
    true,  /* stateless-nonce */
    {0},   /* stateless_nonce_key (generated at startup when enabled) */
    false, /* stateless_nonce_key_set */

    false /* oauth_legacy_mac_key */
};

//////////////// OpenSSL Init //////////////////////

static void openssl_setup(void);

/*
 * openssl genrsa -out pkey 2048
 * openssl req -new -key pkey -out cert.req
 * openssl x509 -req -days 365 -in cert.req -signkey pkey -out cert
 *
 */

//////////// Common static process params ////////
#if defined(WINDOWS)
// TODO: implement it!!!
#else
static gid_t procgroupid = 0;
static uid_t procuserid = 0;
static gid_t procusergroupid = 0; /* primary group of --proc-user */
static gid_t procgroupid_set = 0;
static uid_t procuserid_set = 0;
static char procusername[1025] = "\0";
static char procgroupname[1025] = "\0";
#endif

////////////// Configuration functionality ////////////////////////////////

static void read_config_file(int argc, char **argv, int pass);
static void reload_ssl_certs(evutil_socket_t sock, short events, void *args);

static void shutdown_handler(evutil_socket_t sock, short events, void *args);
static void drain_handler(evutil_socket_t sock, short events, void *args);

//////////////////////////////////////////////////

static int make_local_listeners_list(void) {
  int ret = 0;
#if defined(WINDOWS)

  DWORD dwSize = 0;
  DWORD dwRetVal = 0;

  unsigned int i = 0;

  // Set the flags to pass to GetAdaptersAddresses
  ULONG flags = GAA_FLAG_INCLUDE_PREFIX;

  // default to unspecified address family (both)
  ULONG family = AF_UNSPEC;

  LPVOID lpMsgBuf = NULL;

  PIP_ADAPTER_ADDRESSES pAddresses = NULL;
  ULONG outBufLen = 0;
  ULONG Iterations = 0;

  PIP_ADAPTER_ADDRESSES pCurrAddresses = NULL;
  PIP_ADAPTER_UNICAST_ADDRESS pUnicast = NULL;
  PIP_ADAPTER_ANYCAST_ADDRESS pAnycast = NULL;
  PIP_ADAPTER_MULTICAST_ADDRESS pMulticast = NULL;
  IP_ADAPTER_DNS_SERVER_ADDRESS *pDnServer = NULL;
  IP_ADAPTER_PREFIX *pPrefix = NULL;

  // Allocate a 15 KB buffer to start with.
  outBufLen = WORKING_BUFFER_SIZE;

  do {

    pAddresses = (IP_ADAPTER_ADDRESSES *)turn_malloc(outBufLen);
    if (pAddresses == NULL) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "Memory allocation failed for IP_ADAPTER_ADDRESSES struct\n");
      return -1;
    }

    dwRetVal = GetAdaptersAddresses(family, flags, NULL, pAddresses, &outBufLen);

    if (dwRetVal == ERROR_BUFFER_OVERFLOW) {
      free(pAddresses);
      pAddresses = NULL;
    } else {
      break;
    }

    Iterations++;

  } while ((dwRetVal == ERROR_BUFFER_OVERFLOW) && (Iterations < MAX_TRIES));

  if (dwRetVal == NO_ERROR) {
    // If successful, output some information from the data we received
    pCurrAddresses = pAddresses;
    while (pCurrAddresses) {
      /*
      printf("\tLength of the IP_ADAPTER_ADDRESS struct: %ld\n",
          pCurrAddresses->Length);
      printf("\tIfIndex (IPv4 interface): %u\n", pCurrAddresses->IfIndex);
      printf("\tAdapter name: %s\n", pCurrAddresses->AdapterName);//*/

      if (pCurrAddresses->OperStatus != IfOperStatusUp) {
        pCurrAddresses = pCurrAddresses->Next;
        continue;
      }

      pUnicast = pCurrAddresses->FirstUnicastAddress;
      if (pUnicast != NULL) {
        // printf("\tNumber of Unicast Addresses:\n");
        for (i = 0; pUnicast != NULL; pUnicast = pUnicast->Next) {
          char saddr[INET6_ADDRSTRLEN] = "";
          if (AF_INET == pUnicast->Address.lpSockaddr->sa_family) // IPV4
          {
            if (!inet_ntop(PF_INET, &((struct sockaddr_in *)pUnicast->Address.lpSockaddr)->sin_addr, saddr,
                           INET6_ADDRSTRLEN)) {
              continue;
            }
            if (strstr(saddr, "169.254.") == saddr) {
              continue;
            }
            if (!strcmp(saddr, "0.0.0.0")) {
              continue;
            }
          } else if (AF_INET6 == pUnicast->Address.lpSockaddr->sa_family) // IPV6
          {
            if (!inet_ntop(PF_INET6, &((struct sockaddr_in6 *)pUnicast->Address.lpSockaddr)->sin6_addr, saddr,
                           INET6_ADDRSTRLEN)) {
              continue;
            }
            if (strstr(saddr, "fe80") == saddr) {
              continue;
            }
            if (!strcmp(saddr, "::")) {
              continue;
            }
          } else {
            continue;
          }

          // printf("\t\tIP: %s\n", saddr);

          add_listener_addr(saddr);

          if (MIB_IF_TYPE_LOOPBACK != pCurrAddresses->IfType) {
            ret++;
          }
        }
      }
      /*
      else
          printf("\tNo Unicast Addresses\n");

      pAnycast = pCurrAddresses->FirstAnycastAddress;
      if (pAnycast) {
          for (i = 0; pAnycast != NULL; i++)
              pAnycast = pAnycast->Next;
          printf("\tNumber of Anycast Addresses: %d\n", i);
      }
      else
          printf("\tNo Anycast Addresses\n");

      pMulticast = pCurrAddresses->FirstMulticastAddress;
      if (pMulticast) {
          for (i = 0; pMulticast != NULL; i++)
              pMulticast = pMulticast->Next;
          printf("\tNumber of Multicast Addresses: %d\n", i);
      }
      else
          printf("\tNo Multicast Addresses\n");

      pDnServer = pCurrAddresses->FirstDnsServerAddress;
      if (pDnServer) {
          for (i = 0; pDnServer != NULL; i++)
              pDnServer = pDnServer->Next;
          printf("\tNumber of DNS Server Addresses: %d\n", i);
      }
      else
          printf("\tNo DNS Server Addresses\n");

      printf("\tDNS Suffix: %wS\n", pCurrAddresses->DnsSuffix);
      printf("\tDescription: %wS\n", pCurrAddresses->Description);
      printf("\tFriendly name: %wS\n", pCurrAddresses->FriendlyName);

      if (pCurrAddresses->PhysicalAddressLength != 0) {
          printf("\tPhysical address: ");
          for (i = 0; i < (int)pCurrAddresses->PhysicalAddressLength;
              i++) {
              if (i == (pCurrAddresses->PhysicalAddressLength - 1))
                  printf("%.2X\n",
                  (int)pCurrAddresses->PhysicalAddress[i]);
              else
                  printf("%.2X-",
                  (int)pCurrAddresses->PhysicalAddress[i]);
          }
      }
      printf("\tFlags: %ld\n", pCurrAddresses->Flags);
      printf("\tMtu: %lu\n", pCurrAddresses->Mtu);
      char* pType = NULL;

      switch (pCurrAddresses->IfType)
      {
      case MIB_IF_TYPE_ETHERNET:
          pType = "ETHERNET";
          break;
      case MIB_IF_TYPE_PPP:
          pType = "PPP";
          break;
      case MIB_IF_TYPE_LOOPBACK:
          pType = "LOOPBACK";
          break;
      case MIB_IF_TYPE_SLIP:
          pType = "ATM";
          break;
      case IF_TYPE_IEEE80211:
          pType = "WIFI";
          break;
      }
      printf("\tIfType: %ld (%s)\n", pCurrAddresses->IfType, pType);
      printf("\tOperStatus: %ld\n", pCurrAddresses->OperStatus);
      printf("\tIpv6IfIndex (IPv6 interface): %u\n",
          pCurrAddresses->Ipv6IfIndex);
      printf("\tZoneIndices (hex): ");
      for (i = 0; i < 16; i++)
          printf("%lx ", pCurrAddresses->ZoneIndices[i]);
      printf("\n");

      printf("\tTransmit link speed: %I64u\n", pCurrAddresses->TransmitLinkSpeed);
      printf("\tReceive link speed: %I64u\n", pCurrAddresses->ReceiveLinkSpeed);

      pPrefix = pCurrAddresses->FirstPrefix;
      if (pPrefix) {
          for (i = 0; pPrefix != NULL; i++)
              pPrefix = pPrefix->Next;
          printf("\tNumber of IP Adapter Prefix entries: %d\n", i);
      }
      else
          printf("\tNumber of IP Adapter Prefix entries: 0\n");

      printf("\n");//*/

      pCurrAddresses = pCurrAddresses->Next;
    }
  } else {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "Call to GetAdaptersAddresses failed with error: %d\n", dwRetVal);
    if (dwRetVal == ERROR_NO_DATA) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "\tNo addresses were found for the requested parameters\n");
    } else {

      if (FormatMessage(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                        NULL, dwRetVal, MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
                        // Default language
                        (LPTSTR)&lpMsgBuf, 0, NULL)) {
        TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "\tError: %s", lpMsgBuf);
        LocalFree(lpMsgBuf);
        if (pAddresses) {
          free(pAddresses);
        }
        return -2;
      }
    }
  }

  if (pAddresses) {
    free(pAddresses);
  }

#else
  struct ifaddrs *ifs = NULL;
  struct ifaddrs *ifa = NULL;

  char saddr[INET6_ADDRSTRLEN] = "";

  if ((getifaddrs(&ifs) == 0) && ifs) {

    for (ifa = ifs; ifa != NULL; ifa = ifa->ifa_next) {

      if (!(ifa->ifa_flags & IFF_UP)) {
        continue;
      }

      if (!(ifa->ifa_addr)) {
        continue;
      }

      if (ifa->ifa_addr->sa_family == AF_INET) {
        if (!inet_ntop(AF_INET, &((struct sockaddr_in *)ifa->ifa_addr)->sin_addr, saddr, INET_ADDRSTRLEN)) {
          continue;
        }
        if (strstr(saddr, "169.254.") == saddr) {
          continue;
        }
        if (!strcmp(saddr, "0.0.0.0")) {
          continue;
        }
      } else if (ifa->ifa_addr->sa_family == AF_INET6) {
        if (!inet_ntop(AF_INET6, &((struct sockaddr_in6 *)ifa->ifa_addr)->sin6_addr, saddr, INET6_ADDRSTRLEN)) {
          continue;
        }
        if (strstr(saddr, "fe80") == saddr) {
          continue;
        }
        if (!strcmp(saddr, "::")) {
          continue;
        }
      } else {
        continue;
      }

      add_listener_addr(saddr);

      if (!(ifa->ifa_flags & IFF_LOOPBACK)) {
        ret++;
      }
    }
    freeifaddrs(ifs);
  }
#endif

  return ret;
}

static int make_local_relays_list(int allow_local, int family) {
  int counter = 0;

#if defined(WINDOWS)
  DWORD dwRetVal = 0;
  // Set the flags to pass to GetAdaptersAddresses
  ULONG flags = GAA_FLAG_INCLUDE_PREFIX;

  // default to unspecified address family (both)
  ULONG fm = AF_UNSPEC;

  LPVOID lpMsgBuf = NULL;

  PIP_ADAPTER_ADDRESSES pAddresses = NULL;
  ULONG outBufLen = 0;
  ULONG Iterations = 0;

  PIP_ADAPTER_ADDRESSES pCurrAddresses = NULL;
  PIP_ADAPTER_UNICAST_ADDRESS pUnicast = NULL;

  // Allocate a 15 KB buffer to start with.
  outBufLen = WORKING_BUFFER_SIZE;

  do {

    pAddresses = (IP_ADAPTER_ADDRESSES *)turn_malloc(outBufLen);
    if (pAddresses == NULL) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "Memory allocation failed for IP_ADAPTER_ADDRESSES struct\n");
      return -1;
    }

    dwRetVal = GetAdaptersAddresses(fm, flags, NULL, pAddresses, &outBufLen);

    if (dwRetVal == ERROR_BUFFER_OVERFLOW) {
      free(pAddresses);
      pAddresses = NULL;
    } else {
      break;
    }

    Iterations++;

  } while ((dwRetVal == ERROR_BUFFER_OVERFLOW) && (Iterations < MAX_TRIES));

  if (dwRetVal == NO_ERROR) {
    // If successful, output some information from the data we received
    pCurrAddresses = pAddresses;
    while (pCurrAddresses) {
      /*
      printf("\tLength of the IP_ADAPTER_ADDRESS struct: %ld\n",
          pCurrAddresses->Length);
      printf("\tIfIndex (IPv4 interface): %u\n", pCurrAddresses->IfIndex);
      printf("\tAdapter name: %s\n", pCurrAddresses->AdapterName);//*/

      if (pCurrAddresses->OperStatus != IfOperStatusUp) {
        pCurrAddresses = pCurrAddresses->Next;
        continue;
      }

      pUnicast = pCurrAddresses->FirstUnicastAddress;
      if (pUnicast != NULL) {
        // printf("\tNumber of Unicast Addresses:\n");
        for (; pUnicast != NULL; pUnicast = pUnicast->Next) {
          if (!allow_local && (MIB_IF_TYPE_LOOPBACK == pCurrAddresses->IfType)) {
            continue;
          }

          char saddr[INET6_ADDRSTRLEN] = "";
          if (AF_INET == pUnicast->Address.lpSockaddr->sa_family) // IPV4
          {
            if (family != AF_INET) {
              continue;
            }
            if (!inet_ntop(PF_INET, &((struct sockaddr_in *)pUnicast->Address.lpSockaddr)->sin_addr, saddr,
                           INET6_ADDRSTRLEN)) {
              continue;
            }
            if (strstr(saddr, "169.254.") == saddr) {
              continue;
            }
            if (!strcmp(saddr, "0.0.0.0")) {
              continue;
            }
          } else if (AF_INET6 == pUnicast->Address.lpSockaddr->sa_family) // IPV6
          {
            if (family != AF_INET6) {
              continue;
            }

            if (!inet_ntop(PF_INET6, &((struct sockaddr_in6 *)pUnicast->Address.lpSockaddr)->sin6_addr, saddr,
                           INET6_ADDRSTRLEN)) {
              continue;
            }
            if (strstr(saddr, "fe80") == saddr) {
              continue;
            }
            if (!strcmp(saddr, "::")) {
              continue;
            }
          } else {
            continue;
          }

          if (add_relay_addr(saddr) > 0) {
            counter += 1;
          }
        }
      }
      pCurrAddresses = pCurrAddresses->Next;
    }
  }

  if (pAddresses) {
    free(pAddresses);
  }
#else
  struct ifaddrs *ifs = NULL;
  struct ifaddrs *ifa = NULL;

  char saddr[INET6_ADDRSTRLEN] = "";

  getifaddrs(&ifs);

  if (ifs) {
    for (ifa = ifs; ifa != NULL; ifa = ifa->ifa_next) {

      if (!(ifa->ifa_flags & IFF_UP)) {
        continue;
      }

      if (!(ifa->ifa_name)) {
        continue;
      }
      if (!(ifa->ifa_addr)) {
        continue;
      }

      if (!allow_local && (ifa->ifa_flags & IFF_LOOPBACK)) {
        continue;
      }

      if (ifa->ifa_addr->sa_family == AF_INET) {

        if (family != AF_INET) {
          continue;
        }

        if (!inet_ntop(AF_INET, &((struct sockaddr_in *)ifa->ifa_addr)->sin_addr, saddr, INET_ADDRSTRLEN)) {
          continue;
        }
        if (strstr(saddr, "169.254.") == saddr) {
          continue;
        }
        if (!strcmp(saddr, "0.0.0.0")) {
          continue;
        }
      } else if (ifa->ifa_addr->sa_family == AF_INET6) {

        if (family != AF_INET6) {
          continue;
        }

        if (!inet_ntop(AF_INET6, &((struct sockaddr_in6 *)ifa->ifa_addr)->sin6_addr, saddr, INET6_ADDRSTRLEN)) {
          continue;
        }
        if (strstr(saddr, "fe80") == saddr) {
          continue;
        }
        if (!strcmp(saddr, "::")) {
          continue;
        }
      } else {
        continue;
      }

      if (add_relay_addr(saddr) > 0) {
        counter += 1;
      }
    }
    freeifaddrs(ifs);
  }
#endif

  return counter;
}

int get_a_local_relay(int family, ioa_addr *relay_addr) {
  int ret = -1;
  int allow_local = 0;

#if defined(WINDOWS)
  DWORD dwRetVal = 0;
  // Set the flags to pass to GetAdaptersAddresses
  ULONG flags = GAA_FLAG_INCLUDE_PREFIX;

  // default to unspecified address family (both)
  ULONG fm = AF_UNSPEC;

  LPVOID lpMsgBuf = NULL;

  PIP_ADAPTER_ADDRESSES pAddresses = NULL;
  ULONG outBufLen = 0;
  ULONG Iterations = 0;

  PIP_ADAPTER_ADDRESSES pCurrAddresses = NULL;
  PIP_ADAPTER_UNICAST_ADDRESS pUnicast = NULL;

  outBufLen = WORKING_BUFFER_SIZE;

  do {
    pAddresses = (IP_ADAPTER_ADDRESSES *)turn_malloc(outBufLen);
    if (pAddresses == NULL) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "Memory allocation failed for IP_ADAPTER_ADDRESSES struct\n");
      return -1;
    }

    dwRetVal = GetAdaptersAddresses(fm, flags, NULL, pAddresses, &outBufLen);

    if (dwRetVal == ERROR_BUFFER_OVERFLOW) {
      free(pAddresses);
      pAddresses = NULL;
    } else {
      break;
    }

    Iterations++;

  } while ((dwRetVal == ERROR_BUFFER_OVERFLOW) && (Iterations < MAX_TRIES));

  if (dwRetVal == NO_ERROR) {
  galr_start:
    // If successful, output some information from the data we received
    pCurrAddresses = pAddresses;
    while (pCurrAddresses) {
      pUnicast = pCurrAddresses->FirstUnicastAddress;
      if (pUnicast != NULL) {
        // printf("\tNumber of Unicast Addresses:\n");
        for (; pUnicast != NULL; pUnicast = pUnicast->Next) {
          if (!allow_local && (MIB_IF_TYPE_LOOPBACK == pCurrAddresses->IfType)) {
            continue;
          }

          char saddr[INET6_ADDRSTRLEN] = "";
          if (AF_INET == pUnicast->Address.lpSockaddr->sa_family) // IPV4
          {
            if (family != AF_INET) {
              continue;
            }
            if (!inet_ntop(PF_INET, &((struct sockaddr_in *)pUnicast->Address.lpSockaddr)->sin_addr, saddr,
                           INET6_ADDRSTRLEN)) {
              continue;
            }
            if (strstr(saddr, "169.254.") == saddr) {
              continue;
            }
            if (!strcmp(saddr, "0.0.0.0")) {
              continue;
            }
          } else if (AF_INET6 == pUnicast->Address.lpSockaddr->sa_family) // IPV6
          {
            if (family != AF_INET6) {
              continue;
            }

            if (!inet_ntop(PF_INET6, &((struct sockaddr_in6 *)pUnicast->Address.lpSockaddr)->sin6_addr, saddr,
                           INET6_ADDRSTRLEN)) {
              continue;
            }
            if (strstr(saddr, "fe80") == saddr) {
              continue;
            }
            if (!strcmp(saddr, "::")) {
              continue;
            }
          } else {
            continue;
          }

          if (make_ioa_addr((const uint8_t *)saddr, 0, relay_addr) < 0) {
            continue;
          } else {
            ret = 0;
            break;
          }
        }
      }
      pCurrAddresses = pCurrAddresses->Next;
    }

    if (ret < 0 && !allow_local) {
      allow_local = 1;
      goto galr_start;
    }
  }

  if (pAddresses) {
    free(pAddresses);
  }
  return -1;
#else
  struct ifaddrs *ifs = NULL;

  char saddr[INET6_ADDRSTRLEN] = "";

  getifaddrs(&ifs);

  if (ifs) {

  galr_start:
    for (struct ifaddrs *ifa = ifs; ifa != NULL; ifa = ifa->ifa_next) {

      if (!(ifa->ifa_flags & IFF_UP)) {
        continue;
      }

      if (!(ifa->ifa_name)) {
        continue;
      }
      if (!(ifa->ifa_addr)) {
        continue;
      }

      if (!allow_local && (ifa->ifa_flags & IFF_LOOPBACK)) {
        continue;
      }

      if (ifa->ifa_addr->sa_family == AF_INET) {

        if (family != AF_INET) {
          continue;
        }

        if (!inet_ntop(AF_INET, &((struct sockaddr_in *)ifa->ifa_addr)->sin_addr, saddr, INET_ADDRSTRLEN)) {
          continue;
        }
        if (strstr(saddr, "169.254.") == saddr) {
          continue;
        }
        if (!strcmp(saddr, "0.0.0.0")) {
          continue;
        }
      } else if (ifa->ifa_addr->sa_family == AF_INET6) {

        if (family != AF_INET6) {
          continue;
        }

        if (!inet_ntop(AF_INET6, &((struct sockaddr_in6 *)ifa->ifa_addr)->sin6_addr, saddr, INET6_ADDRSTRLEN)) {
          continue;
        }
        if (strstr(saddr, "fe80") == saddr) {
          continue;
        }
        if (!strcmp(saddr, "::")) {
          continue;
        }
      } else {
        continue;
      }

      if (make_ioa_addr((const uint8_t *)saddr, 0, relay_addr) < 0) {
        continue;
      } else {
        ret = 0;
        break;
      }
    }

    if (ret < 0 && !allow_local) {
      allow_local = 1;
      goto galr_start;
    }

    freeifaddrs(ifs);
  }
  return -1;
#endif
}

//////////////////////////////////////////////////

static char Usage[] =
    "Usage: turnserver [options]\n"
    "Options:\n"
    " -d, --listening-device	<device-name>		Listener interface device (NOT RECOMMENDED. Optional, Linux "
    "only).\n"
    "                        Default: none\n"
    " -p, --listening-port		<port>		TURN listener port.\n"
    "						Note: actually, TLS & DTLS sessions can connect to the \"plain\" TCP & "
    "UDP port(s), too,\n"
    "						if allowed by configuration.\n"
    "                        Default: 3478\n"
    " --tls-listening-port		<port>		TURN listener port for TLS & DTLS listeners\n"
    "						Note: actually, \"plain\" TCP & UDP sessions can connect to the TLS & "
    "DTLS port(s), too,\n"
    "						if allowed by configuration. The TURN server\n"
    "						\"automatically\" recognizes the type of traffic. Actually, two "
    "listening\n"
    "						endpoints (the \"plain\" one and the \"tls\" one) are equivalent in "
    "terms of\n"
    "						functionality; but we keep both endpoints to satisfy the RFC 5766 "
    "specs.\n"
    "						For secure TCP connections, we currently support SSL version 3 and\n"
    "						TLS versions 1.0, 1.1 and 1.2. For secure UDP connections, we support\n"
    "						DTLS version 1.\n"
    "                        Default: 5349\n"
    " --alt-listening-port		<port>		Alternative port for STUN CHANGE_REQUEST.\n"
    "                        Default: listening port + 1\n"
    " --alt-tls-listening-port	<port>		Alternative port for TLS and DTLS.\n"
    "                        Default: TLS listening port + 1\n"
    " --tcp-proxy-port		<port>		Support connections from TCP loadbalancer on this port. The "
    "loadbalancer should\n"
    "						use the binary proxy protocol "
    "(https://www.haproxy.org/download/1.8/doc/proxy-protocol.txt)\n"
    "                        Default: 0 (disabled)\n"
    " -L, --listening-ip		<ip>		Listener IP address of relay server. Multiple listeners can be "
    "specified.\n"
    "                        Default: automatically detected local addresses\n"
    " --aux-server			<ip:port>	Auxiliary STUN/TURN server listening endpoint.\n"
    "						Auxiliary servers do not have alternative ports and\n"
    "						they do not support RFC 5780 functionality (CHANGE REQUEST).\n"
    "						Valid formats are 1.2.3.4:5555 for IPv4 and [1:2::3:4]:5555 for IPv6.\n"
    "                        Default: none\n"
    " --udp-self-balance				(recommended for older Linuxes only) Automatically balance UDP "
    "traffic\n"
    "						over auxiliary servers (if configured).\n"
    "						The load balancing is using the ALTERNATE-SERVER mechanism.\n"
    "						The TURN client must support 300 ALTERNATE-SERVER response for this "
    "functionality.\n"
    "                        Default: false\n"
    " -i, --relay-device		<device-name>	Relay interface device for relay sockets (NOT RECOMMENDED. "
    "Optional, Linux only).\n"
    "                        Default: none\n"
    " -E, --relay-ip		<ip>			Relay address (the local IP address that will be used to relay "
    "the\n"
    "						packets to the peer).\n"
    "						Multiple relay addresses may be used.\n"
    "						The same IP(s) can be used as both listening IP(s) and relay IP(s).\n"
    "						If no relay IP(s) specified, then the turnserver will apply the "
    "default\n"
    "						policy: it will decide itself which relay addresses to be used, and "
    "it\n"
    "						will always be using the client socket IP address as the relay IP "
    "address\n"
    "						of the TURN session (if the requested relay address family is the "
    "same\n"
    "						as the family of the client socket).\n"
    "                        Default: automatic, using the client socket address for a matching family\n"
    " -X, --external-ip  <public-ip[/private-ip]>	TURN Server public/private address mapping, if the server is "
    "behind NAT.\n"
    "						In that situation, if a -X is used in form \"-X ip\" then that ip will "
    "be reported\n"
    "						as relay IP address of all allocations of its own address family (a "
    "relay of the\n"
    "						other family is reported under its own address). This scenario works "
    "only in a simple case\n"
    "						when one single relay address is be used, and no STUN CHANGE_REQUEST\n"
    "						functionality is required.\n"
    "						That single relay address must be mapped by NAT to the 'external' IP.\n"
    "						For that 'external' IP, NAT must forward ports directly (relayed port "
    "12345\n"
    "						must be always mapped to the same 'external' port 12345).\n"
    "						In more complex case when more than one IP address is involved,\n"
    "						that option must be used several times in the command line, each entry "
    "must\n"
    "						have form \"-X public-ip/private-ip\", to map all involved addresses.\n"
    "                        Default: none\n"
    " --allow-loopback-peers				Allow peers on the loopback addresses (127.x.x.x and ::1).\n"
    "                        Default: false\n"
    " --no-multicast-peers				Disallow peers on well-known broadcast addresses (224.0.0.0 "
    "and above, and FFXX:*).\n"
    "                        Default: false\n"
    " -m, --relay-threads		<number>	Number of relay threads to handle the established connections\n"
    "						(in addition to authentication thread and the listener thread).\n"
    "						If explicitly set to 0 then application runs in single-threaded mode.\n"
    "						If not set then a default OS-dependent optimal algorithm will be "
    "employed.\n"
    "						In older systems (pre-Linux 3.9) the number of UDP relay threads "
    "always equals\n"
    "						the number of listening endpoints (unless -m 0 is set).\n"
    "                        Default: configured CPU count\n"
    " --cpus				<number>	Override system CPU count detection. Use this number\n"
    "						instead of the auto-detected CPU count.\n"
    "						Useful in virtualized/containerized environments where\n"
    "						the system reports the host CPU count instead of\n"
    "						the allocated container CPUs.\n"
    "                        Default: detected active CPUs, minimum 2 and capped at the server thread limit\n"
    " --min-port			<port>		Lower bound of the UDP port range for relay endpoints "
    "allocation.\n"
    "                        Default: 49152\n"
    " --max-port			<port>		Upper bound of the UDP port range for relay endpoints "
    "allocation.\n"
    "                        Default: 65535\n"
    "--udp-pending-session-limit <n>  Process-wide temporary UDP session limit (default 2048).\n"
    "--udp-pending-session-per-source <n>  Temporary UDP sessions per IPv4 address or IPv6 /64 (default 64).\n"
    "--udp-to-tcp-write-limit <bytes>  TCP/TLS client output queue limit (32768-16777216).\n"
    "                        Default: 131072 bytes\n"
    "--sock-buf-size   <number>	Size of the socket buffer for UDP sockets (in bytes).\n"
    "                        Default: 2097152 bytes\n"
    " -v, --verbose					'Moderate' verbose mode.\n"
    "                        Default: false\n"
    " -V, --Verbose					Extra verbose mode, very annoying (for debug purposes only).\n"
    "                        Default: false\n"
    " -o, --daemon					Start process as daemon (detach from current shell).\n"
    "                        Default: false\n"
    " --no-software-attribute	 		DEPRECATED Production mode: hide the software version.\n"
    "                        Default: true\n"
    " --software-attribute	 		Enable sending software attribute (for debugging).\n"
    "                        Default: false\n"
    " -f, --fingerprint				Use fingerprints in the TURN messages.\n"
    "                        Default: false\n"
    " -a, --lt-cred-mech				Use the long-term credential mechanism.\n"
    "                        Default: false unless accounts or shared-secret authentication enable it\n"
    " -z, --no-auth					Do not use any credential mechanism, allow anonymous access.\n"
    "                        Default: anonymous access when no credentials or authentication mechanism are configured\n"
    " -u, --user			<user:pwd>	User account, in form 'username:password', for long-term "
    "credentials.\n"
    "						Cannot be used with TURN REST API.\n"
    "                        Default: none\n"
    " -r, --realm			<realm>		The default realm to be used for the users when no explicit\n"
    "						origin/realm relationship was found in the database.\n"
    "						Must be used with long-term credentials \n"
    "						mechanism or with TURN REST API.\n"
    "                        Default: system domain name if available, otherwise empty\n"
    " --check-origin-consistency			The flag that sets the origin consistency check:\n"
    "						across the session, all requests must have the same\n"
    "						main ORIGIN attribute value (if the ORIGIN was\n"
    "						initially used by the session).\n"
    "                        Default: false\n"
    " -q, --user-quota		<number>	Per-user allocation quota: how many concurrent allocations a user can "
    "create.\n"
    "						This option can also be set through the database, for a particular "
    "realm.\n"
    "                        Default: 0 (unlimited)\n"
    " -Q, --total-quota		<number>	Total allocations quota: global limit on concurrent allocations.\n"
    "						This option can also be set through the database, for a particular "
    "realm.\n"
    "                        Default: 0 (unlimited)\n"
    " -s, --max-bps			<number>	Default max bytes-per-second bandwidth a TURN session is "
    "allowed to handle\n"
    "						(input and output network streams are treated separately). Anything "
    "above\n"
    "						that limit will be dropped or temporary suppressed\n"
    "						(within the available buffer limits).\n"
    "						This option can also be set through the database, for a particular "
    "realm.\n"
    "                        Default: 0 (unlimited)\n"
    " -B, --bps-capacity		<number>	Maximum server capacity.\n"
    "						Total bytes-per-second bandwidth the TURN server is allowed to "
    "allocate\n"
    "						for the sessions, combined (input and output network streams are "
    "treated separately).\n"
    "                        Default: 0 (unlimited)\n"
    " -c				<filename>	Configuration file name.\n"
    "                        Default: turnserver.conf\n"
#if !defined(TURN_NO_SQLITE)
    " -b, --db, --userdb	<filename>		SQLite database file name; default - /var/db/turndb or\n"
    "						    /usr/local/var/db/turndb or /var/lib/turn/turndb.\n"
    "                        Default: build-time TURNDB path\n"
#endif
#if !defined(TURN_NO_PQ)
    " -e, --psql-userdb, --sql-userdb <conn-string>	PostgreSQL database connection string, if used (default - "
    "empty, no PostgreSQL DB used).\n"
    "		                                This database can be used for long-term credentials mechanism users,\n"
    "		                                and it can store the secret value(s) for secret-based timed "
    "authentication in TURN REST API.\n"
    "						See http://www.postgresql.org/docs/8.4/static/libpq-connect.html for "
    "8.x PostgreSQL\n"
    "						versions format, see \n"
    "						"
    "http://www.postgresql.org/docs/9.2/static/libpq-connect.html#LIBPQ-CONNSTRING\n"
    "						for 9.x and newer connection string formats.\n"
    "                        Default: none\n"
#endif
#if !defined(TURN_NO_MYSQL)
    " -M, --mysql-userdb	<connection-string>	MySQL database connection string, if used (default - empty, no "
    "MySQL DB used).\n"
    "	                                	This database can be used for long-term credentials mechanism users,\n"
    "		                                and it can store the secret value(s) for secret-based timed "
    "authentication in TURN REST API.\n"
    "						The connection string my be space-separated list of parameters:\n"
    "	        	          		\"host=<ip-addr> dbname=<database-name> user=<database-user> "
    "\\\n							password=<database-user-password> port=<db-port> "
    "connect_timeout=<seconds> read_timeout=<seconds>\".\n\n"
    "						The connection string parameters for the secure communications (SSL):\n"
    "						ca, capath, cert, key, cipher\n"
    "						(see http://dev.mysql.com/doc/refman/5.1/en/ssl-options.html for the\n"
    "						command options description).\n\n"
    "	        	          		All connection-string parameters are optional.\n\n"
    "                        Default: none\n"
    " --secret-key-file	<filename>		This is the file path which contain secret key of aes encryption while "
    "using MySQL password encryption.\n"
    "						If you want to use in the MySQL connection string the password in "
    "encrypted format,\n"
    "						then set in this option the file path of the secret key. The key which "
    "is used to encrypt MySQL password.\n"
    "						Warning: If this option is set, then MySQL password must be set in "
    "\"mysql-userdb\" option in encrypted format!\n"
    "						If you want to use cleartext password then do not set this option!\n"
    "						The server does not start if 16 bytes cannot be read from the file.\n"
    "                        Default: none\n"
#endif
#if !defined(TURN_NO_MONGO)
    " -J, --mongo-userdb	<connection-string>	MongoDB connection string, if used (default - empty, no "
    "MongoDB used).\n"
    "	                                	This database can be used for long-term credentials mechanism users,\n"
    "		                                and it can store the secret value(s) for secret-based timed "
    "authentication in TURN REST API.\n"
    "                        Default: none\n"
#endif
#if !defined(TURN_NO_HIREDIS)
    " -N, --redis-userdb	<connection-string>	Redis user database connection string, if used (default - "
    "empty, no Redis DB used).\n"
    "	                                	This database can be used for long-term credentials mechanism users,\n"
    "		                                and it can store the secret value(s) for secret-based timed "
    "authentication in TURN REST API.\n"
    "						The connection string my be space-separated list of parameters:\n"
    "	        	          		\"host=<ip-addr> dbname=<db-number> \\\n			"
    "					password=<database-user-password> port=<db-port> "
    "connect_timeout=<seconds>\".\n\n"
    "	        	          		All connection-string parameters are optional.\n\n"
    "                        Default: none\n"
    " -O, --redis-statsdb	<connection-string>	Redis status and statistics database connection string, if "
    "used \n"
    "						(default - empty, no Redis stats DB used).\n"
    "	                                	This database keeps allocations status information, and it can be also "
    "used for publishing\n"
    "		                                and delivering traffic and allocation event notifications.\n"
    "						The connection string has the same parameters as redis-userdb "
    "connection string.\n"
    "                        Default: none\n"
#endif
#if !defined(TURN_NO_PROMETHEUS)
    " --prometheus					Enable prometheus metrics. If it is "
    "enabled it will listen on port 9641 under the path /metrics\n"
    "						also the path / on this port can be used as a health check\n"
    "                        Default: false\n"
    " --prometheus-port		<port>		Prometheus metrics port.\n"
    "                        Default: 9641\n"
    " --prometheus-address		<address>		Prometheus listening address.\n"
    "                        Default: all interfaces\n"
    " --prometheus-path		<path>		Prometheus serve path.\n"
    "                        Default: /metrics\n"
    " --prometheus-username-labels			When metrics are enabled, add labels with client usernames.\n"
    "                        Default: false\n"
    " --prometheus-tls				Serve the metrics endpoint over HTTPS instead of HTTP "
    "(optional). Implies --prometheus. Requires libmicrohttpd built with TLS support.\n"
    "                        Default: false\n"
    " --prometheus-cert		<file>		PEM certificate for the HTTPS metrics endpoint.\n"
    "                        Default: server certificate (--cert)\n"
    " --prometheus-key		<file>		PEM private key for the HTTPS metrics endpoint.\n"
    "                        Default: server private key (--pkey)\n"
#endif
    " --use-auth-secret				TURN REST API flag.\n"
    "						Flag that sets a special authorization option that is based upon "
    "authentication secret\n"
    "						(TURN Server REST API, see "
    "https://github.com/coturn/coturn/blob/master/README.turnserver).\n"
    "						This option is used with timestamp.\n"
    "                        Default: false\n"
    " --static-auth-secret		<secret>	'Static' authentication secret value (a string) for TURN REST "
    "API only.\n"
    "						If not set, then the turn server will try to use the 'dynamic' value\n"
    "						in turn_secret table in user database (if present).\n"
    "						That database value can be changed on-the-fly\n"
    "						by a separate program, so this is why it is 'dynamic'.\n"
    "						Multiple shared secrets can be used (both in the database and in the "
    "\"static\" fashion).\n"
    "                        Default: no static secret, use database secrets if configured\n"
    " --no-auth-pings				Disable periodic health checks to 'dynamic' auth secret tables.\n"
    "                        Default: false\n"
    " --no-dynamic-ip-list				Do not use dynamic allowed/denied peer ip list.\n"
    "                        Default: false\n"
    " --no-dynamic-realms				Do not use dynamic realm assignment and options.\n"
    "                        Default: false\n"
    " --server-name					Server name used for\n"
    "						the oAuth authentication purposes.\n"
    "                        Default: realm name\n"
    " --oauth					Support oAuth authentication.\n"
    "                        Default: false\n"
    " --oauth-legacy-mac-key			Compute oAuth MESSAGE-INTEGRITY with only the first 16 bytes of\n"
    "						the token's 20-byte mac_key, as coturn did before; RFC 7635\n"
    "						requires the whole key. Only for clients or authorization servers\n"
    "						that depend on the old behavior.\n"
    "                        Default: false\n"
    " -n						Do not use configuration file, take all parameters from the "
    "command line only.\n"
    "                        Default: false\n"
    " --cert			<filename>		Certificate file, PEM format. Same file search rules\n"
    "						applied as for the configuration file.\n"
    "						If --no-tls is specified and --dtls is not,\n"
    "						then this parameter is not needed.\n"
    "                        Default: turn_server_cert.pem\n"
    " --raw-public-keys[=<value>]			Enable raw public keys support (RFC 7250). Off by default;\n"
    "						requires OpenSSL 3.2.1 or later.\n"
    "                        Default: false\n"
    " --pkey			<filename>		Private key file, PEM format. Same file search rules\n"
    "						applied as for the configuration file.\n"
    "						If --no-tls is specified and --dtls is not,\n"
    "						then this parameter is not needed.\n"
    "                        Default: turn_server_pkey.pem\n"
    " --pkey-pwd		<password>		If the private key file is encrypted, then this password to be "
    "used.\n"
    "                        Default: none\n"
    " --cipher-list		<cipher-string>		Allowed OpenSSL cipher list for TLS/DTLS connections.\n"
    "						Default value is \"DEFAULT\" for TLS/DTLS versions up to "
    "TLSv1.2/DTLSv1.2,\n"
    "						and the library default ciphersuites for TLSv1.3.\n"
    "                        Default: OpenSSL defaults\n"
    " --CA-file		<filename>		CA file in OpenSSL format.\n"
    "						Forces TURN server to verify the client SSL certificates.\n"
    "						By default, no CA is set and no client certificate check is "
    "performed.\n"
    "                        Default: none\n"
    " --CRL-file		<filename>		Certificate revocation lists in PEM format. With --CA-file, "
    "client\n"
    "						certificates that are on a list are refused. There must be a\n"
    "						current list of each CA in the chain of a client certificate.\n"
    "                        Default: none, revocation is not checked\n"
    " --ec-curve-name	<curve-name>		Curve name for EC ciphers, if supported by OpenSSL\n"
    "						library (TLS and DTLS). The default value is prime256v1,\n"
    "						if pre-OpenSSL 1.0.2 is used. With OpenSSL 1.0.2+,\n"
    "						an optimal curve will be automatically calculated, if not defined\n"
    "						by this option.\n"
    "                        Default: automatic on OpenSSL 1.0.2+, otherwise prime256v1\n"
    " --dh566					Use 566 bits predefined DH TLS key. Default size of the predefined key "
    "is 2066.\n"
    "                        Default: false\n"
    " --dh1066					Use 1066 bits predefined DH TLS key. Default size of the predefined "
    "key is 2066.\n"
    "                        Default: false\n"
    " --dh-file	<dh-file-name>			Use custom DH TLS key, stored in PEM format in the file.\n"
    "						Flags --dh566 and --dh1066 are ignored when the DH key is taken from a "
    "file.\n"
    "                        Default: none\n"
    " --tlsv1					Set TLSv1 as a minimum supported protocol version.\n"
    "                        Default: false\n"
    " --tlsv1_1					Set TLSv1.1 as a minimum supported protocol version.\n"
    "                        Default: false\n"
    " --no-tlsv1_2					Set TLSv1.3/DTLSv1.2 as a minimum supported protocol version.\n"
    "						With openssl-1.0.2 and below, do not allow "
    "TLSv1.2/DTLSv1.2 protocols.\n"
    "                        Default: false\n"
    " --no-udp					Do not start UDP client listeners.\n"
    "                        Default: false\n"
    " --no-tcp					Do not start TCP client listeners.\n"
    "                        Default: false\n"
    " --no-tls					Do not start TLS client listeners.\n"
    "                        Default: false on TLS builds, true without TLS support\n"
    " --dtls					Start DTLS client listeners.\n"
    "                        Default: false\n"
    " --no-even-port                 Reject Allocate requests containing EVEN-PORT with error 508.\n"
    "                                Recommended for WebRTC deployments using libwebrtc.\n"
    " --no-udp-relay					Do not allow UDP relay endpoints, use only TCP relay option.\n"
    "                        Default: false\n"
    " --no-tcp-relay					Do not allow TCP relay endpoints, use only UDP relay options.\n"
    "                        Default: false\n"
    " -l, --log-file		<filename>		Option to set the full path name of the log file.\n"
    "						By default, the turnserver tries to open a log file in\n"
    "						/var/log/turnserver/, /var/log, /var/tmp, /tmp and . (current) "
    "directories\n"
    "						(which open operation succeeds first that file will be used).\n"
    "						With this option you can set the definite log file name.\n"
    "						The special names are \"stdout\" and \"-\" - they will force "
    "everything\n"
    "						to the stdout; and \"syslog\" name will force all output to the "
    "syslog.\n"
    "                        Default: first writable log location\n"
    " --no-stdout-log				Flag to prevent stdout log messages.\n"
    "						By default, all log messages are going to both stdout and to\n"
    "						a log file. With this option everything will be going to the log file "
    "only\n"
    "						(unless the log file itself is stdout).\n"
    "                        Default: false\n"
    " --syslog					Output all log information into the system log (syslog), do not use "
    "the file output.\n"
    "                        Default: false\n"
    " --syslog-facility             <value>          Set syslog facility for syslog messages.\n"
    "                        Default: unset\n"
    " --simple-log					This flag means that no log file rollover will be used, and "
    "the log file\n"
    "						name will be constructed as-is, without PID and date appendage.\n"
    "						This option can be used, for example, together with the logrotate "
    "tool.\n"
    "                        Default: false\n"
    " --log-min-level	<level>			Only emit log messages at or above this level: debug, info, "
    "warning,\n"
    "						or error. An unrecognized level is\n"
    "						ignored with a warning.\n"
    "                        Default: debug\n"
    " --new-log-timestamp[=<value>]		Use a full ISO-8601 timestamp in all logs. Enabled by default;\n"
    "						pass --new-log-timestamp=false for the legacy counter of\n"
    "						seconds since start.\n"
    "                        Default: true\n"
    " --new-log-timestamp-format    	<format>	Set timestamp format (in strftime(1) format). Depends on "
    "--new-log-timestamp to be enabled.\n"
    "						Besides the strftime(1) conversions, %f expands to "
    "milliseconds.\n"
    "                        Default: %FT%T.%f%z\n"
    " --log-binding					Log STUN binding request. It is now disabled by default to "
    "avoid DoS attacks.\n"
    "                        Default: false\n"
    " --stale-nonce[=<value>]			Use extra security with nonce value having limited lifetime.\n"
    "                        Default: 600 seconds\n"
    " --max-allocate-lifetime	<value>		Set the maximum value for the allocation lifetime.\n"
    "                        Default: 3600 seconds\n"
    "                        A value below 600 also lowers the minimum lifetime. This is an\n"
    "                        intentional deviation from RFC 8656, which does not grant less\n"
    "                        than 600 seconds.\n"
    " --channel-lifetime		<value>		Set the lifetime for channel binding.\n"
    "						This value MUST not be changed for production purposes.\n"
    "                        Default: 600 seconds\n"
    " --permission-lifetime		<value>		Set the value for the lifetime of the permission.\n"
    "						This MUST not be changed for production purposes.\n"
    "                        Default: 300 seconds\n"
    " -S, --stun-only				Option to set standalone STUN operation only, all TURN requests will "
    "be ignored.\n"
    "                        Default: false\n"
    "     --no-stun					Option to suppress STUN functionality, only TURN requests will "
    "be processed.\n"
    "                        Default: false\n"
    " --alternate-server		<ip:port>	Set the TURN server to redirect the allocate requests (UDP and "
    "TCP services).\n"
    "						Multiple alternate-server options can be set for load balancing "
    "purposes.\n"
    "						See the docs for more information.\n"
    "                        Default: none\n"
    " --tls-alternate-server	<ip:port>		Set the TURN server to redirect the allocate requests (DTLS "
    "and TLS services).\n"
    "						Multiple alternate-server options can be set for load balancing "
    "purposes.\n"
    "						See the docs for more information.\n"
    "                        Default: none\n"
    " --udp-alternate-server	<ip:port>		Set the TURN server to redirect the allocate requests (UDP "
    "and DTLS services).\n"
    "						Takes precedence over --alternate-server and --udp-self-balance "
    "for UDP/DTLS clients.\n"
    "						Multiple alternate-server options can be set for load balancing "
    "purposes.\n"
    "						See the docs for more information.\n"
    "                        Default: none\n"
    " --tcp-alternate-server	<ip:port>		Set the TURN server to redirect the allocate requests (TCP "
    "service).\n"
    "						Takes precedence over --alternate-server for TCP clients.\n"
    "						Multiple alternate-server options can be set for load balancing "
    "purposes.\n"
    "						See the docs for more information.\n"
    "                        Default: none\n"
    " -C, --rest-api-separator	<SYMBOL>	This is the timestamp/username separator symbol (character) in TURN "
    "REST API.\n"
    "                        Default: :\n"
    " --max-allocate-timeout=<seconds>		Max time, in seconds, allowed for full allocation establishment.\n"
    "                        Default: 60 seconds (3 seconds in STUN-only mode)\n"
    " --dtls-half-open-timeout=<seconds>	Max time, in seconds, for a DTLS handshake to finish before the "
    "session is reaped.\n"
    "						After the handshake completes, --max-allocate-timeout "
    "applies.\n"
    "                        Default: 10 seconds\n"
    " --drain-min-allocations=<number>		In drain mode (SIGUSR1), shut down once the number of active "
    "allocations\n"
    "						drops to this value or below. Default is 0 (wait until all "
    "allocations are gone).\n"
    "                        Default: 0\n"
    " --allowed-peer-ip=<ip[-ip]> 			Specifies an ip or range of ips that are explicitly allowed to "
    "connect to the \n"
    "						turn server. Multiple allowed-peer-ip can be set.\n"
    "                        Default: none\n"
    " --denied-peer-ip=<ip[-ip]> 			Specifies an ip or range of ips that are not allowed to "
    "connect to the turn server.\n"
    "						Multiple denied-peer-ip can be set.\n"
    "                        Default: none\n"
    " --pidfile <\"pid-file-name\">			File name to store the pid of the process.\n"
    "						Default is /var/run/turnserver.pid (if superuser account is used) or\n"
    "						/var/tmp/turnserver.pid .\n"
    "                        Default: /var/run/turnserver.pid with fallback to a writable location\n"
    " --acme-redirect <URL>				Redirect ACME, i.e. HTTP GET requests matching "
    "'^/.well-known/acme-challenge/(.*)' to '<URL>$1'.\n"
    "						Default is '', i.e. no special handling for such requests.\n"
    "                        Default: none\n"
    " --secure-stun					Require authentication of the STUN Binding request.\n"
    "						By default, the clients are allowed anonymous access to the STUN "
    "Binding functionality.\n"
    "                        Default: false\n"
    " --proc-user <user-name>			User name to run the turnserver process.\n"
    "						After the initialization, the turnserver process\n"
    "						will make an attempt to change the current user ID to that user.\n"
    "						Without --proc-group, the group ID changes to the primary group\n"
    "						of that user.\n"
    "                        Default: current user\n"
    " --proc-group <group-name>			Group name to run the turnserver process.\n"
    "						After the initialization, the turnserver process\n"
    "						will make an attempt to change the current group ID to that group.\n"
    "                        Default: current group\n"
    " --mobility					Mobility with ICE (MICE) specs support.\n"
    "                        Default: false\n"
    " -K, --keep-address-family			Deprecated in favor of --allocation-default-address-family!!\n"
    "						TURN server allocates address family according TURN\n"
    "						Client <=> Server communication address family.\n"
    "						!! It breaks RFC6156 section-4.2 (violates default IPv4) !!\n"
    "                        Default: false\n"
    " -A --allocation-default-address-family=<ipv4|ipv6|keep> 		Select the fallback address family.\n"
    "						TURN server allocates address family according TURN client requested "
    "address family. \n"
    "						If address family is not requested explicitly by client, then it falls "
    "back to this default.\n"
    "						The standard RFC explicitly define actually that this default must be "
    "IPv4,\n"
    "						so use other option values with care!\n"
    "                        Default: IPv4\n"
    " --cli					Turn ON the CLI support.\n"
    "                        Default: false\n"
    " --cli-ip=<IP>					Local system IP address to be used for CLI server endpoint.\n"
    "                        Default: 127.0.0.1\n"
    " --cli-port=<port>				CLI server port.\n"
    "                        Default: 5766\n"
    " --cli-password=<password>			CLI access password.\n"
    "						For the security reasons, it is recommended to use the encrypted\n"
    "						for of the password (see the -P command in the turnadmin utility).\n"
    "						The dollar signs in the encrypted form must be escaped.\n"
    "                        Default: none\n"
    " --web-admin					Enable Turn Web-admin support.\n"
    "                        Default: false\n"
    " --web-admin-ip=<IP>				Local system IP address to be used for Web-admin server "
    "endpoint.\n"
    "                        Default: 127.0.0.1\n"
    " --web-admin-port=<port>			Web-admin server port.\n"
    "                        Default: 8080\n"
    " --web-admin-listen-on-workers			Deprecated and ignored. Use --web-admin on a dedicated port.\n"
    " --cli-max-output-sessions			Maximum number of output sessions in ps CLI command.\n"
    "						This value can be changed on-the-fly in CLI. The default value is "
    "256.\n"
    "                        Default: 256\n"
    " --no-rfc5780					DEPRECATED and now default, see --rfc5780.\n"
    "                        Default: true\n"
    " --rfc5780					Enable RFC5780 (NAT behavior discovery).\n"
    "						Originally, if there are more than one listener address from the same\n"
    "						address family, then by default the NAT behavior discovery feature "
    "enabled.\n"
    "						This option enables this original behavior (downside is that the NAT "
    "behavior "
    "discovery\n"
    "						adds attributes to response, and this increase the possibility of an "
    "amplification attack.)\n"
    "						Strongly encouraged to keep it off to decrease gain factor in STUN "
    "binding responses.\n"
    "                        Default: false\n"
    " --stun-backward-compatibility		        Add the deprecated MAPPED-ADDRESS attribute to STUN Binding\n"
    "						responses, alongside XOR-MAPPED-ADDRESS, for clients that cannot "
    "parse\n"
    "						the latter. Strongly encouraged to keep it off to decrease gain factor "
    "in\n"
    "						STUN binding responses.\n"
    "                        Default: false\n"
    " --rfc5766-channel-numbers			Accept ChannelBind channel numbers from the obsolete RFC 5766 "
    "range 0x5000-0x7FFF,\n"
    "						which RFC 8656 reserves for multiplexing collision avoidance "
    "(RFC 7983). Only for\n"
    "						compatibility with legacy clients; ChannelData on those "
    "channels may be dropped by\n"
    "						conformant demultiplexing endpoints.\n"
    "                        Default: false\n"
    " --respond-http-unsupported			Return an HTTP reponse with a 400 status code to HTTP "
    "connections made to ports not\n"
    "						supporting HTTP. The default behaviour is to immediately "
    "close the connection.\n"
    "                        Default: false\n"
    " --drop-invalid-packets-log			   Log invalid packets. The default behaviour is to not log "
    "invalid packets.\n"
    "                        Default: false\n"
    " --ebpf-filter[=<mode>]                Linux UDP filter: enabled (if no mode), required, or observe.\n"
    " --ebpf-deny-source-port=<list>         Deny UDP source ports (comma-separated ports or inclusive ranges, "
    "repeatable).\n"
#if defined(__linux__)
    " --udp-recvmmsg				   Linux-only batched UDP receive via recvmmsg() on the "
    "shared fan-in sockets (the client listener and, when --multiplex-peer is set, the per-thread relay socket). "
    "Enabled by default; disable with --udp-recvmmsg=false. Independent of --multiplex-peer and worth keeping on for "
    "high client concurrency. Per-session relay sockets are left on the single-recv path, where batching would only "
    "add buffer churn.\n"
    "                        Default: true\n"
    " --udp-recvmmsg-log			   Log Linux recvmmsg batch occupancy stats every 10 seconds.\n"
    "                        Default: false\n"
    " --udp-sendmmsg-log			   Log Linux sendmmsg/UDP-GSO egress batch occupancy and "
    "GSO-engagement "
    "stats every 10 seconds. Only meaningful with --multiplex-peer (which enables sendmmsg batching).\n"
    "                        Default: false\n"
    " --udp-gso				   Enable Linux UDP-GSO (UDP_SEGMENT cmsg) when a sendmmsg batch shares "
    "destination and size; collapses N datagrams into one network-stack traversal. Requires "
    "--multiplex-peer (which enables sendmmsg batching).\n"
    "                        Default: false\n"
#endif
    " --multiplex-peer\n"
    "        Enable peer-side multiplexing relay mode (non-standard, optional).\n"
    "        Each relay thread opens one UDP socket pair (IPv4+IPv6) shared\n"
    "        across all TURN sessions on that thread. Sessions are demultiplexed\n"
    "        by exact peer IP:port lookup. Port layout (B=--multiplex-peer-port):\n"
    "          thread 0: IPv4=B+0, IPv6=B+1\n"
    "          thread 1: IPv4=B+2, IPv6=B+3  ...\n"
    "        Eliminates port-range exhaustion. Incompatible with EVEN-PORT.\n"
    "        Implies sendmmsg batching on Linux. --udp-recvmmsg (on by default)\n"
    "        provides the recvmmsg window the batching piggybacks on.\n"
    "                        Default: false\n"
    " --multiplex-peer-port <port>\n"
    "        Base UDP port for multiplex-peer relay sockets.\n"
    "        Total ports consumed = relay_threads * 2.\n"
    "                        Default: 3480\n"
    " --multiplex-peer-max-peers <number>\n"
    "        Maximum distinct peer IP:port endpoints one allocation may keep in\n"
    "        the shared demux table. Further endpoints are refused with 508.\n"
    "        Only meaningful with --multiplex-peer.\n"
    "                        Default: 256\n"
    " --include-reason-string			   Include descriptive reason strings in STUN/TURN error responses.\n"
    "						   By default, only the standard reason phrase for the error code is\n"
    "						   sent. Enabling this option adds detailed error descriptions which\n"
    "						   may aid debugging but can also leak internal server information.\n"
    "                        Default: false\n"
    " --unauthorized-ratelimit[=<mode>]              Enable per-source rate-limiting of\n"
    "                                                 unauthenticated UDP error responses. Mitigates\n"
    "                                                 reflection/amplification abuse where attackers\n"
    "                                                 spoof a victim's source address to bounce 401\n"
    "                                                 challenges off the server.\n"
    "                                                 <mode> is enforce (the default when given\n"
    "                                                 without a value, same as on/yes/true), observe\n"
    "                                                 (count and log what would be suppressed but\n"
    "                                                 still respond), or off.\n"
    "                        Default: off\n"
    " --unauthorized-ratelimit-rps=<count>           Max unauthenticated error responses per\n"
    "                                                 source IP per second.\n"
    "                        Default: 10\n"
    " --stateless-nonce                              Issue 401/438 challenge nonces as authenticated\n"
    "                                                 timestamp cookies (issue time + HMAC over the\n"
    "                                                 client address, keyed by a per-process secret)\n"
    "                                                 instead of storing a random nonce in the\n"
    "                                                 session. Unauthenticated UDP requests are then\n"
    "                                                 answered without allocating per-client session\n"
    "                                                 state, bounding memory under spoofed-source floods\n"
    "                                                 of structurally valid STUN messages. On by default;\n"
    "                                                 disable with --stateless-nonce=false.\n"
    "                        Default: true\n"
    " --stateless-nonce-secret=<secret>              Derive the stateless-nonce signing key from this\n"
    "                                                 secret instead of a random per-process key, so\n"
    "                                                 servers sharing the secret (and NTP-synced clocks)\n"
    "                                                 validate each other's nonces across restarts and\n"
    "                                                 load-balanced fleets. Use a high-entropy string.\n"
    "                                                 Implies --stateless-nonce.\n"
    "                        Default: random key generated at startup\n"
    " --version					Print version (and exit).\n"
    " -h						Help\n"
    "\n";

static char AdminUsage[] =
    "Usage: turnadmin [command] [options]\n"
    "\nCommands:\n\n"
    "	-P, --generate-encrypted-password	Generate and print to the standard\n"
    "					output an encrypted form of a password\n"
    "					(for web admin user or CLI). See wiki, README or man\n"
    "					pages for more detailed description.\n"
    "	-k, --key			generate long-term credential mechanism key for a user\n"
    "	-a, --add			add/update a long-term mechanism user\n"
    "	-A, --add-admin			add/update a web admin user\n"
    "	-d, --delete			delete a long-term mechanism user\n"
    "	-D, --delete-admin		delete an admin user\n"
    "	-l, --list			list all long-term mechanism users\n"
    "	-L, --list-admin		list all admin users\n"
    "	-s, --set-secret=<value>	Add shared secret for TURN REST API\n"
    "	-S, --show-secret		Show stored shared secrets for TURN REST API\n"
    "	-X, --delete-secret=<value>	Delete a shared secret\n"
    "	    --delete-all-secrets	Delete all shared secrets for REST API\n"
    "	-O, --add-origin		Add origin-to-realm relation.\n"
    "	-R, --del-origin		Delete origin-to-realm relation.\n"
    "	-I, --list-origins		List origin-to-realm relations.\n"
    "	-g, --set-realm-option		Set realm params: max-bps, total-quota, user-quota.\n"
    "	-G, --list-realm-options	List realm params.\n"
    "	-E, --generate-encrypted-password-aes	Generate and print to the standard\n"
    "					output an encrypted form of password with AES-128\n"
    "\nOptions with mandatory values:\n\n"
#if !defined(TURN_NO_SQLITE)
    "	-b, --db, --userdb		SQLite database file, default value is /var/db/turndb or\n"
    "					  /usr/local/var/db/turndb or /var/lib/turn/turndb.\n"
#endif
#if !defined(TURN_NO_PQ)
    "	-e, --psql-userdb, --sql-userdb	PostgreSQL user database connection string, if PostgreSQL DB is used.\n"
#endif
#if !defined(TURN_NO_MYSQL)
    "	-M, --mysql-userdb		MySQL user database connection string, if MySQL DB is used.\n"
#endif
#if !defined(TURN_NO_MONGO)
    "	-J, --mongo-userdb		MongoDB user database connection string, if MongoDB is used.\n"
#endif
#if !defined(TURN_NO_HIREDIS)
    "	-N, --redis-userdb		Redis user database connection string, if Redis DB is used.\n"
#endif
    "	-u, --user			Username\n"
    "	-r, --realm			Realm\n"
    "	-p, --password			Password\n"
    "	-x, --key-path			Generates a 128 bit key into the given path.\n"
    "	-f, --file-key-path		Contains a 128 bit key in the given path.\n"
    "					Has to come before -p (with -E) or -v.\n"
    "	-v, --verify			Verify a given base64 encrypted type password.\n"
#if !defined(TURN_NO_SQLITE) || !defined(TURN_NO_PQ) || !defined(TURN_NO_MYSQL) || !defined(TURN_NO_MONGO) ||          \
    !defined(TURN_NO_HIREDIS)
    "	-o, --origin			Origin\n"
#endif
    "	--max-bps			Set value of realm's max-bps parameter.\n"
    "					Setting to zero value means removal of the option.\n"
    "	--total-quota			Set value of realm's total-quota parameter.\n"
    "					Setting to zero value means removal of the option.\n"
    "	--user-quota			Set value of realm's user-quota parameter.\n"
    "					Setting to zero value means removal of the option.\n"
    "	-h, --help			Help\n";

#define OPTIONS "c:d:p:L:E:X:i:m:l:r:u:b:B:e:M:J:N:O:q:Q:s:C:K:A:vVofhznaS"

#define ADMIN_OPTIONS "PEgGORIHKYlLkaADSdb:e:M:J:N:u:r:p:s:X:o:h:x:v:f:"

enum EXTRA_OPTS {
  NO_UDP_OPT = 256,
  NO_TCP_OPT,
  TCP_PROXY_PORT_OPT,
  NO_TLS_OPT,
  DTLS_OPT,
  NO_UDP_RELAY_OPT,
  NO_EVEN_PORT_OPT,
  NO_TCP_RELAY_OPT,
  TLS_PORT_OPT,
  ALT_PORT_OPT,
  ALT_TLS_PORT_OPT,
  CERT_FILE_OPT,
  RPK_ENABLED_OPT,
  PKEY_FILE_OPT,
  PKEY_PWD_OPT,
  MIN_PORT_OPT,
  MAX_PORT_OPT,
  SOCK_BUF_SIZE_OPT,
  UDP_PENDING_LIMIT_OPT,
  UDP_PENDING_SOURCE_OPT,
  UDP_TO_TCP_WRITE_LIMIT_OPT,
  STALE_NONCE_OPT,
  MAX_ALLOCATE_LIFETIME_OPT,
  CHANNEL_LIFETIME_OPT,
  PERMISSION_LIFETIME_OPT,
  PROMETHEUS_OPT,
  PROMETHEUS_PORT_OPT,
  PROMETHEUS_ADDRESS_OPT,
  PROMETHEUS_PATH_OPT,
  PROMETHEUS_ENABLE_USERNAMES_OPT,
  PROMETHEUS_TLS_OPT,
  PROMETHEUS_CERT_OPT,
  PROMETHEUS_KEY_OPT,
  AUTH_SECRET_OPT,
  NO_AUTH_PINGS_OPT,
  NO_DYNAMIC_IP_LIST_OPT,
  NO_DYNAMIC_REALMS_OPT,
  DEL_ALL_AUTH_SECRETS_OPT,
  STATIC_AUTH_SECRET_VAL_OPT,
  NO_STDOUT_LOG_OPT,
  SYSLOG_OPT,
  SYSLOG_FACILITY_OPT,
  SIMPLE_LOG_OPT,
  LOG_MIN_LEVEL_OPT,
  NEW_LOG_TIMESTAMP_OPT,
  NEW_LOG_TIMESTAMP_FORMAT_OPT,
  AUX_SERVER_OPT,
  UDP_SELF_BALANCE_OPT,
  ALTERNATE_SERVER_OPT,
  TLS_ALTERNATE_SERVER_OPT,
  TCP_ALTERNATE_SERVER_OPT,
  UDP_ALTERNATE_SERVER_OPT,
  NO_MULTICAST_PEERS_OPT,
  ALLOW_LOOPBACK_PEERS_OPT,
  MAX_ALLOCATE_TIMEOUT_OPT,
  DTLS_HALF_OPEN_TIMEOUT_OPT,
  ALLOWED_PEER_IPS,
  DENIED_PEER_IPS,
  CIPHER_LIST_OPT,
  PIDFILE_OPT,
  SECURE_STUN_OPT,
  CA_FILE_OPT,
  CRL_FILE_OPT,
  DH_FILE_OPT,
  NO_STUN_OPT,
  PROC_USER_OPT,
  PROC_GROUP_OPT,
  MOBILITY_OPT,
  NO_CLI_OPT,
  CLI_OPT,
  CLI_IP_OPT,
  CLI_PORT_OPT,
  CLI_PASSWORD_OPT,
  WEB_ADMIN_OPT,
  WEB_ADMIN_IP_OPT,
  WEB_ADMIN_PORT_OPT,
  WEB_ADMIN_LISTEN_ON_WORKERS_OPT,
  CLI_MAX_SESSIONS_OPT,
  EC_CURVE_NAME_OPT,
  DH566_OPT,
  DH1066_OPT,
  ENABLE_TLSV1_OPT,
  ENABLE_TLSV1_1_OPT,
  NO_TLSV1_2_OPT,
  CHECK_ORIGIN_CONSISTENCY_OPT,
  ADMIN_MAX_BPS_OPT,
  ADMIN_TOTAL_QUOTA_OPT,
  ADMIN_USER_QUOTA_OPT,
  SERVER_NAME_OPT,
  OAUTH_OPT,
  SOFTWARE_ATTRIBUTE_OPT,
  DEPRECATED_NO_SOFTWARE_ATTRIBUTE_OPT,
  NO_HTTP_OPT,
  SECRET_KEY_OPT,
  ACME_REDIRECT_OPT,
  LOG_BINDING_OPT,
  NO_RFC5780,
  ENABLE_RFC5780,
  STUN_BACKWARD_COMPATIBILITY_OPT,
  RFC5766_CHANNEL_NUMBERS_OPT,
  RESPONSE_ORIGIN_ONLY_WITH_RFC5780_OPT,
  RESPOND_HTTP_UNSUPPORTED_OPT,
  DROP_INVALID_PACKETS_LOG_OPT,
  EBPF_FILTER_OPT,
  EBPF_DENY_SOURCE_PORT_OPT,
#if defined(__linux__)
  UDP_RECVMMSG_OPT,
  UDP_RECVMMSG_LOG_OPT,
  UDP_SENDMMSG_LOG_OPT,
  UDP_GSO_OPT,
#endif
  VERSION_OPT,
  DRAIN_MIN_ALLOCATIONS_OPT,
  RATELIMIT_OPT,
  RATELIMIT_RPS_OPT,
  STATELESS_NONCE_OPT,
  STATELESS_NONCE_SECRET_OPT,
  CPUS_OPT,
  INCLUDE_REASON_STRING_OPT,
  OAUTH_LEGACY_MAC_KEY_OPT,
  OPT_MULTIPLEX_PEER = 800,
  OPT_MULTIPLEX_PEER_PORT = 801,
  OPT_MULTIPLEX_PEER_MAX_PEERS = 802
};

struct myoption {
  const char *name; /* name of long option */
  int has_arg;      /* whether option takes an argument */
  int *flag;        /* if not NULL, set *flag to val when option found */
  int val;          /* if flag is not NULL, value to set *flag to. */
                    /* if flag is NULL, return value */
};

struct uoptions {
  union {
    const struct myoption *m;
    const struct option *o;
  } u;
};

static const struct myoption long_options[] = {
    {"listening-device", required_argument, NULL, 'd'},
    {"listening-port", required_argument, NULL, 'p'},
    {"tls-listening-port", required_argument, NULL, TLS_PORT_OPT},
    {"alt-listening-port", required_argument, NULL, ALT_PORT_OPT},
    {"alt-tls-listening-port", required_argument, NULL, ALT_TLS_PORT_OPT},
    {"tcp-proxy-port", required_argument, NULL, TCP_PROXY_PORT_OPT},
    {"listening-ip", required_argument, NULL, 'L'},
    {"relay-device", required_argument, NULL, 'i'},
    {"relay-ip", required_argument, NULL, 'E'},
    {"external-ip", required_argument, NULL, 'X'},
    {"relay-threads", required_argument, NULL, 'm'},
    {"min-port", required_argument, NULL, MIN_PORT_OPT},
    {"max-port", required_argument, NULL, MAX_PORT_OPT},
    {"sock-buf-size", required_argument, NULL, SOCK_BUF_SIZE_OPT},
    {"udp-pending-session-limit", required_argument, NULL, UDP_PENDING_LIMIT_OPT},
    {"udp-pending-session-per-source", required_argument, NULL, UDP_PENDING_SOURCE_OPT},
    {"udp-to-tcp-write-limit", required_argument, NULL, UDP_TO_TCP_WRITE_LIMIT_OPT},
    {"lt-cred-mech", optional_argument, NULL, 'a'},
    {"no-auth", optional_argument, NULL, 'z'},
    {"user", required_argument, NULL, 'u'},
    {"userdb", required_argument, NULL, 'b'},
    {"db", required_argument, NULL, 'b'},
#if !defined(TURN_NO_PQ)
    {"psql-userdb", required_argument, NULL, 'e'},
    {"sql-userdb", required_argument, NULL, 'e'},
#endif
#if !defined(TURN_NO_MYSQL)
    {"mysql-userdb", required_argument, NULL, 'M'},
#endif
#if !defined(TURN_NO_MONGO)
    {"mongo-userdb", required_argument, NULL, 'J'},
#endif
#if !defined(TURN_NO_HIREDIS)
    {"redis-userdb", required_argument, NULL, 'N'},
    {"redis-statsdb", required_argument, NULL, 'O'},
#endif
#if !defined(TURN_NO_PROMETHEUS)
    {"prometheus", optional_argument, NULL, PROMETHEUS_OPT},
    {"prometheus-port", required_argument, NULL, PROMETHEUS_PORT_OPT},
    {"prometheus-address", required_argument, NULL, PROMETHEUS_ADDRESS_OPT},
    {"prometheus-path", required_argument, NULL, PROMETHEUS_PATH_OPT},
    {"prometheus-username-labels", optional_argument, NULL, PROMETHEUS_ENABLE_USERNAMES_OPT},
    {"prometheus-tls", optional_argument, NULL, PROMETHEUS_TLS_OPT},
    {"prometheus-cert", required_argument, NULL, PROMETHEUS_CERT_OPT},
    {"prometheus-key", required_argument, NULL, PROMETHEUS_KEY_OPT},
#endif
    {"use-auth-secret", optional_argument, NULL, AUTH_SECRET_OPT},
    {"static-auth-secret", required_argument, NULL, STATIC_AUTH_SECRET_VAL_OPT},
    {"no-auth-pings", optional_argument, NULL, NO_AUTH_PINGS_OPT},
    {"no-dynamic-ip-list", optional_argument, NULL, NO_DYNAMIC_IP_LIST_OPT},
    {"no-dynamic-realms", optional_argument, NULL, NO_DYNAMIC_REALMS_OPT},
    {"realm", required_argument, NULL, 'r'},
    {"server-name", required_argument, NULL, SERVER_NAME_OPT},
    {"oauth", optional_argument, NULL, OAUTH_OPT},
    {"oauth-legacy-mac-key", optional_argument, NULL, OAUTH_LEGACY_MAC_KEY_OPT},
    {"user-quota", required_argument, NULL, 'q'},
    {"total-quota", required_argument, NULL, 'Q'},
    {"max-bps", required_argument, NULL, 's'},
    {"bps-capacity", required_argument, NULL, 'B'},
    {"verbose", optional_argument, NULL, 'v'},
    {"Verbose", optional_argument, NULL, 'V'},
    {"daemon", optional_argument, NULL, 'o'},
    /* deprecated: */ {"no-software-attribute", optional_argument, NULL, DEPRECATED_NO_SOFTWARE_ATTRIBUTE_OPT},
    {"software-attribute", optional_argument, NULL, SOFTWARE_ATTRIBUTE_OPT},
    {"fingerprint", optional_argument, NULL, 'f'},
    {"check-origin-consistency", optional_argument, NULL, CHECK_ORIGIN_CONSISTENCY_OPT},
    {"no-udp", optional_argument, NULL, NO_UDP_OPT},
    {"no-tcp", optional_argument, NULL, NO_TCP_OPT},
    {"no-tls", optional_argument, NULL, NO_TLS_OPT},
    {"dtls", optional_argument, NULL, DTLS_OPT},
    {"no-udp-relay", optional_argument, NULL, NO_UDP_RELAY_OPT},
    {"no-even-port", optional_argument, NULL, NO_EVEN_PORT_OPT},
    {"no-tcp-relay", optional_argument, NULL, NO_TCP_RELAY_OPT},
    {"stale-nonce", optional_argument, NULL, STALE_NONCE_OPT},
    {"max-allocate-lifetime", optional_argument, NULL, MAX_ALLOCATE_LIFETIME_OPT},
    {"channel-lifetime", optional_argument, NULL, CHANNEL_LIFETIME_OPT},
    {"permission-lifetime", optional_argument, NULL, PERMISSION_LIFETIME_OPT},
    {"stun-only", optional_argument, NULL, 'S'},
    {"no-stun", optional_argument, NULL, NO_STUN_OPT},
    {"cert", required_argument, NULL, CERT_FILE_OPT},
    {"raw-public-keys", optional_argument, NULL, RPK_ENABLED_OPT},
    {"pkey", required_argument, NULL, PKEY_FILE_OPT},
    {"pkey-pwd", required_argument, NULL, PKEY_PWD_OPT},
    {"log-file", required_argument, NULL, 'l'},
    {"no-stdout-log", optional_argument, NULL, NO_STDOUT_LOG_OPT},
    {"syslog", optional_argument, NULL, SYSLOG_OPT},
    {"simple-log", optional_argument, NULL, SIMPLE_LOG_OPT},
    {"log-min-level", required_argument, NULL, LOG_MIN_LEVEL_OPT},
    {"new-log-timestamp", optional_argument, NULL, NEW_LOG_TIMESTAMP_OPT},
    {"new-log-timestamp-format", required_argument, NULL, NEW_LOG_TIMESTAMP_FORMAT_OPT},
    {"aux-server", required_argument, NULL, AUX_SERVER_OPT},
    {"udp-self-balance", optional_argument, NULL, UDP_SELF_BALANCE_OPT},
    {"alternate-server", required_argument, NULL, ALTERNATE_SERVER_OPT},
    {"tls-alternate-server", required_argument, NULL, TLS_ALTERNATE_SERVER_OPT},
    {"tcp-alternate-server", required_argument, NULL, TCP_ALTERNATE_SERVER_OPT},
    {"udp-alternate-server", required_argument, NULL, UDP_ALTERNATE_SERVER_OPT},
    {"rest-api-separator", required_argument, NULL, 'C'},
    {"max-allocate-timeout", required_argument, NULL, MAX_ALLOCATE_TIMEOUT_OPT},
    {"dtls-half-open-timeout", required_argument, NULL, DTLS_HALF_OPEN_TIMEOUT_OPT},
    {"drain-min-allocations", required_argument, NULL, DRAIN_MIN_ALLOCATIONS_OPT},
    {"no-multicast-peers", optional_argument, NULL, NO_MULTICAST_PEERS_OPT},
    {"allow-loopback-peers", optional_argument, NULL, ALLOW_LOOPBACK_PEERS_OPT},
    {"allowed-peer-ip", required_argument, NULL, ALLOWED_PEER_IPS},
    {"denied-peer-ip", required_argument, NULL, DENIED_PEER_IPS},
    {"cipher-list", required_argument, NULL, CIPHER_LIST_OPT},
    {"pidfile", required_argument, NULL, PIDFILE_OPT},
    {"secure-stun", optional_argument, NULL, SECURE_STUN_OPT},
    {"CA-file", required_argument, NULL, CA_FILE_OPT},
    {"CRL-file", required_argument, NULL, CRL_FILE_OPT},
    {"dh-file", required_argument, NULL, DH_FILE_OPT},
    {"proc-user", required_argument, NULL, PROC_USER_OPT},
    {"proc-group", required_argument, NULL, PROC_GROUP_OPT},
    {"mobility", optional_argument, NULL, MOBILITY_OPT},
    {"no-cli", optional_argument, NULL, NO_CLI_OPT},
    {"cli", optional_argument, NULL, CLI_OPT},
    {"cli-ip", required_argument, NULL, CLI_IP_OPT},
    {"cli-port", required_argument, NULL, CLI_PORT_OPT},
    {"cli-password", required_argument, NULL, CLI_PASSWORD_OPT},
    {"web-admin", optional_argument, NULL, WEB_ADMIN_OPT},
    {"web-admin-ip", required_argument, NULL, WEB_ADMIN_IP_OPT},
    {"web-admin-port", required_argument, NULL, WEB_ADMIN_PORT_OPT},
    {"web-admin-listen-on-workers", optional_argument, NULL, WEB_ADMIN_LISTEN_ON_WORKERS_OPT},
    {"cli-max-output-sessions", required_argument, NULL, CLI_MAX_SESSIONS_OPT},
    {"ec-curve-name", required_argument, NULL, EC_CURVE_NAME_OPT},
    {"dh566", optional_argument, NULL, DH566_OPT},
    {"dh1066", optional_argument, NULL, DH1066_OPT},
    {"tlsv1", optional_argument, NULL, ENABLE_TLSV1_OPT},
    {"tlsv1_1", optional_argument, NULL, ENABLE_TLSV1_1_OPT},
    {"no-tlsv1_2", optional_argument, NULL, NO_TLSV1_2_OPT},
    {"secret-key-file", required_argument, NULL, SECRET_KEY_OPT},
    {"keep-address-family", optional_argument, NULL, 'K'},
    {"allocation-default-address-family", required_argument, NULL, 'A'},
    {"acme-redirect", required_argument, NULL, ACME_REDIRECT_OPT},
    {"log-binding", optional_argument, NULL, LOG_BINDING_OPT},
    {"no-rfc5780", optional_argument, NULL, NO_RFC5780},
    {"rfc5780", optional_argument, NULL, ENABLE_RFC5780},
    {"stun-backward-compatibility", optional_argument, NULL, STUN_BACKWARD_COMPATIBILITY_OPT},
    {"rfc5766-channel-numbers", optional_argument, NULL, RFC5766_CHANNEL_NUMBERS_OPT},
    {"response-origin-only-with-rfc5780", optional_argument, NULL, RESPONSE_ORIGIN_ONLY_WITH_RFC5780_OPT},
    {"respond-http-unsupported", optional_argument, NULL, RESPOND_HTTP_UNSUPPORTED_OPT},
    {"drop-invalid-packets-log", optional_argument, NULL, DROP_INVALID_PACKETS_LOG_OPT},
    {"ebpf-filter", optional_argument, NULL, EBPF_FILTER_OPT},
    {"ebpf-deny-source-port", required_argument, NULL, EBPF_DENY_SOURCE_PORT_OPT},
#if defined(__linux__)
    {"udp-recvmmsg", optional_argument, NULL, UDP_RECVMMSG_OPT},
    {"udp-recvmmsg-log", optional_argument, NULL, UDP_RECVMMSG_LOG_OPT},
    {"udp-sendmmsg-log", optional_argument, NULL, UDP_SENDMMSG_LOG_OPT},
    {"udp-gso", optional_argument, NULL, UDP_GSO_OPT},
#endif
    {"include-reason-string", optional_argument, NULL, INCLUDE_REASON_STRING_OPT},
    {"multiplex-peer", no_argument, NULL, OPT_MULTIPLEX_PEER},
    {"multiplex-peer-port", required_argument, NULL, OPT_MULTIPLEX_PEER_PORT},
    {"multiplex-peer-max-peers", required_argument, NULL, OPT_MULTIPLEX_PEER_MAX_PEERS},
    {"version", optional_argument, NULL, VERSION_OPT},
    {"syslog-facility", required_argument, NULL, SYSLOG_FACILITY_OPT},
    {"cpus", required_argument, NULL, CPUS_OPT},
    {"unauthorized-ratelimit", optional_argument, NULL, RATELIMIT_OPT},
    {"unauthorized-ratelimit-rps", optional_argument, NULL, RATELIMIT_RPS_OPT},
    {"stateless-nonce", optional_argument, NULL, STATELESS_NONCE_OPT},
    {"stateless-nonce-secret", required_argument, NULL, STATELESS_NONCE_SECRET_OPT},
    {NULL, no_argument, NULL, 0}};

static const struct myoption admin_long_options[] = {
    {"generate-encrypted-password", no_argument, NULL, 'P'},
    {"generate-encrypted-password-aes", no_argument, NULL, 'E'},
    {"key", no_argument, NULL, 'k'},
    {"add", no_argument, NULL, 'a'},
    {"delete", no_argument, NULL, 'd'},
    {"list", no_argument, NULL, 'l'},
    {"list-admin", no_argument, NULL, 'L'},
    {"set-secret", required_argument, NULL, 's'},
    {"show-secret", no_argument, NULL, 'S'},
    {"delete-secret", required_argument, NULL, 'X'},
    {"delete-all-secrets", no_argument, NULL, DEL_ALL_AUTH_SECRETS_OPT},
    {"add-admin", no_argument, NULL, 'A'},
    {"delete-admin", no_argument, NULL, 'D'},
#if !defined(TURN_NO_SQLITE)
    {"userdb", required_argument, NULL, 'b'},
    {"db", required_argument, NULL, 'b'},
#endif
#if !defined(TURN_NO_PQ)
    {"psql-userdb", required_argument, NULL, 'e'},
    {"sql-userdb", required_argument, NULL, 'e'},
#endif
#if !defined(TURN_NO_MYSQL)
    {"mysql-userdb", required_argument, NULL, 'M'},
#endif
#if !defined(TURN_NO_MONGO)
    {"mongo-userdb", required_argument, NULL, 'J'},
#endif
#if !defined(TURN_NO_HIREDIS)
    {"redis-userdb", required_argument, NULL, 'N'},
#endif
    {"user", required_argument, NULL, 'u'},
    {"realm", required_argument, NULL, 'r'},
    {"password", required_argument, NULL, 'p'},
    {"file-key-path", required_argument, NULL, 'f'},
    {"verify", required_argument, NULL, 'v'},
    {"key-path", required_argument, NULL, 'x'},
    {"add-origin", no_argument, NULL, 'O'},
    {"del-origin", no_argument, NULL, 'R'},
    {"list-origins", required_argument, NULL, 'I'},
    {"origin", required_argument, NULL, 'o'},
    {"set-realm-option", no_argument, NULL, 'g'},
    {"list-realm-option", no_argument, NULL, 'G'},
    {"user-quota", required_argument, NULL, ADMIN_USER_QUOTA_OPT},
    {"total-quota", required_argument, NULL, ADMIN_TOTAL_QUOTA_OPT},
    {"max-bps", required_argument, NULL, ADMIN_MAX_BPS_OPT},
    {"help", no_argument, NULL, 'h'},
    {NULL, no_argument, NULL, 0}};

int init_ctr(struct ctr_state *state, const unsigned char iv[8]) {
  state->num = 0;
  memset(state->ecount, 0, sizeof(state->ecount));
  memcpy(state->ivec, iv, 8);
  memset(state->ivec + 8, 0, sizeof(state->ivec) - 8);
  return 1;
}

unsigned char *base64encode(const void *b64_encode_this, int encode_this_many_bytes) {
  BIO *b64_bio, *mem_bio;                         // Declares two OpenSSL BIOs: a base64 filter and a memory BIO.
  BUF_MEM *mem_bio_mem_ptr;                       // Pointer to a "memory BIO" structure holding our base64 data.
  b64_bio = BIO_new(BIO_f_base64());              // Initialize our base64 filter BIO.
  mem_bio = BIO_new(BIO_s_mem());                 // Initialize our memory sink BIO.
  BIO_push(b64_bio, mem_bio);                     // Link the BIOs by creating a filter-sink BIO chain.
  BIO_set_flags(b64_bio, BIO_FLAGS_BASE64_NO_NL); // No newlines every 64 characters or less.
  BIO_write(b64_bio, b64_encode_this, encode_this_many_bytes); // Records base64 encoded data.
  (void)BIO_flush(b64_bio);                   // Flush data. Necessary for b64 encoding, because of pad characters.
  BIO_get_mem_ptr(mem_bio, &mem_bio_mem_ptr); // Store address of mem_bio's memory structure.
  (void)BIO_set_close(mem_bio, BIO_NOCLOSE);  // Permit access to mem_ptr after BIOs are destroyed.
  BIO_free_all(b64_bio);                      // Destroys all BIOs in chain, starting with b64 (i.e. the 1st one).
  BUF_MEM_grow(mem_bio_mem_ptr, (*mem_bio_mem_ptr).length + 1); // Makes space for end null.
  (*mem_bio_mem_ptr).data[(*mem_bio_mem_ptr).length] = '\0';    // Adds null-terminator to tail.
  return (unsigned char *)(*mem_bio_mem_ptr).data; // Returns base-64 encoded data. (See: "buf_mem_st" struct).
}
void encrypt_aes_128(unsigned char *in, const unsigned char *mykey) {

  int j = 0, k = 0;
  int totalSize = 0;
  unsigned char iv[16] = {0}; // 16-byte IV for AES-CTR (expanded from 8 bytes)
  unsigned char out[1024];    // changed
  char total[1024];
  int outlen = 0;

  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  if (!ctx) {
    return;
  }

  // Initialize encryption with AES-128-CTR
  if (EVP_EncryptInit_ex(ctx, EVP_aes_128_ctr(), NULL, mykey, iv) != 1) {
    EVP_CIPHER_CTX_free(ctx);
    return;
  }

  // Disable padding for CTR mode
  EVP_CIPHER_CTX_set_padding(ctx, 0);

  int inlen = (int)strlen((char *)in);
  if (inlen > (int)sizeof(out)) {
    inlen = (int)sizeof(out);
  }

  // Perform encryption
  if (EVP_EncryptUpdate(ctx, out, &outlen, in, inlen) != 1) {
    EVP_CIPHER_CTX_free(ctx);
    return;
  }

  int final_len = 0;
  if (EVP_EncryptFinal_ex(ctx, out + outlen, &final_len) != 1) {
    EVP_CIPHER_CTX_free(ctx);
    return;
  }

  EVP_CIPHER_CTX_free(ctx);

  totalSize = outlen + final_len;
  for (j = 0; j < totalSize; j++) {
    total[k++] = out[j];
  }

  unsigned char *base64_encoded = base64encode(total, totalSize);
  printf("%s\n", base64_encoded);
}

/* turn_random_bytes() aborts on failure; a broken OpenSSL configuration deserves an ordinary error and exit. */
static void turn_require_random_bytes(void) {
  uint8_t probe[16] = {0};
  if (RAND_bytes(probe, sizeof(probe)) != 1) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR,
                  "CONFIG: OpenSSL cannot supply random bytes; check the random generator and the providers in the "
                  "OpenSSL configuration\n");
    exit(-1);
  }
}

#define TURN_AES_128_KEY_SIZE 16

static void generate_aes_128_key(char *filePath, unsigned char *returnedKey) {
  unsigned char key[16] = {0};
  turn_random_bytes(key, sizeof(key));

  FILE *fptr = fopen(filePath, "wb");
  if (!fptr) {
    return;
  }
  for (size_t i = 0; i < 16; ++i) {
    fputc(key[i], fptr);
  }
  memcpy(returnedKey, key, 16);
  // Note: Don't put a nul-terminator at the end.
  // this function is only ever called with returnedKey
  // as fixed size char arrays of size 16.
  fclose(fptr);
}

static bool turn_load_aes_128_key(const char *path, unsigned char key[TURN_AES_128_KEY_SIZE]) {
  FILE *f = fopen(path, "rb");
  if (!f) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "Cannot open Secret-Key file %s: %s\n", path, strerror(errno));
    return false;
  }
  const size_t size = fread(key, 1, TURN_AES_128_KEY_SIZE, f);
  fclose(f);
  if (size != TURN_AES_128_KEY_SIZE) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "Secret-Key file %s is too short: read %u of %u bytes\n", path,
                  (unsigned int)size, (unsigned int)TURN_AES_128_KEY_SIZE);
    return false;
  }
  return true;
}

unsigned char *base64decode(const void *b64_decode_this, int decode_this_many_bytes) {
  BIO *b64_bio, *mem_bio; // Declares two OpenSSL BIOs: a base64 filter and a memory BIO.
  unsigned char *base64_decoded =
      (unsigned char *)turn_calloc((decode_this_many_bytes * 3) / 4 + 1, sizeof(char)); //+1 = null.
  b64_bio = BIO_new(BIO_f_base64());                           // Initialize our base64 filter BIO.
  mem_bio = BIO_new(BIO_s_mem());                              // Initialize our memory source BIO.
  BIO_write(mem_bio, b64_decode_this, decode_this_many_bytes); // Base64 data saved in source.
  BIO_push(b64_bio, mem_bio);                                  // Link the BIOs by creating a filter-source BIO chain.
  BIO_set_flags(b64_bio, BIO_FLAGS_BASE64_NO_NL);              // Don't require trailing newlines.
  int decoded_byte_index = 0; // Index where the next base64_decoded byte should be written.
  while (0 < BIO_read(b64_bio, base64_decoded + decoded_byte_index, 1)) { // Read byte-by-byte.
    decoded_byte_index++; // Increment the index until read of BIO decoded data is complete.
  }                       // Once we're done reading decoded data, BIO_read returns -1 even though there's no error.

  BIO_free_all(b64_bio); // Destroys all BIOs in chain, starting with b64 (i.e. the 1st one).
  return base64_decoded; // Returns base-64 decoded data with trailing null terminator.
}

int decodedTextSize(char *input) {
  int i = 0;
  int result = 0, padding = 0;
  const int size = strlen(input);
  for (i = 0; i < size; ++i) {
    if (input[i] == '=') {
      padding++;
    }
  }
  result = (strlen(input) / 4 * 3) - padding;
  return result;
}

void decrypt_aes_128(char *in, const unsigned char *mykey) {
  unsigned char iv[16] = {0}; // 16-byte IV for AES-CTR (expanded from 8 bytes)
  int newTotalSize = decodedTextSize(in);
  const int bytes_to_decode = strlen(in);
  unsigned char *encryptedText = base64decode(in, bytes_to_decode);
  char last[1024] = "";
  int outlen = 0;

  // Bounds check to prevent buffer overflow
  if (newTotalSize > (int)(sizeof(last) - 1)) {
    newTotalSize = sizeof(last) - 1;
  }

  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  if (!ctx) {
    free(encryptedText);
    return;
  }

  // Initialize decryption with AES-128-CTR (CTR mode: encryption = decryption)
  if (EVP_DecryptInit_ex(ctx, EVP_aes_128_ctr(), NULL, mykey, iv) != 1) {
    EVP_CIPHER_CTX_free(ctx);
    free(encryptedText);
    return;
  }

  // Disable padding for CTR mode
  EVP_CIPHER_CTX_set_padding(ctx, 0);

  // Perform decryption directly into last buffer
  if (EVP_DecryptUpdate(ctx, (unsigned char *)last, &outlen, encryptedText, newTotalSize) != 1) {
    EVP_CIPHER_CTX_free(ctx);
    free(encryptedText);
    return;
  }

  int final_len = 0;
  if (EVP_DecryptFinal_ex(ctx, (unsigned char *)last + outlen, &final_len) != 1) {
    EVP_CIPHER_CTX_free(ctx);
    free(encryptedText);
    return;
  }

  EVP_CIPHER_CTX_free(ctx);
  free(encryptedText);
  last[outlen + final_len] = '\0';
  printf("%s\n", last);
}

static int get_int_value(const char *s, int default_value) {
  if (!s || !(s[0])) {
    return default_value;
  }
  return atoi(s);
}

/* Parse a TCP/UDP port from a config/CLI value with range validation.
 * Accepts 0 (meaning OS-assigned/disabled, depending on the option) through
 * 65535. Rejects non-numeric, negative, and out-of-range values rather than
 * silently truncating them into a uint16_t (e.g. 65536 -> 0). */
static uint16_t get_port_value(const char *s) {
  if (!s || !(s[0])) {
    return 0;
  }
  char *endptr = NULL;
  errno = 0;
  const long parsed = strtol(s, &endptr, 10);
  if (errno != 0 || endptr == s || (endptr && *endptr != '\0') || parsed < 0 || parsed > 65535) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "Invalid port value: %s (must be 0-65535)\n", s);
    exit(-1);
  }
  return (uint16_t)parsed;
}

static uint16_t turn_parse_ebpf_source_port(const char **cursor) {
  unsigned int port = 0;
  while (**cursor >= '0' && **cursor <= '9') {
    port = port * 10 + (unsigned int)(**cursor - '0');
    if (port > UINT16_MAX) {
      return 0;
    }
    ++*cursor;
  }
  return (uint16_t)port;
}

static void turn_set_ebpf_source_ports(const char *value) {
  const char *cursor = value ? value : "";
  for (;;) {
    const uint16_t first = turn_parse_ebpf_source_port(&cursor);
    uint16_t last = first;
    if (*cursor == '-') {
      ++cursor;
      last = turn_parse_ebpf_source_port(&cursor);
    }
    if (!first || last < first || (*cursor && *cursor != ',')) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR,
                    "--ebpf-deny-source-port expects comma-separated ports or ascending ranges within 1-65535\n");
      exit(1);
    }
    for (unsigned int port = first; port <= last; ++port) {
      turn_params.ebpf_deny_source_ports[port / 8] |= 1u << (port % 8);
    }
    if (!*cursor) {
      return;
    }
    ++cursor;
  }
}

static int get_bool_value(const char *s) {
  if (!s || !(s[0])) {
    return 1;
  }
  if (s[0] == '0' || s[0] == 'n' || s[0] == 'N' || s[0] == 'f' || s[0] == 'F') {
    return 0;
  }
  if (s[0] == 'y' || s[0] == 'Y' || s[0] == 't' || s[0] == 'T') {
    return 1;
  }
  if (s[0] > '0' && s[0] <= '9') {
    return 1;
  }
  if (!strcmp(s, "off") || !strcmp(s, "OFF") || !strcmp(s, "Off")) {
    return 0;
  }
  if (!strcmp(s, "on") || !strcmp(s, "ON") || !strcmp(s, "On")) {
    return 1;
  }
  TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "Unknown boolean value: %s. You can use on/off, yes/no, 1/0, true/false.\n", s);
  exit(-1);
}

static void set_option(int c, char *value) {
  if (value && value[0] == '=') {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_WARNING,
                  "WARNING: option -%c is possibly used incorrectly. The short form of the option must be used as "
                  "this: -%c <value>, no \'equals\' sign may be used, that sign is used only with long form options "
                  "(like --user=<username>).\n",
                  (char)c, (char)c);
  }

  switch (c) {
  case 'K':
    if (get_bool_value(value)) {
      turn_params.allocation_default_address_family = ALLOCATION_DEFAULT_ADDRESS_FAMILY_KEEP;
    }
    break;
  case 'A':
    if (value && strlen(value) > 0) {
      if (*value == '=') {
        ++value;
      }
      if (!strcmp(value, "ipv6")) {
        turn_params.allocation_default_address_family = ALLOCATION_DEFAULT_ADDRESS_FAMILY_IPV6;
      } else if (!strcmp(value, "keep")) {
        turn_params.allocation_default_address_family = ALLOCATION_DEFAULT_ADDRESS_FAMILY_KEEP;
      } else if (!strcmp(value, "ipv4")) {
        turn_params.allocation_default_address_family = ALLOCATION_DEFAULT_ADDRESS_FAMILY_IPV4;
      } else {
        TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "ERROR: invalid allocation_default_address_family parameter\n");
      }
    } else {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "ERROR: invalid allocation_default_address_family parameter\n");
    }
    break;
  case SERVER_NAME_OPT:
    STRCPY(turn_params.oauth_server_name, value);
    break;
  case OAUTH_OPT:
    if (ENC_ALG_NUM == 0) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_WARNING, "WARNING: option --oauth is not supported; ignored.\n");
    } else {
      turn_params.oauth = get_bool_value(value);
    }
    break;
  case OAUTH_LEGACY_MAC_KEY_OPT:
    turn_params.oauth_legacy_mac_key = get_bool_value(value);
    break;
  case ENABLE_TLSV1_OPT:
    turn_params.enable_tlsv1 = get_bool_value(value);
    break;
  case ENABLE_TLSV1_1_OPT:
    turn_params.enable_tlsv1_1 = get_bool_value(value);
    break;
  case NO_TLSV1_2_OPT:
    turn_params.no_tlsv1_2 = get_bool_value(value);
    break;
  case DH566_OPT:
    if (get_bool_value(value)) {
      turn_params.dh_key_size = DH_566;
    }
    break;
  case DH1066_OPT:
    if (get_bool_value(value)) {
      turn_params.dh_key_size = DH_1066;
    }
    break;
  case EC_CURVE_NAME_OPT:
    STRCPY(turn_params.ec_curve_name, value);
    break;
  case CLI_MAX_SESSIONS_OPT:
    cli_max_output_sessions = atoi(value);
    break;
  case MOBILITY_OPT:
    turn_params.mobility = get_bool_value(value);
    break;
  case NO_CLI_OPT:
    TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "no-cli option is deprecated, see --cli\n");
    break;
  case CLI_OPT:
    use_cli = get_bool_value(value);
    break;
  case CLI_IP_OPT:
    if (make_ioa_addr((const uint8_t *)value, 0, &cli_addr) < 0) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "Cannot set cli address: %s\n", value);
    } else {
      cli_addr_set = 1;
    }
    break;
  case CLI_PORT_OPT:
    cli_port = get_port_value(value);
    break;
  case CLI_PASSWORD_OPT:
    STRCPY(cli_password, value);
    break;
  case WEB_ADMIN_OPT:
    use_web_admin = get_bool_value(value);
    break;
  case WEB_ADMIN_IP_OPT:
    if (make_ioa_addr((const uint8_t *)value, 0, &web_admin_addr) < 0) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "Cannot set web-admin address: %s\n", value);
    } else {
      web_admin_addr_set = 1;
    }
    break;
  case WEB_ADMIN_PORT_OPT:
    web_admin_port = get_port_value(value);
    break;
  case WEB_ADMIN_LISTEN_ON_WORKERS_OPT:
    TURN_LOG_FUNC(
        TURN_LOG_LEVEL_WARNING,
        "Option --web-admin-listen-on-workers is deprecated and ignored. Use --web-admin on a dedicated port.\n");
    break;
#if defined(WINDOWS)
    // TODO: implement it!!!
#else
  case PROC_USER_OPT: {
    struct passwd *pwd = getpwnam(value);
    if (!pwd) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "Unknown user name: %s\n", value);
      exit(-1);
    } else {
      procuserid = pwd->pw_uid;
      procusergroupid = pwd->pw_gid;
      procuserid_set = 1;
      STRCPY(procusername, value);
    }
  } break;
  case PROC_GROUP_OPT: {
    struct group *gr = getgrnam(value);
    if (!gr) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "Unknown group name: %s\n", value);
      exit(-1);
    } else {
      procgroupid = gr->gr_gid;
      procgroupid_set = 1;
      STRCPY(procgroupname, value);
    }
  } break;
#endif
  case 'i':
    STRCPY(turn_params.relay_ifname, value);
    break;
  case 'm':
    turn_params.relay_threads_configured = true;
    if (atoi(value) > MAX_NUMBER_OF_GENERAL_RELAY_SERVERS) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_WARNING, "WARNING: max number of relay threads is 128.\n");
      turn_params.general_relay_servers_number = MAX_NUMBER_OF_GENERAL_RELAY_SERVERS;
    } else if (atoi(value) <= 0) {
      turn_params.general_relay_servers_number = 0;
    } else {
      turn_params.general_relay_servers_number = atoi(value);
    }
    break;
  case 'd':
    STRCPY(turn_params.listener_ifname, value);
    break;
  case 'p':
    turn_params.listener_port = get_port_value(value);
    break;
  case TLS_PORT_OPT:
    turn_params.tls_listener_port = get_port_value(value);
    turn_params.tls_port_configured = true;
    break;
  case ALT_PORT_OPT:
    turn_params.alt_listener_port = get_port_value(value);
    break;
  case ALT_TLS_PORT_OPT:
    turn_params.alt_tls_listener_port = get_port_value(value);
    turn_params.tls_port_configured = true;
    break;
  case TCP_PROXY_PORT_OPT:
    turn_params.tcp_proxy_port = get_port_value(value);
    turn_params.tcp_use_proxy = true;
    break;
  case MIN_PORT_OPT:
    turn_params.min_port = get_port_value(value);
    break;
  case MAX_PORT_OPT:
    turn_params.max_port = get_port_value(value);
    break;
  case UDP_PENDING_LIMIT_OPT:
  case UDP_PENDING_SOURCE_OPT: {
    char *end = NULL;
    errno = 0;
    const unsigned long limit = value ? strtoul(value, &end, 10) : 0;
    if (!value || !isdigit((unsigned char)value[0]) || errno || *end || !limit || limit > UINT32_MAX) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "Invalid UDP pending session limit: expected a positive 32-bit integer\n");
      exit(EXIT_FAILURE);
    }
    if (c == UDP_PENDING_LIMIT_OPT) {
      turn_params.udp_pending_session_limit = (uint32_t)limit;
    } else {
      turn_params.udp_pending_session_per_source = (uint32_t)limit;
    }
    break;
  }
  case UDP_TO_TCP_WRITE_LIMIT_OPT: {
    char *end = NULL;
    errno = 0;
    const unsigned long limit = value ? strtoul(value, &end, 10) : 0;
    if (!value || !isdigit((unsigned char)value[0]) || errno || *end || limit < UDP_TO_TCP_WRITE_LIMIT_MIN ||
        limit > UDP_TO_TCP_WRITE_LIMIT_MAX) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "Invalid udp-to-tcp-write-limit: expected %u to %u bytes\n",
                    UDP_TO_TCP_WRITE_LIMIT_MIN, UDP_TO_TCP_WRITE_LIMIT_MAX);
      exit(EXIT_FAILURE);
    }
    turn_params.udp_to_tcp_write_limit = (size_t)limit;
    break;
  }
  case SOCK_BUF_SIZE_OPT:
    turn_params.sock_buf_size = atoi(value);
    if (turn_params.sock_buf_size <= 0) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "Invalid socket buffer size: %s (must be > 0)\n", value);
      turn_params.sock_buf_size = UR_SERVER_SOCK_BUF_SIZE;
      TURN_LOG_FUNC(TURN_LOG_LEVEL_WARNING, "Using default socket buffer size: %d\n", turn_params.sock_buf_size);
    }
    break;
  case SECURE_STUN_OPT:
    turn_params.secure_stun = get_bool_value(value);
    break;
  case NO_MULTICAST_PEERS_OPT:
    turn_params.no_multicast_peers = get_bool_value(value);
    break;
  case ALLOW_LOOPBACK_PEERS_OPT:
    turn_params.allow_loopback_peers = get_bool_value(value);
    break;
  case STALE_NONCE_OPT:
    turn_params.stale_nonce = get_int_value(value, STUN_DEFAULT_NONCE_EXPIRATION_TIME);
    break;
  case MAX_ALLOCATE_LIFETIME_OPT:
    turn_params.max_allocate_lifetime = get_int_value(value, STUN_DEFAULT_MAX_ALLOCATE_LIFETIME);
    break;
  case CHANNEL_LIFETIME_OPT:
    turn_params.channel_lifetime = get_int_value(value, STUN_DEFAULT_CHANNEL_LIFETIME);
    break;
  case PERMISSION_LIFETIME_OPT:
    turn_params.permission_lifetime = get_int_value(value, STUN_DEFAULT_PERMISSION_LIFETIME);
    break;
  case MAX_ALLOCATE_TIMEOUT_OPT:
    TURN_MAX_ALLOCATE_TIMEOUT = atoi(value);
    TURN_MAX_ALLOCATE_TIMEOUT_STUN_ONLY = atoi(value);
    break;
  case DTLS_HALF_OPEN_TIMEOUT_OPT: {
    int t = atoi(value);
    if (t < 1) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_WARNING, "WARNING: dtls-half-open-timeout must be >= 1, using default %d\n",
                    TURN_DTLS_HALF_OPEN_TIMEOUT);
    } else {
      TURN_DTLS_HALF_OPEN_TIMEOUT = t;
    }
  } break;
  case DRAIN_MIN_ALLOCATIONS_OPT: {
    int dma = get_int_value(value, 0);
    if (dma < 0) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_WARNING, "WARNING: negative drain-min-allocations value %d ignored, using 0\n", dma);
      dma = 0;
    }
    turn_params.drain_min_allocations = (size_t)dma;
  } break;
  case 'S':
    turn_params.stun_only = get_bool_value(value);
    break;
  case NO_STUN_OPT:
    turn_params.no_stun = get_bool_value(value);
    break;
  case 'L':
    add_listener_addr(value);
    break;
  case 'E':
    add_relay_addr(value);
    break;
  case 'X':
    if (value) {
      char *div = strchr(value, '/');
      if (div) {
        char *nval = turn_strdup(value);
        div = strchr(nval, '/');
        div[0] = 0;
        ++div;
        ioa_addr apub, apriv;
        if (make_ioa_addr((const uint8_t *)nval, 0, &apub) < 0) {
          TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "-X : Wrong address format: %s\n", nval);
        } else {
          if (make_ioa_addr((const uint8_t *)div, 0, &apriv) < 0) {
            TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "-X : Wrong address format: %s\n", div);
          } else {
            ioa_addr_add_mapping(&apub, &apriv);
            if (check_new_ip_list_range(div) == 0 && add_ip_list_range(div, NULL, &turn_params.ip_whitelist) == 0) {
              TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "Whitelisting external-ip private part: %s\n", div);
            }
          }
        }
        free(nval);
      } else {
        if (turn_params.external_ip) {
          TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "You cannot define external IP more than once in the configuration\n");
        } else {
          turn_params.external_ip =
              (ioa_addr *)allocate_super_memory_engine(turn_params.listener.ioa_eng, sizeof(ioa_addr));
          if (make_ioa_addr((const uint8_t *)value, 0, turn_params.external_ip) < 0) {
            TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "-X : Wrong address format: %s\n", value);
            free(turn_params.external_ip);
            turn_params.external_ip = NULL;
          }
        }
      }
    }
    break;
  case 'v':
    if (turn_params.verbose != TURN_VERBOSE_EXTRA) {
      if (get_bool_value(value)) {
        turn_params.verbose = TURN_VERBOSE_NORMAL;
      } else {
        turn_params.verbose = TURN_VERBOSE_NONE;
      }
    }
    break;
  case 'V':
    if (get_bool_value(value)) {
      turn_params.verbose = TURN_VERBOSE_EXTRA;
    }
    break;
  case 'o':
    turn_params.turn_daemon = get_bool_value(value);
    break;
  case 'a':
    if (get_bool_value(value)) {
      turn_params.ct = TURN_CREDENTIALS_LONG_TERM;
      use_lt_credentials = 1;
      use_ltc = 1;
    } else {
      turn_params.ct = TURN_CREDENTIALS_UNDEFINED;
      use_lt_credentials = 0;
    }
    break;
  case 'z':
    if (!get_bool_value(value)) {
      turn_params.ct = TURN_CREDENTIALS_UNDEFINED;
      anon_credentials = 0;
    } else {
      turn_params.ct = TURN_CREDENTIALS_NONE;
      anon_credentials = 1;
    }
    break;
  case DEPRECATED_NO_SOFTWARE_ATTRIBUTE_OPT:
    turn_params.software_attribute = !(bool)get_bool_value(value);
    break;
  case SOFTWARE_ATTRIBUTE_OPT:
    turn_params.software_attribute = (bool)get_bool_value(value);
    break;
  case 'f':
    turn_params.fingerprint = get_bool_value(value);
    break;
  case 'u':
    /* A dropped --user leaves users_number at 0 and startup then selects
     * TURN_CREDENTIALS_NONE when --lt-cred-mech was not set explicitly. */
    if (add_static_user_account(value) < 0) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "CONFIG: cannot add static user account\n");
      exit(-1);
    }
    break;
  case 'b': {
#if defined(TURN_NO_SQLITE)
    TURN_LOG_FUNC(
        TURN_LOG_LEVEL_WARNING,
        "WARNING: Options -b, --userdb and --db are not supported because SQLite is not supported in this build.\n");
#else
    STRCPY(turn_params.default_users_db.persistent_users_db.userdb, value);
    turn_params.default_users_db.userdb_type = TURN_USERDB_TYPE_SQLITE;
#endif
  } break;
#if !defined(TURN_NO_PQ)
  case 'e':
    STRCPY(turn_params.default_users_db.persistent_users_db.userdb, value);
    turn_params.default_users_db.userdb_type = TURN_USERDB_TYPE_PQ;
    break;
#endif
#if !defined(TURN_NO_MYSQL)
  case 'M':
    STRCPY(turn_params.default_users_db.persistent_users_db.userdb, value);
    turn_params.default_users_db.userdb_type = TURN_USERDB_TYPE_MYSQL;
    break;
#endif
#if !defined(TURN_NO_MONGO)
  case 'J':
    STRCPY(turn_params.default_users_db.persistent_users_db.userdb, value);
    turn_params.default_users_db.userdb_type = TURN_USERDB_TYPE_MONGO;
    break;
#endif
#if !defined(TURN_NO_HIREDIS)
  case 'N':
    STRCPY(turn_params.default_users_db.persistent_users_db.userdb, value);
    turn_params.default_users_db.userdb_type = TURN_USERDB_TYPE_REDIS;
    break;
  case 'O':
    STRCPY(turn_params.redis_statsdb.connection_string, value);
    turn_params.use_redis_statsdb = true;
    break;
#endif
  case PROMETHEUS_OPT:
    turn_params.prometheus = true;
    break;
  case PROMETHEUS_PORT_OPT:
    turn_params.prometheus_port = get_port_value(value);
    break;
  case PROMETHEUS_ADDRESS_OPT:
    STRCPY(turn_params.prometheus_address, value);
    if (!turn_params.prometheus_address[0]) {
      addr_set_any(&turn_params.prometheus_addr);
    } else if (make_ioa_addr((const uint8_t *)value, 0, &turn_params.prometheus_addr) < 0) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "Cannot set prometheus address: %s\n", value);
      memset(&turn_params.prometheus_addr, 0, sizeof(turn_params.prometheus_addr));
    }
    break;
  case PROMETHEUS_PATH_OPT:
    STRCPY(turn_params.prometheus_path, value);
    break;
  case PROMETHEUS_ENABLE_USERNAMES_OPT:
    turn_params.prometheus_username_labels = true;
    break;
  case PROMETHEUS_TLS_OPT:
    turn_params.prometheus_tls = get_bool_value(value);
    if (turn_params.prometheus_tls) {
      /* Serving the metrics endpoint over TLS implies enabling the exporter,
       * so --prometheus-tls alone is enough (no separate --prometheus needed). */
      turn_params.prometheus = true;
    }
    break;
  case PROMETHEUS_CERT_OPT:
    STRCPY(turn_params.prometheus_cert_file, value);
    break;
  case PROMETHEUS_KEY_OPT:
    STRCPY(turn_params.prometheus_pkey_file, value);
    break;
  case AUTH_SECRET_OPT:
    turn_params.use_auth_secret_with_timestamp = 1;
    use_tltc = 1;
    turn_params.ct = TURN_CREDENTIALS_LONG_TERM;
    use_lt_credentials = 1;
    break;
  case NO_AUTH_PINGS_OPT:
    turn_params.no_auth_pings = 1;
    break;
  case NO_DYNAMIC_IP_LIST_OPT:
    turn_params.no_dynamic_ip_list = 1;
    break;
  case NO_DYNAMIC_REALMS_OPT:
    turn_params.no_dynamic_realms = 1;
    break;
  case STATIC_AUTH_SECRET_VAL_OPT:
    add_to_secrets_list(&turn_params.default_users_db.ram_db.static_auth_secrets, value);
    turn_params.use_auth_secret_with_timestamp = 1;
    use_tltc = 1;
    turn_params.ct = TURN_CREDENTIALS_LONG_TERM;
    use_lt_credentials = 1;
    break;
  case 'r':
    set_default_realm_name(value);
    break;
  case 'q':
    turn_params.user_quota = (vint)atoi(value);
    get_realm(NULL)->options.perf_options.user_quota = atoi(value);
    break;
  case 'Q':
    turn_params.total_quota = (vint)atoi(value);
    get_realm(NULL)->options.perf_options.total_quota = atoi(value);
    break;
  case 's':
    turn_params.max_bps = (band_limit_t)strtoul(value, NULL, 10);
    get_realm(NULL)->options.perf_options.max_bps = (band_limit_t)strtoul(value, NULL, 10);
    TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "%lu bytes per second allowed per session\n",
                  (unsigned long)turn_params.max_bps);
    break;
  case 'B':
    turn_params.bps_capacity = (band_limit_t)strtoul(value, NULL, 10);
    TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "%lu bytes per second allowed, combined server capacity\n",
                  (unsigned long)turn_params.bps_capacity);
    break;
  case CHECK_ORIGIN_CONSISTENCY_OPT:
    turn_params.check_origin = get_bool_value(value);
    break;
  case NO_UDP_OPT:
    turn_params.no_udp = get_bool_value(value);
    break;
  case NO_TCP_OPT:
    turn_params.no_tcp = get_bool_value(value);
    break;
  case NO_EVEN_PORT_OPT:
    turn_params.no_even_port = get_bool_value(value);
    break;
  case NO_UDP_RELAY_OPT:
    turn_params.no_udp_relay = get_bool_value(value);
    break;
  case NO_TCP_RELAY_OPT:
    turn_params.no_tcp_relay = get_bool_value(value);
    break;
  case NO_TLS_OPT:
#if !TLS_SUPPORTED
    turn_params.no_tls = true;
#else
    turn_params.no_tls = get_bool_value(value);
#endif
    break;
  case DTLS_OPT:
#if DTLS_SUPPORTED
    turn_params.dtls = get_bool_value(value);
#else
    turn_params.dtls = false;
    TURN_LOG_FUNC(TURN_LOG_LEVEL_WARNING, "CONFIG: --dtls is ignored: this build has no DTLS support\n");
#endif
    break;
  case CERT_FILE_OPT:
    STRCPY(turn_params.cert_file, value);
    break;
  case RPK_ENABLED_OPT:
    turn_params.rpk_enabled = get_bool_value(value);
    break;
  case CA_FILE_OPT:
    STRCPY(turn_params.ca_cert_file, value);
    break;
  case CRL_FILE_OPT:
    STRCPY(turn_params.crl_file, value);
    break;
  case DH_FILE_OPT:
    STRCPY(turn_params.dh_file, value);
    break;
  case SECRET_KEY_OPT:
    /* An empty path means "no key file", and the MySQL password would be sent without decryption. */
    if (!value || !value[0]) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "CONFIG: --secret-key-file is set, but the file name is empty\n");
      exit(-1);
    }
    STRCPY(turn_params.secret_key_file, value);
    break;
  case PKEY_FILE_OPT:
    STRCPY(turn_params.pkey_file, value);
    break;
  case PKEY_PWD_OPT:
    STRCPY(turn_params.tls_password, value);
    break;
  case ALTERNATE_SERVER_OPT:
    add_alternate_server(value);
    break;
  case AUX_SERVER_OPT:
    add_aux_server(value);
    break;
  case UDP_SELF_BALANCE_OPT:
    turn_params.udp_self_balance = get_bool_value(value);
    break;
  case TLS_ALTERNATE_SERVER_OPT:
    add_tls_alternate_server(value);
    break;
  case TCP_ALTERNATE_SERVER_OPT:
    add_tcp_alternate_server(value);
    break;
  case UDP_ALTERNATE_SERVER_OPT:
    add_udp_alternate_server(value);
    break;
  case ALLOWED_PEER_IPS:
    if (check_new_ip_list_range(value) == 0 && add_ip_list_range(value, NULL, &turn_params.ip_whitelist) == 0) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "White listing: %s\n", value);
    } else {
      /* Fail closed: a malformed allowed-peer-ips entry must abort startup so the operator
         notices, instead of silently leaving the intended whitelist incomplete. */
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR,
                    "Aborting: invalid allowed-peer-ip value %s. Use IP or IP-IP range (CIDR is not supported).\n",
                    value);
      exit(-1);
    }
    break;
  case DENIED_PEER_IPS:
    if (check_new_ip_list_range(value) == 0 && add_ip_list_range(value, NULL, &turn_params.ip_blacklist) == 0) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "Black listing: %s\n", value);
    } else {
      /* Fail closed: a malformed denied-peer-ips entry would otherwise leave intended
         blocks unenforced, exposing internal targets (SSRF-via-TURN). */
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR,
                    "Aborting: invalid denied-peer-ip value %s. Use IP or IP-IP range (CIDR is not supported).\n",
                    value);
      exit(-1);
    }
    break;
  case CIPHER_LIST_OPT:
    STRCPY(turn_params.cipher_list, value);
    break;
  case PIDFILE_OPT:
    STRCPY(turn_params.pidfile, value);
    break;
  case ACME_REDIRECT_OPT:
    STRCPY(turn_params.acme_redirect, value);
    break;
  case 'C':
    if (value && *value) {
      turn_params.rest_api_separator = *value;
    }
    break;
  case LOG_BINDING_OPT:
    turn_params.log_binding = get_bool_value(value);
    break;
  case NO_RFC5780: // DEPRECATED, see below
    break;
  case ENABLE_RFC5780:
    turn_params.rfc5780 = true;
    break;
  case STUN_BACKWARD_COMPATIBILITY_OPT:
    turn_params.stun_backward_compatibility = get_bool_value(value);
    break;
  case RFC5766_CHANNEL_NUMBERS_OPT:
    turn_params.rfc5766_channel_numbers = get_bool_value(value);
    break;
  case RESPONSE_ORIGIN_ONLY_WITH_RFC5780_OPT:
    break;
  case RESPOND_HTTP_UNSUPPORTED_OPT:
    turn_params.respond_http_unsupported = get_bool_value(value);
    break;
  case DROP_INVALID_PACKETS_LOG_OPT:
    turn_params.drop_invalid_packets_log = get_bool_value(value);
    break;
  case EBPF_FILTER_OPT:
    turn_params.ebpf_required = value && strcmp(value, "required") == 0;
    turn_params.ebpf_observe_only = value && strcmp(value, "observe") == 0;
    if (!turn_params.ebpf_required && !turn_params.ebpf_observe_only && value && *value &&
        strcmp(value, "enabled") != 0) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "--ebpf-filter expects enabled, required, or observe\n");
      exit(1);
    }
    turn_params.ebpf_filter = true;
    break;
  case EBPF_DENY_SOURCE_PORT_OPT:
    turn_set_ebpf_source_ports(value);
    break;
#if defined(__linux__)
  case UDP_RECVMMSG_OPT:
    turn_params.udp_recvmmsg = get_bool_value(value);
    break;
  case UDP_RECVMMSG_LOG_OPT:
    turn_params.udp_recvmmsg_log = get_bool_value(value);
    break;
  case UDP_SENDMMSG_LOG_OPT:
    turn_params.udp_sendmmsg_log = get_bool_value(value);
    break;
  case UDP_GSO_OPT:
    turn_params.udp_gso = get_bool_value(value);
    break;
#endif
  case OPT_MULTIPLEX_PEER:
    turn_params.multiplex_peer = true;
    break;
  case OPT_MULTIPLEX_PEER_PORT: {
    const long parsed_port = strtol(value, NULL, 10);
    if (parsed_port <= 0 || parsed_port > 65000) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "--multiplex-peer-port must be 1-65000\n");
      exit(1);
    }
    const uint16_t p = (uint16_t)parsed_port;
    turn_params.multiplex_peer_base_port = p;
    break;
  }
  case OPT_MULTIPLEX_PEER_MAX_PEERS: {
    const long parsed = strtol(value, NULL, 10);
    if (parsed <= 0 || parsed > TURN_MP_PEERS_PER_SESSION_MAX) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "--multiplex-peer-max-peers must be 1-%d\n", TURN_MP_PEERS_PER_SESSION_MAX);
      exit(1);
    }
    turn_params.multiplex_peer_max_peers = (size_t)parsed;
    break;
  }
  case INCLUDE_REASON_STRING_OPT:
    turn_params.include_reason_string = get_bool_value(value);
    break;
  case CPUS_OPT: {
    int cpus = atoi(value);
    if (cpus < 1) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "ERROR: cpus value must be positive\n");
    } else if (cpus > MAX_NUMBER_OF_GENERAL_RELAY_SERVERS) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_WARNING, "WARNING: max number of cpus is %d.\n",
                    MAX_NUMBER_OF_GENERAL_RELAY_SERVERS);
      turn_params.cpus = MAX_NUMBER_OF_GENERAL_RELAY_SERVERS;
      turn_params.cpus_configured = true;
    } else {
      turn_params.cpus = (unsigned long)cpus;
      turn_params.cpus_configured = true;
    }
  } break;
  case RATELIMIT_OPT:
    if (value && !strcasecmp(value, "observe")) {
      turn_params.ratelimit_unauthorized_mode = TURN_RATELIMIT_OBSERVE;
    } else if (value && !strcasecmp(value, "enforce")) {
      turn_params.ratelimit_unauthorized_mode = TURN_RATELIMIT_ENFORCE;
    } else {
      turn_params.ratelimit_unauthorized_mode = get_bool_value(value) ? TURN_RATELIMIT_ENFORCE : TURN_RATELIMIT_OFF;
    }
    TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "Unauthorized response rate-limiting: %s\n",
                  turn_params.ratelimit_unauthorized_mode == TURN_RATELIMIT_ENFORCE   ? "enforce"
                  : turn_params.ratelimit_unauthorized_mode == TURN_RATELIMIT_OBSERVE ? "observe"
                                                                                      : "off");
    break;
  case RATELIMIT_RPS_OPT: {
    int v = get_int_value(value, (int)RATELIMIT_DEFAULT_MAX_REQUESTS_PER_SEC);
    if (v <= 0) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_WARNING, "Invalid --unauthorized-ratelimit-rps=%d (must be > 0); using default %u\n",
                    v, RATELIMIT_DEFAULT_MAX_REQUESTS_PER_SEC);
      v = (int)RATELIMIT_DEFAULT_MAX_REQUESTS_PER_SEC;
    }
    turn_params.ratelimit_unauthorized_requests_per_sec = v;
    TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "Unauthorized rate-limit threshold: %d responses per second\n", v);
  } break;
  case STATELESS_NONCE_OPT:
    turn_params.stateless_nonce = get_bool_value(value);
    TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "Stateless nonce mode is %s\n",
                  turn_params.stateless_nonce ? "enabled" : "disabled");
    break;
  case STATELESS_NONCE_SECRET_OPT:
    if (value && value[0] &&
        turn_derive_stateless_nonce_key((const uint8_t *)value, strlen(value), turn_params.stateless_nonce_key,
                                        sizeof(turn_params.stateless_nonce_key))) {
      turn_params.stateless_nonce_key_set = true;
      if (!turn_params.stateless_nonce) {
        turn_params.stateless_nonce = true;
        TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "Stateless nonce mode is enabled (implied by --stateless-nonce-secret)\n");
      }
      TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "Stateless nonce key derived from the configured secret\n");
    } else {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_WARNING,
                    "Ignoring empty or invalid --stateless-nonce-secret; an ephemeral random key will be used\n");
    }
    break;

  /* these options have been already taken care of before: */
  case 'l':
  case NO_STDOUT_LOG_OPT:
  case SYSLOG_OPT:
  case SIMPLE_LOG_OPT:
  case LOG_MIN_LEVEL_OPT:
  case NEW_LOG_TIMESTAMP_OPT:
  case NEW_LOG_TIMESTAMP_FORMAT_OPT:
  case SYSLOG_FACILITY_OPT:
  case 'c':
  case 'n':
  case 'h':
    break;
  default:
    fprintf(stderr, "\n%s\n", Usage);
    exit(-1);
  }
}

static int parse_arg_string(char *sarg, int *c, char **value) {
  int i = 0;
  char *name = sarg;
  while (*sarg) {
    if ((*sarg == ' ') || (*sarg == '=') || (*sarg == '\t')) {
      *sarg = 0;
      do {
        ++sarg;
      } while ((*sarg == ' ') || (*sarg == '=') || (*sarg == '\t'));
      *value = sarg;
      break;
    }
    ++sarg;
    *value = sarg;
  }

  if (value && *value && **value == '\"') {
    *value += 1;
    size_t len = strlen(*value);
    while (len > 0 && (((*value)[len - 1] == '\n') || ((*value)[len - 1] == '\r') || ((*value)[len - 1] == ' ') ||
                       ((*value)[len - 1] == '\t'))) {
      (*value)[--len] = 0;
    }
    if (len > 0 && (*value)[len - 1] == '\"') {
      (*value)[--len] = 0;
    }
  }

  while (long_options[i].name) {
    if (strcmp(long_options[i].name, name)) {
      ++i;
      continue;
    }
    *c = long_options[i].val;
    return 0;
  }

  return -1;
}

static void read_config_file(int argc, char **argv, int pass) {
  static char config_file[1025] = DEFAULT_CONFIG_FILE;

  if (pass == 0) {

    if (argv) {
      int i = 0;
      for (i = 0; i < argc; i++) {
        if (!strcmp(argv[i], "-c")) {
          if (i < argc - 1) {
            STRCPY(config_file, argv[i + 1]);
          } else {
            TURN_LOG_FUNC(TURN_LOG_LEVEL_WARNING, "Wrong usage of -c option\n");
          }
        } else if (!strcmp(argv[i], "-n")) {
          turn_params.do_not_use_config_file = true;
          config_file[0] = 0;
          return;
        } else if (!strcmp(argv[i], "-h")) {
          printf("\n%s\n", Usage);
          exit(0);
        } else if (!strcmp(argv[i], "--version")) {
          printf("%s\n", TURN_SERVER_VERSION);
          exit(0);
        }
      }
    }
  }

  if (!turn_params.do_not_use_config_file && config_file[0]) {

    FILE *f = NULL;
    char *full_path_to_config_file = NULL;

    full_path_to_config_file = find_config_file(config_file);
    if (full_path_to_config_file) {
      f = fopen(full_path_to_config_file, "r");
    }

    if (f) {

      char sbuf[1025];
      char sarg[1035];
      size_t line_number = 0;

      for (;;) {
        char *s = fgets(sbuf, sizeof(sbuf) - 1, f);
        if (!s) {
          break;
        }
        ++line_number;
        s = skip_blanks(s);
        if (s[0] == '#') {
          continue;
        }
        if (!s[0]) {
          continue;
        }
        size_t slen = strlen(s);

        // strip white-spaces from config file lines end
        while (slen && isspace((unsigned char)s[slen - 1])) {
          s[--slen] = 0;
        }
        if (slen) {
          int c = 0;
          char *value = NULL;
          STRCPY(sarg, s);
          if (parse_arg_string(sarg, &c, &value) < 0) {
            TURN_LOG_FUNC(TURN_LOG_LEVEL_WARNING, "Bad configuration format on line %zu\n", line_number);
          } else if ((pass == 0) && (c == 'l')) {
            set_logfile(value);
          } else if ((pass == 0) && (c == NO_STDOUT_LOG_OPT)) {
            set_no_stdout_log(get_bool_value(value));
          } else if ((pass == 0) && (c == SYSLOG_OPT)) {
            set_log_to_syslog(get_bool_value(value));
          } else if ((pass == 0) && (c == SIMPLE_LOG_OPT)) {
            set_simple_log(get_bool_value(value));
          } else if ((pass == 0) && (c == LOG_MIN_LEVEL_OPT)) {
            set_log_min_level(value);
          } else if ((pass == 0) && (c == NEW_LOG_TIMESTAMP_OPT)) {
            use_new_log_timestamp_format = get_bool_value(value);
          } else if ((pass == 0) && (c == NEW_LOG_TIMESTAMP_FORMAT_OPT)) {
            set_turn_log_timestamp_format(value);
          } else if ((pass == 0) && (c == SYSLOG_FACILITY_OPT)) {
            set_syslog_facility(value);
          } else if ((pass == 1) && (c != 'u')) {
            set_option(c, value);
          } else if ((pass == 2) && (c == 'u')) {
            set_option(c, value);
          }
          if (s[slen - 1] == ';') {
            TURN_LOG_FUNC(TURN_LOG_LEVEL_WARNING, "Configuration line %zu ends with a semicolon\n", line_number);
          }
        }
      }

      fclose(f);

    } else if (pass == 0) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_WARNING,
                    "Cannot find config file: %s. Default and command-line settings will be used.\n", config_file);
    }

    if (full_path_to_config_file) {
      free(full_path_to_config_file);
      full_path_to_config_file = NULL;
    }
  }
}

static int disconnect_database(void) {
  const turn_dbdriver_t *dbd = get_dbdriver();
  if (dbd && dbd->disconnect) {
    dbd->disconnect();
  }
  return 0;
}

/* Options are handled in the order given, so the key has to come first. */
static void turn_require_aes_128_key(bool key_loaded) {
  if (!key_loaded) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "No AES key: set --file-key-path before --password or --verify\n");
    exit(-1);
  }
}

static int adminmain(int argc, char **argv) {
  int c = 0;

  TURNADMIN_COMMAND_TYPE ct = TA_COMMAND_UNKNOWN;

  int is_admin = 0;
  unsigned char generated_key[TURN_AES_128_KEY_SIZE] = {0};
  bool key_loaded = false;

  uint8_t user[STUN_MAX_USERNAME_SIZE + 1] = "\0";
  uint8_t realm[STUN_MAX_REALM_SIZE + 1] = "\0";
  uint8_t pwd[STUN_MAX_PWD_SIZE + 1] = "\0";
  uint8_t secret[AUTH_SECRET_SIZE + 1] = "\0";
  uint8_t origin[STUN_MAX_ORIGIN_SIZE + 1] = "\0";
  perf_options_t po = {(band_limit_t)-1, -1, -1};

  struct uoptions uo;
  uo.u.m = admin_long_options;

  int print_enc_password = 0;
  int print_enc_aes_password = 0;

  while (((c = getopt_long(argc, argv, ADMIN_OPTIONS, uo.u.o, NULL)) != -1)) {
    switch (c) {
    case 'P':
      turn_require_random_bytes(); /* for the salt */
      if (pwd[0]) {
        char result[257];
        generate_new_enc_password((char *)pwd, result);
        printf("%s\n", result);
        exit(0);
      }
      print_enc_password = 1;
      break;
    case 'E':
      print_enc_aes_password = 1;
      break;
    case 'g':
      ct = TA_SET_REALM_OPTION;
      break;
    case 'G':
      ct = TA_LIST_REALM_OPTIONS;
      break;
    case ADMIN_USER_QUOTA_OPT:
      po.user_quota = (vint)atoi(optarg);
      break;
    case ADMIN_TOTAL_QUOTA_OPT:
      po.total_quota = (vint)atoi(optarg);
      break;
    case ADMIN_MAX_BPS_OPT:
      po.max_bps = (vint)atoi(optarg);
      break;
    case 'O':
      ct = TA_ADD_ORIGIN;
      break;
    case 'R':
      ct = TA_DEL_ORIGIN;
      break;
    case 'I':
      ct = TA_LIST_ORIGINS;
      break;
    case 'o':
      STRCPY(origin, optarg);
      break;
    case 'k':
      ct = TA_PRINT_KEY;
      break;
    case 'a':
      ct = TA_UPDATE_USER;
      break;
    case 'd':
      ct = TA_DELETE_USER;
      break;
    case 'A':
      turn_require_random_bytes(); /* for the salt of the stored password */
      ct = TA_UPDATE_USER;
      is_admin = 1;
      break;
    case 'D':
      ct = TA_DELETE_USER;
      is_admin = 1;
      break;
    case 'l':
      ct = TA_LIST_USERS;
      break;
    case 'L':
      ct = TA_LIST_USERS;
      is_admin = 1;
      break;
    case 's':
      ct = TA_SET_SECRET;
      STRCPY(secret, optarg);
      break;
    case 'S':
      ct = TA_SHOW_SECRET;
      break;
    case 'X':
      ct = TA_DEL_SECRET;
      if (optarg) {
        STRCPY(secret, optarg);
      }
      break;
    case DEL_ALL_AUTH_SECRETS_OPT:
      ct = TA_DEL_SECRET;
      break;
#if !defined(TURN_NO_SQLITE)
    case 'b':
      STRCPY(turn_params.default_users_db.persistent_users_db.userdb, optarg);
      turn_params.default_users_db.userdb_type = TURN_USERDB_TYPE_SQLITE;
      break;
#endif
#if !defined(TURN_NO_PQ)
    case 'e':
      STRCPY(turn_params.default_users_db.persistent_users_db.userdb, optarg);
      turn_params.default_users_db.userdb_type = TURN_USERDB_TYPE_PQ;
      break;
#endif
#if !defined(TURN_NO_MYSQL)
    case 'M':
      STRCPY(turn_params.default_users_db.persistent_users_db.userdb, optarg);
      turn_params.default_users_db.userdb_type = TURN_USERDB_TYPE_MYSQL;
      break;
#endif
#if !defined(TURN_NO_MONGO)
    case 'J':
      STRCPY(turn_params.default_users_db.persistent_users_db.userdb, optarg);
      turn_params.default_users_db.userdb_type = TURN_USERDB_TYPE_MONGO;
      break;
#endif
#if !defined(TURN_NO_HIREDIS)
    case 'N':
      STRCPY(turn_params.default_users_db.persistent_users_db.userdb, optarg);
      turn_params.default_users_db.userdb_type = TURN_USERDB_TYPE_REDIS;
      break;
#endif
    case 'u':
      STRCPY(user, optarg);
      if (!is_secure_string((uint8_t *)user, 1)) {
        TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "Wrong user name structure or symbols, choose another name: %s\n", user);
        exit(-1);
      }
      if (!SASLprep((uint8_t *)user)) {
        TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "Wrong user name: %s\n", user);
        exit(-1);
      }
      break;
    case 'r':
      set_default_realm_name(optarg);
      STRCPY(realm, optarg);
      if (!SASLprep((uint8_t *)realm)) {
        TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "Wrong realm: %s\n", realm);
        exit(-1);
      }
      break;
    case 'p':
      STRCPY(pwd, optarg);
      if (!SASLprep((uint8_t *)pwd)) {
        /* Do not log the value: it is the password. */
        TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "Wrong password: contains a character prohibited by RFC 4013\n");
        exit(-1);
      }
      if (print_enc_password) {
        char result[257];
        generate_new_enc_password((char *)pwd, result);
        printf("%s\n", result);
        exit(0);
      }
      if (print_enc_aes_password) {
        turn_require_aes_128_key(key_loaded);
        encrypt_aes_128(pwd, generated_key);
        exit(0);
      }
      break;
    case 'x':
      turn_require_random_bytes();
      generate_aes_128_key(optarg, generated_key);
      exit(0);
      break;
    case 'f':
      if (!turn_load_aes_128_key(optarg, generated_key)) {
        exit(-1);
      }
      key_loaded = true;
      break;
    case 'v':
      turn_require_aes_128_key(key_loaded);
      decrypt_aes_128((char *)optarg, generated_key);
      exit(0);
    case 'h':
      printf("\n%s\n", AdminUsage);
      exit(0);
      break;
    default:
      fprintf(stderr, "\n%s\n", AdminUsage);
      exit(-1);
    }
  }

#if !defined(TURN_NO_SQLITE)
  if (!strlen(turn_params.default_users_db.persistent_users_db.userdb) &&
      (turn_params.default_users_db.userdb_type == TURN_USERDB_TYPE_SQLITE)) {
    strncpy(turn_params.default_users_db.persistent_users_db.userdb, DEFAULT_USERDB_FILE, TURN_LONG_STRING_SIZE);
  }
#endif

  if (ct == TA_COMMAND_UNKNOWN) {
    fprintf(stderr, "\n%s\n", AdminUsage);
    exit(-1);
  }

  argc -= optind;
  argv += optind;

  if (argc != 0) {
    fprintf(stderr, "\n%s\n", AdminUsage);
    exit(-1);
  }

  const int result = adminuser(user, realm, pwd, secret, origin, ct, &po, is_admin);

  disconnect_database();

  return result;
}

static void print_features(unsigned long mfn) {
  TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "Coturn Version %s\n", TURN_SOFTWARE);
  TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "Max number of open files/sockets allowed for this process: %lu\n", mfn);
  mfn = mfn / 2;
  mfn = ((unsigned long)(mfn / 500)) * 500;
  if (mfn < 500) {
    mfn = 500;
  }
  TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO,
                "Due to the open files/sockets limitation, max supported number of TURN Sessions possible is: %lu "
                "(approximately)\n",
                mfn);

  TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "\n\n==== Show him the instruments, Practical Frost: ====\n\n");

  /*
     Frost stepped forward and opened the polished case with a theatrical
     flourish. It was a masterful piece of craftsmanship. As the lid was
     pulled back, the many trays inside lifted and fanned out, displaying
     Glokta’s tools in all their gruesome glory. There were blades of every
     size and shape, needles curved and straight, bottles of oil and acid,
     nails and screws, clamps and pliers, saws, hammers, chisels. Metal, wood
     and glass glittered in the bright lamplight, all polished to mirror
     brightness and honed to a murderous sharpness.
     */

  TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "OpenSSL compile-time version: %s (0x%lx)\n", OPENSSL_VERSION_TEXT,
                OPENSSL_VERSION_NUMBER);

#if !TLS_SUPPORTED
  TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "TLS is not supported\n");
#else
  if (turn_params.enable_tlsv1) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "TLS 1 supported\n");
  }
  if (turn_params.enable_tlsv1_1) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "TLS 1.1 supported\n");
  }
  if (!turn_params.no_tlsv1_2) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "TLS 1.2 supported\n");
  }
  TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "TLS 1.3 supported\n");
#endif

#if !DTLS_SUPPORTED
  TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "DTLS is not supported\n");
#else
  TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "DTLS 1.2 supported\n");
#endif

  TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "TURN/STUN ALPN supported\n");

  if (ENC_ALG_NUM == 0) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "Third-party authorization (oAuth) is not supported\n");
  } else {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "Third-party authorization (oAuth) supported\n");
#if defined(TURN_NO_GCM)
    TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "GCM (AEAD) is not supported\n");
#else
    TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "GCM (AEAD) supported\n");
#endif
  }

#if !defined(TURN_NO_SQLITE)
  TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "SQLite supported, default database location is %s\n", DEFAULT_USERDB_FILE);
#else
  TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "SQLite is not supported\n");
#endif

#if !defined(TURN_NO_HIREDIS)
  TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "Redis supported\n");
#else
  TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "Redis is not supported\n");
#endif

#if !defined(TURN_NO_PQ)
  TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "PostgreSQL supported\n");
#else
  TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "PostgreSQL is not supported\n");
#endif

#if !defined(TURN_NO_MYSQL)
  TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "MySQL supported\n");
#else
  TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "MySQL is not supported\n");
#endif

#if !defined(TURN_NO_MONGO)
  TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "MongoDB supported\n");
#else
  TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "MongoDB is not supported\n");
#endif

  TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "Net Engine: UDP thread per CPU core\n");
}

#if defined(__linux__) || defined(__LINUX__) || defined(__linux) || defined(linux__) || defined(LINUX) ||              \
    defined(__LINUX) || defined(LINUX__)
#include <linux/version.h>
#endif

static void drop_privileges(void) {
#if defined(WINDOWS)
  // TODO: implement it!!!
#else
  const bool change_user = procuserid_set && (procuserid != getuid() || procuserid != geteuid());

  /* Without --proc-group, switch to the primary group of --proc-user. Changing the user alone would leave a server
   * that was started by root running with the root group. */
  if (change_user && !procgroupid_set) {
    procgroupid = procusergroupid;
    procgroupid_set = 1;
    const struct group *gr = getgrgid(procgroupid);
    STRCPY(procgroupname, gr ? gr->gr_name : "?");
  }

  /* The groups have to go first: they cannot be changed any more once the user is unprivileged. */
  if (change_user && setgroups(0, NULL) != 0) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "setgroups: Unable to drop supplementary groups: %s\n", strerror(errno));
    exit(-1);
  }

  if (procgroupid_set) {
    if (getgid() != procgroupid || getegid() != procgroupid) {
      if (setgid(procgroupid) != 0) {
        TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "setgid: Unable to change group privileges: %s\n", strerror(errno));
        exit(-1);
      } else {
        TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "New GID: %s(%lu)\n", procgroupname, (unsigned long)procgroupid);
      }
    } else {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "Keep GID: %s(%lu)\n", procgroupname, (unsigned long)procgroupid);
    }
  }

  if (procuserid_set) {
    if (change_user) {
      if (setuid(procuserid) != 0) {
        TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "setuid: Unable to change user privileges: %s\n", strerror(errno));
        exit(-1);
      } else {
        TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "New UID: %s(%lu)\n", procusername, (unsigned long)procuserid);
      }
    } else {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "Keep UID: %s(%lu)\n", procusername, (unsigned long)procuserid);
    }
  }
#endif
}

static void init_domain(void) {
#if !defined(TURN_NO_GETDOMAINNAME)
  if (getdomainname(turn_params.domain, sizeof(turn_params.domain) - 1) < 0) {
    turn_params.domain[0] = 0;
  } else if (!strcmp(turn_params.domain, "(none)")) {
    turn_params.domain[0] = 0;
  }
#endif
}

/* Extract candidate host strings from a DB connection string into out[],
 * returning the count. Handles the space-separated key=value form used by the
 * redis/mysql/pgsql drivers (host=/ip=/addr=/ipaddr=/hostaddr=) and the
 * scheme://[user[:pass]@]host[:port][,host:port]/path URI form used by mongodb
 * and pgsql URIs. */
static size_t db_extract_hosts(const char *connstr, char out[][TURN_LONG_STRING_SIZE], size_t max) {
  size_t n = 0;
  if (!connstr || !connstr[0]) {
    return 0;
  }

  if (strstr(connstr, "://")) {
    /* URI form */
    const char *p = strstr(connstr, "://") + 3;
    size_t authlen = strcspn(p, "/?"); /* authority ends at first '/' or '?' */
    char auth[TURN_LONG_STRING_SIZE] = {0};
    if (authlen >= sizeof(auth)) {
      authlen = sizeof(auth) - 1;
    }
    memcpy(auth, p, authlen);
    char *at = strrchr(auth, '@'); /* drop any userinfo */
    char *hostlist = at ? at + 1 : auth;
    char *save = NULL;
    for (char *tok = strtok_r(hostlist, ",", &save); tok && n < max; tok = strtok_r(NULL, ",", &save)) {
      char host[TURN_LONG_STRING_SIZE] = {0};
      if (tok[0] == '[') {
        /* [IPv6]:port */
        char *end = strchr(tok, ']');
        if (end) {
          size_t hl = (size_t)(end - (tok + 1));
          if (hl >= sizeof(host)) {
            hl = sizeof(host) - 1;
          }
          memcpy(host, tok + 1, hl);
        }
      } else {
        size_t hl = strcspn(tok, ":"); /* strip :port */
        if (hl >= sizeof(host)) {
          hl = sizeof(host) - 1;
        }
        memcpy(host, tok, hl);
      }
      if (host[0]) {
        STRCPY(out[n], host);
        ++n;
      }
    }
    return n;
  }

  /* key=value form (space-separated) */
  char buf[TURN_LONG_STRING_SIZE] = {0};
  STRCPY(buf, connstr);
  char *save = NULL;
  for (char *tok = strtok_r(buf, " ", &save); tok && n < max; tok = strtok_r(NULL, " ", &save)) {
    char *eq = strchr(tok, '=');
    if (!eq) {
      continue;
    }
    *eq = 0;
    const char *key = tok;
    const char *val = eq + 1;
    if (!strcmp(key, "host") || !strcmp(key, "ip") || !strcmp(key, "addr") || !strcmp(key, "ipaddr") ||
        !strcmp(key, "hostaddr")) {
      if (val[0]) {
        STRCPY(out[n], val);
        ++n;
      }
    }
  }
  return n;
}

/* Best-effort: deny the relay from ever connecting to one of coturn's own
 * database backends, regardless of denied-peer-ip, so the relay cannot be used
 * as an SSRF primitive against the auth/stats DB. */
static void deny_one_db_connstr(const char *label, const char *connstr) {
  char hosts[8][TURN_LONG_STRING_SIZE];
  const size_t n = db_extract_hosts(connstr, hosts, 8);
  if (n == 0) {
    /* No explicit host: the redis/mysql/pgsql drivers then default to loopback,
     * which good_peer_addr() already denies. Remote DBs always carry a host. */
    TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO,
                  "Security: no explicit host in the %s connection string; backend assumed loopback (already "
                  "denied). Add a denied-peer-ip if your database is remote.\n",
                  label);
    return;
  }
  for (size_t i = 0; i < n; ++i) {
    if (add_db_host_to_deny_list(hosts[i], &turn_params.ip_blacklist) == 0) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO,
                    "Security: relay connections to the %s backend are denied (auto denied-peer-ip)\n", label);
    } else {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_WARNING,
                    "Security: could not resolve a %s backend host to auto-deny it; add an explicit denied-peer-ip.\n",
                    label);
    }
  }
}

/* Auto-deny every configured database backend endpoint as a relay peer. */
static void deny_self_db_endpoints(void) {
  const persistent_users_db_t *pudb = &(turn_params.default_users_db.persistent_users_db);
  switch (turn_params.default_users_db.userdb_type) {
  case TURN_USERDB_TYPE_PQ:
    deny_one_db_connstr("PostgreSQL userdb", pudb->userdb);
    break;
  case TURN_USERDB_TYPE_MYSQL:
    deny_one_db_connstr("MySQL userdb", pudb->userdb);
    break;
  case TURN_USERDB_TYPE_MONGO:
    deny_one_db_connstr("MongoDB userdb", pudb->userdb);
    break;
  case TURN_USERDB_TYPE_REDIS:
    deny_one_db_connstr("Redis userdb", pudb->userdb);
    break;
  case TURN_USERDB_TYPE_SQLITE:
  case TURN_USERDB_TYPE_UNKNOWN:
  default:
    break; /* SQLite is a local file -- no network endpoint to deny. */
  }
  if (turn_params.use_redis_statsdb && turn_params.redis_statsdb.connection_string[0]) {
    deny_one_db_connstr("Redis stats DB", turn_params.redis_statsdb.connection_string);
  }
}

int main(int argc, char **argv) {
  int c = 0;

#if defined(OPENSSL_INIT_NO_ATEXIT)
  /* Detached workers may still use OpenSSL when main returns. Suppress
   * automatic cleanup until shutdown joins them (#1633). */
  if (!strstr(argv[0], "turnadmin") && !OPENSSL_init_ssl(OPENSSL_INIT_NO_ATEXIT, NULL)) {
    fprintf(stderr, "ERROR: Cannot initialize OpenSSL without automatic cleanup\n");
    return EXIT_FAILURE;
  }
#endif

  IS_TURN_SERVER = 1;

  TURN_MUTEX_INIT(&turn_params.tls_mutex);

  set_execdir();

  init_super_memory();

  // Read the log options first because some initialization can generate logs
  if (!strstr(argv[0], "turnadmin")) {
    struct uoptions uo;
    uo.u.m = long_options;

    while (((c = getopt_long(argc, argv, OPTIONS, uo.u.o, NULL)) != -1)) {
      switch (c) {
      case 'l':
        set_logfile(optarg);
        break;
      case NO_STDOUT_LOG_OPT:
        set_no_stdout_log(get_bool_value(optarg));
        break;
      case SYSLOG_OPT:
        set_log_to_syslog(get_bool_value(optarg));
        break;
      case SIMPLE_LOG_OPT:
        set_simple_log(get_bool_value(optarg));
        break;
      case LOG_MIN_LEVEL_OPT:
        set_log_min_level(optarg);
        break;
      case NEW_LOG_TIMESTAMP_OPT:
        use_new_log_timestamp_format = get_bool_value(optarg);
        break;
      case NEW_LOG_TIMESTAMP_FORMAT_OPT:
        set_turn_log_timestamp_format(optarg);
        break;
      case SYSLOG_FACILITY_OPT:
        set_syslog_facility(optarg);
        break;
      default:;
      }
    }
  }

  optind = 0;

  init_domain();
  create_default_realm();

  init_turn_server_addrs_list(&turn_params.alternate_servers_list);
  init_turn_server_addrs_list(&turn_params.tls_alternate_servers_list);
  init_turn_server_addrs_list(&turn_params.tcp_alternate_servers_list);
  init_turn_server_addrs_list(&turn_params.udp_alternate_servers_list);
  init_turn_server_addrs_list(&turn_params.aux_servers_list);

  init_listener();
  init_secrets_list(&turn_params.default_users_db.ram_db.static_auth_secrets);
  init_dynamic_ip_lists();

#if !TLS_SUPPORTED
  turn_params.no_tls = true;
#endif

#if !DTLS_SUPPORTED
  turn_params.dtls = false;
#endif

  if (strstr(argv[0], "turnadmin")) {
    return adminmain(argc, argv);
  }

  memset(&turn_params.default_users_db.ram_db, 0, sizeof(ram_users_db_t));
  turn_params.default_users_db.ram_db.static_accounts = ur_string_map_create(free);

  // Zero pass apply the log options.
  read_config_file(argc, argv, 0);

  // First pass read other config options
  read_config_file(argc, argv, 1);

  struct uoptions uo;
  uo.u.m = long_options;

  while (((c = getopt_long(argc, argv, OPTIONS, uo.u.o, NULL)) != -1)) {
    if (c != 'u') {
      set_option(c, optarg);
    }
  }

  // CPU detection and configuration
  if (!turn_params.cpus_configured) {
    unsigned long cpus = get_system_active_number_of_cpus();
    if (cpus > 0) {
      turn_params.cpus = cpus;
    }
  }
  if (turn_params.cpus < DEFAULT_CPUS_NUMBER) {
    turn_params.cpus = DEFAULT_CPUS_NUMBER;
  } else if (turn_params.cpus > MAX_NUMBER_OF_GENERAL_RELAY_SERVERS) {
    turn_params.cpus = MAX_NUMBER_OF_GENERAL_RELAY_SERVERS;
  }

  if (!turn_params.relay_threads_configured) {
    turn_params.general_relay_servers_number = (turnserver_id)turn_params.cpus;
  }

  TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "System cpu num is %lu\n", get_system_number_of_cpus());
  TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "System enable num is %lu\n", get_system_active_number_of_cpus());
  TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "Configured cpu num is %lu\n", turn_params.cpus);

  // Second pass read -u options
  read_config_file(argc, argv, 2);

  {
    const unsigned long mfn = set_system_parameters(1);

    print_features(mfn);
  }

  if (!get_realm(NULL)->options.name[0]) {
    STRCPY(get_realm(NULL)->options.name, turn_params.domain);
  }

  TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "Domain name: %s\n", turn_params.domain);
  TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "Default realm: %s\n", get_realm(NULL)->options.name);

  if (turn_params.acme_redirect[0]) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "ACME redirect URL: %s\n", turn_params.acme_redirect);
  }
  if (turn_params.oauth && turn_params.oauth_server_name[0]) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "oAuth server name: %s\n", turn_params.oauth_server_name);
  }
  if (turn_params.oauth && turn_params.oauth_legacy_mac_key) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_WARNING, "WARNING: --oauth-legacy-mac-key: oAuth MESSAGE-INTEGRITY uses only 16 bytes "
                                          "of the mac_key; RFC 7635 compliant clients will fail to authenticate\n");
  }

  optind = 0;

  while (((c = getopt_long(argc, argv, OPTIONS, uo.u.o, NULL)) != -1)) {
    if (c == 'u') {
      set_option(c, optarg);
    }
  }

  const char *ebpf_mode = !turn_params.ebpf_filter        ? "disabled"
                          : turn_params.ebpf_required     ? "required"
                          : turn_params.ebpf_observe_only ? "observe"
                                                          : "enabled";
  TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "eBPF: configured mode=%s\n", ebpf_mode);
  if (!turn_params.ebpf_filter) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "eBPF: runtime initialization skipped (disabled)\n");
  }
#ifndef TURN_HAVE_EBPF
  else {
    TURN_LOG_FUNC(turn_params.ebpf_required ? TURN_LOG_LEVEL_ERROR : TURN_LOG_LEVEL_WARNING,
                  "eBPF: runtime initialization failed at build support check: this build lacks Linux eBPF support. "
                  "%s. Rebuild with -DWITH_EBPF=ON or ./configure --enable-ebpf.\n",
                  turn_params.ebpf_required ? "Filter required, exiting" : "Continuing without filtering");
    if (turn_params.ebpf_required) {
      exit(1);
    }
  }
#endif

#if defined(__linux__)
  /* udp_sendmmsg is not a user-visible CLI flag; it is derived from the
   * modes that benefit from batched UDP sends. --udp-recvmmsg is on by
   * default (see turn_params initialiser); it provides the begin/end recvmmsg
   * window that multiplex-peer's sendmmsg batching piggybacks on. Operators
   * who want to opt out can pass --udp-recvmmsg=false. */
  turn_params.udp_sendmmsg = turn_params.multiplex_peer;
#endif

  if (turn_params.bps_capacity && !(turn_params.max_bps)) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR,
                  "\nCONFIG ERROR: If you set the --bps-capacity option, then you must set --max-bps options, too.\n");
    exit(-1);
  }

  if (turn_params.no_udp_relay && turn_params.no_tcp_relay) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR,
                  "\nCONFIG ERROR: --no-udp-relay and --no-tcp-relay options cannot be used together.\n");
    exit(-1);
  }

  if (turn_params.no_udp_relay) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "CONFIG: --no-udp-relay: UDP relay endpoints are not allowed.\n");
  }

  if (turn_params.no_tcp_relay) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "CONFIG: --no-tcp-relay: TCP relay endpoints are not allowed.\n");
  }

  if (turn_params.min_port > turn_params.max_port) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "\nCONFIG ERROR: --min-port (%u) must not be greater than --max-port (%u).\n",
                  (unsigned int)turn_params.min_port, (unsigned int)turn_params.max_port);
    exit(-1);
  }

#if !defined(TURN_NO_SQLITE)
  if (!strlen(turn_params.default_users_db.persistent_users_db.userdb) &&
      (turn_params.default_users_db.userdb_type == TURN_USERDB_TYPE_SQLITE)) {
    strncpy(turn_params.default_users_db.persistent_users_db.userdb, DEFAULT_USERDB_FILE, TURN_LONG_STRING_SIZE);
  }
#endif

  argc -= optind;
  argv += optind;

  if (argc > 0) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "CONFIG: Unexpected positional argument\n");
  }

  if (use_lt_credentials && anon_credentials) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "CONFIG: -a and -z options cannot be used together.\n");
    exit(-1);
  }

  if (use_ltc && use_tltc) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_WARNING,
                  "CONFIG: You specified --lt-cred-mech and --use-auth-secret in the same time.\n"
                  "Be aware that you could not mix the username/password and the shared secret based auth methods. \n"
                  "Shared secret overrides username/password based auth method. Check your configuration!\n");
  }

  if (turn_params.allow_loopback_peers) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_WARNING,
                  "CONFIG: allow_loopback_peers opens a possible security vulnerability. Do not use in production!!\n");
    if (cli_password[0] == 0 && use_cli) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR,
                    "CONFIG: allow_loopback_peers and empty cli password cannot be used together.\n");
      exit(-1);
    }
  }

  if (use_cli && cli_password[0] == 0) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "CONFIG: Empty cli-password, and so telnet cli interface is disabled! "
                                        "Please set a non empty cli-password!\n");
    use_cli = false;
  }

  if (!use_lt_credentials && !anon_credentials) {
    if (turn_params.default_users_db.ram_db.users_number) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_WARNING,
                    "CONFIG: you specified long-term user accounts, (-u option) \n	but you did "
                    "not specify the long-term credentials option\n	(-a or --lt-cred-mech option).\n 	I am "
                    "turning --lt-cred-mech ON for you, but double-check your configuration.\n");
      turn_params.ct = TURN_CREDENTIALS_LONG_TERM;
      use_lt_credentials = 1;
    } else {
      turn_params.ct = TURN_CREDENTIALS_NONE;
      use_lt_credentials = 0;
    }
  }

  if (use_lt_credentials) {
    if (!get_realm(NULL)->options.name[0]) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_WARNING,
                    "CONFIG: you did specify the long-term credentials usage\n but you did not specify "
                    "the default realm option (-r option).\n		Check your configuration.\n");
    }
  }

  if (anon_credentials) {
    if (turn_params.default_users_db.ram_db.users_number) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_WARNING,
                    "CONFIG: you specified user accounts, (-u option)	but you also specified the "
                    "anonymous user access option (-z or --no-auth option).	User accounts will be ignored.\n");
      turn_params.ct = TURN_CREDENTIALS_NONE;
      use_lt_credentials = 0;
    }
  }

  if (turn_params.use_auth_secret_with_timestamp) {
    hmackey_t probe = {0};
    /* --use-auth-secret derives an MD5 long-term key per request; without MD5 no user can authenticate. */
    if (!stun_produce_integrity_key_str((const uint8_t *)"u", (const uint8_t *)"r", (const uint8_t *)"p", probe,
                                        SHATYPE_DEFAULT)) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR,
                    "CONFIG: MD5 is unavailable from the OpenSSL providers (FIPS-only configuration?); "
                    "--use-auth-secret cannot authenticate any user\n");
      exit(-1);
    }
  }

  turn_require_random_bytes();

  if (turn_params.secret_key_file[0] && !turn_load_aes_128_key(turn_params.secret_key_file, turn_params.secret_key)) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "CONFIG: --secret-key-file is set, but no key can be read from it\n");
    exit(-1);
  }

  if (use_web_admin && turn_params.no_tls) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_WARNING, "CONFIG: WARNING: web-admin support not compatible with --no-tls option.\n");
    use_web_admin = 0;
  }

  openssl_setup();

  int local_listeners = 0;
  if (!turn_params.listener.addrs_number) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_WARNING, "NO EXPLICIT LISTENER ADDRESS(ES) ARE CONFIGURED\n");
    TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "===========Discovering listener addresses: =========\n");
    const int maddrs = make_local_listeners_list();
    if ((maddrs < 1) || !turn_params.listener.addrs_number) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "%s: Cannot configure any meaningful IP listener address\n", __FUNCTION__);
      fprintf(stderr, "\n%s\n", Usage);
      exit(-1);
    }
    local_listeners = 1;
    TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "=====================================================\n");
    TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "Total: %d 'real' addresses discovered\n", maddrs);
    TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "=====================================================\n");
  }

  if (!turn_params.relays_number) {
    if (!local_listeners && turn_params.listener.addrs_number && turn_params.listener.addrs) {
      size_t la = 0;
      for (la = 0; la < turn_params.listener.addrs_number; la++) {
        if (turn_params.listener.addrs[la]) {
          add_relay_addr(turn_params.listener.addrs[la]);
        }
      }
    }
    if (!turn_params.relays_number) {
      turn_params.default_relays = 1;
      TURN_LOG_FUNC(TURN_LOG_LEVEL_WARNING, "NO EXPLICIT RELAY ADDRESS(ES) ARE CONFIGURED\n");
      TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "===========Discovering relay addresses: =============\n");
      if (make_local_relays_list(0, AF_INET) < 1) {
        make_local_relays_list(1, AF_INET);
      }
      if (make_local_relays_list(0, AF_INET6) < 1) {
        make_local_relays_list(1, AF_INET6);
      }
      TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "=====================================================\n");
      TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "Total: %d relay addresses discovered\n", (int)turn_params.relays_number);
      TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "=====================================================\n");
    }

    if (!turn_params.relays_number) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "%s: You must specify the relay address(es)\n", __FUNCTION__);
      fprintf(stderr, "\n%s\n", Usage);
      exit(-1);
    }
  }

  if (turn_params.external_ip && turn_params.relay_addrs) {
    size_t ir = 0;
    for (ir = 0; ir < turn_params.relays_number; ++ir) {
      if (turn_params.relay_addrs[ir]) {
        const char *sra = (const char *)turn_params.relay_addrs[ir];
        if ((strstr(sra, "127.0.0.1") != sra) && (strstr(sra, "::1") != sra)) {
          ioa_addr ra;
          if (make_ioa_addr((const uint8_t *)sra, 0, &ra) < 0) {
            TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "-X : Wrong address format: %s\n", sra);
          } else if (ra.ss.sa_family == turn_params.external_ip->ss.sa_family) {
            ioa_addr_add_mapping(turn_params.external_ip, &ra);
          }
        }
      }
    }
  }

  if (socket_init()) {
    return -1;
  }

#if defined(WINDOWS)

  // TODO: implement deamon!!! use windows server
#else
  if (turn_params.turn_daemon) {
#if !defined(TURN_HAS_DAEMON)
    const pid_t pid = fork();
    if (pid > 0) {
      exit(0);
    }
    if (pid < 0) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "Cannot start daemon process\n");
      exit(-1);
    }
#else
    if (daemon(1, 0) < 0) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "Cannot start daemon process\n");
      exit(-1);
    }
    reset_rtpprintf();
#endif
  }

  if (turn_params.pidfile[0]) {

    char s[2049];
    FILE *f = fopen(turn_params.pidfile, "w");
    if (f) {
      STRCPY(s, turn_params.pidfile);
    } else {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_WARNING, "Cannot create pid file: %s\n", turn_params.pidfile);

      {
        const char *pfs[] = {"/var/run/turnserver.pid",
                             "/var/spool/turnserver.pid",
                             "/var/turnserver.pid",
                             "/var/tmp/turnserver.pid",
                             "/tmp/turnserver.pid",
                             "turnserver.pid",
                             NULL};
        const char **ppfs = pfs;
        while (*ppfs) {
          f = fopen(*ppfs, "w");
          if (f) {
            STRCPY(s, *ppfs);
            break;
          } else {
            ++ppfs;
          }
        }
      }
    }

    if (f) {
      fprintf(f, "%lu\n", (unsigned long)getpid());
      fclose(f);
      TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "pid file created: %s\n", s);
    }
  }
#endif

  /* Auto-deny coturn's own DB backend endpoints as relay peers (after all
   * config is parsed, before servers bind their copy of the blacklist). */
  deny_self_db_endpoints();

  if (turn_params.ratelimit_unauthorized_mode != TURN_RATELIMIT_OFF) {
    ratelimit_init();
  }

  if (turn_params.stateless_nonce && !turn_params.stateless_nonce_key_set) {
    /* Process-wide ephemeral key for challenge nonces (no
     * --stateless-nonce-secret configured). A restart invalidates outstanding
     * nonces, which just re-triggers the standard 438 re-auth. */
    turn_random_bytes(turn_params.stateless_nonce_key, sizeof(turn_params.stateless_nonce_key));
  }

  setup_server();

#if defined(WINDOWS)
  // TODO: implement it!!! add windows server
#else
  struct event *ev = evsignal_new(turn_params.listener.event_base, SIGUSR2, reload_ssl_certs, NULL);
  event_add(ev, NULL);

  ev = evsignal_new(turn_params.listener.event_base, SIGTERM, shutdown_handler, NULL);
  event_add(ev, NULL);
  ev = evsignal_new(turn_params.listener.event_base, SIGINT, shutdown_handler, NULL);
  event_add(ev, NULL);
  ev = evsignal_new(turn_params.listener.event_base, SIGUSR1, drain_handler, NULL);
  event_add(ev, NULL);
#endif

  drop_privileges();
  start_prometheus_server();

  run_listener_server(&(turn_params.listener));

  shutdown_server();

  disconnect_database();

  return 0;
}

////////// OpenSSL locking ////////////////////////////////////////

#if defined(OPENSSL_THREADS)
static int THREAD_setup(void) { return 1; }

int THREAD_cleanup(void);
int THREAD_cleanup(void) { return 1; }
#endif /* defined(OPENSSL_THREADS) */

static void adjust_key_file_name(char *fn, const char *file_title, int critical) {
  char *full_path_to_file = NULL;

  if (!fn[0]) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "\nERROR: you must set the %s file parameter\n", file_title);
    goto keyerr;
  } else {

    full_path_to_file = find_config_file(fn);
    {
      FILE *f = full_path_to_file ? fopen(full_path_to_file, "r") : NULL;
      if (!f) {
        TURN_LOG_FUNC(TURN_LOG_LEVEL_WARNING, "cannot find %s file: %s (1)\n", file_title, fn);
        goto keyerr;
      } else {
        fclose(f);
      }
    }

    if (!full_path_to_file) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_WARNING, "cannot find %s file: %s (2)\n", file_title, fn);
      goto keyerr;
    }

    strncpy(fn, full_path_to_file, sizeof(turn_params.cert_file) - 1);
    fn[sizeof(turn_params.cert_file) - 1] = 0;

    free(full_path_to_file);
    return;
  }

keyerr:
  if (critical) {
    turn_params.no_tls = true;
    turn_params.dtls = false;
    TURN_LOG_FUNC(TURN_LOG_LEVEL_WARNING, "cannot start TLS and DTLS listeners because %s file is not set properly\n",
                  file_title);
  }
  if (full_path_to_file) {
    free(full_path_to_file);
  }
  return;
}

static void adjust_key_file_names(void) {
  if (turn_params.ca_cert_file[0]) {
    adjust_key_file_name(turn_params.ca_cert_file, "CA", 1);
  }
  if (turn_params.crl_file[0] && turn_params.ca_cert_file[0]) {
    adjust_key_file_name(turn_params.crl_file, "CRL", 1);
  } else if (turn_params.crl_file[0]) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_WARNING, "--CRL-file has no effect without --CA-file\n");
  }
  adjust_key_file_name(turn_params.cert_file, "certificate", 1);
  adjust_key_file_name(turn_params.pkey_file, "private key", 1);
  if (turn_params.dh_file[0]) {
    adjust_key_file_name(turn_params.dh_file, "DH key", 0);
  }
}
static EVP_PKEY *get_dh566(void) {

  unsigned char dh566_p[] = {0x36, 0x53, 0xA8, 0x9C, 0x3C, 0xF1, 0xD1, 0x1B, 0x2D, 0xA2, 0x64, 0xDE, 0x59, 0x3B, 0xE3,
                             0x8C, 0x27, 0x74, 0xC2, 0xBE, 0x9B, 0x6D, 0x56, 0xE7, 0xDF, 0xFF, 0x67, 0x6A, 0xD2, 0x0C,
                             0xE8, 0x9E, 0x52, 0x00, 0x05, 0xB3, 0x53, 0xF7, 0x1C, 0x41, 0xB2, 0xAC, 0x38, 0x16, 0x32,
                             0x3A, 0x8E, 0x90, 0x6C, 0x7E, 0xD1, 0x44, 0xCB, 0xF9, 0x2D, 0x1E, 0x4A, 0x9A, 0x32, 0x81,
                             0x58, 0xE1, 0xE1, 0x17, 0xC1, 0x9C, 0xF1, 0x1E, 0x96, 0x2D, 0x5F};

  //	-----BEGIN DH PARAMETERS-----
  // MEwCRzZTqJw88dEbLaJk3lk744wndMK+m21W59//Z2rSDOieUgAFs1P3HEGyrDgW
  // MjqOkGx+0UTL+S0eSpoygVjh4RfBnPEeli1fAgEF
  //	-----END DH PARAMETERS-----

  unsigned char dh566_g[] = {0x05};

  BIGNUM *p = BN_bin2bn(dh566_p, sizeof(dh566_p), NULL);
  BIGNUM *g = BN_bin2bn(dh566_g, sizeof(dh566_g), NULL);
  if (!p || !g) {
    BN_free(p);
    BN_free(g);
    return NULL;
  }

  OSSL_PARAM_BLD *bld = OSSL_PARAM_BLD_new();
  OSSL_PARAM_BLD_push_BN(bld, "p", p);
  OSSL_PARAM_BLD_push_BN(bld, "g", g);
  OSSL_PARAM *params = OSSL_PARAM_BLD_to_param(bld);
  OSSL_PARAM_BLD_free(bld);
  BN_free(p);
  BN_free(g);

  EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_from_name(NULL, "DH", NULL);
  EVP_PKEY *pkey = NULL;
  EVP_PKEY_fromdata_init(pctx);
  EVP_PKEY_fromdata(pctx, &pkey, EVP_PKEY_KEY_PARAMETERS, params);
  EVP_PKEY_CTX_free(pctx);
  OSSL_PARAM_free(params);
  return pkey;
}

static EVP_PKEY *get_dh1066(void) {

  unsigned char dh1066_p[] = {0x02, 0x0E, 0x26, 0x6F, 0xAA, 0x9F, 0xA8, 0xE5, 0x3F, 0x70, 0x88, 0xF1, 0xA9, 0x29, 0xAE,
                              0x1A, 0x2B, 0xA8, 0x2F, 0xE8, 0xE5, 0x0E, 0x81, 0x78, 0xD7, 0x12, 0x41, 0xDC, 0xE2, 0xD5,
                              0x10, 0x6F, 0x8A, 0x35, 0x23, 0xCE, 0x66, 0x93, 0x67, 0x14, 0xEA, 0x0A, 0x61, 0xD4, 0x43,
                              0x63, 0x5C, 0xDF, 0xDE, 0xF5, 0xB9, 0xC6, 0xB4, 0x8C, 0xBA, 0x1A, 0x25, 0x9F, 0x73, 0x0F,
                              0x1E, 0x1A, 0x97, 0x42, 0x2E, 0x60, 0x9E, 0x4C, 0x3C, 0x70, 0x6A, 0xFB, 0xDD, 0xAA, 0x7A,
                              0x48, 0xA5, 0x1E, 0x87, 0xC8, 0xA3, 0x5E, 0x26, 0x40, 0x1B, 0xDE, 0x08, 0x5E, 0xA2, 0xB8,
                              0xE8, 0x76, 0x43, 0xE8, 0xF1, 0x4B, 0x35, 0x4C, 0x38, 0x92, 0xB9, 0xFF, 0x61, 0xE6, 0x6C,
                              0xBA, 0xF9, 0x16, 0x36, 0x3C, 0x69, 0x2D, 0x57, 0x90, 0x62, 0x8A, 0xD0, 0xD4, 0xFB, 0xB2,
                              0x5A, 0x61, 0x99, 0xA9, 0xE8, 0x93, 0x80, 0xA2, 0xB7, 0xDC, 0xB1, 0x6A, 0xAF, 0xE3};

  //	-----BEGIN DH PARAMETERS-----
  //	MIGMAoGGAg4mb6qfqOU/cIjxqSmuGiuoL+jlDoF41xJB3OLVEG+KNSPOZpNnFOoK
  //	YdRDY1zf3vW5xrSMuholn3MPHhqXQi5gnkw8cGr73ap6SKUeh8ijXiZAG94IXqK4
  //	6HZD6PFLNUw4krn/YeZsuvkWNjxpLVeQYorQ1PuyWmGZqeiTgKK33LFqr+MCAQI=
  //	-----END DH PARAMETERS-----

  unsigned char dh1066_g[] = {0x02};

  BIGNUM *p = BN_bin2bn(dh1066_p, sizeof(dh1066_p), NULL);
  BIGNUM *g = BN_bin2bn(dh1066_g, sizeof(dh1066_g), NULL);
  if (!p || !g) {
    BN_free(p);
    BN_free(g);
    return NULL;
  }

  OSSL_PARAM_BLD *bld = OSSL_PARAM_BLD_new();
  OSSL_PARAM_BLD_push_BN(bld, "p", p);
  OSSL_PARAM_BLD_push_BN(bld, "g", g);
  OSSL_PARAM *params = OSSL_PARAM_BLD_to_param(bld);
  OSSL_PARAM_BLD_free(bld);
  BN_free(p);
  BN_free(g);

  EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_from_name(NULL, "DH", NULL);
  EVP_PKEY *pkey = NULL;
  EVP_PKEY_fromdata_init(pctx);
  EVP_PKEY_fromdata(pctx, &pkey, EVP_PKEY_KEY_PARAMETERS, params);
  EVP_PKEY_CTX_free(pctx);
  OSSL_PARAM_free(params);
  return pkey;
}

static EVP_PKEY *get_dh2066(void) {

  unsigned char dh2066_p[] = {
      0x03, 0x31, 0x77, 0x20, 0x58, 0xA6, 0x69, 0xA3, 0x9D, 0x2D, 0x5E, 0xE0, 0x5C, 0x46, 0x82, 0x0F, 0x9E, 0x80, 0xF0,
      0x00, 0x2A, 0xF9, 0x0F, 0x62, 0x1F, 0x89, 0xCE, 0x7D, 0x2A, 0xFD, 0xC5, 0x9A, 0x7C, 0x6A, 0x60, 0x2C, 0xF1, 0xDD,
      0xD4, 0x4D, 0x6B, 0xCD, 0xE9, 0x95, 0xDB, 0x42, 0x97, 0xBA, 0xE4, 0xAF, 0x41, 0x38, 0x8F, 0x57, 0x31, 0xA4, 0x39,
      0xDD, 0x31, 0xC3, 0x6F, 0x98, 0x0E, 0xE3, 0xB1, 0x43, 0xD1, 0x36, 0xB0, 0x01, 0x28, 0x42, 0x71, 0xD3, 0xB0, 0x36,
      0xA0, 0x47, 0x99, 0x25, 0x9B, 0x32, 0xF5, 0x86, 0xB1, 0x13, 0x5C, 0x24, 0x8D, 0x8D, 0x7F, 0xE2, 0x7F, 0x9A, 0xC1,
      0x52, 0x58, 0xC0, 0x63, 0xAA, 0x00, 0x7C, 0x1F, 0x11, 0xBD, 0xAC, 0x4C, 0x2D, 0xE0, 0xA2, 0x9D, 0x4E, 0x21, 0xE4,
      0x0B, 0xCD, 0x24, 0x92, 0xD2, 0x37, 0x27, 0x84, 0x59, 0x90, 0x46, 0x2F, 0xD5, 0xB9, 0x27, 0x93, 0x18, 0x88, 0xBD,
      0x91, 0x5B, 0x87, 0x55, 0x56, 0xD8, 0x1B, 0xE4, 0xCF, 0x1C, 0xAA, 0xBC, 0xCF, 0x80, 0x1E, 0x35, 0x2D, 0xB1, 0xBC,
      0x35, 0x31, 0x92, 0x62, 0x3C, 0x91, 0x8D, 0x62, 0xDA, 0xCF, 0x83, 0x63, 0x12, 0x4B, 0x30, 0x80, 0xEE, 0x82, 0x3C,
      0x2C, 0xD2, 0x17, 0x13, 0x1F, 0xF9, 0x62, 0x33, 0x5C, 0x63, 0xD8, 0x75, 0x5B, 0xAA, 0x16, 0x5A, 0x36, 0x49, 0x17,
      0x77, 0xB7, 0x74, 0xBD, 0x3E, 0x3F, 0x98, 0x20, 0x59, 0x5E, 0xC7, 0x72, 0xE8, 0xA3, 0x89, 0x21, 0xB4, 0x3C, 0x25,
      0xF4, 0xF4, 0x21, 0x96, 0x5A, 0xA6, 0x77, 0xFF, 0x2C, 0x3A, 0xFC, 0x98, 0x5F, 0xC1, 0xBF, 0x2A, 0xCF, 0xB8, 0x62,
      0x67, 0x23, 0xE8, 0x2F, 0xCC, 0x7B, 0x32, 0x1B, 0x6B, 0x33, 0x67, 0x0A, 0xCB, 0xD0, 0x1F, 0x65, 0xD7, 0x84, 0x54,
      0xF6, 0xF1, 0x88, 0xB5, 0xBB, 0x0C, 0x63, 0x65, 0x34, 0xE4, 0x66, 0x4B};

  //	-----BEGIN DH PARAMETERS-----
  // MIIBCgKCAQMDMXcgWKZpo50tXuBcRoIPnoDwACr5D2Ific59Kv3FmnxqYCzx3dRN
  // a83pldtCl7rkr0E4j1cxpDndMcNvmA7jsUPRNrABKEJx07A2oEeZJZsy9YaxE1wk
  // jY1/4n+awVJYwGOqAHwfEb2sTC3gop1OIeQLzSSS0jcnhFmQRi/VuSeTGIi9kVuH
  // VVbYG+TPHKq8z4AeNS2xvDUxkmI8kY1i2s+DYxJLMIDugjws0hcTH/liM1xj2HVb
  // qhZaNkkXd7d0vT4/mCBZXsdy6KOJIbQ8JfT0IZZapnf/LDr8mF/BvyrPuGJnI+gv
  // zHsyG2szZwrL0B9l14RU9vGItbsMY2U05GZLAgEF
  //	-----END DH PARAMETERS-----

  unsigned char dh2066_g[] = {0x05};

  BIGNUM *p = BN_bin2bn(dh2066_p, sizeof(dh2066_p), NULL);
  BIGNUM *g = BN_bin2bn(dh2066_g, sizeof(dh2066_g), NULL);
  if (!p || !g) {
    BN_free(p);
    BN_free(g);
    return NULL;
  }

  OSSL_PARAM_BLD *bld = OSSL_PARAM_BLD_new();
  OSSL_PARAM_BLD_push_BN(bld, "p", p);
  OSSL_PARAM_BLD_push_BN(bld, "g", g);
  OSSL_PARAM *params = OSSL_PARAM_BLD_to_param(bld);
  OSSL_PARAM_BLD_free(bld);
  BN_free(p);
  BN_free(g);

  EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_from_name(NULL, "DH", NULL);
  EVP_PKEY *pkey = NULL;
  EVP_PKEY_fromdata_init(pctx);
  EVP_PKEY_fromdata(pctx, &pkey, EVP_PKEY_KEY_PARAMETERS, params);
  EVP_PKEY_CTX_free(pctx);
  OSSL_PARAM_free(params);
  return pkey;
}

static int pem_password_func(char *buf, int size, int rwflag, void *password) {
  UNUSED_ARG(rwflag);

  strncpy(buf, (char *)(password), size);
  buf[size - 1] = 0;
  return (strlen(buf));
}

static int ServerALPNCallback(SSL *ssl, const unsigned char **out, unsigned char *outlen, const unsigned char *in,
                              unsigned int inlen, void *arg) {

  UNUSED_ARG(ssl);
  UNUSED_ARG(arg);

  const unsigned char sa_len = (unsigned char)strlen(STUN_ALPN);
  const unsigned char ta_len = (unsigned char)strlen(TURN_ALPN);
  const unsigned char ha_len = (unsigned char)strlen(HTTP_ALPN);

  int found_http = 0;

  const unsigned char *ptr = in;
  while (ptr < (in + inlen)) {
    const unsigned char current_len = *ptr;
    if (ptr + 1 + current_len > in + inlen) {
      break;
    }
    if ((!turn_params.no_stun) && (current_len == sa_len) && (memcmp(ptr + 1, STUN_ALPN, sa_len) == 0)) {
      *out = ptr + 1;
      *outlen = sa_len;
      SSL_set_app_data(ssl, STUN_ALPN);
      return SSL_TLSEXT_ERR_OK;
    }
    if ((!turn_params.stun_only) && (current_len == ta_len) && (memcmp(ptr + 1, TURN_ALPN, ta_len) == 0)) {
      *out = ptr + 1;
      *outlen = ta_len;
      SSL_set_app_data(ssl, TURN_ALPN);
      return SSL_TLSEXT_ERR_OK;
    }
    if ((use_web_admin || turn_params.respond_http_unsupported) && (current_len == ha_len) &&
        (memcmp(ptr + 1, HTTP_ALPN, ha_len) == 0)) {
      *out = ptr + 1;
      *outlen = ha_len;
      SSL_set_app_data(ssl, HTTP_ALPN);
      found_http = 1;
    }
    ptr += 1 + current_len;
  }

  if (found_http) {
    return SSL_TLSEXT_ERR_OK;
  }

  /* RFC 7301 Section 3.2: no protocol in common requires a fatal no_application_protocol alert. */
  return SSL_TLSEXT_ERR_ALERT_FATAL;
}

/* Returns false if the file has no list. No client certificate is accepted then. */
static bool load_crl_file(SSL_CTX *ctx) {
  X509_STORE *store = SSL_CTX_get_cert_store(ctx);
  X509_LOOKUP *lookup = X509_STORE_add_lookup(store, X509_LOOKUP_file());

  X509_STORE_set_flags(store, X509_V_FLAG_CRL_CHECK | X509_V_FLAG_CRL_CHECK_ALL);

  return lookup && X509_load_crl_file(lookup, turn_params.crl_file, X509_FILETYPE_PEM) > 0;
}

static void set_ctx(SSL_CTX **out, const char *protocol, const SSL_METHOD *method) {
  SSL_CTX *ctx = SSL_CTX_new(method);
  int err = 0;
  SSL_CTX_set_alpn_select_cb(ctx, ServerALPNCallback, NULL);
  SSL_CTX_set_default_passwd_cb_userdata(ctx, turn_params.tls_password);
  SSL_CTX_set_default_passwd_cb(ctx, pem_password_func);

  if (!(turn_params.cipher_list[0])) {
    strncpy(turn_params.cipher_list, DEFAULT_CIPHER_LIST, TURN_LONG_STRING_SIZE);
    assert(strlen(DEFAULT_CIPHER_LIST) < TURN_LONG_STRING_SIZE);
#if defined(DEFAULT_CIPHERSUITES)
    strncat(turn_params.cipher_list, ":", TURN_LONG_STRING_SIZE - strlen(turn_params.cipher_list) - 1);
    strncat(turn_params.cipher_list, DEFAULT_CIPHERSUITES, TURN_LONG_STRING_SIZE - strlen(turn_params.cipher_list) - 1);
#endif
  }

  SSL_CTX_set_cipher_list(ctx, turn_params.cipher_list);
  SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
  SSL_CTX_set_ciphersuites(ctx, turn_params.cipher_list);

  if (!SSL_CTX_use_certificate_chain_file(ctx, turn_params.cert_file)) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "%s: ERROR: no certificate found\n", protocol);
    err = 1;
  }

  if (!SSL_CTX_use_PrivateKey_file(ctx, turn_params.pkey_file, SSL_FILETYPE_PEM)) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR,
                  "%s: ERROR: no valid private key found, or invalid private key password provided\n", protocol);
    err = 1;
  }
  if (!SSL_CTX_check_private_key(ctx)) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "%s: ERROR: invalid private key\n", protocol);
    err = 1;
  }

  if (turn_params.ca_cert_file[0]) {

    if (!SSL_CTX_load_verify_locations(ctx, turn_params.ca_cert_file, NULL)) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "Cannot load CA from file: %s\n", turn_params.ca_cert_file);
      err = 1;
    }

    SSL_CTX_set_client_CA_list(ctx, SSL_load_client_CA_file(turn_params.ca_cert_file));

    if (turn_params.crl_file[0] && !load_crl_file(ctx)) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "Cannot load CRL from file: %s\n", turn_params.crl_file);
      err = 1;
    }

    /* Set to require peer (client) certificate verification */
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT | SSL_VERIFY_CLIENT_ONCE, NULL);

    /* Set the verification depth to 9 */
    SSL_CTX_set_verify_depth(ctx, 9);

    /* OpenSSL refuses to resume a session with a client certificate if this is not set. */
    static const unsigned char session_id_context[] = "turnserver";
    SSL_CTX_set_session_id_context(ctx, session_id_context, sizeof(session_id_context) - 1);

  } else {
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
  }

#if !defined(OPENSSL_NO_EC) && defined(OPENSSL_EC_NAMED_CURVE)
  { // Elliptic curve algorithms:
    int nid = 0;
    int set_auto_curve = 0;

    char *curve_name = turn_params.ec_curve_name;

    if (!(curve_name[0])) {
#if !SSL_SESSION_ECDH_AUTO_SUPPORTED
      curve_name = DEFAULT_EC_CURVE_NAME;
#endif
      set_auto_curve = 1;
    }

    if (curve_name[0]) {
      {
        nid = OBJ_sn2nid(curve_name);
        if (nid == 0) {
          TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "unknown curve name: %s\n", curve_name);
          curve_name = DEFAULT_EC_CURVE_NAME;
          set_auto_curve = 1;
        }
      }

      {
        if (SSL_CTX_set1_groups_list(ctx, curve_name) != 1) {
          TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "%s: ERROR: set EC curve '%s' failed\n", __FUNCTION__, curve_name);
          set_auto_curve = 1;
        }
      }
    }

    if (set_auto_curve) {
      set_auto_curve = 0;
    }
  }
#endif

  { // DH algorithms:

    EVP_PKEY *dh = NULL;
    if (turn_params.dh_file[0]) {
      FILE *paramfile = fopen(turn_params.dh_file, "r");
      if (!paramfile) {
        TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "Cannot open DH file: %s\n", strerror(errno));
      } else {
        OSSL_DECODER_CTX *dctx =
            OSSL_DECODER_CTX_new_for_pkey(&dh, "PEM", NULL, "DH", EVP_PKEY_KEY_PARAMETERS, NULL, NULL);
        if (dctx) {
          if (!OSSL_DECODER_from_fp(dctx, paramfile)) {
            dh = NULL;
          }
          OSSL_DECODER_CTX_free(dctx);
        }
        fclose(paramfile);
        if (dh) {
          turn_params.dh_key_size = DH_CUSTOM;
        }
      }
    }

    if (!dh) {
      if (turn_params.dh_key_size == DH_566) {
        dh = get_dh566();
      } else if (turn_params.dh_key_size == DH_1066) {
        dh = get_dh1066();
      } else {
        dh = get_dh2066();
      }
    }

    if (!dh) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "%s: ERROR: cannot allocate DH suite\n", __FUNCTION__);
      err = 1;
    } else {
      if (1 != SSL_CTX_set0_tmp_dh_pkey(ctx, dh)) {
        TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "%s: ERROR: cannot set DH\n", __FUNCTION__);
        err = 1;
      }
      // No EVP_PKEY_free: SSL_CTX_set0_tmp_dh_pkey always takes ownership
    }
  }

  {
    int op = 0;

#if defined(SSL_OP_NO_SSLv2)
    op |= SSL_OP_NO_SSLv2;
#endif

#if defined(SSL_OP_NO_SSLv3)
    op |= SSL_OP_NO_SSLv3;
#endif

#if defined(SSL_OP_CIPHER_SERVER_PREFERENCE)
    op |= SSL_OP_CIPHER_SERVER_PREFERENCE;
#endif

#if defined(SSL_OP_SINGLE_DH_USE)
    op |= SSL_OP_SINGLE_DH_USE;
#endif

#if defined(SSL_OP_SINGLE_ECDH_USE)
    op |= SSL_OP_SINGLE_ECDH_USE;
#endif

    SSL_CTX_set_options(ctx, op);
  }

  if (*out == NULL) {
    // Always initialize, even if issues were encountered
    *out = ctx;
  } else if (!err) {
    SSL_CTX_free(*out);
    *out = ctx;
  }

#if OPENSSL_VERSION_NUMBER >= 0x30200010L
  if (turn_params.rpk_enabled) {
    unsigned char cert_type = TLSEXT_cert_type_rpk;
    if (!SSL_CTX_set1_server_cert_type(ctx, &cert_type, 1)) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "Could not enable raw public keys functionality (RFC7250)\n");
    } else {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "Raw Public Keys (RFC7250) enabled!\n");
    }
  }
#endif
}

static void openssl_load_certificates(void);
static void openssl_setup(void) {
  THREAD_setup();
  SSL_load_error_strings();
  OpenSSL_add_ssl_algorithms();

#if !TLS_SUPPORTED
  if (!turn_params.no_tls) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "WARNING: TLS is not supported\n");
    turn_params.no_tls = true;
  }
#endif

  if ((!turn_params.no_tls || turn_params.dtls) && !turn_params.cert_file[0]) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_WARNING, "\nWARNING: certificate file is not specified, I cannot start TLS/DTLS "
                                          "services.\nOnly 'plain' UDP/TCP listeners can be started.\n");
    turn_params.no_tls = true;
    turn_params.dtls = false;
  }

  if ((!turn_params.no_tls || turn_params.dtls) && !turn_params.pkey_file[0]) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_WARNING, "\nWARNING: private key file is not specified, I cannot start TLS/DTLS "
                                          "services.\nOnly 'plain' UDP/TCP listeners can be started.\n");
    turn_params.no_tls = true;
    turn_params.dtls = false;
  }

  if (!turn_params.no_tls || turn_params.dtls) {
    adjust_key_file_names();
  }

  if (turn_params.tls_port_configured && turn_params.no_tls && !turn_params.dtls) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR,
                  "tls-listening-port %d is configured, but the TLS and DTLS listeners are disabled "
                  "(see the messages above). The server will NOT listen on that port. Set valid 'cert' and "
                  "'pkey' files (readable by the turnserver process) to enable TLS/DTLS.\n",
                  (int)turn_params.tls_listener_port);
  }

  openssl_load_certificates();
}

static void openssl_load_certificates(void) {

  print_abs_file_name("", "Certificate", turn_params.cert_file);
  print_abs_file_name("", "Private key", turn_params.pkey_file);

  TURN_MUTEX_LOCK(&turn_params.tls_mutex);
  if (!turn_params.no_tls) {
#if !TLS_SUPPORTED
    TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "ERROR: TLS is not supported.\n");
#else
    set_ctx(&turn_params.tls_ctx, "TLS", TLS_server_method());
    int tls_min_version = TLS1_2_VERSION;
    if (turn_params.enable_tlsv1) {
      tls_min_version = TLS1_VERSION;
    }
    if (turn_params.enable_tlsv1_1) {
      tls_min_version = TLS1_1_VERSION;
    }
    if (turn_params.no_tlsv1_2) {
      tls_min_version = TLS1_3_VERSION;
    }
    if (SSL_CTX_set_min_proto_version(turn_params.tls_ctx, tls_min_version) != 1) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "Cannot set minimum TLS protocol version\n");
      exit(-1);
    }
    TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "TLS cipher suite: %s\n", turn_params.cipher_list);
#endif
  }

  if (turn_params.dtls) {
#if !DTLS_SUPPORTED
    TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "ERROR: DTLS is not supported.\n");
#else
    set_ctx(&turn_params.dtls_ctx, "DTLS", DTLS_server_method());
    if (SSL_CTX_set_min_proto_version(turn_params.dtls_ctx, DTLS1_2_VERSION) != 1) {
      TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "Cannot set minimum DTLS protocol version\n");
      exit(-1);
    }
    setup_dtls_callbacks(turn_params.dtls_ctx);
    TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "DTLS cipher suite: %s\n", turn_params.cipher_list);
#endif
  } else if (!turn_params.no_tls) {
    /* The certificates are usable, so the operator may well have expected the
     * DTLS listeners to come up with the TLS ones. */
    TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "DTLS listeners are not started; use --dtls to start them\n");
  }
  TURN_MUTEX_UNLOCK(&turn_params.tls_mutex);
}

static void reload_ssl_certs(evutil_socket_t sock, short events, void *args) {
  TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "Reloading TLS certificates and keys\n");
  openssl_load_certificates();
  if (turn_params.tls_ctx_update_ev != NULL) {
    event_active(turn_params.tls_ctx_update_ev, EV_READ, 0);
  }

  UNUSED_ARG(sock);
  UNUSED_ARG(events);
  UNUSED_ARG(args);
}

static void shutdown_handler(evutil_socket_t sock, short events, void *args) {
  TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "Terminating on signal %d\n", sock);
  turn_params.stop_turn_server = true;
  /* The listener loop otherwise notices the flag only on its next 5-second loopexit tick. */
  if (turn_params.listener.event_base) {
    event_base_loopbreak(turn_params.listener.event_base);
  }

  UNUSED_ARG(events);
  UNUSED_ARG(args);
}

static void drain_handler(evutil_socket_t sock, short events, void *args) {
  TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "Draining then terminating on signal %d\n", sock);
  enable_drain_mode();

  UNUSED_ARG(events);
  UNUSED_ARG(args);
}

void increment_global_allocation_count(void) {
#ifdef _MSC_VER
#if SIZE_MAX > 0xFFFFFFFFu
  size_t cur_count = (size_t)InterlockedIncrement64((volatile LONG64 *)&global_allocation_count);
#else
  size_t cur_count = (size_t)InterlockedIncrement((volatile LONG *)&global_allocation_count);
#endif
#else
  size_t cur_count = ++global_allocation_count;
#endif
  if (turn_params.verbose > TURN_VERBOSE_NONE) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_DEBUG, "Global turn allocation count incremented, now %zu\n", cur_count);
  }
}

void decrement_global_allocation_count(void) {
  int log_level = TURN_LOG_LEVEL_DEBUG;
  if (turn_params.drain_turn_server) {
    log_level = TURN_LOG_LEVEL_INFO;
  }
#ifdef _MSC_VER
#if SIZE_MAX > 0xFFFFFFFFu
  size_t cur_count = (size_t)InterlockedDecrement64((volatile LONG64 *)&global_allocation_count);
#else
  size_t cur_count = (size_t)InterlockedDecrement((volatile LONG *)&global_allocation_count);
#endif
#else
  size_t cur_count = --global_allocation_count;
#endif
  if (turn_params.drain_turn_server || turn_params.verbose > TURN_VERBOSE_NONE) {
    TURN_LOG_FUNC(log_level, "Global turn allocation count decremented, now %zu\n", cur_count);
  }
}

///////////////////////////////
