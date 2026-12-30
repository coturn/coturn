# Linux eBPF filtering for UDP listeners

Coturn can attach a socket filter with `SO_ATTACH_BPF` to its client-facing
UDP listeners, including sockets shared with DTLS. Rejected datagrams do
not enter the userspace receive loop. The network stack has already handled
them, so this cannot prevent link saturation or replace upstream filtering.
It leaves TCP, TLS over TCP, peer relay sockets (including multiplexed
relays), other processes and network interfaces alone.

## Build

The build enables eBPF by default on Linux when the build dependencies are
usable. Runtime filtering defaults to off. On Linux, add pkg-config,
libbpf development files (1.0 or newer), Linux UAPI headers, a Clang with
the BPF target and bpftool to the usual build dependencies. For example,
on Debian trixie install `pkg-config libbpf-dev linux-libc-dev clang bpftool`.
Choose one build system in a clean checkout. The following commands require
eBPF support and fail if the build prerequisites are missing.

```sh
cmake -S . -B build -DWITH_EBPF=ON
cmake --build build --parallel --target turnserver
```

```sh
./configure --enable-ebpf
make bin/turnserver
```

Use `-DWITH_EBPF=OFF` or `./configure --disable-ebpf` to compile without
eBPF. CMake uses `-DWITH_EBPF=AUTO` by default.

Clang and bpftool generate a skeleton that embeds the program in turnserver.
The runtime needs libbpf and its dependencies. It needs no compiler,
external BPF object, pinned maps or bpffs mount.

## Start in observation mode

Add these lines to an existing server configuration and restart.

```ini
ebpf-filter=observe
# Optional policy examples. Leave commented unless these ports are unwanted.
#ebpf-deny-source-port=53,123,389,1900,11211,5000-5010
```

| Command line | Effect |
| --- | --- |
| `--ebpf-filter` or `--ebpf-filter=enabled` | Enforce filtering. Warn and continue unfiltered if setup fails. |
| `--ebpf-filter=required` | Enforce filtering. Exit at startup if setup fails. |
| `--ebpf-filter=observe` | Count decisions while passing every datagram. Warn and continue unfiltered if setup fails. |
| `--ebpf-deny-source-port=LIST` | Match comma-separated UDP source ports and inclusive ranges from 1 through 65535. Use no spaces within the list. Repeat to add entries. The default list is empty. |

Omit `ebpf-filter` to leave filtering disabled. If attachment fails
partway through setup, Coturn removes the filters already attached. It exits
if it cannot restore an unfiltered set of listeners.

## What the filter checks

* A UDP payload must have at least four bytes. The source port rule then
  applies to all protocols, including DTLS. NAT can change that port and
  legitimate clients can use any listed port.
* STUN framing must have an aligned body length matching the datagram and
  the STUN magic cookie, with an exception for RFC 3489 compatibility mode.
* ChannelData checks account for UDP padding. Passing this check does not
  establish that a channel is bound.
* With DTLS enabled, recognized DTLS record prefixes pass to userspace.
  Check real client handshakes in observation mode before enforcement.
* Unrecognized framing can be dropped. A plausible header can still pass
  with invalid contents. Coturn continues to validate messages, authenticate
  clients and enforce allocation and peer permissions in userspace.

This filter has no per-client rate limit or session state. Its decisions
are independent of `--drop-invalid-packets`. Observe-only traffic still
undergoes the normal userspace checks.

## Kernel and process permissions

Use a Linux kernel with BPF syscall support (`CONFIG_BPF_SYSCALL`), socket
filters, per-CPU array maps and BPF global data support. Check the running
kernel and policy on each deployment target. On modern systems where
unprivileged BPF is disabled, grant the loader
[CAP_BPF](https://man7.org/linux/man-pages/man7/capabilities.7.html)
(available since Linux 5.8). Older kernels may require broader privileges
or a higher locked-memory limit. Prefer leaving filtering off on those hosts.
A security module, a user namespace or a syscall policy can still deny loading.

Coturn loads and attaches during listener setup, before `--proc-user` and
`--proc-group` take effect. For a root start, use `--proc-user` to switch
to the service account and its primary group. Check that this account can
access the database and logs. Existing sockets and map descriptors remain
open after the switch. Verify metrics after dropping privileges.

## Docker

From the repository root, build either image. Replace `debian` with `alpine`
for the Alpine variant. Both images default to `WITH_EBPF=AUTO` and
include eBPF when the build packages are available and usable. Use
`--build-arg WITH_EBPF=OFF` to omit support or `ON` to require it.

```sh
docker build -f docker/coturn/debian/Dockerfile -t coturn:ebpf .
```

To run the image tests including attachment and privilege drop, use a
local tag in the repository's image namespace. For example on ARM64, run
the following from the repository root. On x86-64 use `platform=linux/amd64`.

```sh
docker tag coturn:ebpf coturn/coturn:ebpf-test
TEST_EBPF=1 make -C docker/coturn test.docker tag=ebpf-test platform=linux/arm64/v8
```

The images normally run as nobody. Adding a capability alone may leave it
ineffective for this user. The examples start as root with a limited set
of capabilities and then drop privileges. `SETUID` and `SETGID` allow the
account switch. Keep `NET_BIND_SERVICE` in the bounding set because the
packaged binary carries this file capability. Use a trusted configuration
with authentication and the correct listening and relay addresses.

On a Linux host, host networking avoids Docker port translation. Supply a
readable `turnserver.conf` in the working directory.

```sh
docker run --rm --network host --user 0:0 --cap-drop ALL \
  --cap-add BPF --cap-add SETUID --cap-add SETGID --cap-add NET_BIND_SERVICE \
  -v "$PWD/turnserver.conf:/etc/coturn/turnserver.conf:ro" \
  coturn:ebpf -c /etc/coturn/turnserver.conf --log-file=stdout \
  --proc-user=nobody --ebpf-filter=observe
```

For a Compose bridge deployment, publish the configured listener and relay
ports one-to-one. This example limits UDP relays to 100 ports. Configure
`external-ip` for the actual public and container relay addresses behind NAT.
Publish additional ports for TLS, DTLS or TCP relays if used.

```yaml
services:
  coturn:
    image: coturn:ebpf
    user: "0:0"
    cap_drop: [ALL]
    cap_add: [BPF, SETUID, SETGID, NET_BIND_SERVICE]
    volumes:
      - ./turnserver.conf:/etc/coturn/turnserver.conf:ro
    ports:
      - "3478:3478/udp"
      - "3478:3478/tcp"
      - "49160-49259:49160-49259/udp"
    command:
      - -c
      - /etc/coturn/turnserver.conf
      - --log-file=stdout
      - --min-port=49160
      - --max-port=49259
      - --proc-user=nobody
      - --ebpf-filter=observe
```

Verify attachment in the logs after starting either example. Check the runtime's
[seccomp profile](https://docs.docker.com/engine/security/seccomp/)
if `bpf()` fails with a permission error. Keep syscall restrictions in
place and review any needed exception with the host administrator.
Avoid privileged containers, unrestricted seccomp and broad `SYS_ADMIN`
grants. No interface administration capability is needed for this socket
filter. Docker Desktop runs Linux containers inside a VM. Kernel support,
capability handling and host networking vary with VM and runtime settings.
Verify attachment and network reachability separately on the target host.

## Verify and roll back

1. The startup log reports `eBPF: configured mode=observe` (or the mode
   you selected, including `disabled`). Check for a separate
   `eBPF: runtime initialized successfully` message with a positive
   listener count. A failure message identifies the setup stage and error.
   Check the new UID and GID when using privilege drop.
   A running process alone does not prove attachment in optional mode.
2. With Prometheus support, enable `--prometheus --prometheus-address=127.0.0.1`
   and check from the server's network namespace.

   ```sh
   curl -fsS http://127.0.0.1:9641/metrics | grep '^turn_ebpf_'
   ```

   | Metric | Interpretation |
   | --- | --- |
   | `turn_ebpf_build_supported` | 1 if the binary includes eBPF support, regardless of kernel permissions |
   | `turn_ebpf_enabled` | 1 while attached |
   | `turn_ebpf_attached_sockets` | Number of attached listener sockets |
   | `turn_ebpf_observe_only` | 1 while attached in observation mode |
   | `turn_ebpf_packets_total{action,reason}` | `pass` for `stun`, `channel_data`, `dtls`. Rejections use `would_drop` or `drop` with `short_packet`, `source_port`, `invalid_stun`, `invalid_channel_data` or `unknown_protocol`. |
   | `turn_ebpf_errors_total{operation}` | Failures during `load`, `attach` or counter `read`. Check for read errors before interpreting flat counters. |

   The eBPF metrics are exported whenever Prometheus is enabled. Builds
   without eBPF report zeros. If runtime setup fails on an eBPF build,
   the enabled gauge stays zero and the matching error counter increments.

3. Exercise normal Binding, allocation, ChannelData and any DTLS flows.
   For an isolated loopback test in a capable Linux checkout, run
   `python3 examples/run_tests_ebpf.py --server build/bin/turnserver --kernel --metrics`.
   Omit `--metrics` for builds without Prometheus.
4. Set `ebpf-filter=enabled` or `ebpf-filter=required` and restart to enforce.
   Confirm the log says `enforcing` and repeat the client tests. To stop
   dropping, restore `ebpf-filter=observe`. For full rollback, remove
   `ebpf-filter` from config and arguments, restart and remove extra BPF
   privileges. Closing the sockets releases their filters.

## Measure the impact

Compare disabled, observation and enforcement runs on an isolated test
network. Keep kernel, network mode, worker count, receive batching and
offered traffic fixed. Use separate client, server and peer hosts when
possible. Repeat with ordinary relay traffic and a controlled mix of
rejections. After warm-up, compare delivered packet rate, allocation
success, latency and packet loss alongside process CPU, host CPU, softirq
time and filter counter deltas. Kernel work can shift outside process CPU.
Check for client or peer saturation before interpreting throughput.

### DigitalOcean benchmark

Tests ran on dedicated NYC1 `c-4` droplets over private IPv4 with Ubuntu
24.04 and four coturn relay threads. The invalid-only tests used a separate
sender and server. Each trial sent malformed 120-byte UDP datagrams with
unrecognized framing for 15 seconds. The table gives medians of three trials
per mode. VM CPU busy is a percentage of all four vCPUs. Process CPU is a
percentage of one vCPU.

| Sender mode | eBPF | Sent packets/s | Server interface packets/s | VM CPU busy | turnserver CPU |
| --- | --- | ---: | ---: | ---: | ---: |
| Paced | Off | 50,000 | 50,000 | 1.90% | 7.43% |
| Paced | Enforcing | 50,000 | 50,000 | 0.11% | 0.00% |
| Unpaced, four senders | Off | 325,658 | 169,429 | 19.30% | 70.45% |
| Unpaced, four senders | Enforcing | 327,671 | 169,443 | 0.45% | 0.07% |

At nearly identical receive rates, enforcement reduced VM CPU busy by 94.2%
in the paced test and 97.7% in the unpaced test. Prometheus counted almost
every datagram recorded at the server interface as an eBPF drop in the
enabled runs. The unpaced server interface received about 52% of the offered
packets in either mode. The receive plateau limits what this test can say
about the filter's maximum throughput.

Relay tests used a third droplet for the peer. The table gives median
end-to-end relayed packets per second across three trials per mode for each
unpaced workload and two trials per mode for the paced mixed workload.
Mixed workloads added STUN Binding requests from a configured denied source
port.

| Relay workload | eBPF off | Observe only | Enforcing |
| --- | ---: | ---: | ---: |
| Unpaced relay only | 57,802 | 58,180 | 56,042 |
| Unpaced relay with source-port probes | 58,069 | 58,521 | 58,071 |
| Paced relay with source-port probes | 32,031 | 32,024 | 32,029 |

The load generator had about 1% CPU idle during unpaced runs. In the paced
mixed runs, median turnserver CPU went from 141.70% with eBPF off to 132.69%
with enforcement, a 6.4% reduction, while enforcement dropped all 90,000
source-port probes in each trial.
