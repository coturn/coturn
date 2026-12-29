#
# Dockerfile of coturn/coturn:debian Docker image.
#

ARG debian_ver=trixie




#
# Stage 'dist-coturn' creates Coturn distribution.
#

# https://hub.docker.com/_/debian
FROM debian:${debian_ver}-slim AS dist-coturn

# Install tools for building.
RUN apt-get update \
 && apt-get install -y --no-install-recommends --no-install-suggests \
            autoconf ca-certificates coreutils g++ git libtool make pkg-config \
 && update-ca-certificates

# Build without the user database backends (SQLite, PostgreSQL, MySQL, Redis,
# MongoDB), if `coturn_slim` is `yes`. Prometheus support stays.
ARG coturn_slim=no
ARG WITH_EBPF=AUTO

# Install Coturn build dependencies.
RUN apt-get install -y --no-install-recommends --no-install-suggests \
            libevent-dev \
            libssl-dev \
            libmicrohttpd-dev \
 && if [ "${WITH_EBPF}" = ON ] || \
       { [ "${WITH_EBPF}" = AUTO ] && apt-get -s install -y --no-install-recommends clang bpftool libbpf-dev linux-libc-dev >/dev/null 2>&1; }; then \
        apt-get install -y --no-install-recommends clang bpftool libbpf-dev linux-libc-dev; fi \
 && if [ "${coturn_slim}" != 'yes' ]; then true \
 && apt-get install -y --no-install-recommends --no-install-suggests \
            libpq-dev libmariadb-dev libsqlite3-dev sqlite3 \
            libhiredis-dev \
            libmongoc-dev \
 && true; fi

# Prepare local Coturn sources for building.
COPY CMakeLists.txt \
     configure \
     INSTALL \
     LICENSE \
     make-man.sh Makefile.in \
     postinstall.txt \
     README.turn* \
     /app/
COPY cmake/ /app/cmake/
COPY examples/ /app/examples/
COPY man/ /app/man/
COPY src/ /app/src/
COPY turndb/ /app/turndb/
WORKDIR /app/

# Use Coturn sources from Git if `coturn_git_ref` is specified.
ARG coturn_git_ref=HEAD
ARG coturn_github_url=https://github.com
ARG coturn_github_repo=coturn/coturn

RUN if [ "${coturn_git_ref}" != 'HEAD' ]; then true \
 && rm -rf /app/* \
 && git init \
 && git remote add origin ${coturn_github_url}/${coturn_github_repo} \
 && git fetch --depth=1 origin "${coturn_git_ref}" \
 && git checkout FETCH_HEAD \
 && true; fi

# Build Coturn from sources.
RUN ebpf_flag="" \
 && case "${WITH_EBPF}" in \
        AUTO) ;; \
        ON) ebpf_flag=--enable-ebpf ;; \
        OFF) ebpf_flag=--disable-ebpf ;; \
        *) echo "WITH_EBPF expects AUTO, ON, or OFF" >&2; exit 1 ;; \
    esac \
 && CFLAGS="-O3" ./configure --prefix=/usr ${ebpf_flag} \
                --turndbdir=/var/lib/coturn \
                --disable-rpath \
                --sysconfdir=/etc/coturn \
                # No documentation included to keep image size smaller.
                --mandir=/tmp/coturn/man \
                --docsdir=/tmp/coturn/docs \
                --examplesdir=/tmp/coturn/examples \
 && make

# Install and configure Coturn.
RUN mkdir -p /out/ \
 && DESTDIR=/out make install \
 # Remove redundant files.
 && rm -rf /out/tmp/ \
 # Preserve license file.
 && mkdir -p /out/usr/share/licenses/coturn/ \
 && cp LICENSE /out/usr/share/licenses/coturn/ \
 # Remove default config file.
 && rm -f /out/etc/coturn/turnserver.conf.default

# Install helper tools of Docker image.
COPY docker/coturn/rootfs/ /out/
RUN chmod +x /out/usr/local/bin/docker-entrypoint.sh \
             /out/usr/local/bin/detect-external-ip.sh
RUN ln -s /usr/local/bin/detect-external-ip.sh \
          /out/usr/local/bin/detect-external-ip
RUN chown -R nobody:nogroup /out/var/lib/coturn/




#
# Stage 'runtime' creates final Docker image to use in runtime.
#

# https://hub.docker.com/_/debian
FROM debian:${debian_ver}-slim AS runtime

ARG coturn_slim=no

# Update system packages.
RUN apt-get update \
 && apt-get upgrade -y \
 && apt-get install -y --no-install-recommends --no-install-suggests \
            ca-certificates \
 && update-ca-certificates \
 # Install Coturn dependencies.
 && apt-get install -y --no-install-recommends --no-install-suggests \
            libatomic1 \
            libevent-2.1-7t64 libevent-core-2.1-7t64 libevent-extra-2.1-7t64 \
            libevent-openssl-2.1-7t64 libevent-pthreads-2.1-7t64 \
            libssl3t64 \
            libmicrohttpd12t64 \
 && if [ "${coturn_slim}" != 'yes' ]; then true \
 && apt-get install -y --no-install-recommends --no-install-suggests \
            libpq5 libmariadb3 libsqlite3-0 \
            libhiredis1.1.0 \
            libmongoc-1.0-0t64 \
 && true; fi \
 # Install `dig` tool for `detect-external-ip.sh`.
 && apt-get install -y --no-install-recommends --no-install-suggests \
            dnsutils \
 # Cleanup unnecessary stuff.
 && rm -rf /var/lib/apt/lists/*

# Install Coturn distribution.
COPY --from=dist-coturn /out/ /

# Allow non-root using privileged ports.
RUN apt-get update \
 && if ldd /usr/bin/turnserver 2>&1 | grep -q libbpf; then apt-get install -y --no-install-recommends libbpf1; fi \
 && apt-get install -y --no-install-recommends --no-install-suggests \
            libcap2-bin \
 && setcap CAP_NET_BIND_SERVICE=+ep /usr/bin/turnserver \
 # Cleanup unnecessary stuff.
 && apt-get purge -y --auto-remove \
                  -o APT::AutoRemove::RecommendsImportant=false \
            libcap2-bin \
 && rm -rf /var/lib/apt/lists/*

USER nobody:nogroup

EXPOSE 3478 3478/udp 5349 5349/udp

VOLUME ["/var/lib/coturn"]

ENTRYPOINT ["docker-entrypoint.sh"]

CMD ["--log-file=stdout", "--external-ip=$(detect-external-ip)"]
