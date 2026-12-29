#
# Dockerfile of coturn/coturn:alpine Docker image.
#

ARG alpine_ver=3.24




#
# Stage 'dist-coturn' creates Coturn distribution.
#

# https://hub.docker.com/_/alpine
FROM alpine:${alpine_ver} AS dist-coturn

# Install tools for building.
RUN apk update \
 && apk add --no-cache \
        autoconf ca-certificates coreutils g++ git libtool make \
 && update-ca-certificates

# Build without the user database backends (SQLite, PostgreSQL, MySQL, Redis,
# MongoDB), if `coturn_slim` is `yes`. Prometheus support stays.
ARG coturn_slim=no
ARG WITH_EBPF=AUTO

# Install Coturn build dependencies.
RUN apk add --no-cache \
        linux-headers \
        libevent-dev \
        openssl-dev \
        libmicrohttpd-dev \
 && if [ "${WITH_EBPF}" = ON ] || \
       { [ "${WITH_EBPF}" = AUTO ] && apk add --simulate clang bpftool libbpf-dev pkgconf >/dev/null 2>&1; }; then \
        apk add --no-cache clang bpftool libbpf-dev pkgconf; fi \
 && if [ "${coturn_slim}" != 'yes' ]; then true \
 && apk add --no-cache \
        postgresql-dev mariadb-connector-c-dev sqlite-dev \
        hiredis-dev \
        mongo-c-driver-dev \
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

# https://hub.docker.com/_/alpine
FROM alpine:${alpine_ver} AS runtime

ARG coturn_slim=no

# Update system packages.
RUN apk update \
 && apk upgrade \
 && apk add --no-cache ca-certificates \
 && update-ca-certificates \
 # Install Coturn dependencies.
 && apk add --no-cache \
        libevent \
        libcrypto3 libssl3 \
        libmicrohttpd \
 && if [ "${coturn_slim}" != 'yes' ]; then true \
 && apk add --no-cache \
        libpq mariadb-connector-c sqlite-libs \
        hiredis \
        mongo-c-driver \
 && true; fi \
 # Install `bash` for `docker-entrypoint.sh`.
 && apk add --no-cache \
        bash \
 # Install `dig` tool for `detect-external-ip.sh`.
 && apk add --no-cache \
        bind-tools \
 # Cleanup unnecessary stuff.
 && rm -rf /var/cache/apk/*

# Install Coturn distribution.
COPY --from=dist-coturn /out/ /

# Allow non-root using privileged ports.
RUN if ldd /usr/bin/turnserver 2>&1 | grep -q libbpf; then apk add --no-cache libbpf; fi \
 && apk add --no-cache libcap \
 && setcap CAP_NET_BIND_SERVICE=+ep /usr/bin/turnserver \
 # Cleanup unnecessary stuff.
 && apk del libcap \
 && rm -rf /var/cache/apk/*

USER nobody:nogroup

EXPOSE 3478 3478/udp 5349 5349/udp

VOLUME ["/var/lib/coturn"]

ENTRYPOINT ["docker-entrypoint.sh"]

CMD ["--log-file=stdout", "--external-ip=$(detect-external-ip)"]
