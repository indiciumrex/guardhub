# Old TLS stack for tls_config's lab targets (tls-ssl3, tls-comp, tls-dh1024, tls-dh2048):
# nginx 1.24.0 built with OpenSSL 1.0.2u (December 2019, the last 1.0.2 release), which can
# still serve SSL 3.0, TLS compression and small Diffie-Hellman groups. Current TLS libraries
# cannot. Lab only: the lab network is internal, nothing is published.
# Sources are the official release tarballs, pinned by SHA-256.
FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c AS build
RUN apt-get update && apt-get install -y --no-install-recommends build-essential perl zlib1g-dev libpcre2-dev curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
RUN curl -fsSLo openssl.tar.gz https://www.openssl.org/source/old/1.0.2/openssl-1.0.2u.tar.gz \
    && echo "ecd0c6ffb493dd06707d38b14bb4d8c2288bb7033735606569d8f90f89669d16  openssl.tar.gz" | sha256sum -c - \
    && curl -fsSLo nginx.tar.gz https://nginx.org/download/nginx-1.24.0.tar.gz \
    && echo "77a2541637b92a621e3ee76776c8b7b40cf6d707e69ba53a940283e30ff2f55d  nginx.tar.gz" | sha256sum -c - \
    && tar -xzf openssl.tar.gz && tar -xzf nginx.tar.gz
# Two builds. nginx-comp leaves TLS compression on: nginx itself always sets SSL_OP_NO_COMPRESSION
# (since 1.1.6); sites that still compress run older nginx, Apache with SSLCompression on, or
# other stacks on an old OpenSSL. The patch is checked: the build fails if the line is not there.
RUN set -e; for v in stock comp; do \
      cp -r nginx-1.24.0 ng-$v; cd ng-$v; \
      if [ $v = comp ]; then \
        grep -q 'SSL_CTX_set_options(ssl->ctx, SSL_OP_NO_COMPRESSION);' src/event/ngx_event_openssl.c; \
        sed -i 's/SSL_CTX_set_options(ssl->ctx, SSL_OP_NO_COMPRESSION);/\/* lab: TLS compression left on *\//' src/event/ngx_event_openssl.c; \
        ! grep -q 'SSL_OP_NO_COMPRESSION);' src/event/ngx_event_openssl.c; \
      fi; \
      ./configure --prefix=/etc/nginx --sbin-path=/usr/sbin/nginx-$v --conf-path=/etc/nginx/nginx.conf \
        --pid-path=/tmp/nginx.pid --lock-path=/tmp/nginx.lock --error-log-path=/dev/stderr --http-log-path=/dev/stdout \
        --http-client-body-temp-path=/tmp/cb --http-proxy-temp-path=/tmp/px --http-fastcgi-temp-path=/tmp/fc \
        --http-uwsgi-temp-path=/tmp/uw --http-scgi-temp-path=/tmp/sc \
        --with-http_ssl_module --with-openssl=/src/openssl-1.0.2u --with-openssl-opt="zlib enable-ssl3 enable-ssl3-method" >/dev/null; \
      make -j"$(nproc)" >/dev/null; install -m755 objs/nginx /usr/sbin/nginx-$v; cd ..; \
    done
# DH groups (public parameters, generated at build): 1024 bits (weak) and 2048 bits.
RUN O=/src/openssl-1.0.2u/.openssl/bin/openssl; $O version | grep -q '^OpenSSL 1.0.2u' \
    && $O dhparam -out /dh1024.pem 1024 2>/dev/null && $O dhparam -dsaparam -out /dh2048.pem 2048 2>/dev/null

FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c
COPY --from=build /usr/sbin/nginx-stock /usr/sbin/nginx-comp /usr/sbin/
COPY --from=build /dh1024.pem /dh2048.pem /etc/oldtls/
COPY nginx.conf /etc/nginx/nginx.conf
RUN nginx-stock -V 2>&1 | grep -q 'OpenSSL 1.0.2u' && nginx-comp -V 2>&1 | grep -q 'OpenSSL 1.0.2u'
CMD ["nginx-stock", "-g", "daemon off;"]
