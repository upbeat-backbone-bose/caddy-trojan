# Caddy with this repository's caddy-trojan plugin.
#
# The plugin is compiled from the source tree copied into this image (see the
# COPY below). It is never fetched from the upstream repository: the upstream
# module path is a different repository, so pulling it would silently ship
# upstream code instead of the fixes made here.
#
# The caddy-trojan plugin itself is addressed by this repository's module path
# (github.com/upbeat-backbone-bose/caddy-trojan). The "." replacement points
# xcaddy at the source tree in this image.

FROM golang:1.26.11-alpine AS builder

# Pinned so the image is reproducible instead of tracking whatever caddy
# released most recently at build time.
ARG CADDY_VERSION=v2.11.9

# Set by buildx for the target platform. Empty for a plain "docker build",
# in which case the host architecture is used.
ARG TARGETARCH

COPY . /src
WORKDIR /src

RUN set -e \
    && apk add --no-cache git \
    && go install github.com/caddyserver/xcaddy/cmd/xcaddy@latest \
    && GOOS=linux GOARCH=${TARGETARCH:-$(go env GOARCH)} \
       xcaddy build "${CADDY_VERSION}" --output /caddy \
        --with github.com/upbeat-backbone-bose/caddy-trojan=. \
        --with github.com/caddy-dns/route53 \
        --with github.com/caddy-dns/cloudflare \
        --with github.com/caddy-dns/alidns \
        --with github.com/caddy-dns/vultr \
        --with github.com/caddy-dns/dnspod@fb7cc31cc04c \
        --with github.com/caddy-dns/duckdns \
        --with github.com/caddy-dns/gandi \
        --with github.com/hairyhenderson/caddy-teapot-module \
        --with github.com/caddyserver/transform-encoder \
        --with github.com/mholt/caddy-webdav \
        --with github.com/imgk/caddy-pprof \
    && /caddy version \
    && go version -m /caddy | grep -q 'github.com/upbeat-backbone-bose/caddy-trojan'


FROM alpine AS dist

LABEL maintainer="upbeat-backbone-bose"

# See https://caddyserver.com/docs/conventions#file-locations for details
ENV XDG_CONFIG_HOME=/config
ENV XDG_DATA_HOME=/data

ENV TZ=Asia/Shanghai

COPY --from=builder /caddy /usr/bin/caddy
ADD https://raw.githubusercontent.com/caddyserver/dist/master/config/Caddyfile /etc/caddy/Caddyfile
ADD https://raw.githubusercontent.com/caddyserver/dist/master/welcome/index.html /usr/share/caddy/index.html

# set up nsswitch.conf for Go's "netgo" implementation
# - https://github.com/golang/go/blob/go1.9.1/src/net/conf.go#L194-L275
# - docker run --rm debian:stretch grep '^hosts:' /etc/nsswitch.conf
RUN if [ ! -e /etc/nsswitch.conf ]; then echo 'hosts: files dns' > /etc/nsswitch.conf; fi

RUN set -e \
    && apk upgrade \
    && apk add bash tzdata mailcap \
    && ln -sf /usr/share/zoneinfo/${TZ} /etc/localtime \
    && echo ${TZ} > /etc/timezone \
    && rm -rf /var/cache/apk/*

VOLUME /config
VOLUME /data

EXPOSE 80
EXPOSE 443
EXPOSE 2019

WORKDIR /srv

CMD ["caddy", "run", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"]
