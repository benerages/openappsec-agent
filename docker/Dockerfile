# The open-appsec agent, built from the source in this repository.
#
#   docker build -f docker/Dockerfile -t openappsec-agent .
#
# Not in the image: the two installers in build_system/docker that upstream adds as finished binaries,
# without source (agent intelligence and CrowdSec, both used only with CROWDSEC_ENABLED=true).
#
# Build and result start from the same Alpine release, so the libraries always fit.
ARG ALPINE=3.24

FROM docker.io/library/alpine:${ALPINE} AS build
RUN apk add --no-cache bash git cmake make g++ linux-headers python3 pkgconf coreutils tar gzip \
    boost-dev openssl-dev pcre2-dev libxml2-dev gtest-dev curl-dev hiredis-dev redis \
    libmaxminddb-dev yq brotli-dev zlib-dev jemalloc-dev
WORKDIR /src
COPY . .
# shown by open-appsec-ctl --status and in the events
ARG AGENT_VERSION=dev
ENV AGENT_VERSION=${AGENT_VERSION}
RUN cmake -DCMAKE_POLICY_VERSION_MINIMUM=3.5 -DCMAKE_INSTALL_PREFIX=/out . \
    && make -j"$(nproc)" install \
    && make package

FROM docker.io/library/alpine:${ALPINE}
ENV OPENAPPSEC_NANO_AGENT=TRUE
LABEL org.opencontainers.image.source=https://github.com/benerages/openappsec-agent \
      org.opencontainers.image.licenses=Apache-2.0
# python3 converts local Snort rules (snort_to_ips_local.py)
RUN apk add --no-cache bash boost brotli busybox ca-certificates coreutils curl icu-libs \
    libstdc++ libunwind libxml2 pcre2 python3 zlib
COPY --from=build /out/self_managed_openappsec_manifest.json /tmp/
COPY --from=build /out/install-cp-nano-*.sh /nano-service-installers/
COPY LICENSE nodes/orchestration/package/Licenses-for-Third-Party-Components.txt /licenses/
COPY --from=build /out/entry.sh /entry.sh
# an ARG of the stage above is not known here
ARG AGENT_VERSION=dev
LABEL org.opencontainers.image.version=${AGENT_VERSION}
RUN chmod +x /entry.sh /nano-service-installers/*.sh && ln -s entry.sh /cp-nano-agent
CMD ["/cp-nano-agent"]
