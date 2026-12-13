# Multi-stage build for the issuer service (conformance + deployment).
#
# TLS is terminated upstream (verifier-core service convention): the binary
# binds plain HTTP behind a proxy/ingress.
#
# Issue #83: the static musl binary on FROM scratch — the base-image
# hardening line (siros-wallet-core #394 and siros-status-service #43
# are the precedents). The build fails loudly if the binary is not
# fully static (the readelf gate), the CA bundle ships for
# rustls-platform-verifier (which reads /etc/ssl/certs — the path below;
# SSL_CERT_FILE overrides for private CAs), and the healthcheck is the
# binary's own probe subcommand (no curl on scratch).
#
# The PKCS#11 posture: a musl binary loads only musl-built modules —
# the provider stays lazy and fails closed at startup with a named
# refusal for a module it cannot load. File-key deployments are native
# here; HSM deployments mount a musl-compatible module (Alpine-built
# SoftHSM is musl-native).

FROM rust:slim AS build
WORKDIR /src
RUN rustup target add x86_64-unknown-linux-musl \
    && apt-get update \
    && apt-get install -y --no-install-recommends musl-tools cmake \
    && rm -rf /var/lib/apt/lists/*
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY tests ./tests
COPY testdata ./testdata
COPY service ./service
RUN cargo build --release --locked -p siros-issuer-service --features mongo \
    --target x86_64-unknown-linux-musl

# Scratch has no loader: refuse a binary that needs one.
RUN bin=target/x86_64-unknown-linux-musl/release/siros-issuer-service; \
    if readelf -d "$bin" | grep -q NEEDED || readelf -l "$bin" | grep -q 'program interpreter'; then \
      readelf -d "$bin"; echo "siros-issuer-service is not statically linked" >&2; exit 1; \
    fi

# The scratch runtime's filesystem pieces: /tmp owned by the runtime
# uid (10001 at 0755 — the single-process scratch container needs no
# world-write; Sonar S2612's ask) and the hand-written passwd/group
# (scratch has no useradd; uid/gid 10001 numerically, matching the USER
# directive — the precedents' shape).
RUN mkdir -p /rootfs/etc /rootfs/tmp \
    && chmod 0755 /rootfs/tmp \
    && chown 10001:10001 /rootfs/tmp \
    && echo "siros:x:10001:10001:siros:/nonexistent:/usr/sbin/nologin" > /rootfs/etc/passwd \
    && echo "siros:x:10001:" > /rootfs/etc/group

FROM scratch
# The runtime's whole filesystem: the CA bundle, the binary, the user
# and its directories — the union of the two precedents (wallet-core
# #394, status-service #43). SSL_CERT_FILE overrides the bundle at
# runtime.
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /src/target/x86_64-unknown-linux-musl/release/siros-issuer-service /usr/local/bin/
COPY --from=build /rootfs /
USER 10001:10001
EXPOSE 8080
HEALTHCHECK --interval=5s --timeout=5s --retries=20 --start-period=10s \
  CMD ["siros-issuer-service", "healthcheck"]
ENTRYPOINT ["siros-issuer-service"]
CMD ["/etc/siros-issuer/config.toml"]
