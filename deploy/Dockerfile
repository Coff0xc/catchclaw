# syntax=docker/dockerfile:1
FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS builder
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
COPY LICENSE LEGAL.md ./
COPY go/go.mod go/go.sum go/
WORKDIR /src/go
RUN go mod download
COPY go/cmd ./cmd
COPY go/internal ./internal
COPY go/pkg ./pkg
RUN go run -mod=readonly ./cmd/package-workbench suite --target "${TARGETOS}-${TARGETARCH}" --out /out \
    && cd /out \
    && sha256sum -c SHA256SUMS \
    && unzip -q catchclaw-suite-*.zip \
    && mv catchclaw-suite-*/ /suite \
    && cd /suite \
    && sha256sum -c SHA256SUMS \
    && chmod 755 catchclaw-runtime catchclaw-runtime-connector catchclaw-workbench catchclaw-quality catchclaw-supply-review catchclaw-perimeter-review

FROM scratch
LABEL org.opencontainers.image.source="https://github.com/Coff0xc/catchclaw"
LABEL org.opencontainers.image.title="CatchClaw defensive suite"
LABEL org.opencontainers.image.licenses="MIT"
COPY --from=builder /suite/ /opt/catchclaw/
USER 65532:65532
WORKDIR /workspace
ENTRYPOINT ["/opt/catchclaw/catchclaw-runtime"]
