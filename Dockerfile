# Base images are pinned by digest, not by tag.
#
# `node:22-slim` and friends are moving tags: the same line can resolve to
# different userland in two builds a week apart, which makes a build
# unreproducible and means an upstream compromise arrives without any change
# here. The tag is kept beside the digest for readability; the digest is what
# docker actually resolves.
#
# renovate.json keeps these current -- a pin nobody updates is its own problem,
# because it freezes known-bad versions in place.
FROM golang:1.26.12-alpine@sha256:d8fb4fff81351d1107e8cf6e1e542e556dcb78bb55e70631c65813e4a4e685dd AS builder
ARG VERSION=dev
WORKDIR /src
COPY go.mod ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /shroud-sidecar .

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
ARG VERSION=dev
LABEL org.opencontainers.image.source="https://github.com/1clawAI/1claw-shroud-sidecar"
LABEL org.opencontainers.image.version="${VERSION}"
COPY --from=builder /shroud-sidecar /shroud-sidecar
USER nonroot:nonroot
EXPOSE 8080 8081
ENTRYPOINT ["/shroud-sidecar"]
