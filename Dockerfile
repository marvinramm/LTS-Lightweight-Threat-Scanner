# Minimal image for servers & NAS: the static LTS CLI + CA certificates – nothing else
# (no shell, no package manager → tiny attack surface, ~5 MB).
#
#   docker run --rm -v /srv:/scan:ro -v lts-data:/data -e LTS_ABUSE_CH_AUTH_KEY=… ghcr.io/marvinramm/lts update
#   docker run --rm -v /srv:/scan:ro -v lts-data:/data ghcr.io/marvinramm/lts
FROM alpine:3.20 AS certs
RUN apk add --no-cache ca-certificates

FROM scratch
COPY --from=certs /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY lts-linux-x86_64 /lts
COPY LICENSE.md app/src/assets/third-party-notices.txt /licenses/
ENV LTS_DATA_DIR=/data \
    HOME=/data \
    SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
VOLUME ["/data"]
ENTRYPOINT ["/lts"]
CMD ["scan", "/scan", "--profile", "eco", "--one-file-system"]
