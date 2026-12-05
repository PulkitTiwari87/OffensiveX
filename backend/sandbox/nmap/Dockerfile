# The port-scan sandbox image (ADR-027). Nmap only: the `nmap-scripts` package
# is deliberately not installed, so there are no NSE scripts to run.
#
#   docker build -t offensivex-nmap:latest backend/sandbox/nmap
FROM alpine:3.20

RUN apk add --no-cache nmap \
    && addgroup -g 1000 sandbox \
    && adduser -D -u 1000 -G sandbox sandbox

USER sandbox

# No ENTRYPOINT/CMD: every invocation supplies its own argv list.
