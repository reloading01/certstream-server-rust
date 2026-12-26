#!/bin/sh
# Container health probe. The port and scheme can come from YAML or the
# environment, so ask the binary for the port and try both schemes.
# Prints no port if the config broke while the server is running.
port="$(certstream-server-rust --validate-config 2>/dev/null | sed -n 's/^Port: //p')"

for scheme in http https; do
    code="$(curl -sk -m 4 -o /dev/null -w '%{http_code}' "${scheme}://127.0.0.1:${port:-${CERTSTREAM_PORT:-8080}}/health/deep")"
    # Only 503 means unhealthy. Degraded is 200, and 404 is a live server with
    # the health endpoints switched off.
    [ "$code" = 000 ] || break
done

[ "$code" != 000 ] && [ "$code" != 503 ]
