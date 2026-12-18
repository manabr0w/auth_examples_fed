#!/usr/bin/env bash
# Starts a lab app in the background on PORT and waits for it; stops it by its pid file.
set -euo pipefail
cmd="${1:?start|stop}"; name="${2:?name}"
mkdir -p .run
case "$cmd" in
  start)
    shift 2
    if curl -s -o /dev/null "http://localhost:${PORT:-3000}/"; then echo "port ${PORT:-3000} is busy: stop the other app first (ls .run/*.pid)"; exit 1; fi
    nohup "$@" > ".run/$name.log" 2>&1 &
    echo $! > ".run/$name.pid"
    for _ in $(seq 50); do curl -s -o /dev/null "http://localhost:${PORT:-3000}/" && exit 0; sleep 0.2; done
    echo "$name did not start, log:"; cat ".run/$name.log"; exit 1 ;;
  stop)
    [ -f ".run/$name.pid" ] && kill "$(cat ".run/$name.pid")" 2>/dev/null || true
    rm -f ".run/$name.pid" ;;
esac
