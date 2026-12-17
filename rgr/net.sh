#!/usr/bin/env bash
# Starts or stops the CA and the six nodes as background processes; logs go to rgr/logs/.
set -euo pipefail
cd "$(dirname "$0")"
NODES="A B C D E F"
case "${1:-}" in
  up)
    [ -f pki/root.pem ] || ./pki.sh
    mkdir -p logs run
    rm -rf received logs/*.log
    nohup node ca.js > logs/ca.log 2>&1 & echo $! > run/ca.pid
    for n in $NODES; do
      # CERT_F=rogue or CERT_F=node-B gives node F a foreign certificate (failure demos).
      var="CERT_$n"; cert="${!var:-node-$n}"
      NODE_ID=$n CERT=$cert nohup node node.js > "logs/node-$n.log" 2>&1 & echo $! > "run/node-$n.pid"
    done
    echo "started CA and nodes $NODES; waiting for routing to converge"
    sleep "${WAIT:-8}"
    node cli.js status ;;
  down)
    for f in run/*.pid; do [ -f "$f" ] && kill "$(cat "$f")" 2>/dev/null || true; rm -f "$f"; done
    echo stopped ;;
  *) echo "usage: $0 up|down"; exit 1 ;;
esac
