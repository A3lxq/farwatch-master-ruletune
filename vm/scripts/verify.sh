#!/usr/bin/env bash
# verify.sh — proves all 10 flags are reachable, run from the host but
# exercising the guest's own loopback (via SSH) for every step.
#
# This box's mechanic is "submit a regex, get scored against a hidden
# test set" rather than "submit a derived answer" -- verify.sh submits
# a set of known-good reference rules (one per task) and confirms each
# one scores correctly and returns the right flag.
set -euo pipefail
cd "$(dirname "$0")/.."

KEY="keys/ctfbuilder_ed25519"
PORT=2244
HOST="ctfbuilder@127.0.0.1"
SSH_OPTS=(-i "$KEY" -p "$PORT" -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10)
RELEASE_SECRET=$(cat ../organizer/release-secret.txt)
FLAG_PREFIX="${FLAG_PREFIX:-HLC}"

SSH() { ssh "${SSH_OPTS[@]}" "$HOST" "$@"; }

check() {
    local n="$1" got="$2"
    local want
    want=$(python3 -c "
import hmac, hashlib
d = hmac.new('$RELEASE_SECRET'.encode(), f'farwatch-master-ruletune:$n'.encode(), hashlib.sha256).hexdigest()
print(f'${FLAG_PREFIX}{{{d[:10]}}}')")
    if [ "$got" = "$want" ]; then
        echo "flag $n: OK ($got)"
    else
        echo "flag $n: MISMATCH got='$got' want='$want'" >&2
        exit 1
    fi
}

declare -A PATTERNS=(
  [1]='dport=[0-9]{5}'
  [2]='(?i)(%27|union)'
  [3]='(?i)(sqlmap|nikto|nmap)'
  [4]='(?=.*user=admin)(?=.*hour=(0[0-8]|1[89]|2[0-3]))'
  [5]='param=[A-Za-z0-9+/]{40,}'
  [6]='ip=203\.0\.113\.'
  [7]='attempts=([5-9]|[1-9][0-9]+)'
  [8]='\.(exe|scr|bat|ps1)$'
  [9]='(?=.*ip=203\.0\.113\.)(?=.*dport=[0-9]{5})'
  [10]='(sqlmap|nikto|nmap)|ip=203\.0\.113\.|dport=[0-9]{5}'
)

for n in $(seq 1 10); do
  FLAG=$(SSH "curl -s -X POST --data-urlencode 'pattern=${PATTERNS[$n]}' http://localhost:5000/rule/$n" \
    | python3 -c "import json,sys; print(json.load(sys.stdin).get('flag','MISSING'))")
  check "$n" "$FLAG"
done

echo
echo "All 10 flags verified end-to-end."
