#!/usr/bin/env bash
set -euo pipefail

# Safe rollout script for jka-udp-test-dp26 live game VMs.
# - Verifies 32-bit openjkded.i386 & jampgamei386.so are present.
# - Checks live server player count via UDP getstatus (refuses to restart if players are online unless --force).
# - Builds & pushes registry.fly.io/jka-udp-test-dp26:<tag>.
# - Updates stopped game machines with --skip-start so two regions never stay up simultaneously.

APP="${FLY_APP:-jka-udp-test-dp26}"
SERVER_ADDR="${JKA_SERVER_ADDR:-109.105.217.46}"
SERVER_PORT="${JKA_SERVER_PORT:-29075}"

usage() {
  echo "Usage: $0 <image-tag> [--force] [--skip-build]"
  echo "Example: $0 live-v30"
  exit 1
}

TAG="${1:-}"
[[ -z "$TAG" || "$TAG" == -* ]] && usage
shift

FORCE=0
SKIP_BUILD=0
for arg in "$@"; do
  case "$arg" in
    --force) FORCE=1 ;;
    --skip-build) SKIP_BUILD=1 ;;
    *) echo "Unknown flag: $arg" >&2; usage ;;
  esac
done

export PATH="$HOME/.fly/bin:$PATH"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

IMAGE="registry.fly.io/${APP}:${TAG}"

if [[ "$SKIP_BUILD" -eq 0 ]]; then
  for bin in openjkded.i386 jampgamei386.so; do
    if [[ ! -f "$bin" ]]; then
      echo "ERROR: Missing $bin in $SCRIPT_DIR" >&2
      exit 1
    fi
    if ! file "$bin" | grep -q "ELF 32-bit"; then
      echo "ERROR: $bin is not a 32-bit ELF binary ($(file "$bin"))" >&2
      exit 1
    fi
  done
fi

if [[ "$SKIP_BUILD" -eq 0 ]]; then
  echo "==> Building $IMAGE ..."
  docker build -t "$IMAGE" -f Dockerfile .
  echo "==> Pushing $IMAGE ..."
  flyctl auth docker
  docker push "$IMAGE"
fi

# Query live server for human players before touching a running game VM. After the build: players may join or wake it meanwhile
HUMANS="$(python3 - "$SERVER_ADDR" "$SERVER_PORT" << 'PY'
import re, socket, sys
host, port = sys.argv[1], int(sys.argv[2])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(2.0)
try:
    s.sendto(b"\xff\xff\xff\xffgetstatus\n", (host, port))
    data, _ = s.recvfrom(4096)
except OSError:
    print(0)
    sys.exit(0)
lines = data.decode("latin1", errors="replace").splitlines()
humans = 0
for ln in lines[2:]:
    m = re.match(r'\s*-?\d+\s+(\d+)\s+"(.*)"\s*$', ln)
    if not m:
        continue
    ping = int(m.group(1))
    name = re.sub(r"\^[0-9a-zA-Z]", "", m.group(2)).strip().lower()
    if ping > 0 and name != "elo bot":
        humans += 1
print(humans)
PY
)"

MACHINES_JSON="$(flyctl machine list -a "$APP" --json)"
ACTIVE_GAME_IDS="$(python3 -c '
import json, sys
for m in json.loads(sys.stdin.read()):
    meta = ((m.get("config") or {}).get("metadata") or {})
    if meta.get("jka_role") == "idle":
        continue
    if m.get("state") in ("started", "starting"):
        print(m["id"] + ":" + m.get("region", "?"))
' <<< "$MACHINES_JSON")"

STOPPED_GAME_IDS="$(python3 -c '
import json, sys
for m in json.loads(sys.stdin.read()):
    meta = ((m.get("config") or {}).get("metadata") or {})
    if meta.get("jka_role") == "idle":
        continue
    if m.get("state") not in ("started", "starting"):
        print(m["id"] + ":" + m.get("region", "?"))
' <<< "$MACHINES_JSON")"

if [[ -n "$ACTIVE_GAME_IDS" && "$HUMANS" -gt 0 && "$FORCE" -eq 0 ]]; then
  echo "ABORTING: $HUMANS human player(s) currently connected on $ACTIVE_GAME_IDS." >&2
  echo "Wait until the server is empty, or re-run with --force. The image is pushed: add --skip-build." >&2
  exit 1
fi

for entry in $STOPPED_GAME_IDS; do
  mid="${entry%%:*}"
  reg="${entry##*:}"
  echo "==> Updating stopped game VM $mid ($reg) with --skip-start ..."
  flyctl machine update "$mid" -a "$APP" --image "$IMAGE" --skip-start -y
done

for entry in $ACTIVE_GAME_IDS; do
  mid="${entry%%:*}"
  reg="${entry##*:}"
  echo "==> Updating active game VM $mid ($reg) ..."
  flyctl machine update "$mid" -a "$APP" --image "$IMAGE" -y
done

echo "==> Final machine state:"
flyctl machine list -a "$APP"
