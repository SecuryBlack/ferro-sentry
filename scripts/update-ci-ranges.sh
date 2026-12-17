#!/usr/bin/env bash
# Regenera rules/ci_ranges.json con los rangos actuales de los runners de
# GitHub Actions (https://api.github.com/meta, campo "actions").
#
# Se ejecuta a mano en desarrollo antes de una release; el agente nunca va a
# la red a por esto. El fichero se compila dentro del binario y en el
# servidor se puede sustituir por /etc/ferro-sentry/rules/ci_ranges.json.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT
curl -fsSL -H 'Accept: application/vnd.github+json' https://api.github.com/meta -o "$tmp"
python3 -I - "$tmp" rules/ci_ranges.json <<'PY'
import json, sys, datetime
meta = json.load(open(sys.argv[1]))
ranges = sorted(set(meta["actions"]))
out = {
    "_format": "providers: nombre -> lista de CIDR (IPv4 o IPv6). Lo usa KEY-002 (root_login_from_ci). Regenerar con scripts/update-ci-ranges.sh.",
    "updated_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "source": "https://api.github.com/meta (actions)",
    "providers": {"github_actions": ranges},
}
with open(sys.argv[2], "w") as f:
    json.dump(out, f, indent=0)
    f.write("\n")
print(f"{len(ranges)} rangos de GitHub Actions")
PY
