#! /usr/bin/env nix-shell
#! nix-shell -i bash -p jq
set -euo pipefail

file="${1:-target/dst-telemetry/swarm.jsonl}"
if [[ ! -f "$file" ]]; then
  echo "usage: $0 <path-to-swarm.jsonl>" >&2
  exit 1
fi

jq -s '
  {
    seeds: ([.[] | select(.kind == "seed_run")] | length),
    violations: ([.[] | select(.kind == "always_violation")] | length),
    binary_size_bytes: ([.[] | select(.kind == "metrics") | .data.binary_size_bytes] | last // 0),
    swarm_wall_ms: ([.[] | select(.kind == "metrics") | .data.swarm_wall_ms] | last // 0),
    scan_ms_p95: (
      [.[] | select(.kind == "seed_run") | .data.scan_ms]
      | sort
      | if length == 0 then 0 else .[(length * 95 / 100 | floor)] end
    ),
    saas_faults: (
      [.[] | select(.kind == "seed_run") | .data.saas_fault]
      | group_by(.) | map({(.[0]): length}) | add
    ),
    coverage_statuses: (
      [.[] | select(.kind == "seed_run") | .data.coverage_status]
      | group_by(.) | map({(.[0]): length}) | add
    ),
    summary: ([.[] | select(.kind == "summary") | .data] | last)
  }
' "$file"
