#! /usr/bin/env nix-shell
#! nix-shell -i bash -p jq
set -euo pipefail

usage() {
  cat >&2 <<'EOF'
Pre-observability query tool for Gentrail DST telemetry streams (.jsonl).

Usage:
  dst-query.sh [summary] <file.jsonl...>
      Aggregate summary across one or more DST telemetry files.

  dst-query.sh find <regex> <file.jsonl...>
      Search step/event telemetry across runs and group matches by commit,
      printing exact seed and step reproduction hints.

  dst-query.sh correlate <target_regex> <preceding_regex> <file.jsonl...>
      Causal query: how often does a step matching <target_regex> occur with
      vs without a preceding step matching <preceding_regex> in the same seed?

  dst-query.sh drift <baseline.jsonl> <current.jsonl>
      Compare two telemetry runs for latency, binary size, violation, failure
      rate, and `sometimes` coverage regressions.
EOF
  exit 1
}

if [[ $# -eq 0 ]]; then
  set -- "summary" "target/dst-telemetry/swarm.jsonl"
fi

cmd="$1"
case "$cmd" in
  summary | find | correlate | drift)
    shift
    ;;
  -h | --help)
    usage
    ;;
  *)
    cmd="summary"
    ;;
esac

case "$cmd" in
  summary)
    [[ $# -ge 1 ]] || usage
    for f in "$@"; do [[ -f "$f" ]] || { echo "missing file: $f" >&2; exit 1; }; done
    jq -s '
      {
        commits: ([.[] | .commit // "local"] | unique),
        seeds: ([.[] | select(.kind == "seed_run")] | length),
        steps: ([.[] | select(.kind == "step")] | length),
        step_failures: ([.[] | select(.kind == "step" and .ok == false)] | length),
        nuggets: ([.[] | select(.kind == "frontier_nugget")] | length),
        violations: ([.[] | select(.kind == "always_violation")] | length),
        binary_size_bytes: ([.[] | select(.kind == "metrics") | .data.binary_size_bytes] | last // 0),
        swarm_wall_ms: ([.[] | select(.kind == "metrics") | .data.swarm_wall_ms] | last // 0),
        scan_ms_p95: (
          [.[] | select(.kind == "seed_run") | .data.scan_ms]
          | sort
          | if length == 0 then 0 else .[(length * 95 / 100 | floor)] end
        ),
        step_ms_p95: (
          [.[] | select(.kind == "step") | .duration_ms]
          | sort
          | if length == 0 then 0 else .[(length * 95 / 100 | floor)] end
        ),
        saas_faults: (
          [.[] | select(.kind == "seed_run") | .data.saas_fault]
          | group_by(.) | map({(.[0]): length}) | add // {}
        ),
        coverage_statuses: (
          [.[] | select(.kind == "seed_run") | .data.coverage_status]
          | group_by(.) | map({(.[0]): length}) | add // {}
        ),
        frontier_metrics: ([.[] | select(.kind == "frontier_metrics") | .data] | last // null),
        tui_frontier_metrics: ([.[] | select(.kind == "tui_frontier_metrics") | .data] | last // null),
        summaries: [.[] | select(.kind == "summary") | .data]
      }
    ' "$@"
    ;;

  find)
    [[ $# -ge 2 ]] || usage
    pattern="$1"
    shift
    for f in "$@"; do [[ -f "$f" ]] || { echo "missing file: $f" >&2; exit 1; }; done
    jq -s --arg re "$pattern" '
      [ .[]
        | select((tojson) | test($re; "i"))
        | {
            commit: (.commit // "local"),
            kind,
            seed,
            step: (.step // null),
            action: (.action // null),
            ok: (.ok // null),
            reproduce: (
              if .step != null then
                "GENTRAIL_SWARM_SEED=\(.seed) GENTRAIL_SWARM_SEEDS=1 GENTRAIL_SWARM_STOP_AT=\(.step)"
              else
                "GENTRAIL_SWARM_SEED=\(.seed) GENTRAIL_SWARM_SEEDS=1"
              end
            ),
            data
          }
      ] as $hits
      | {
          pattern: $re,
          total_matches: ($hits | length),
          by_commit: (
            $hits
            | group_by(.commit)
            | map({
                commit: .[0].commit,
                matches: length,
                sample_seeds: ([.[].seed] | unique | .[:5])
              })
          ),
          samples: ($hits | .[:10])
        }
    ' "$@"
    ;;

  correlate)
    [[ $# -ge 3 ]] || usage
    target_re="$1"
    preceding_re="$2"
    shift 2
    for f in "$@"; do [[ -f "$f" ]] || { echo "missing file: $f" >&2; exit 1; }; done
    jq -s --arg target "$target_re" --arg prec "$preceding_re" '
      [ .[] | select(.kind == "step") ]
      | group_by([.commit // "local", .seed])
      | map(
          sort_by(.step) as $steps
          | ($steps | map(select((tojson) | test($target; "i")))) as $targets
          | if ($targets | length) == 0 then empty else
              ($targets | map(
                . as $t
                | ($steps | any(.step <= $t.step and ((tojson) | test($prec; "i")))) as $has_prec
                | {
                    commit: ($t.commit // "local"),
                    seed: $t.seed,
                    step: $t.step,
                    action: $t.action,
                    had_preceding: $has_prec
                  }
              ))
            end
        )
      | flatten as $obs
      | ($obs | map(select(.had_preceding))) as $with_prec
      | ($obs | map(select(.had_preceding | not))) as $without_prec
      | {
          target: $target,
          preceding: $prec,
          total_target_events: ($obs | length),
          with_preceding: ($with_prec | length),
          without_preceding: ($without_prec | length),
          preceding_rate: (
            if ($obs | length) == 0 then 0
            else (($with_prec | length) / ($obs | length))
            end
          ),
          counterexamples_without_preceding: ($without_prec | .[:5])
        }
    ' "$@"
    ;;

  drift)
    [[ $# -eq 2 ]] || usage
    base="$1"
    curr="$2"
    [[ -f "$base" && -f "$curr" ]] || { echo "missing baseline or current file" >&2; exit 1; }
    jq -n \
      --slurpfile b "$base" \
      --slurpfile c "$curr" '
      def summarize($rows):
        {
          commit: ([$rows[] | .commit // "local"] | last // "local"),
          violations: ([$rows[] | select(.kind == "always_violation")] | length),
          steps: ([$rows[] | select(.kind == "step")] | length),
          step_failures: ([$rows[] | select(.kind == "step" and .ok == false)] | length),
          binary_size_bytes: ([$rows[] | select(.kind == "metrics") | .data.binary_size_bytes] | last // 0),
          swarm_wall_ms: ([$rows[] | select(.kind == "metrics") | .data.swarm_wall_ms] | last // 0),
          scan_ms_p95: (
            [$rows[] | select(.kind == "seed_run") | .data.scan_ms]
            | sort | if length == 0 then 0 else .[(length * 95 / 100 | floor)] end
          ),
          distinct_features: ([$rows[] | select(.kind == "frontier_metrics") | .data.distinct_features] | last // 0),
          sometimes: (
            [$rows[] | select(.kind == "summary") | .data.sometimes_hits // {}]
            | reduce .[] as $m ({}; . + $m)
          )
        };
      summarize($b) as $bs
      | summarize($c) as $cs
      | {
          baseline_commit: $bs.commit,
          current_commit: $cs.commit,
          delta: {
            violations: ($cs.violations - $bs.violations),
            step_failures: ($cs.step_failures - $bs.step_failures),
            binary_size_bytes: ($cs.binary_size_bytes - $bs.binary_size_bytes),
            swarm_wall_ms: ($cs.swarm_wall_ms - $bs.swarm_wall_ms),
            scan_ms_p95: ($cs.scan_ms_p95 - $bs.scan_ms_p95),
            distinct_features: ($cs.distinct_features - $bs.distinct_features)
          },
          lost_sometimes_states: (
            ($bs.sometimes | keys)
            | map(select(($cs.sometimes[.] // 0) == 0))
          ),
          new_sometimes_states: (
            ($cs.sometimes | keys)
            | map(select(($bs.sometimes[.] // 0) == 0))
          )
        }
    '
    ;;
esac
