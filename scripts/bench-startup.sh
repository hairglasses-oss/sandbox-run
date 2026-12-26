#!/usr/bin/env bash
# Measures the start-to-exit time of `sandbox-run run -- /usr/bin/true`, one
# fresh process per sample, and prints median, p90, min and max in
# milliseconds. It measures the whole runner (namespaces, root, seccomp,
# exec, teardown), not just the command.
#
#   scripts/bench-startup.sh [SAMPLES]      SAMPLES defaults to 31, minimum 31
#
# Run it on a quiet host; the load average at the start is printed with the
# figures because it changes them a lot.
set -euo pipefail

n="${1:-${SAMPLES:-31}}"
if [ "$n" -lt 31 ]; then
	echo "bench-startup: at least 31 samples are needed for a p90, got $n" >&2
	exit 2
fi

root="$(cd "$(dirname "$0")/.." && pwd)"
bin="${SANDBOX_RUN:-$root/bin/sandbox-run}"
if [ ! -x "$bin" ]; then
	(cd "$root" && go build -o bin/sandbox-run ./cmd/sandbox-run)
	bin="$root/bin/sandbox-run"
fi

work="$(mktemp -d)"
trap 'rmdir "$work"' EXIT

"$bin" check >/dev/null </dev/null || {
	echo "bench-startup: sandbox-run check refused on this host; nothing to measure" >&2
	exit 1
}
true_bin=/usr/bin/true
[ -x "$true_bin" ] || true_bin="$(command -v true)"

# One warm-up run, not counted (page cache, dynamic linker).
"$bin" run --work "$work" -- "$true_bin" </dev/null 2>/dev/null

samples=()
for _ in $(seq "$n"); do
	t0=$(date +%s%N)
	"$bin" run --work "$work" -- "$true_bin" </dev/null 2>/dev/null
	t1=$(date +%s%N)
	samples+=("$(( (t1 - t0) / 1000 ))") # microseconds
done

printf '%s\n' "${samples[@]}" | sort -n | awk -v n="$n" -v la="$(cut -d' ' -f1-3 /proc/loadavg)" '
	{ v[NR] = $1 }
	END {
		med = (n % 2) ? v[(n + 1) / 2] : (v[n / 2] + v[n / 2 + 1]) / 2
		p90i = int(0.9 * n + 0.999999)
		printf "samples=%d  median=%.2f ms  p90=%.2f ms  min=%.2f ms  max=%.2f ms  loadavg(1,5,15)=%s\n",
			n, med / 1000, v[p90i] / 1000, v[1] / 1000, v[n] / 1000, la
	}'
