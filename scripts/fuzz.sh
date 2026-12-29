#!/usr/bin/env bash
# Fuzz one target for a bounded time (see fuzz/README.md):
#
#   bash scripts/fuzz.sh TARGET SECONDS [SEED]
#
# The output may be public, so a failure names the input by hash only. The
# input and the fuzzer's own log, which quotes it, stay in fuzz/artifacts/.
# Each run has its own directory there, so runs can overlap.
set -euo pipefail
umask 077

fail() {
  printf 'fuzz: %s\n' "$1" >&2
  exit 1
}

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../fuzz"
target="${1:-}"
seconds="${2:-}"
seed="${3:-$((RANDOM * 32768 + RANDOM + 1))}"
# libFuzzer reads 0 as "no limit" and "choose one".
[[ "$target" =~ ^[a-z_]+$ && "$seconds" =~ ^[1-9][0-9]*$ && "$seed" =~ ^[1-9][0-9]*$ ]] \
  || fail "usage: bash scripts/fuzz.sh TARGET SECONDS [SEED]"

# cargo-fuzz builds with whatever toolchain rustup selects here, and an
# inherited RUSTUP_TOOLCHAIN overrides rust-toolchain.toml.
pinned="$(sed -n 's/^channel = "\(.*\)"$/\1/p' rust-toolchain.toml)"
active="$(rustup show active-toolchain)"
[[ -n "$pinned" && "$active" == "$pinned"-* ]] || fail "need toolchain ${pinned}, found ${active}"

# Built first, with visible output: a build failure has no input to hide.
cargo fuzz build "$target"

mkdir -p "artifacts/${target}"
run="$(mktemp -d "${PWD}/artifacts/${target}/run-XXXXXX")"
mkdir "${run}/corpus" "${run}/tmp"
code=0
# New inputs go to the first directory; the others are only read.
TMPDIR="${run}/tmp" cargo fuzz run "$target" \
  "${run}/corpus" "seeds/${target}" ../tests/fixtures/sekai-keys-1.0.0 -- \
  -max_len=65536 -timeout=10 -malloc_limit_mb=64 -rss_limit_mb=2048 \
  "-max_total_time=${seconds}" "-seed=${seed}" "-artifact_prefix=${run}/input-" \
  -print_final_stats=1 >"${run}/log" 2>&1 || code=$?

executed="$(sed -n 's/^stat::number_of_executed_units: *//p' "${run}/log")"
if [[ "$code" -eq 0 && "${executed:-0}" -gt 0 ]]; then
  rm -rf -- "$run"
  printf 'fuzz: %s: %s inputs, no failure\n' "$target" "$executed"
  exit 0
fi
printf 'fuzz: %s failed (exit %s, %s inputs); its output is withheld\n' "$target" "$code" "${executed:-0}"
for input in "${run}"/input-*; do
  [[ -f "$input" ]] || continue
  printf 'input sha256: %s\n' "$(shasum -a 256 <"$input" | cut -d ' ' -f 1)"
done
printf 'search again: bash scripts/fuzz.sh %s %s %s\n' "$target" "$seconds" "$seed"
printf 'report the input privately, see SECURITY.md\n'
exit 1
