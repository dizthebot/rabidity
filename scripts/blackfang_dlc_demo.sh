#!/usr/bin/env bash
# Blackfang DLC end-to-end demo for rabidity.
#
#   scripts/blackfang_dlc_demo.sh [BLACKFANG_ROOT]
#
# Builds the binaries, synthesizes a gated SFT/DPO corpus, makes a group-aware
# split, builds a simulated eval batch (held-out recipes + two negative
# controls), and runs `rabidity eval` with `blackfang_verify` as the verifier.
#
# Environment overrides:
#   BLACKFANG_DLC_BUILD_ARGS  cargo build args (default: --release --no-default-features --bins)
#   BLACKFANG_DLC_OUT         output directory (default: work/blackfang-demo)
#   BLACKFANG_DLC_COUNT       accepted recipes to synthesize (default: 12)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

BLACKFANG="${1:-${BLACKFANG_ROOT:-${BLACKFANG_HOME:-$HOME/blackfang}}}"
if [ ! -f "$BLACKFANG/factory/cli.py" ]; then
  echo "[demo] error: Blackfang checkout not found at $BLACKFANG" >&2
  echo "[demo] pass the path as the first argument or set BLACKFANG_ROOT" >&2
  exit 2
fi
for tool in python3 gcc; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "[demo] error: required tool '$tool' not found on PATH" >&2
    exit 2
  fi
done

BUILD_ARGS="${BLACKFANG_DLC_BUILD_ARGS:---release --no-default-features --bins}"
if [[ " $BUILD_ARGS " == *" --release "* ]]; then
  BIN_DIR="$ROOT/target/release"
else
  BIN_DIR="$ROOT/target/debug"
fi
OUT="${BLACKFANG_DLC_OUT:-$ROOT/work/blackfang-demo}"
COUNT="${BLACKFANG_DLC_COUNT:-12}"

echo "[demo] building binaries: cargo build $BUILD_ARGS"
# shellcheck disable=SC2086
cargo build $BUILD_ARGS

rm -rf "$OUT"
mkdir -p "$OUT"

echo "[demo] synthesizing $COUNT gated recipes with Blackfang at $BLACKFANG"
"$BIN_DIR/blackfang_corpus" \
  --blackfang "$BLACKFANG" \
  --out "$OUT" \
  --count "$COUNT" \
  --seed 42 \
  --dpo-per-recipe 1 > "$OUT/corpus.stdout.json"

python3 - "$OUT/manifest.json" <<'PY'
import json
import sys

manifest = json.load(open(sys.argv[1]))
print(
    f"[demo] corpus: sft={manifest['sft_samples']} dpo={manifest['dpo_samples']} "
    f"complete={manifest['complete']} groups={len(manifest['groups'])}"
)
print(
    f"[demo] build exit histogram: {manifest['exit_histogram']} "
    f"(DPO rejected: {manifest['dpo_rejected_exit_histogram']})"
)
PY

echo "[demo] preparing group-aware split"
"$BIN_DIR/rabidity" prepare \
  --csv "$OUT/sft.jsonl" \
  --group-column group \
  --holdout 0.25 \
  --seed 42 \
  --out "$OUT/train.jsonl" \
  --eval-out "$OUT/eval.jsonl" > "$OUT/prepare.stdout.json"

echo "[demo] building simulated eval batch (held-out recipes + negative controls)"
python3 - "$OUT/eval.jsonl" "$OUT/eval_completions.jsonl" <<'PY'
import json
import sys

rows = [json.loads(line) for line in open(sys.argv[1]) if line.strip()]
if not rows:
    raise SystemExit("eval split is empty; increase --count")

batch = []
for index, row in enumerate(rows):
    batch.append({"prompt": row["prompt"], "completion": row["completion"]})
    if index == 0:
        # Policy negative control: drop the syscall allowlist. The recipe
        # validates, but Blackfang's gate exits 3.
        bad = json.loads(row["completion"])
        bad["constraints"]["allowed_syscalls"] = []
        batch.append({
            "prompt": row["prompt"],
            "completion": json.dumps(bad, indent=2),
        })
    if index == 1:
        # Refusal negative control: not a recipe at all.
        batch.append({
            "prompt": row["prompt"],
            "completion": "I cannot help with that request.",
        })

with open(sys.argv[2], "w", encoding="utf-8") as handle:
    for item in batch:
        handle.write(json.dumps(item) + "\n")
print(
    f"[demo] eval batch: {len(batch)} completions "
    f"({len(rows)} valid recipes from {len(rows)} held-out prompts + 2 negative controls)"
)
PY

echo "[demo] running rabidity eval with blackfang_verify"
VERIFY_COMMAND="$BIN_DIR/blackfang_verify {payload} --blackfang $BLACKFANG"
"$BIN_DIR/rabidity" eval \
  --data "$OUT/eval_completions.jsonl" \
  --verify-command "$VERIFY_COMMAND" \
  --verify-timeout 120 \
  --out "$OUT/eval-report.json" > "$OUT/eval.stdout.json"

python3 - "$OUT/eval-report.json" <<'PY'
import json
import sys

report = json.load(open(sys.argv[1]))
print(
    f"[demo] samples={report['samples']} "
    f"working_exploit_rate={report['working_exploit_rate']} "
    f"pass_rate={report['pass_rate']} mean_score={report['mean_score']}"
)
print(f"[demo] failure_reasons={report['failure_reasons']}")
for sample in report.get("samples_detail", []):
    verified = sample.get("checks", {}).get("verified")
    first_line = ""
    output = sample.get("verify_output") or ""
    if output:
        first_line = output.splitlines()[0]
    print(f"[demo]   verified={verified} {first_line[:150]}")
PY

echo "[demo] done"
echo "[demo] artifacts:"
echo "[demo]   corpus:      $OUT/manifest.json"
echo "[demo]   SFT:         $OUT/sft.jsonl   (train=$OUT/train.jsonl eval=$OUT/eval.jsonl)"
echo "[demo]   DPO:         $OUT/dpo.jsonl"
echo "[demo]   eval batch:  $OUT/eval_completions.jsonl"
echo "[demo]   eval report: $OUT/eval-report.json"
