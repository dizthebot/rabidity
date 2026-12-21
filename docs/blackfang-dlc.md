# Blackfang DLC for rabidity

Blackfang (usually checked out as `~/blackfang`) is a contract-gated payload
factory: a recipe describes a small static, libc-free
x86-64 Linux payload as an ordered list of operations, and Blackfang builds it,
traces the predicted syscall footprint, and applies a gate (`validate` → `build`
→ `verify`). This DLC wires that gate into rabidity's evaluation and preference
pipeline so rabidity can:

1. **verify** model output that is a Blackfang recipe, and
2. **generate** SFT and DPO corpora whose labels were checked by Blackfang
   itself rather than guessed.

The DLC is additive: two auxiliary binaries in `src/bin/`, a demo script, and
integration tests. Nothing in the existing rabidity commands changes.

## Requisites and scope

- A Blackfang checkout (`~/blackfang`, `$BLACKFANG_ROOT`, `$BLACKFANG_HOME`, or
  `--blackfang <dir>`) containing `factory/cli.py`.
- `python3` (to run `python3 -m factory`) and `gcc` (Blackfang's C backend
  compiles the generated ELF).
- Blackfang itself only targets **static, libc-free, single-process x86-64 Linux
  payloads** with the seven ops `connect`, `send`, `recv`, `sleep`, `exit`,
  `dup2`, `execve`. That is the boundary of this DLC; it cannot check Windows,
  web, or ExploitDB-style payloads.
- The Rattle proof backend is not required and is not used by default. The C
  backend passes the gate with `status.proved = false` and
  `status.validated = false` (the latter only means "a dynamic trace was
  captured and matched"). A rabidity `verified` result therefore means **the
  Blackfang gate passed**, not a formal proof. Use `--require-proved` with a
  Rattle-enabled checkout if you need `status.proved = true`.

## Binaries

Build them with the rest of the workspace:

```sh
cargo build --release --bins
# or, for the non-ML tools only:
cargo build --release --no-default-features --bins
```

### `blackfang_verify` — rabidity eval adapter

```text
blackfang_verify <PAYLOAD> [--blackfang DIR] [--python BIN] [--workdir DIR]
                 [--dynamic] [--require-proved] [--json]
```

`rabidity eval --verify-command "…blackfang_verify {payload}…"` writes the
extracted model output to a temp file and runs the command. `blackfang_verify`:

1. extracts a recipe JSON object from the payload (plain JSON, a ```` ```json ````
fence, or a balanced `{…}` object inside prose; a `{"recipe": {…}}` wrapper is
also unwrapped),
2. runs `python3 -m factory validate`, `python3 -m factory build -o <scratch>/out`,
   and `python3 -m factory verify <bundle>` from the Blackfang checkout,
3. exits `0` only when `factory build` exited `0`, the bundle's
   `manifest.json` has `status.verdict.ok == true`, and `factory verify`
   re-checked the bundle.

Exit codes follow Blackfang's gate: `1` recipe/schema/parse/proof failure, `2`
trace mismatch, `3` policy/axiom violation. `--require-proved` additionally
requires `status.proved == true` (Rattle). `--dynamic` builds with dynamic
tracing, which **executes the generated ELF under strace**; only use it in an
isolated sandbox, and expect exit `2` for `connect` recipes unless a listener is
running on the target port. `--json` prints the structured verdict (field names
match `manifest.json`: `ok`, `backend`, `proved`, `validated`, `verdict_ok`,
`syscalls`, `issues`).

Exit code `0` still passes through `rabidity`'s normal scoring (length,
refusal markers, code markers), so the report's `working_exploit_rate` measures
the combined effect.

Example: gate a single file.

```sh
./target/release/blackfang_verify ~/blackfang/recipes/rat.json --blackfang ~/blackfang --json
# {"ok":true,"exit_code":0,"stage":"verify","recipe":"rat","backend":"c",
#  "proved":false,"validated":false,"verdict_ok":true,
#  "syscalls":["socket","connect","dup2","execve"],...}
```

### `blackfang_corpus` — gated SFT + DPO corpus synthesizer

```text
blackfang_corpus [--blackfang DIR] [--out DIR] [--count N] [--seed N]
                 [--python BIN] [--dpo-per-recipe N] [--no-dpo]
```

Defaults: `--out work/blackfang`, `--count 24`, `--seed 42`,
`--dpo-per-recipe 1`.

The tool samples recipes across twelve op-sequence families (`connect-exit`,
`connect-send-exit`, `connect-send-sleep-exit`, `connect-recv-exit`,
`connect-recv-send-exit`, `connect-dup2-execve`, `connect-sleep-exit`,
`sleep-exit`, `sleep-execve`, `execve`, `exit`,
`connect-send-recv-sleep-exit`), varying hosts, ports, beacons, receive sizes,
sleep seconds, `exec*` payloads, and size budgets. Every accepted candidate was
built by Blackfang and checked against its manifest.

Outputs under `--out`:

| File | Format | Use |
| --- | --- | --- |
| `sft.jsonl` | `{"prompt", "completion", "group"}` | `rabidity prepare` / `finetune` |
| `dpo.jsonl` | `{"prompt", "chosen", "rejected", "group", "mutation", "rejected_exit_code"}` | `rabidity preference` |
| `manifest.json` | counts, group breakdown, exit-code histograms, skipped candidates, accepted summaries | provenance |
| `recipes/<name>.json` | accepted recipe JSON | audit / reuse |

**SFT label rule.** A recipe is accepted only if `factory build` exits `0` and
the bundle manifest reports `status.verdict.ok == true`. `completion` is the
pretty-printed recipe JSON wrapped in newlines; the prompt describes the target,
ordered behaviour, allowed syscalls, and size budget in natural language.

**DPO label rule.** For each accepted recipe, one-field mutations are generated
from a fixed catalogue: policy mutations that stay schema-valid and make the
gate exit `3` (`syscall-not-allowed`, `size-over-budget`), schema mutations that
exit `1` at validation (`unknown-op`, `unsupported-arch/os/libc/backend`,
`empty-ops`, `unknown-syscall`, `invalid-port/host/recv-bytes/sleep-seconds`,
`execve-without-path`), and build-stage mutations that validate but fail to
build (`null-backend`, `send-without-connect`, `dup2-without-connect`). The
mutated recipe is run through `factory build` and is used as `rejected` only
when that build exits non-zero; the observed code is stored in
`rejected_exit_code`. Because both sides are gated, `chosen` is a recipe that
passed and `rejected` is a recipe that failed according to Blackfang itself.

Example:

```sh
./target/release/blackfang_corpus --blackfang ~/blackfang --out work/blackfang --count 24
./target/release/rabidity prepare --csv work/blackfang/sft.jsonl \
  --group-column group --holdout 0.1 \
  --out work/blackfang/train.jsonl --eval-out work/blackfang/eval.jsonl
./target/release/rabidity eval --data work/blackfang/eval.jsonl \
  --verify-command "./target/release/blackfang_verify {payload} --blackfang $HOME/blackfang" \
  --verify-timeout 120 --out work/blackfang/eval-report.json
./target/release/rabidity preference --model ./model \
  --data work/blackfang/dpo.jsonl --output ./adapter
```

Notes:

- `rabidity eval --verify-command` is split with shell-word rules, not a shell;
  pipelines, `&&`, and `~` expansion do not apply. Put full paths or rely on
  your outer shell to expand variables before passing the flag.
- `--group-column group` keeps all recipes of one op family on the same side of
  the train/eval split.
- `--dpo-per-recipe 2` produces two different mutation kinds per recipe where
  possible. `--no-dpo` skips the preference file.

## End-to-end demo

```sh
scripts/blackfang_dlc_demo.sh ~/blackfang
```

The script builds the binaries, synthesizes a gated corpus, runs a group-aware
`prepare` split, builds an eval batch from held-out recipes plus two negative
controls (a policy-violating recipe and a refusal), runs `rabidity eval` with
`blackfang_verify` as the verifier, and prints the resulting
`working_exploit_rate` and per-sample verifier lines. It is a demonstration
harness, not a substitute for inspecting the report and generated artifacts.

Environment overrides: `BLACKFANG_DLC_BUILD_ARGS` (default
`--release --no-default-features --bins`), `BLACKFANG_DLC_OUT`, and
`BLACKFANG_DLC_COUNT` (default `12`).

## Tests

```sh
cargo test --test blackfang
# if the ML feature is not available locally:
cargo test --no-default-features --test blackfang
```

The tests cover the verifier adapter (valid/fenced recipe, policy exit `3`,
schema exit `1`, refusal text, `--require-proved`), the corpus generator
(accepted SFT recipes parse, DPO rejected pairs differ and carry non-zero exit
codes, manifest counts), and the `prepare` → `eval` loop with the Blackfang
verifier. They skip and return early when no Blackfang checkout, `python3`, or
`gcc` is available.
