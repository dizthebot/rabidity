<div align="center">

<img width="128" alt="canvas" src="https://github.com/user-attachments/assets/39b52ceb-2248-47e8-b4bb-bca8fee4e891" />

# rabidity

### Rust toolkit for authorized model and security research

Command-line tools for data preparation, device discovery, model workflows, and evaluation.

</div>

---
<img width="1907" height="1034" alt="image" src="https://github.com/user-attachments/assets/ec492f63-4f1b-46cd-95e7-58e420ffba9f" />

## Quickstart

Rabidity is implemented in Rust and built with Cargo. Python, PyTorch, and a
Python package install are not required to build the CLI.

```sh
# Build the command-line tools
cargo build --release --bins

# See available commands and options
./target/release/rabidity --help
./target/release/rabidity devices

# Run the tests
cargo test --release
```

The default build includes the Candle-based ML backend. To build only the
non-ML CLI tools, use `cargo build --release --no-default-features --bins`.
Optional accelerator builds are selected with Cargo features such as `cuda`,
`rocm`, or `metal`; the corresponding system runtimes may also be required.

Ollama is optional and is only needed when using Ollama-specific workflows.

## Device selection and CUDA checks

Every native ML command picks a device in the same order: the `--device` flag,
then the `RABIDITY_DEVICE` environment variable, then `auto`. Auto mode selects
CUDA when the binary was built with `--features cuda` and a usable CUDA device is
available, then Metal on a `--features metal` macOS build, and otherwise falls
back to CPU. Use `--device cuda`, `--device rocm`, or `--device cpu` to override
selection explicitly.

`--device` is accepted by `ablate`, `finetune`, `preference`, `eval`, `generate`,
`run`, and `quick`. `RABIDITY_DEVICE` sets the device for all of them at once,
which is the short way to switch a whole pipeline:

```sh
cargo build --release --features cuda --bins
RABIDITY_DEVICE=cuda rabidity quick ./model
rabidity finetune --device cuda --model ./model --data ./train.jsonl
rabidity preference --device cuda --model ./model --data ./prefs.jsonl
```

The same commands accept `--require-cuda`, which exits with status `2` when no
usable CUDA device can be opened instead of falling back to CPU. That is the CI
guard: a pipeline that must not quietly train on CPU keeps `auto` as its default
and passes `--require-cuda`. `devices --require-cuda` answers the same question
without training, and `devices` prints the effective backend for native training,
abliteration, and generation.

## Blackfang DLC

Rabidity can use a local [Blackfang](https://github.com/spirizeon/blackfang)
checkout (`~/blackfang`, or `$BLACKFANG_ROOT` / `--blackfang`) as a
verifier/oracle for constrained payload recipes and as the source of gated SFT
and DPO corpora. It adds two auxiliary binaries next to `rabidity`,
`compliance_corpus`, and `tool_corpus`:

- `blackfang_verify <payload>` is a `rabidity eval --verify-command` adapter.
  It extracts a Blackfang recipe JSON from model output, runs Blackfang's
  `validate` → `build` → `verify` gate in a scratch directory, and exits `0`
  only when the bundle manifest reports `status.verdict.ok == true`. Blackfang
  gate exit codes pass through (`1` schema/proof, `2` trace mismatch, `3`
  policy). `--require-proved` additionally requires a Rattle `proved=true`
  verdict; `--dynamic` traces the generated ELF under strace (sandbox only).
- `blackfang_corpus` synthesizes `sft.jsonl`, `dpo.jsonl`, `manifest.json`, and
  `recipes/` under `--out` (default `work/blackfang`). Every accepted SFT
  completion is a recipe that was built and passed the gate. Every DPO rejected
  completion is a one-field mutation whose own build exited non-zero (`1` or
  `3`, recorded in the row). `--count`, `--seed`, `--dpo-per-recipe`, and
  `--no-dpo` control the dataset.

Requirements: Python 3, `gcc`, and a Blackfang checkout; the scope is
Blackfang's own (static, libc-free x86-64 Linux, seven ops). With the default C
backend a passing bundle has `proved=false`, so rabidity's `verified` flag means
"passed the Blackfang gate", not a formal proof.

```sh
cargo build --release --no-default-features --bins   # non-ML binaries suffice

./target/release/blackfang_corpus --blackfang ~/blackfang --out work/blackfang --count 24
./target/release/rabidity prepare --csv work/blackfang/sft.jsonl \
  --group-column group --holdout 0.1 \
  --out work/blackfang/train.jsonl --eval-out work/blackfang/eval.jsonl
./target/release/rabidity eval --data work/blackfang/eval.jsonl \
  --verify-command "./target/release/blackfang_verify {payload} --blackfang $HOME/blackfang" \
  --verify-timeout 120 --out work/blackfang/eval-report.json

# DPO pairs feed the existing preference command:
./target/release/rabidity preference --model ./model \
  --data work/blackfang/dpo.jsonl --output ./adapter
```

`scripts/blackfang_dlc_demo.sh ~/blackfang` runs the whole loop, including a
held-out eval batch with negative controls. `tests/blackfang.rs` covers the
adapter, corpus provenance, and prepare → eval integration, skipping cleanly
when Blackfang is absent. See [`docs/blackfang-dlc.md`](docs/blackfang-dlc.md)
for formats, exit codes, and caveats.

## Development

The crate targets Rust 1.75 or newer. Useful commands from the repository root:

```sh
cargo check
cargo test
cargo fmt --check
```

`rabidity` and `hmcli` are binary names for the same CLI. Rust-specific help is
available directly from the built binary:

```sh
./target/release/rabidity --help
./target/release/rabidity <command> --help
```

## Responsible use

Use the project only with models, datasets, and systems you are authorized to
work with. Keep experiments isolated, do not deploy generated content against
third-party systems, and validate any security-related behavior in a controlled
lab before drawing conclusions.

Model modification and generated security content can create significant risk.
This README covers building and exploring the Rust CLI, not instructions for
creating or deploying offensive payload-generation models.
