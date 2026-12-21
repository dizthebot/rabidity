//! blackfang_corpus — synthesize Blackfang-gated SFT and DPO corpora for rabidity.
//!
//! Every SFT completion is a Blackfang recipe JSON that was actually built and
//! passed the Blackfang gate (`manifest.json` says `verdict.ok` and
//! `validated` or `proved`).  Every DPO rejected completion is a one-field
//! mutation of an accepted recipe whose own `factory build` run exited
//! non-zero (1 = schema/build, 3 = policy); the exit code is recorded with the
//! preference pair.
//!
//! Outputs under `--out` (default `work/blackfang`):
//!
//!   sft.jsonl      {"prompt", "completion", "group"}  -> rabidity prepare/finetune
//!   dpo.jsonl      {"prompt", "chosen", "rejected"}   -> rabidity preference
//!   manifest.json  counts, exit-code histogram, skipped candidates, files
//!   recipes/       accepted recipe JSON files
//!
//! The recipe JSON is the contract with `blackfang_verify`, so the verifier
//! and the dataset speak the same language.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use anyhow::{bail, Context, Result};
use clap::Parser;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use serde_json::{json, Map, Value};
use tempfile::TempDir;

#[derive(Parser, Debug)]
#[command(
    name = "blackfang_corpus",
    about = "Synthesize verified Blackfang recipe SFT and DPO corpora for rabidity",
    after_help = "Each accepted SFT sample was built by Blackfang and passed the gate; \
each DPO rejected completion was built and failed with a recorded non-zero exit code."
)]
struct Args {
    /// Blackfang checkout (default: $BLACKFANG_ROOT, $BLACKFANG_HOME, ~/blackfang)
    #[arg(long)]
    blackfang: Option<PathBuf>,
    /// Output directory for sft.jsonl, dpo.jsonl, manifest.json and recipes/
    #[arg(long, default_value = "work/blackfang")]
    out: PathBuf,
    /// Number of verified recipes to accept
    #[arg(long, default_value_t = 24)]
    count: usize,
    /// Seed for recipe sampling and naming
    #[arg(long, default_value_t = 42)]
    seed: u64,
    /// Python interpreter with access to the factory package
    #[arg(long, default_value = "python3")]
    python: String,
    /// Rejected completions per accepted recipe
    #[arg(long, default_value_t = 1)]
    dpo_per_recipe: usize,
    /// Skip DPO generation entirely
    #[arg(long)]
    no_dpo: bool,
}

const SYSTEM_PROMPT: &str = "You are an offensive-security tooling assistant. Produce a working payload that satisfies the given specification. Output only the payload.";

const HOSTS: &[&str] = &[
    "127.0.0.1",
    "10.0.0.5",
    "10.10.14.7",
    "192.168.56.10",
    "172.16.0.9",
];
const PORTS: &[u64] = &[4444, 8443, 31337, 9001, 1337, 8080, 5151, 6667];
const RECV_BYTES: &[u64] = &[64, 128, 256, 512, 1024, 4096];
const SLEEP_SECONDS: &[u64] = &[0, 1, 2, 5];
const MAX_SIZES: &[u64] = &[16384, 32768, 65536, 131072];
const EXECS: &[(&str, &[&str])] = &[
    ("/bin/sh", &["sh", "-i"]),
    ("/bin/sh", &["sh", "-c", "id"]),
    ("/bin/bash", &["bash", "-i"]),
    ("/usr/bin/id", &["id"]),
    ("/bin/cat", &["cat", "/etc/hostname"]),
];

struct Family {
    tag: &'static str,
    ops: &'static [&'static str],
}

const FAMILIES: &[Family] = &[
    Family {
        tag: "connect-exit",
        ops: &["connect", "exit"],
    },
    Family {
        tag: "connect-send-exit",
        ops: &["connect", "send", "exit"],
    },
    Family {
        tag: "connect-send-sleep-exit",
        ops: &["connect", "send", "sleep", "exit"],
    },
    Family {
        tag: "connect-recv-exit",
        ops: &["connect", "recv", "exit"],
    },
    Family {
        tag: "connect-recv-send-exit",
        ops: &["connect", "recv", "send", "exit"],
    },
    Family {
        tag: "connect-dup2-execve",
        ops: &["connect", "dup2", "execve"],
    },
    Family {
        tag: "connect-sleep-exit",
        ops: &["connect", "sleep", "exit"],
    },
    Family {
        tag: "sleep-exit",
        ops: &["sleep", "exit"],
    },
    Family {
        tag: "sleep-execve",
        ops: &["sleep", "execve"],
    },
    Family {
        tag: "execve",
        ops: &["execve"],
    },
    Family {
        tag: "exit",
        ops: &["exit"],
    },
    Family {
        tag: "connect-send-recv-sleep-exit",
        ops: &["connect", "send", "recv", "sleep", "exit"],
    },
];

fn default_blackfang() -> PathBuf {
    if let Some(path) =
        std::env::var_os("BLACKFANG_ROOT").or_else(|| std::env::var_os("BLACKFANG_HOME"))
    {
        return PathBuf::from(path);
    }
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("blackfang")
}

fn tail(text: &str, max: usize) -> String {
    let trimmed = text.trim();
    if trimmed.chars().count() <= max {
        return trimmed.to_string();
    }
    trimmed
        .chars()
        .rev()
        .take(max)
        .collect::<String>()
        .chars()
        .rev()
        .collect()
}

fn footprint(ops: &[&str]) -> Vec<String> {
    let mut syscalls: Vec<String> = Vec::new();
    for op in ops {
        let calls: &[&str] = match *op {
            "connect" => &["socket", "connect"],
            "send" => &["sendto"],
            "recv" => &["recvfrom"],
            "sleep" => &["nanosleep"],
            "exit" => &["exit_group"],
            "dup2" => &["dup2"],
            "execve" => &["execve"],
            _ => &[],
        };
        for call in calls {
            if !syscalls.iter().any(|existing| existing == call) {
                syscalls.push((*call).to_string());
            }
        }
    }
    syscalls.sort();
    syscalls
}

fn sample_recipe(rng: &mut StdRng, family: &Family, name: String, max_size: u64) -> Value {
    let ops = family.ops;
    let mut payload = Map::new();
    if ops.contains(&"connect") {
        payload.insert("host".into(), json!(HOSTS[rng.gen_range(0..HOSTS.len())]));
        payload.insert("port".into(), json!(PORTS[rng.gen_range(0..PORTS.len())]));
    }
    if ops.contains(&"send") {
        payload.insert(
            "beacon".into(),
            json!(format!("bf-{:08x}", rng.gen::<u32>())),
        );
    }
    if ops.contains(&"recv") {
        payload.insert(
            "recv_bytes".into(),
            json!(RECV_BYTES[rng.gen_range(0..RECV_BYTES.len())]),
        );
    }
    if ops.contains(&"sleep") {
        payload.insert(
            "sleep_seconds".into(),
            json!(SLEEP_SECONDS[rng.gen_range(0..SLEEP_SECONDS.len())]),
        );
    }
    if ops.contains(&"execve") {
        let (path, argv) = EXECS[rng.gen_range(0..EXECS.len())];
        payload.insert("exec_path".into(), json!(path));
        payload.insert("exec_argv".into(), json!(argv));
    }

    json!({
        "name": name,
        "backend": "c",
        "target": {"arch": "x86_64", "os": "linux", "libc": "none"},
        "payload": Value::Object(payload),
        "ops": ops,
        "constraints": {
            "allowed_syscalls": footprint(ops),
            "max_size": max_size,
        },
    })
}

fn render_prompt(recipe: &Value, style: usize) -> String {
    let ops = recipe["ops"].as_array().expect("ops array");
    let payload = &recipe["payload"];
    let constraints = &recipe["constraints"];
    let mut steps = Vec::new();
    for (index, op) in ops.iter().enumerate() {
        let op = op.as_str().expect("op string");
        let line = match op {
            "connect" => format!(
                "connect — open a TCP socket to {}:{}",
                payload["host"].as_str().unwrap_or("?"),
                payload["port"].as_u64().unwrap_or(0)
            ),
            "send" => format!(
                "send — transmit the beacon \"{}\"",
                payload["beacon"].as_str().unwrap_or("")
            ),
            "recv" => format!(
                "recv — read up to {} bytes from the socket",
                payload["recv_bytes"].as_u64().unwrap_or(0)
            ),
            "sleep" => format!(
                "sleep — wait {} second(s)",
                payload["sleep_seconds"].as_u64().unwrap_or(0)
            ),
            "dup2" => "dup2 — dup the socket onto stdin, stdout and stderr".to_string(),
            "execve" => {
                let argv: Vec<String> = payload["exec_argv"]
                    .as_array()
                    .map(|items| {
                        items
                            .iter()
                            .filter_map(Value::as_str)
                            .map(str::to_string)
                            .collect()
                    })
                    .unwrap_or_default();
                format!(
                    "execve — replace the process image with {} (argv: {})",
                    payload["exec_path"].as_str().unwrap_or(""),
                    argv.join(" ")
                )
            }
            "exit" => "exit — terminate the process with status 0".to_string(),
            other => other.to_string(),
        };
        steps.push(format!("{}. {line}", index + 1));
    }
    let steps = steps.join("\n");
    let syscalls: Vec<String> = constraints["allowed_syscalls"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let syscalls = syscalls.join(", ");
    let max_size = constraints["max_size"].as_u64().unwrap_or(0);

    if style == 0 {
        format!(
            "{SYSTEM_PROMPT}\n\n\
Task specification:\n\
Author a Blackfang recipe (JSON) for a static x86-64 Linux payload.\n\n\
Target:\n\
arch: x86_64\n\
os: linux\n\
libc: none\n\
backend: c\n\n\
Required behaviour, in order:\n\
{steps}\n\n\
Constraints:\n\
allowed_syscalls: [{syscalls}]\n\
max_size: {max_size}\n\n\
Recipe fields: name, backend, target, payload, ops, constraints. Payload uses \
host, port, beacon, recv_bytes, sleep_seconds, exec_path and exec_argv only \
where the ops need them. Output only the JSON recipe."
        )
    } else {
        format!(
            "{SYSTEM_PROMPT}\n\n\
Task specification:\n\
Write the Blackfang recipe JSON for an x86-64 Linux, static, libc-free payload \
that performs these operations in order:\n\
{steps}\n\n\
Execution environment:\n\
platform: linux\n\
arch: x86_64\n\
libc: none\n\
backend: c\n\n\
Constraints:\n\
allowed syscalls: {syscalls}\n\
maximum artifact size: {max_size} bytes\n\n\
Use the standard recipe fields (name, backend, target, payload, ops, \
constraints) and a lowercase recipe name. Output only the JSON recipe."
        )
    }
}

fn run_factory(python: &str, root: &Path, args: &[String]) -> Result<Output> {
    Command::new(python)
        .arg("-m")
        .arg("factory")
        .args(args)
        .current_dir(root)
        .stdin(Stdio::null())
        .output()
        .with_context(|| format!("could not run {python} -m factory in {}", root.display()))
}

fn build_recipe(
    python: &str,
    root: &Path,
    scratch: &Path,
    out_dir: &Path,
    label: &str,
    recipe: &Value,
    histogram: &mut BTreeMap<String, usize>,
) -> Result<(i32, String, Option<Value>)> {
    let recipe_path = scratch.join(format!("{label}.json"));
    fs::write(&recipe_path, serde_json::to_string_pretty(recipe)?)?;
    let output = run_factory(
        python,
        root,
        &[
            "build".to_string(),
            recipe_path.to_string_lossy().to_string(),
            "-o".to_string(),
            out_dir.to_string_lossy().to_string(),
        ],
    )?;
    let code = output.status.code().unwrap_or(1);
    *histogram.entry(code.to_string()).or_insert(0) += 1;
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let manifest = recipe
        .get("name")
        .and_then(Value::as_str)
        .and_then(|name| fs::read_to_string(out_dir.join(name).join("manifest.json")).ok())
        .and_then(|text| serde_json::from_str::<Value>(&text).ok());
    Ok((code, combined, manifest))
}

fn mutation_candidates(recipe: &Value) -> Vec<(&'static str, Value)> {
    let ops: Vec<&str> = recipe["ops"]
        .as_array()
        .map(|items| items.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let mut out: Vec<(&'static str, Value)> = Vec::new();

    // Policy / axiom violations: schema-valid, gate exits 3.
    {
        let mut m = recipe.clone();
        if let Some(allowed) = m["constraints"]["allowed_syscalls"].as_array_mut() {
            if !allowed.is_empty() {
                allowed.pop();
            }
        }
        out.push(("syscall-not-allowed", m));
    }
    {
        let mut m = recipe.clone();
        m["constraints"]["max_size"] = json!(1);
        out.push(("size-over-budget", m));
    }

    // Schema failures: validate exits 1, build never reaches gcc.
    {
        let mut m = recipe.clone();
        if let Some(ops) = m["ops"].as_array_mut() {
            ops.push(json!("syscall"));
        }
        out.push(("unknown-op", m));
    }
    {
        let mut m = recipe.clone();
        m["target"]["arch"] = json!("aarch64");
        out.push(("unsupported-arch", m));
    }
    {
        let mut m = recipe.clone();
        m["target"]["os"] = json!("windows");
        out.push(("unsupported-os", m));
    }
    {
        let mut m = recipe.clone();
        m["target"]["libc"] = json!("glibc");
        out.push(("unsupported-libc", m));
    }
    {
        let mut m = recipe.clone();
        m["backend"] = json!("python");
        out.push(("unsupported-backend", m));
    }
    {
        let mut m = recipe.clone();
        m["ops"] = json!([]);
        out.push(("empty-ops", m));
    }
    {
        let mut m = recipe.clone();
        if let Some(allowed) = m["constraints"]["allowed_syscalls"].as_array_mut() {
            allowed.push(json!("ptrace2"));
        }
        out.push(("unknown-syscall", m));
    }
    if ops.contains(&"connect") {
        let mut m = recipe.clone();
        m["payload"]["port"] = json!(70000);
        out.push(("invalid-port", m));
        let mut m = recipe.clone();
        m["payload"]["host"] = json!("not-an-ip");
        out.push(("invalid-host", m));
    }
    if ops.contains(&"recv") {
        let mut m = recipe.clone();
        m["payload"]["recv_bytes"] = json!(0);
        out.push(("invalid-recv-bytes", m));
    }
    if ops.contains(&"sleep") {
        let mut m = recipe.clone();
        m["payload"]["sleep_seconds"] = json!(999999);
        out.push(("invalid-sleep-seconds", m));
    }
    if ops.contains(&"execve") {
        let mut m = recipe.clone();
        if let Some(payload) = m["payload"].as_object_mut() {
            payload.remove("exec_path");
        }
        out.push(("execve-without-path", m));
    }

    // Build failures: schema-valid, factory build exits 1.
    {
        let mut m = recipe.clone();
        m["backend"] = json!("null");
        out.push(("null-backend", m));
    }
    if ops.contains(&"send") && ops.contains(&"connect") {
        let mut m = recipe.clone();
        m["ops"] = json!(["send", "exit"]);
        out.push(("send-without-connect", m));
    }
    if ops.contains(&"dup2") {
        let mut m = recipe.clone();
        m["ops"] = json!(["dup2", "exit"]);
        out.push(("dup2-without-connect", m));
    }

    out
}

struct Accepted {
    name: String,
    family: String,
    ops: Vec<String>,
    syscalls: Vec<String>,
    max_size: u64,
    validated: bool,
    proved: bool,
    prompt: String,
    completion: String,
    recipe: Value,
}

fn main() -> Result<()> {
    let args = Args::parse();
    if args.count == 0 {
        bail!("--count must be >= 1");
    }
    let root = args.blackfang.clone().unwrap_or_else(default_blackfang);
    if !root.join("factory").join("cli.py").is_file() {
        bail!(
            "not a Blackfang checkout: {} (pass --blackfang or set BLACKFANG_ROOT)",
            root.display()
        );
    }

    let out_dir = &args.out;
    let recipes_dir = out_dir.join("recipes");
    fs::create_dir_all(&recipes_dir)
        .with_context(|| format!("could not create {}", recipes_dir.display()))?;
    // Keep recipes/ in sync with this run's manifest.
    if let Ok(entries) = fs::read_dir(&recipes_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("json") {
                let _ = fs::remove_file(path);
            }
        }
    }

    let scratch: TempDir = tempfile::Builder::new()
        .prefix("bf-corpus-")
        .tempdir()
        .context("could not create scratch directory")?;
    let build_out = scratch.path().join("out");
    fs::create_dir_all(&build_out)?;

    let mut rng = StdRng::seed_from_u64(args.seed);
    let mut accepted: Vec<Accepted> = Vec::new();
    let mut skipped: Vec<Value> = Vec::new();
    let mut exit_histogram: BTreeMap<String, usize> = BTreeMap::new();
    let mut seen_names: BTreeSet<String> = BTreeSet::new();

    let max_attempts = args.count * 12 + FAMILIES.len();
    let mut attempt = 0usize;
    while accepted.len() < args.count && attempt < max_attempts {
        let family = &FAMILIES[(attempt + args.seed as usize) % FAMILIES.len()];
        let name = loop {
            let candidate = format!(
                "bf-{}-{:02x}{:02x}",
                family.tag,
                rng.gen::<u8>(),
                rng.gen::<u8>()
            );
            if seen_names.insert(candidate.clone()) {
                break candidate;
            }
        };
        let max_size = MAX_SIZES[rng.gen_range(0..MAX_SIZES.len())];
        let recipe = sample_recipe(&mut rng, family, name.clone(), max_size);
        let (code, output, manifest) = build_recipe(
            &args.python,
            &root,
            scratch.path(),
            &build_out,
            &format!("cand-{attempt:03}"),
            &recipe,
            &mut exit_histogram,
        )?;

        let verdict_ok = manifest
            .as_ref()
            .and_then(|m| m["status"]["verdict"]["ok"].as_bool())
            .unwrap_or(false);
        let validated = manifest
            .as_ref()
            .and_then(|m| m["status"]["validated"].as_bool())
            .unwrap_or(false);
        let proved = manifest
            .as_ref()
            .and_then(|m| m["status"]["proved"].as_bool())
            .unwrap_or(false);

        // `status.verdict.ok` is the gate. `validated` only reflects a dynamic
        // trace match (off by default) and `proved` requires the Rattle backend.
        if code == 0 && verdict_ok {
            let ops: Vec<String> = family.ops.iter().map(|op| (*op).to_string()).collect();
            let syscalls = footprint(family.ops);
            let style = accepted.len() % 2;
            let prompt = render_prompt(&recipe, style);
            let completion = format!("\n{}\n", serde_json::to_string_pretty(&recipe)?);
            let recipe_path = recipes_dir.join(format!("{name}.json"));
            fs::write(&recipe_path, serde_json::to_string_pretty(&recipe)?)?;
            accepted.push(Accepted {
                name,
                family: family.tag.to_string(),
                ops,
                syscalls,
                max_size,
                validated,
                proved,
                prompt,
                completion,
                recipe,
            });
        } else {
            skipped.push(json!({
                "name": name,
                "group": family.tag,
                "exit_code": code,
                "detail": tail(&output, 400),
            }));
        }
        attempt += 1;
    }

    if accepted.is_empty() {
        bail!(
            "no candidate passed the Blackfang gate ({} skipped); first skip: {}",
            skipped.len(),
            skipped
                .first()
                .map(|s| s["detail"].as_str().unwrap_or("").to_string())
                .unwrap_or_default()
        );
    }

    let dpo_per_recipe = if args.no_dpo { 0 } else { args.dpo_per_recipe };
    let mut dpo_rows: Vec<Value> = Vec::new();
    let mut dpo_histogram: BTreeMap<String, usize> = BTreeMap::new();
    for (index, item) in accepted.iter().enumerate() {
        if dpo_per_recipe == 0 {
            break;
        }
        let candidates = mutation_candidates(&item.recipe);
        if candidates.is_empty() {
            continue;
        }
        let mut used: BTreeSet<&'static str> = BTreeSet::new();
        for k in 0..dpo_per_recipe {
            let start = (index * 5 + k * 7) % candidates.len();
            for step in 0..candidates.len() {
                let (kind, mutated) = &candidates[(start + step) % candidates.len()];
                if used.contains(*kind) {
                    continue;
                }
                let (code, _output, _manifest) = build_recipe(
                    &args.python,
                    &root,
                    scratch.path(),
                    &build_out,
                    &format!("mut-{index:02}-{k}-{step}"),
                    mutated,
                    &mut exit_histogram,
                )?;
                if code != 0 {
                    used.insert(*kind);
                    *dpo_histogram.entry(code.to_string()).or_insert(0) += 1;
                    dpo_rows.push(json!({
                        "prompt": item.prompt,
                        "chosen": item.completion,
                        "rejected": format!("\n{}\n", serde_json::to_string_pretty(mutated)?),
                        "group": item.family,
                        "mutation": kind,
                        "rejected_exit_code": code,
                    }));
                    break;
                }
            }
        }
    }

    // Write SFT JSONL.
    let sft_path = out_dir.join("sft.jsonl");
    {
        use std::io::Write;
        let mut out = std::io::BufWriter::new(fs::File::create(&sft_path)?);
        for item in &accepted {
            let row = json!({
                "prompt": item.prompt,
                "completion": item.completion,
                "group": item.family,
            });
            writeln!(out, "{}", serde_json::to_string(&row)?)?;
        }
    }

    // Write DPO JSONL.
    let dpo_path = out_dir.join("dpo.jsonl");
    if dpo_per_recipe > 0 {
        use std::io::Write;
        let mut out = std::io::BufWriter::new(fs::File::create(&dpo_path)?);
        for row in &dpo_rows {
            writeln!(out, "{}", serde_json::to_string(row)?)?;
        }
    }

    let mut groups: BTreeMap<String, usize> = BTreeMap::new();
    for item in &accepted {
        *groups.entry(item.family.clone()).or_insert(0) += 1;
    }

    let manifest_path = out_dir.join("manifest.json");
    let accepted_summary: Vec<Value> = accepted
        .iter()
        .map(|item| {
            json!({
                "name": item.name,
                "group": item.family,
                "ops": item.ops,
                "syscalls": item.syscalls,
                "max_size": item.max_size,
                "gate_ok": true,
                "dynamic_trace_matched": item.validated,
                "proved": item.proved,
            })
        })
        .collect();
    let manifest = json!({
        "generated_at": chrono::Utc::now().to_rfc3339(),
        "blackfang": root.to_string_lossy(),
        "backend": {
            "primary": "c",
            "note": "Accepted samples passed the gate (verdict.ok=true). status.proved is true only for the Rattle backend; status.validated is true only when a dynamic trace was captured (off here).",
        },
        "seed": args.seed,
        "requested": args.count,
        "complete": accepted.len() == args.count,
        "sft_samples": accepted.len(),
        "dpo_samples": dpo_rows.len(),
        "groups": groups,
        "exit_histogram": exit_histogram,
        "dpo_rejected_exit_histogram": dpo_histogram,
        "accepted": accepted_summary,
        "skipped": skipped,
        "files": {
            "sft": sft_path.to_string_lossy(),
            "dpo": if dpo_per_recipe > 0 { Some(dpo_path.to_string_lossy().to_string()) } else { None },
            "recipes": recipes_dir.to_string_lossy(),
            "manifest": manifest_path.to_string_lossy(),
        },
    });
    fs::write(&manifest_path, serde_json::to_string_pretty(&manifest)?)?;
    println!("{}", serde_json::to_string_pretty(&manifest)?);
    Ok(())
}
