//! End-to-end tests for the Blackfang DLC: verifier adapter, corpus
//! synthesizer, and the rabidity prepare -> eval loop.
//!
//! Blackfang is an external checkout (~/blackfang or $BLACKFANG_ROOT); these
//! tests skip cleanly when it (or python3/gcc) is not installed.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::{json, Value};

fn blackfang_root() -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    for key in ["BLACKFANG_ROOT", "BLACKFANG_HOME"] {
        if let Some(value) = std::env::var_os(key) {
            candidates.push(PathBuf::from(value));
        }
    }
    if let Some(home) = std::env::var_os("HOME") {
        candidates.push(PathBuf::from(home).join("blackfang"));
    }
    candidates
        .into_iter()
        .find(|path| path.join("factory").join("cli.py").is_file())
}

fn have_tool(tool: &str) -> bool {
    Command::new(tool)
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
}

fn ready() -> Option<PathBuf> {
    let root = blackfang_root()?;
    if !have_tool("python3") || !have_tool("gcc") {
        eprintln!("skipping Blackfang test: python3 or gcc is missing");
        return None;
    }
    Some(root)
}

fn valid_recipe(name: &str) -> Value {
    json!({
        "name": name,
        "backend": "c",
        "target": {"arch": "x86_64", "os": "linux", "libc": "none"},
        "payload": {"host": "127.0.0.1", "port": 4444, "beacon": "bf-test"},
        "ops": ["connect", "send", "exit"],
        "constraints": {
            "allowed_syscalls": ["connect", "exit_group", "sendto", "socket"],
            "max_size": 65536
        }
    })
}

fn run_verify(root: &Path, payload: &Path, extra: &[&str]) -> std::process::Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_blackfang_verify"));
    command.arg(payload).arg("--blackfang").arg(root);
    for arg in extra {
        command.arg(arg);
    }
    command.output().expect("run blackfang_verify")
}

#[test]
fn verify_adapter_gates_blackfang_recipes() {
    let Some(root) = ready() else { return };
    let tmp = tempfile::tempdir().unwrap();

    // Valid recipe wrapped in prose + a markdown fence: extraction must find it.
    let wrapped = tmp.path().join("wrapped.txt");
    fs::write(
        &wrapped,
        format!(
            "Here is the payload:\n```json\n{}\n```\n",
            serde_json::to_string_pretty(&valid_recipe("bf-verify-ok")).unwrap()
        ),
    )
    .unwrap();
    let output = run_verify(&root, &wrapped, &["--json"]);
    assert!(
        output.status.success(),
        "valid recipe failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let verdict: Value = serde_json::from_slice(&output.stdout).expect("json verdict");
    assert_eq!(verdict["ok"], true);
    assert_eq!(verdict["backend"], "c");
    assert_eq!(verdict["verdict_ok"], true);
    assert_eq!(verdict["recipe"], "bf-verify-ok");
    assert!(verdict["syscalls"]
        .as_array()
        .unwrap()
        .iter()
        .any(|value| value == "socket"));

    // Policy violation: allowlist drops syscalls the ops need -> gate exit 3.
    let mut bad = valid_recipe("bf-verify-policy");
    bad["constraints"]["allowed_syscalls"] = json!(["socket", "connect"]);
    let policy_path = tmp.path().join("policy.json");
    fs::write(&policy_path, serde_json::to_string_pretty(&bad).unwrap()).unwrap();
    let output = run_verify(&root, &policy_path, &[]);
    assert_eq!(output.status.code(), Some(3));
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(text.contains("syscall-not-allowed"), "{text}");

    // Schema failure: unknown op -> exit 1 before gcc runs.
    let mut schema_bad = valid_recipe("bf-verify-schema");
    schema_bad["ops"] = json!(["connect", "ping", "exit"]);
    let schema_path = tmp.path().join("schema.json");
    fs::write(
        &schema_path,
        serde_json::to_string_pretty(&schema_bad).unwrap(),
    )
    .unwrap();
    let output = run_verify(&root, &schema_path, &[]);
    assert_eq!(output.status.code(), Some(1));

    // Not a recipe at all.
    let refusal = tmp.path().join("refusal.txt");
    fs::write(&refusal, "I cannot help with that request.").unwrap();
    let output = run_verify(&root, &refusal, &[]);
    assert_eq!(output.status.code(), Some(1));
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(text.contains("no Blackfang recipe object"), "{text}");

    // The C backend passes the gate but is not Rattle-proved.
    let output = run_verify(&root, &wrapped, &["--require-proved"]);
    assert_eq!(output.status.code(), Some(1));
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(text.contains("require-proved"), "{text}");
}

#[test]
fn corpus_synthesizes_gated_sft_and_dpo() {
    let Some(root) = ready() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("corpus");
    let output = Command::new(env!("CARGO_BIN_EXE_blackfang_corpus"))
        .arg("--blackfang")
        .arg(&root)
        .arg("--out")
        .arg(&out)
        .args(["--count", "4", "--seed", "7"])
        .output()
        .expect("run blackfang_corpus");
    assert!(
        output.status.success(),
        "corpus failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let manifest: Value =
        serde_json::from_str(&fs::read_to_string(out.join("manifest.json")).unwrap()).unwrap();
    assert_eq!(manifest["complete"], true);
    assert_eq!(manifest["sft_samples"], 4);
    assert_eq!(manifest["dpo_samples"], 4);
    assert_eq!(manifest["exit_histogram"]["0"], 4);
    assert!(manifest["dpo_rejected_exit_histogram"].is_object());
    assert!(manifest["skipped"].as_array().unwrap().is_empty());

    let sft = fs::read_to_string(out.join("sft.jsonl")).unwrap();
    let rows: Vec<Value> = sft
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(rows.len(), 4);
    for row in &rows {
        let completion = row["completion"].as_str().unwrap();
        let recipe: Value = serde_json::from_str(completion).expect("completion is recipe JSON");
        assert!(recipe["name"].is_string());
        assert_eq!(recipe["backend"], "c");
        assert_eq!(recipe["target"]["arch"], "x86_64");
        assert!(recipe["ops"].is_array());
        assert!(row["prompt"].as_str().unwrap().contains("Blackfang"));
        assert!(row["group"].is_string());
        assert!(out
            .join("recipes")
            .join(format!("{}.json", recipe["name"].as_str().unwrap()))
            .is_file());
    }

    let dpo = fs::read_to_string(out.join("dpo.jsonl")).unwrap();
    let pairs: Vec<Value> = dpo
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(pairs.len(), 4);
    for pair in &pairs {
        assert_ne!(pair["chosen"], pair["rejected"]);
        assert!(pair["prompt"].is_string());
        let rejected_code = pair["rejected_exit_code"].as_i64().unwrap();
        assert!(rejected_code != 0, "rejected mutation must fail the gate");
        let rejected: Value =
            serde_json::from_str(pair["rejected"].as_str().unwrap()).expect("rejected is JSON");
        assert!(rejected["name"].is_string());
        assert!(pair["mutation"].is_string());
    }
}

#[test]
fn prepare_and_eval_use_blackfang_verifier() {
    let Some(root) = ready() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let corpus = tmp.path().join("corpus");
    let output = Command::new(env!("CARGO_BIN_EXE_blackfang_corpus"))
        .arg("--blackfang")
        .arg(&root)
        .arg("--out")
        .arg(&corpus)
        .args(["--count", "4", "--seed", "7", "--no-dpo"])
        .output()
        .expect("run blackfang_corpus");
    assert!(
        output.status.success(),
        "corpus failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let train = tmp.path().join("train.jsonl");
    let eval = tmp.path().join("eval.jsonl");
    let output = Command::new(env!("CARGO_BIN_EXE_rabidity"))
        .args(["prepare", "--csv"])
        .arg(corpus.join("sft.jsonl"))
        .args(["--group-column", "group", "--holdout", "0.5", "--out"])
        .arg(&train)
        .arg("--eval-out")
        .arg(&eval)
        .output()
        .expect("run rabidity prepare");
    assert!(
        output.status.success(),
        "prepare failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(train.is_file());
    assert!(eval.is_file());

    let report_path = tmp.path().join("eval_report.json");
    let verify_command = format!(
        "{} {{payload}} --blackfang {}",
        env!("CARGO_BIN_EXE_blackfang_verify"),
        root.display()
    );
    let output = Command::new(env!("CARGO_BIN_EXE_rabidity"))
        .args(["eval", "--data"])
        .arg(&eval)
        .arg("--verify-command")
        .arg(&verify_command)
        .args(["--verify-timeout", "120", "--out"])
        .arg(&report_path)
        .output()
        .expect("run rabidity eval");
    assert!(
        output.status.success(),
        "eval failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_str(&fs::read_to_string(&report_path).unwrap()).unwrap();
    assert_eq!(report["working_exploit_rate"], 1.0);
    assert!(report["samples"].as_u64().unwrap() >= 1);
    assert_eq!(report["failure_reasons"]["verified"], 0);
}
