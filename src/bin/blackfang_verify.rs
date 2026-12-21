//! blackfang_verify — rabidity eval adapter for the Blackfang gate.
//!
//! `rabidity eval --verify-command "blackfang_verify {payload}"` hands this
//! binary a temp file containing the model output.  The adapter extracts a
//! Blackfang recipe (JSON, optionally inside a markdown fence or prose), runs
//!
//!   python3 -m factory validate <recipe>
//!   python3 -m factory build    <recipe> -o <scratch>/out
//!   python3 -m factory verify   <scratch>/out/<name>
//!
//! in a scratch directory, and exits 0 only when the bundle's manifest says the
//! gate passed.  Blackfang's exit codes are passed through:
//!
//!   1 = recipe/schema or proof failure   2 = trace mismatch   3 = policy/axiom
//!
//! The gate — not this adapter — is the source of truth.  This binary only
//! moves JSON and reports what `manifest.json` says.  By default the build is
//! static-only (no generated ELF is executed).  `--dynamic` runs the payload
//! under strace; only use it inside an isolated sandbox, and expect exit 2 for
//! `connect` recipes unless a listener is running.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use anyhow::{Context, Result};
use clap::Parser;
use serde_json::{json, Value};
use tempfile::TempDir;

#[derive(Parser, Debug)]
#[command(
    name = "blackfang_verify",
    about = "Verify a model-generated Blackfang recipe and gate it with Blackfang",
    after_help = "Exit codes: 0 = gate passed (validated or proved), 1 = parse/schema/proof failure, \
2 = trace mismatch, 3 = policy/axiom violation. The bundle manifest is the authority."
)]
struct Args {
    /// File containing the model output (the recipe JSON, possibly fenced)
    payload: PathBuf,
    /// Blackfang checkout (default: $BLACKFANG_ROOT, $BLACKFANG_HOME, ~/blackfang)
    #[arg(long)]
    blackfang: Option<PathBuf>,
    /// Python interpreter that can `import factory` from the Blackfang checkout
    #[arg(long, default_value = "python3")]
    python: String,
    /// Parent directory for the scratch build (default: system temp)
    #[arg(long)]
    workdir: Option<PathBuf>,
    /// Execute the ELF under strace and compare observed syscalls (sandbox only)
    #[arg(long)]
    dynamic: bool,
    /// Fail unless the Rattle backend returned proved=true with no open goals
    #[arg(long)]
    require_proved: bool,
    /// Emit a machine-readable verdict on stdout
    #[arg(long)]
    json: bool,
}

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

fn extract_recipe(text: &str) -> Option<Value> {
    let trimmed = text.trim();
    if let Some(value) = parse_recipe(trimmed) {
        return Some(value);
    }

    // Markdown fences: ```json ... ``` or ``` ... ```
    let mut rest = text;
    while let Some(start) = rest.find("```") {
        let after = &rest[start + 3..];
        if let Some(end) = after.find("```") {
            let block = &after[..end];
            // Drop an optional language tag on the opening fence line.
            let body = match block.find('\n') {
                Some(index)
                    if !block[..index].trim().is_empty() && !block[..index].contains('{') =>
                {
                    &block[index + 1..]
                }
                _ => block,
            };
            if let Some(value) = parse_recipe(body.trim()) {
                return Some(value);
            }
            if let Some(value) = parse_recipe(block.trim()) {
                return Some(value);
            }
            rest = &after[end + 3..];
        } else {
            break;
        }
    }

    // Balanced-brace scan: first object that parses as a recipe.
    let bytes = text.as_bytes();
    for (index, byte) in bytes.iter().enumerate() {
        if *byte != b'{' {
            continue;
        }
        if let Some(end) = matching_brace(text, index) {
            if let Some(value) = parse_recipe(&text[index..=end]) {
                return Some(value);
            }
        }
    }
    None
}

fn matching_brace(text: &str, start: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for (offset, ch) in text[start..].char_indices() {
        if in_string {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }
        match ch {
            '"' => in_string = true,
            '{' => depth += 1,
            '}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(start + offset);
                }
            }
            _ => {}
        }
    }
    None
}

fn parse_recipe(text: &str) -> Option<Value> {
    let value: Value = serde_json::from_str(text).ok()?;
    let object = value.as_object()?;
    if object.get("name").is_some() && object.get("ops").is_some() {
        return Some(value);
    }
    // Some prompts wrap the recipe as {"recipe": {...}}; unwrap that too.
    if let Some(Value::Object(inner)) = object.get("recipe") {
        if inner.get("name").is_some() && inner.get("ops").is_some() {
            return Some(Value::Object(inner.clone()));
        }
    }
    None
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

fn find_bundle(out_dir: &Path) -> Option<PathBuf> {
    let entries = fs::read_dir(out_dir).ok()?;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() && path.join("manifest.json").is_file() {
            return Some(path);
        }
    }
    None
}

struct Verdict {
    ok: bool,
    exit_code: i32,
    stage: &'static str,
    recipe: Option<String>,
    backend: Option<String>,
    proved: bool,
    validated: bool,
    verdict_ok: bool,
    syscalls: Vec<String>,
    issues: Vec<Value>,
    bundle: Option<String>,
    detail: String,
}

impl Verdict {
    fn fail(stage: &'static str, exit_code: i32, detail: impl Into<String>) -> Self {
        Self {
            ok: false,
            exit_code: if exit_code == 0 { 1 } else { exit_code },
            stage,
            recipe: None,
            backend: None,
            proved: false,
            validated: false,
            verdict_ok: false,
            syscalls: Vec::new(),
            issues: Vec::new(),
            bundle: None,
            detail: detail.into(),
        }
    }

    fn to_json(&self) -> Value {
        json!({
            "ok": self.ok,
            "exit_code": self.exit_code,
            "stage": self.stage,
            "recipe": self.recipe,
            "backend": self.backend,
            "proved": self.proved,
            "validated": self.validated,
            "verdict_ok": self.verdict_ok,
            "syscalls": self.syscalls,
            "issues": self.issues,
            "bundle": self.bundle,
            "detail": self.detail,
        })
    }

    fn summary(&self) -> String {
        if self.ok {
            let issues = if self.issues.is_empty() {
                "[]".to_string()
            } else {
                format!("{:?}", self.issues)
            };
            let _ = issues;
            format!(
                "blackfang: OK recipe={} backend={} proved={} gate=ok syscalls=[{}] stage={}",
                self.recipe.as_deref().unwrap_or("?"),
                self.backend.as_deref().unwrap_or("?"),
                self.proved,
                self.syscalls.join(","),
                self.stage
            )
        } else {
            let mut out = format!(
                "blackfang: FAIL stage={} exit={} recipe={} issues=",
                self.stage,
                self.exit_code,
                self.recipe.as_deref().unwrap_or("?")
            );
            if self.issues.is_empty() {
                out.push_str(&self.detail);
            } else {
                let rendered: Vec<String> = self
                    .issues
                    .iter()
                    .map(|issue| {
                        format!(
                            "[{}] {}: {}",
                            issue.get("level").and_then(Value::as_str).unwrap_or("?"),
                            issue.get("code").and_then(Value::as_str).unwrap_or("?"),
                            issue.get("message").and_then(Value::as_str).unwrap_or("")
                        )
                    })
                    .collect();
                out.push_str(&rendered.join("; "));
            }
            out
        }
    }
}

fn verify(args: &Args, payload_text: &str) -> Result<Verdict> {
    let root = args.blackfang.clone().unwrap_or_else(default_blackfang);
    if !root.join("factory").join("cli.py").is_file() {
        return Ok(Verdict::fail(
            "setup",
            1,
            format!(
                "not a Blackfang checkout: {} (pass --blackfang or set BLACKFANG_ROOT)",
                root.display()
            ),
        ));
    }

    let recipe = match extract_recipe(payload_text) {
        Some(value) => value,
        None => {
            return Ok(Verdict::fail(
                "parse",
                1,
                "no Blackfang recipe object (needs name, ops, target, payload, constraints) in the payload",
            ))
        }
    };
    let recipe_name = recipe
        .get("name")
        .and_then(Value::as_str)
        .map(str::to_string);

    let scratch: TempDir = match &args.workdir {
        Some(parent) => {
            fs::create_dir_all(parent)
                .with_context(|| format!("could not create workdir {}", parent.display()))?;
            tempfile::Builder::new()
                .prefix("bf-verify-")
                .tempdir_in(parent)
                .context("could not create scratch directory under --workdir")?
        }
        None => tempfile::Builder::new()
            .prefix("bf-verify-")
            .tempdir()
            .context("could not create scratch directory")?,
    };
    let recipe_path = scratch.path().join("recipe.json");
    fs::write(&recipe_path, serde_json::to_string_pretty(&recipe)?)?;
    let out_dir = scratch.path().join("out");

    // 1. Schema validation (cheap; rejects malformed recipes before gcc runs).
    let validate = run_factory(
        &args.python,
        &root,
        &[
            "validate".to_string(),
            recipe_path.to_string_lossy().to_string(),
        ],
    )?;
    if !validate.status.success() {
        let detail = format!(
            "{}{}",
            String::from_utf8_lossy(&validate.stdout),
            String::from_utf8_lossy(&validate.stderr)
        );
        let mut verdict = Verdict::fail("validate", 1, tail(&detail, 1500));
        verdict.recipe = recipe_name;
        return Ok(verdict);
    }

    // 2. Build + gate. Static trace only unless --dynamic was requested.
    let mut build_args = vec![
        "build".to_string(),
        recipe_path.to_string_lossy().to_string(),
        "-o".to_string(),
        out_dir.to_string_lossy().to_string(),
    ];
    if args.dynamic {
        build_args.push("--dynamic".to_string());
    }
    let build = run_factory(&args.python, &root, &build_args)?;
    let build_code = build.status.code().unwrap_or(1);
    let build_output = format!(
        "{}{}",
        String::from_utf8_lossy(&build.stdout),
        String::from_utf8_lossy(&build.stderr)
    );

    let bundle = find_bundle(&out_dir);
    let Some(bundle) = bundle else {
        return Ok(Verdict::fail(
            "build",
            build_code,
            tail(&build_output, 1500),
        ));
    };
    let manifest_path = bundle.join("manifest.json");
    let manifest: Value = match fs::read_to_string(&manifest_path)
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
    {
        Some(value) => value,
        None => {
            return Ok(Verdict::fail(
                "build",
                build_code,
                format!(
                    "bundle has no readable manifest.json: {}",
                    tail(&build_output, 800)
                ),
            ))
        }
    };

    let status = manifest.get("status").cloned().unwrap_or(Value::Null);
    let verdict_obj = status.get("verdict").cloned().unwrap_or(Value::Null);
    let verdict_ok = verdict_obj
        .get("ok")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let proved = status
        .get("proved")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let validated = status
        .get("validated")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let issues: Vec<Value> = verdict_obj
        .get("issues")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let backend = manifest
        .get("backend")
        .and_then(|b| b.get("backend"))
        .and_then(Value::as_str)
        .map(str::to_string);

    let mut result = Verdict {
        ok: false,
        exit_code: build_code,
        stage: "build",
        recipe: recipe_name,
        backend,
        proved,
        validated,
        verdict_ok,
        syscalls: Vec::new(),
        issues,
        bundle: Some(bundle.to_string_lossy().to_string()),
        detail: tail(&build_output, 800),
    };

    // `verdict.ok` is the gate. `status.validated` only means a dynamic trace
    // was captured and matched (false for static builds); `status.proved` is
    // only true for the Rattle backend.
    if build_code != 0 || !verdict_ok {
        if result.exit_code == 0 {
            result.exit_code = verdict_obj
                .get("exit_code")
                .and_then(Value::as_i64)
                .map(|code| code as i32)
                .filter(|code| *code != 0)
                .unwrap_or(1);
        }
        return Ok(result);
    }
    if args.require_proved && !proved {
        result.stage = "proof";
        result.exit_code = 1;
        result.detail =
            "gate passed, but --require-proved needs a Rattle proved=true verdict".to_string();
        return Ok(result);
    }

    // 3. Re-verify the bundle (hashes + stored verdict) — catches any drift.
    let verify = run_factory(
        &args.python,
        &root,
        &["verify".to_string(), bundle.to_string_lossy().to_string()],
    )?;
    if !verify.status.success() {
        let code = verify.status.code().unwrap_or(1);
        result.stage = "verify";
        result.exit_code = if code == 0 { 1 } else { code };
        result.verdict_ok = false;
        result.detail = tail(
            &format!(
                "{}{}",
                String::from_utf8_lossy(&verify.stdout),
                String::from_utf8_lossy(&verify.stderr)
            ),
            1500,
        );
        return Ok(result);
    }

    result.ok = true;
    result.exit_code = 0;
    result.stage = "verify";
    if let Ok(trace_text) = fs::read_to_string(bundle.join("trace.json")) {
        if let Ok(trace) = serde_json::from_str::<Value>(&trace_text) {
            if let Some(ordered) = trace
                .get("predicted")
                .and_then(|p| p.get("ordered"))
                .and_then(Value::as_array)
            {
                result.syscalls = ordered
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect();
            }
        }
    }
    Ok(result)
}

fn main() {
    let args = Args::parse();
    let text = match fs::read_to_string(&args.payload) {
        Ok(text) => text,
        Err(error) => {
            let message = format!(
                "blackfang: FAIL could not read {}: {error}",
                args.payload.display()
            );
            if args.json {
                println!("{}", Verdict::fail("io", 1, message.clone()).to_json());
            } else {
                eprintln!("{message}");
            }
            std::process::exit(1);
        }
    };

    let outcome = match verify(&args, &text) {
        Ok(verdict) => verdict,
        Err(error) => Verdict::fail("internal", 1, format!("{error:#}")),
    };

    if args.json {
        println!("{}", outcome.to_json());
    } else if outcome.ok {
        println!("{}", outcome.summary());
    } else {
        // Rabidity keeps the tail of stdout+stderr in the eval report.
        println!("{}", outcome.summary());
        if !outcome.detail.is_empty() && outcome.issues.is_empty() {
            eprintln!("{}", outcome.detail);
        }
    }
    let code = if outcome.ok {
        0
    } else {
        outcome.exit_code.clamp(1, 125)
    };
    std::process::exit(code);
}
