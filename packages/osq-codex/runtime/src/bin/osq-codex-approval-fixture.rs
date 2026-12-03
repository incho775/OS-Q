//! G027 evidence fixture, packaged beside the daemon so the evidence can bind it by hash.
//! It grants nothing: it runs as the caller and never reaches the real broker.
//!
//! Runs the daemon's approval path against a recording stand-in for the broker
//! and prints one JSON object. It proves, without touching packages or system
//! state, that the broker is reached only after an exact approval in normal
//! mode, that all-accept mode sends the identical closed request without a
//! prompt, and that the mode never appears in the request.

use osq_codex_runtime::daemon::{parse_request, Client, Config, Daemon};
use osq_codex_runtime::json::{self, Value};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const ACTION: &str = r#"{"verb":"package.install","params":{"packages":["osq-codex"]}}"#;

#[derive(Clone, Default)]
struct Frames(Arc<Mutex<Vec<u8>>>);

impl Write for Frames {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Frames {
    fn messages(&self) -> Vec<Value> {
        let raw = String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned();
        raw.lines().filter_map(|line| json::parse(line).ok()).collect()
    }

    fn prompts(&self) -> Vec<Value> {
        self.messages().into_iter().filter(|message| message.get("event").and_then(Value::as_str) == Some("approval.required")).collect()
    }

    fn last_error(&self) -> Option<String> {
        let last = self.messages().pop()?;
        Some(last.get("error")?.get("code")?.as_str()?.to_string())
    }
}

fn broker_requests(capture: &Path) -> Vec<Value> {
    let text = std::fs::read_to_string(capture).unwrap_or_default();
    text.lines().filter_map(|line| json::parse(line).ok()).collect()
}

fn run(directory: &Path, home: &Path) -> Option<Value> {
    let capture = directory.join("broker.jsonl");
    let broker = directory.join("broker");
    let quoted = format!("'{}'", capture.to_str()?.replace('\'', "'\\''"));
    std::fs::write(&broker, format!("#!/bin/sh\ncat >> {quoted}\necho >> {quoted}\n")).ok()?;
    std::fs::set_permissions(&broker, std::fs::Permissions::from_mode(0o700)).ok()?;

    let mut config = Config::for_home(Some(home)).ok()?;
    config.broker_argv = vec![broker.to_str()?.to_string()];
    config.activity_path = directory.join("activity");
    config.require_auth = false;
    let daemon = Daemon::new(config);
    let frames = Frames::default();
    let client = Client::new(Box::new(frames.clone()));
    daemon.connect(&client);
    let send = |method: &str, params: &str| {
        let frame = format!(r#"{{"version":1,"id":"fixture","method":"{method}","params":{params}}}"#);
        daemon.handle(&client, &parse_request(frame.as_bytes()).ok()?).ok()
    };
    send("client.hello", "{}")?;
    let action = json::parse(ACTION).ok()?;

    // Normal mode: the broker must stay untouched until the exact approval arrives.
    let worker = {
        let (daemon, action) = (daemon.clone(), action.clone());
        std::thread::spawn(move || daemon.approve_action("task-normal", &action))
    };
    let deadline = Instant::now() + Duration::from_secs(2);
    while frames.prompts().is_empty() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    let prompt = frames.prompts().pop()?;
    let field = |key: &str| prompt.get(key).and_then(Value::as_str).map(str::to_string);
    let (task_id, action_id, digest) = (field("task_id")?, field("action_id")?, field("digest")?);
    let approve = |digest: &str| {
        send("action.approve", &format!(r#"{{"task_id":"{task_id}","action_id":"{action_id}","digest":"{digest}"}}"#))
    };
    approve(&"0".repeat(64))?;
    let wrong_digest_refused = frames.last_error().as_deref() == Some("OSQ_E_APPROVAL_MISMATCH");
    let before = broker_requests(&capture).len();
    approve(&digest)?;
    let approved = worker.join().ok()?.is_ok();
    let after_normal = broker_requests(&capture);

    // All-accept mode: same request, no prompt, while the lease is live.
    send("mode.set", r#"{"mode":"all-accept"}"#)?;
    let prompts_before = frames.prompts().len();
    let automatic = daemon.approve_action("task-auto", &action).is_ok();
    let requests = broker_requests(&capture);
    let prompt_delta = frames.prompts().len() - prompts_before;
    daemon.disconnect(&client);

    let policy = |request: &Value| {
        let mut fields = request.as_object().cloned().unwrap_or_default();
        fields.remove("request_id");
        Value::Object(fields).encode()
    };
    let keys = |request: &Value| request.as_object().map(|map| map.keys().cloned().collect::<Vec<_>>()).unwrap_or_default();
    let closed = ["params", "request_id", "schema_version", "verb"];
    let (first, second) = (requests.first()?, requests.get(1)?);
    Some(Value::object([
        ("normal", Value::object([
            ("broker_count_before_approval", Value::int(before as i64)),
            ("broker_count_after_approval", Value::int(after_normal.len() as i64)),
            ("exact_digest_bound", Value::Bool(wrong_digest_refused && approved)),
        ])),
        ("all_accept", Value::object([
            ("live_lease", Value::Bool(automatic)),
            ("approval_prompt_delta", Value::int(prompt_delta as i64)),
            ("broker_count", Value::int(requests.len() as i64)),
            ("disconnect_mode", Value::str(daemon.mode())),
        ])),
        ("policy", Value::object([
            ("equal", Value::Bool(policy(first) == policy(second) && keys(first) == closed && keys(second) == closed)),
            ("mode_field_absent", Value::Bool(first.get("mode").is_none() && second.get("mode").is_none())),
        ])),
    ]))
}

fn main() {
    let home = std::env::var_os("HOME").map(std::path::PathBuf::from).unwrap_or_default();
    let directory = home.join(format!(".osq-codex-approval-fixture-{}", std::process::id()));
    let created = std::fs::create_dir(&directory).is_ok();
    let report = if created { run(&directory, &home) } else { None };
    let _ = std::fs::remove_dir_all(&directory);
    match report {
        Some(report) => println!("{}", report.encode()),
        None => {
            eprintln!("OSQ_E_APPROVAL_FIXTURE");
            std::process::exit(1);
        }
    }
}
