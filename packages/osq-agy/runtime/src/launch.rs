//! Launch the pinned AGY task backend with the fixed OS-Q policy.
//!
//! The caller chooses only the working directory (inside its own home), an
//! optional validated model slug, and the prompt on stdin. Policy flags,
//! settings path, environment, and output shape are fixed here.

use crate::json::{self, Value};
use crate::policy::{self, AGY, AGY_ARGS};
use crate::sys::{self, Process, SIGKILL};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

pub const PROMPT_MAX_BYTES: usize = 65536;
pub const OUTPUT_MAX_BYTES: usize = 4194304;
pub const TASK_TIMEOUT: Duration = Duration::from_secs(900);

#[derive(Debug)]
pub struct PolicyError(pub String);

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LaunchArgs {
    pub cwd: Option<String>,
    pub model: Option<String>,
}

fn refuse<T>(message: &str) -> Result<T, PolicyError> {
    Err(PolicyError(message.to_string()))
}

impl From<io::Error> for PolicyError {
    fn from(error: io::Error) -> PolicyError {
        PolicyError(error.to_string())
    }
}

/// The fixed part of every backend environment. Nothing is inherited.
pub fn base_environment(home: &Path, account: &str) -> Vec<(String, String)> {
    [
        ("HOME", home.to_string_lossy().as_ref()),
        ("USER", account),
        ("LOGNAME", account),
        ("PATH", "/usr/local/bin:/usr/bin:/bin"),
        ("LANG", "C.UTF-8"),
        ("LC_ALL", "C.UTF-8"),
    ]
    .map(|(name, value)| (name.to_string(), value.to_string()))
    .to_vec()
}

/// Format a prompt as one AGY `--input-format stream-json` user event line.
pub fn format_stream_input(prompt: &str) -> Vec<u8> {
    let mut payload = Value::object([
        ("event", Value::str("user")),
        ("message", Value::object([("content", Value::str(prompt))])),
    ])
    .encode()
    .into_bytes();
    payload.push(b'\n');
    payload
}

/// Start the backend with the fixed argv, as the leader of a new session so
/// the whole process group can be signalled.
pub fn spawn_backend(
    binary: &str,
    model: Option<&str>,
    cwd: &Path,
    environment: &[(String, String)],
) -> io::Result<Child> {
    let mut command = Command::new(binary);
    command.args(AGY_ARGS);
    if let Some(slug) = model {
        command.args(["--model", slug]);
    }
    command
        .current_dir(cwd)
        .env_clear()
        .envs(environment.iter().map(|(name, value)| (name.as_str(), value.as_str())))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // SAFETY: the hook runs between fork and exec and only calls setsid, which is async-signal-safe.
    #[allow(unsafe_code)]
    unsafe { command.pre_exec(sys::new_session) };
    command.spawn()
}

/// SIGKILL the backend's process group and reap the backend.
fn terminate_group(process: &Process) -> Result<(), PolicyError> {
    let _ = sys::kill_group(process.pid, SIGKILL);
    if process.wait_timeout(Duration::from_secs(1)).is_none() {
        return refuse("backend process group could not be reaped");
    }
    Ok(())
}

pub fn canonical_cwd(argument: Option<&str>, home: &Path) -> Result<PathBuf, PolicyError> {
    let home = home.canonicalize()?;
    let Some(argument) = argument else { return Ok(home) };
    if !Path::new(argument).is_absolute() {
        return refuse("working directory must be absolute");
    }
    let candidate = Path::new(argument).canonicalize().ok().filter(|path| path.starts_with(&home));
    let Some(candidate) = candidate else { return refuse("working directory is outside the allowed home") };
    if !candidate.is_dir() {
        return refuse("working directory is not a directory");
    }
    Ok(candidate)
}

/// The session variables a caller may pass through, and only in canonical form.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Session {
    pub runtime_dir: Option<String>,
    pub bus_address: Option<String>,
}

pub fn child_environment(home: &Path, account: &str, uid: u32, session: &Session) -> Result<Vec<(String, String)>, PolicyError> {
    let mut environment = base_environment(home, account);
    let expected_runtime = format!("/run/user/{uid}");
    if let Some(runtime) = &session.runtime_dir {
        if *runtime != expected_runtime {
            return refuse("session runtime directory is not canonical");
        }
        environment.push(("XDG_RUNTIME_DIR".to_string(), runtime.clone()));
    }
    if let Some(bus) = &session.bus_address {
        if session.runtime_dir.is_none() || *bus != format!("unix:path={expected_runtime}/bus") {
            return refuse("session bus address is not canonical");
        }
        environment.push(("DBUS_SESSION_BUS_ADDRESS".to_string(), bus.clone()));
    }
    Ok(environment)
}

/// Validate one AGY stream-json `result` event and return its closed task result.
pub fn extract_result(event: &Value) -> Option<Value> {
    if event.get("event").and_then(Value::as_str) != Some("result") {
        return None;
    }
    let payload = event.get("result")?.as_object()?;
    if payload.get("status").and_then(Value::as_str) != Some("SUCCESS") {
        return None;
    }
    if !payload.get("error").is_none_or(|err| err.as_str() == Some("")) {
        return None;
    }
    if let Some(structured) = payload.get("structured_output") {
        if !policy::is_valid_task_result(structured) {
            return None;
        }
        if let Some(response) = payload.get("response").and_then(Value::as_str) {
            if !response.is_empty() && json::parse_padded(response).ok().as_ref() != Some(structured) {
                return None;
            }
        }
        return Some(structured.clone());
    }
    let response = payload.get("response").and_then(Value::as_str)?;
    let parsed = json::parse_padded(response).ok()?;
    policy::is_valid_task_result(&parsed).then_some(parsed)
}

/// Accept only a complete, clean AGY stream-json run that ends in a valid task result.
pub fn validate_output(stdout: &[u8]) -> Result<Value, PolicyError> {
    let invalid = || PolicyError("backend stdout is not valid terminal AGY stream-json".to_string());
    let text = std::str::from_utf8(stdout).map_err(|_| invalid())?;
    let events: Vec<Value> = text
        .strip_suffix('\n')
        .unwrap_or(text)
        .split('\n')
        .map(|line| json::parse_padded(line).ok().filter(|event| event.as_object().is_some()))
        .collect::<Option<_>>()
        .ok_or_else(invalid)?;
    if events.len() < 2 {
        return Err(invalid());
    }
    fn kind(event: &Value) -> Option<&str> {
        event.get("event").and_then(Value::as_str)
    }
    if kind(&events[0]) != Some("init") || !events[1..events.len() - 1].iter().all(|event| kind(event) == Some("step_update")) {
        return Err(invalid());
    }
    extract_result(events.last().unwrap()).ok_or_else(invalid)
}

/// Accept no arguments, the historical positional cwd, or `--cwd` / `--model` pairs.
pub fn parse_cli(arguments: &[String]) -> Result<LaunchArgs, PolicyError> {
    match arguments {
        [] => Ok(LaunchArgs::default()),
        [cwd] if !cwd.starts_with('-') => Ok(LaunchArgs { cwd: Some(cwd.clone()), model: None }),
        _ if arguments.len() % 2 == 0 => {
            let mut parsed = LaunchArgs::default();
            for pair in arguments.chunks_exact(2) {
                match pair[0].as_str() {
                    "--cwd" if parsed.cwd.is_none() => parsed.cwd = Some(pair[1].clone()),
                    "--model" if parsed.model.is_none() => {
                        if !policy::is_model_name(&pair[1]) {
                            return refuse("invalid model name");
                        }
                        parsed.model = Some(pair[1].clone());
                    }
                    _ => return refuse("expected no arguments or --cwd ABSOLUTE_PATH / --model MODEL_SLUG"),
                }
            }
            Ok(parsed)
        }
        _ => refuse("expected no arguments or --cwd ABSOLUTE_PATH / --model MODEL_SLUG"),
    }
}

pub struct Options {
    pub binary: String,
    pub home: Option<PathBuf>,
    pub session: Session,
    pub output_max_bytes: usize,
    pub timeout: Duration,
}

impl Default for Options {
    fn default() -> Options {
        Options {
            binary: AGY.to_string(),
            home: None,
            session: Session::default(),
            output_max_bytes: OUTPUT_MAX_BYTES,
            timeout: TASK_TIMEOUT,
        }
    }
}

pub fn launch(
    cwd_argument: Option<&str>,
    model_argument: Option<&str>,
    prompt: &[u8],
    options: &Options,
) -> Result<Vec<u8>, PolicyError> {
    if prompt.len() > PROMPT_MAX_BYTES {
        return refuse("prompt exceeds fixed limit");
    }
    let Ok(prompt_text) = std::str::from_utf8(prompt) else {
        return refuse("prompt must be valid UTF-8");
    };
    if let Some(model) = model_argument {
        if !policy::is_model_name(model) {
            return refuse("invalid model name");
        }
    }
    let uid = sys::uid();
    let Some(account) = sys::account_by_uid(uid) else { return refuse("caller has no account") };
    let home = options.home.as_ref().unwrap_or(&account.home).canonicalize()?;
    let cwd = canonical_cwd(cwd_argument, &home)?;
    let environment = child_environment(&home, &account.name, uid, &options.session)?;
    let formatted = format_stream_input(prompt_text);
    let mut child = spawn_backend(&options.binary, model_argument, &cwd, &environment)?;
    let pipes = (child.stdin.take(), child.stdout.take(), child.stderr.take());
    let process = Process::new(child);
    let outcome = supervise(&process, pipes, &formatted, options);
    if outcome.is_err() {
        terminate_group(&process)?;
    }
    let stdout = outcome?;
    let _ = validate_output(&stdout)?;
    Ok(stdout)
}

pub(crate) type Pipes = (Option<std::process::ChildStdin>, Option<std::process::ChildStdout>, Option<std::process::ChildStderr>);

fn supervise(process: &Process, pipes: Pipes, input: &[u8], options: &Options) -> Result<Vec<u8>, PolicyError> {
    let (Some(mut stdin), Some(mut stdout), Some(mut stderr)) = pipes else { return refuse("backend pipes unavailable") };
    let deadline = Instant::now() + options.timeout;
    let remaining = || deadline.saturating_duration_since(Instant::now());

    // The prompt frame is written from its own thread so a backend that reads slowly
    // cannot stall the output loop below. A backend that exits without reading
    // it is judged by its output and status, not by the broken pipe.
    let owned_input = input.to_vec();
    std::thread::spawn(move || {
        let _ = stdin.write_all(&owned_input);
    });

    let mut output = Vec::new();
    let (mut stdout_open, mut stderr_open) = (true, true);
    let mut chunk = vec![0u8; 65536];
    while stdout_open || stderr_open {
        if remaining().is_zero() {
            return refuse("backend timeout");
        }
        let mut fds = Vec::new();
        if stdout_open {
            fds.push(stdout.as_raw_fd());
        }
        if stderr_open {
            fds.push(stderr.as_raw_fd());
        }
        let ready = sys::poll_readable(&fds, remaining())?;
        let stderr_ready = stderr_open && ready[ready.len() - 1];
        if stdout_open && ready[0] {
            let count = stdout.read(&mut chunk)?;
            stdout_open = count > 0;
            output.extend_from_slice(&chunk[..count]);
            if output.len() > options.output_max_bytes {
                return refuse("backend output exceeds fixed limit");
            }
        }
        if stderr_ready {
            if stderr.read(&mut chunk)? > 0 {
                return refuse("backend emitted diagnostics or failed");
            }
            stderr_open = false;
        }
    }
    let Some(status) = process.wait_timeout(remaining()) else { return refuse("backend timeout") };
    // The backend has exited; anything still in its process group outlived it.
    if sys::kill_group(process.pid, 0)? {
        terminate_group(process)?;
        return refuse("backend left a running descendant");
    }
    if !status.success() {
        return refuse("backend emitted diagnostics or failed");
    }
    Ok(output)
}

pub fn main() -> i32 {
    let run = || -> Result<Vec<u8>, PolicyError> {
        let arguments: Option<Vec<String>> = std::env::args_os().skip(1).map(|argument| argument.into_string().ok()).collect();
        let Some(arguments) = arguments else { return refuse("expected no arguments or --cwd ABSOLUTE_PATH / --model MODEL_SLUG") };
        let parsed = parse_cli(&arguments)?;
        let mut prompt = Vec::new();
        io::stdin().lock().take(PROMPT_MAX_BYTES as u64 + 1).read_to_end(&mut prompt)?;
        let variable = |name: &str| std::env::var_os(name).map(|value| value.to_string_lossy().into_owned());
        let session = Session { runtime_dir: variable("XDG_RUNTIME_DIR"), bus_address: variable("DBUS_SESSION_BUS_ADDRESS") };
        launch(parsed.cwd.as_deref(), parsed.model.as_deref(), &prompt, &Options { session, ..Options::default() })
    };
    match run().and_then(|output| Ok(io::stdout().lock().write_all(&output)?)) {
        Ok(()) => 0,
        Err(PolicyError(message)) => {
            eprintln!("OSQ_E_AGY_POLICY: {message}");
            65
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{print_lines as print, quote, wait_for, TempDir};

    const SUCCESS: [&str; 3] = [
        r#"{"event":"init","conversation_id":"00000000-0000-0000-0000-000000000000","init":{"cwd":"/home/developer","tools":[],"permission_mode":"request-review"}}"#,
        r#"{"event":"step_update","step_update":{"conversation_id":"00000000-0000-0000-0000-000000000000","step_index":0,"state":"DONE","step_type":"agent_response"}}"#,
        r#"{"event":"result","result":{"conversation_id":"00000000-0000-0000-0000-000000000000","status":"SUCCESS","response":"{\"schema_version\": 1, \"text\": \"done\"}","structured_output":{"schema_version":1,"text":"done"}}}"#,
    ];

    fn jsonl(lines: &[&str]) -> Vec<u8> {
        lines.iter().flat_map(|line| [line.as_bytes(), b"\n"].concat()).collect()
    }

    fn with_result(result: &str) -> Vec<u8> {
        let payload = Value::object([
            ("conversation_id", Value::str("00000000-0000-0000-0000-000000000000")),
            ("status", Value::str("SUCCESS")),
            ("response", Value::str(result)),
        ]);
        let event = Value::object([("event", Value::str("result")), ("result", payload)]).encode();
        jsonl(&[SUCCESS[0], SUCCESS[1], &event])
    }

    fn options(directory: &TempDir, binary: &str) -> Options {
        Options { binary: binary.to_string(), home: Some(directory.path().to_path_buf()), ..Options::default() }
    }

    #[test]
    fn realistic_terminal_event_contract() {
        let parsed = validate_output(&jsonl(&SUCCESS)).unwrap();
        assert_eq!(parsed.get("text").and_then(Value::as_str), Some("done"));
        validate_output(&with_result(
            r#"{"schema_version":1,"text":"install curl","action":{"verb":"package.install","params":{"packages":["curl"]}}}"#,
        ))
        .unwrap();
        // A line separator inside a message is ordinary text, not a record boundary.
        validate_output(&with_result("{\"schema_version\":1,\"text\":\"a\u{2028}b\"}")).unwrap();

        let error_result = r#"{"event":"result","result":{"conversation_id":"c","status":"ERROR","response":"","error":"failed"}}"#;
        let nonempty_err = r#"{"event":"result","result":{"conversation_id":"c","status":"SUCCESS","response":"{\"schema_version\":1,\"text\":\"done\"}","error":"boom"}}"#;
        let mismatch = r#"{"event":"result","result":{"conversation_id":"c","status":"SUCCESS","response":"{\"schema_version\":1,\"text\":\"other\"}","structured_output":{"schema_version":1,"text":"done"}}}"#;
        let not_json = r#"{"event":"result","result":{"conversation_id":"c","status":"SUCCESS","response":"not-json"}}"#;
        let bad_structured = r#"{"event":"result","result":{"conversation_id":"c","status":"SUCCESS","response":"{\"schema_version\":1,\"text\":\"\"}","structured_output":{"schema_version":1,"text":""}}}"#;
        for lines in [
            &SUCCESS[..2],
            &[SUCCESS[1], SUCCESS[2]],
            &[SUCCESS[0], SUCCESS[0], SUCCESS[2]],
            &[SUCCESS[0], SUCCESS[2], SUCCESS[1]],
            &[SUCCESS[0], error_result],
            &[SUCCESS[0], nonempty_err],
            &[SUCCESS[0], mismatch],
            &[SUCCESS[0], not_json],
            &[SUCCESS[0], bad_structured],
            &[SUCCESS[0], "", SUCCESS[2]],
            &[SUCCESS[0], "[]", SUCCESS[2]],
            &[],
        ] {
            assert!(validate_output(&jsonl(lines)).is_err(), "{lines:?}");
        }
        assert!(validate_output(b"\xff").is_err());
        for result in [
            "{}",
            r#"{"schema_version":true,"text":"no"}"#,
            r#"{"schema_version":1.0,"text":"no"}"#,
            r#"{"schema_version":1,"text":""}"#,
            r#"{"schema_version":1,"text":"no","argv":["sh"]}"#,
            r#"{"schema_version":1,"text":"no","action":null}"#,
            r#"{"schema_version":1,"text":"no","action":{"verb":"package.remove","params":{}}}"#,
            r#"{"schema_version":1,"text":"no","action":{"verb":"power.reboot","params":{"path":"/"}}}"#,
        ] {
            assert!(validate_output(&with_result(result)).is_err(), "{result}");
        }
    }

    #[test]
    fn cli_is_closed() {
        let arguments = |items: &[&str]| items.iter().map(|item| item.to_string()).collect::<Vec<_>>();
        assert_eq!(parse_cli(&[]).unwrap(), LaunchArgs { cwd: None, model: None });
        assert_eq!(parse_cli(&arguments(&["/home/developer"])).unwrap(), LaunchArgs { cwd: Some("/home/developer".into()), model: None });
        assert_eq!(parse_cli(&arguments(&["--cwd", "/home/developer"])).unwrap(), LaunchArgs { cwd: Some("/home/developer".into()), model: None });
        assert_eq!(
            parse_cli(&arguments(&["--cwd", "/home/developer", "--model", "gemini-4-neon-xhigh"])).unwrap(),
            LaunchArgs { cwd: Some("/home/developer".into()), model: Some("gemini-4-neon-xhigh".into()) }
        );
        for rejected in [
            &["--cwd"][..],
            &["--model"][..],
            &["--cwd", "/tmp", "extra"][..],
            &["--cwd", "/tmp", "--cwd", "/tmp"][..],
            &["--model", "BadModel"][..],
            &["--model", "a", "--model", "b"][..],
            &["--dangerously-skip-permissions"][..],
            &["--add-dir", "/tmp"][..],
            &["--remote-control"][..],
            &["--mode", "auto"][..],
            &["/home", "--sandbox"][..],
        ] {
            assert!(parse_cli(&arguments(rejected)).is_err(), "{rejected:?}");
        }
        let forbidden = [
            "--dangerously-skip-permissions", "--add-dir", "--remote-control",
            "--remote-agent", "--continue", "--conversation", "--mode",
        ];
        assert!(AGY_ARGS.iter().all(|argument| !forbidden.contains(argument)));
        assert_eq!(AGY_ARGS, [
            "--input-format", "stream-json",
            "--output-format", "stream-json",
            "--json-schema", "/usr/share/osq-agy/task-result.schema.json",
            "--sandbox",
            "--disable-slash-commands",
            "--settings", "/etc/osq-agy/settings.json",
        ]);
    }

    #[test]
    fn session_variables_pass_only_in_canonical_form() {
        let home = Path::new("/home/developer");
        let base = base_environment(home, "developer");
        assert_eq!(child_environment(home, "developer", 1000, &Session::default()).unwrap(), base);
        let session = |runtime: Option<&str>, bus: Option<&str>| Session {
            runtime_dir: runtime.map(String::from),
            bus_address: bus.map(String::from),
        };
        let full = child_environment(home, "developer", 1000, &session(Some("/run/user/1000"), Some("unix:path=/run/user/1000/bus"))).unwrap();
        assert_eq!(full.len(), base.len() + 2);
        for hostile in [
            session(Some("/run/user/0"), None),
            session(Some("/tmp/x"), None),
            session(None, Some("unix:path=/run/user/1000/bus")),
            session(Some("/run/user/1000"), Some("unix:path=/tmp/bus")),
        ] {
            assert!(child_environment(home, "developer", 1000, &hostile).is_err(), "{hostile:?}");
        }
    }

    #[test]
    fn fixed_argv_cwd_stdin_and_secret_free_environment() {
        let directory = TempDir::new();
        std::fs::create_dir(directory.join("work")).unwrap();
        let capture = |name: &str| quote(directory.join(name).to_str().unwrap());
        let body = format!(
            "printf '%s\\n' \"$@\" > {}\npwd > {}\nenv > {}\ncat > {}\n{}",
            capture("argv"), capture("cwd"), capture("env"), capture("stdin"), print(&SUCCESS)
        );
        let backend = directory.script("backend", &body);
        let work = directory.join("work");
        let output = launch(work.to_str(), Some("gemini-3.8-flash-medium"), b"prompt only", &options(&directory, &backend)).unwrap();
        assert_eq!(output, jsonl(&SUCCESS));
        let read = |name: &str| std::fs::read_to_string(directory.join(name)).unwrap();
        let mut expected_argv: Vec<&str> = AGY_ARGS.to_vec();
        expected_argv.extend(["--model", "gemini-3.8-flash-medium"]);
        assert_eq!(read("argv").lines().collect::<Vec<_>>(), expected_argv);
        assert_eq!(read("cwd").trim_end(), work.to_str().unwrap());
        assert_eq!(read("stdin"), "{\"event\":\"user\",\"message\":{\"content\":\"prompt only\"}}\n");
        let account = sys::account_by_uid(sys::uid()).unwrap().name;
        let environment = read("env");
        let fixed = base_environment(directory.path(), &account);
        for (name, value) in &fixed {
            assert!(environment.lines().any(|line| line == format!("{name}={value}")), "{name}");
        }
        assert!(std::env::vars_os().count() > fixed.len());
        for line in environment.lines() {
            let name = line.split('=').next().unwrap();
            assert!(fixed.iter().any(|(known, _)| known == name) || ["PWD", "OLDPWD", "SHLVL", "_"].contains(&name), "{line}");
        }
        let parent = directory.path().parent().unwrap().to_str().unwrap().to_string();
        assert!(canonical_cwd(Some(&parent), directory.path()).is_err());
        assert!(canonical_cwd(Some("relative"), directory.path()).is_err());
        assert!(canonical_cwd(Some(&backend), directory.path()).is_err());
        std::os::unix::fs::symlink(&parent, directory.join("escape")).unwrap();
        assert!(canonical_cwd(directory.join("escape").to_str(), directory.path()).is_err());
        assert_eq!(canonical_cwd(None, directory.path()).unwrap(), directory.path());
    }

    #[test]
    fn stderr_nonzero_limits_and_descendants_fail_once() {
        let directory = TempDir::new();
        let counter = directory.join("counter");
        let noisy = directory.script("noisy", &format!("printf x >> {}\necho 'warning: fallback' >&2\nexit 7", quote(counter.to_str().unwrap())));
        assert!(launch(None, None, b"prompt", &options(&directory, &noisy)).is_err());
        assert_eq!(std::fs::read_to_string(&counter).unwrap(), "x");

        let failing = directory.script("failing", &format!("{}exit 3", print(&SUCCESS)));
        assert!(launch(None, None, b"prompt", &options(&directory, &failing)).is_err());

        // The control: the same backend without a defect succeeds, repeatedly.
        let clean = directory.script("clean", &print(&SUCCESS));
        for _ in 0..20 {
            launch(None, None, b"prompt", &options(&directory, &clean)).unwrap();
        }
        assert!(launch(None, None, &vec![b'x'; PROMPT_MAX_BYTES + 1], &options(&directory, &clean)).is_err());
        assert!(launch(None, None, b"\xff", &options(&directory, &clean)).is_err());
        assert!(launch(None, Some("BadModel"), b"prompt", &options(&directory, &clean)).is_err());
        assert!(launch(None, None, b"prompt", &Options { output_max_bytes: 16, ..options(&directory, &clean) }).is_err());
        assert!(launch(None, None, b"prompt", &options(&directory, "/nonexistent/backend")).is_err());

        // A prompt larger than a pipe buffer still arrives whole.
        let big_file = quote(directory.join("big").to_str().unwrap());
        let filler = "x".repeat(100);
        let padding = format!(r#"{{"event":"step_update","pad":"{filler}"}}"#);
        let flood = format!("i=0; while [ $i -lt 1500 ]; do printf '%s\\n' '{padding}'; i=$((i+1)); done\n");
        let body = format!("{}{flood}cat > {big_file}\n{}", print(&SUCCESS[..2]), print(&SUCCESS[2..]));
        let echo = directory.script("echo", &body);
        let big = vec![b'p'; PROMPT_MAX_BYTES];
        launch(None, None, &big, &options(&directory, &echo)).unwrap();
        assert_eq!(std::fs::read(directory.join("big")).unwrap(), format_stream_input(&"p".repeat(PROMPT_MAX_BYTES)));

        let slow = directory.script("slow", "sleep 30");
        let started = Instant::now();
        let error = launch(None, None, b"prompt", &Options { timeout: Duration::from_millis(200), ..options(&directory, &slow) }).unwrap_err();
        assert_eq!(error.0, "backend timeout");
        assert!(started.elapsed() < Duration::from_secs(3));

        let pid_file = directory.join("descendant.pid");
        let pid_path = quote(pid_file.to_str().unwrap());
        for (redirect, expected) in [("", "backend timeout"), (" >/dev/null 2>&1", "backend left a running descendant")] {
            let body = format!("sleep 30{redirect} &\necho $! > {pid_path}\n{}", print(&SUCCESS));
            let lingering = directory.script("lingering", &body);
            let started = Instant::now();
            let error = launch(None, None, b"prompt", &Options { timeout: Duration::from_secs(1), ..options(&directory, &lingering) }).unwrap_err();
            assert_eq!(error.0, expected);
            assert!(started.elapsed() < Duration::from_secs(3));
            let descendant: u32 = std::fs::read_to_string(&pid_file).unwrap().trim().parse().unwrap();
            wait_for("descendant exit", Duration::from_secs(2), || !Path::new(&format!("/proc/{descendant}")).exists());
        }
    }
}
