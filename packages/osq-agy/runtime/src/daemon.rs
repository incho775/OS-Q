//! Socket-activated per-user AGY task and approval daemon.
//!
//! One task runs at a time. A privileged action proposed by the backend is
//! either approved by the client holding the GUI lease (bound to the action's
//! SHA-256) or, in all-accept mode, dispatched directly. Either way the same
//! closed request goes to the broker; the mode never reaches it.

use crate::json::{self, JsonError, Value};
use crate::launch::{self, base_environment, extract_result, format_stream_input, spawn_backend, Session};
use crate::policy::{self, AGY};
use crate::sys::{self, Process, SIGKILL, SIGTERM};
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const FRAME_MAX: usize = 16 * 1024;
pub const BACKEND_FRAME_MAX: usize = 512 * 1024;
pub const ACTIVITY_LIMIT: usize = 100;
pub const ACTIVITY_RESPONSE_LIMIT: usize = 32;
pub const BROKER_ARGV: [&str; 3] = ["/usr/bin/sudo", "-n", "/usr/lib/osq/osq-agy-broker"];
pub const AUTH: &str = "/usr/lib/osq/agy/agy";
const BROKER_ENV: [(&str, &str); 3] = [("PATH", "/usr/local/bin:/usr/bin:/bin"), ("LANG", "C.UTF-8"), ("LC_ALL", "C.UTF-8")];
const BROKER_TIMEOUT: Duration = Duration::from_secs(300);
const AUTH_TIMEOUT: Duration = Duration::from_secs(15);
const EMPTY_METHODS: [&str; 6] = ["client.hello", "status.get", "auth.status", "auth.logout", "mode.get", "activity.list"];
const PARAM_METHODS: [&str; 5] = ["task.start", "task.cancel", "mode.set", "action.approve", "action.reject"];
const BACKEND_EVENTS: [&str; 3] = ["init", "step_update", "result"];
const ACTIVITY_FIELDS: [&str; 9] =
    ["timestamp", "task_id", "action_id", "request_id", "mode", "verb", "result", "duration_ms", "error_code"];
const NORMAL: &str = "normal";
const ALL_ACCEPT: &str = "all-accept";

/// A stable protocol error code, or an I/O failure that ends the connection or task.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Protocol(&'static str),
    Io,
}

impl From<io::Error> for Error {
    fn from(_: io::Error) -> Error {
        Error::Io
    }
}

pub type Result<T> = std::result::Result<T, Error>;

fn protocol<T>(code: &'static str) -> Result<T> {
    Err(Error::Protocol(code))
}

/// Parse one bounded JSON frame. `code` replaces every specific error when given.
fn parse_json(raw: &[u8], max_bytes: usize, code: Option<&'static str>) -> Result<Value> {
    if raw.is_empty() || raw.len() > max_bytes {
        return protocol(code.unwrap_or("OSQ_E_PROTOCOL_SIZE"));
    }
    let Ok(text) = std::str::from_utf8(raw) else { return protocol(code.unwrap_or("OSQ_E_PROTOCOL_JSON")) };
    json::parse(text).map_err(|error| {
        Error::Protocol(code.unwrap_or(match error {
            JsonError::Duplicate => "OSQ_E_PROTOCOL_DUPLICATE",
            JsonError::Trailing => "OSQ_E_PROTOCOL_TRAILING",
            JsonError::Syntax => "OSQ_E_PROTOCOL_JSON",
        }))
    })
}

#[derive(Debug)]
pub struct Request {
    pub id: String,
    pub method: String,
    pub params: BTreeMap<String, Value>,
}

impl Request {
    fn text(&self, key: &str) -> &str {
        self.params.get(key).and_then(Value::as_str).unwrap_or_default()
    }
}

pub fn parse_request(raw: &[u8]) -> Result<Request> {
    let value = parse_json(raw, FRAME_MAX, None)?;
    let fields = value.as_object().filter(|map| {
        map.len() == 4 && ["version", "id", "method", "params"].iter().all(|key| map.contains_key(*key))
    });
    let Some(fields) = fields else { return protocol("OSQ_E_PROTOCOL_FIELDS") };
    if fields["version"].as_i64() != Some(1) {
        return protocol("OSQ_E_PROTOCOL_VERSION");
    }
    let Some(id) = fields["id"].as_str().filter(|id| policy::is_id(id)) else { return protocol("OSQ_E_PROTOCOL_ID") };
    let method = fields["method"].as_str().filter(|method| EMPTY_METHODS.contains(method) || PARAM_METHODS.contains(method));
    let (Some(method), Some(params)) = (method, fields["params"].as_object()) else {
        return protocol("OSQ_E_PROTOCOL_METHOD");
    };
    let text = |key: &str| params.get(key).and_then(Value::as_str);
    let only = |keys: &[&str]| params.len() == keys.len() && keys.iter().all(|key| params.contains_key(*key));
    let valid = match method {
        "task.start" => {
            params.keys().all(|key| key == "prompt" || key == "cwd" || key == "model")
                && text("prompt").is_some_and(|prompt| (1..=FRAME_MAX).contains(&prompt.len()))
                && params.get("cwd").is_none_or(|cwd| cwd.as_str().is_some_and(|cwd| cwd.chars().count() <= 4096))
                && params.get("model").is_none_or(|model| model.as_str().is_some_and(policy::is_model_name))
        }
        "task.cancel" => only(&["task_id"]) && text("task_id").is_some_and(policy::is_id),
        "mode.set" => only(&["mode"]) && matches!(text("mode"), Some(NORMAL | ALL_ACCEPT)),
        "action.approve" | "action.reject" => {
            only(&["task_id", "action_id", "digest"])
                && text("task_id").is_some_and(policy::is_id)
                && text("action_id").is_some_and(policy::is_id)
                && text("digest").is_some_and(policy::is_sha256_hex)
        }
        _ => params.is_empty(),
    };
    if !valid {
        return protocol("OSQ_E_PROTOCOL_PARAMS");
    }
    Ok(Request { id: id.to_string(), method: method.to_string(), params: params.clone() })
}

/// Resolve a requested working directory; it must be a directory inside the real home.
pub fn canonical_cwd(argument: Option<&str>, home: &Path) -> Result<PathBuf> {
    let denied = Error::Protocol("OSQ_E_CWD_DENIED");
    let home = home.canonicalize().map_err(|_| denied)?;
    let Some(argument) = argument else { return Ok(home) };
    if !Path::new(argument).is_absolute() {
        return Err(denied);
    }
    Path::new(argument).canonicalize().ok().filter(|path| path.starts_with(&home) && path.is_dir()).ok_or(denied)
}

/// Bounded, owner-only activity log, rewritten atomically on every record.
pub struct Activity {
    path: PathBuf,
    limit: usize,
    lock: Mutex<()>,
}

impl Activity {
    pub fn new(path: PathBuf, limit: usize) -> Activity {
        Activity { path, limit, lock: Mutex::new(()) }
    }

    /// The newest records, oldest first. A log with any unreadable line reads as empty.
    pub fn list(&self) -> Vec<Value> {
        let opened = fs::OpenOptions::new().read(true).custom_flags(sys::O_NOFOLLOW | sys::O_NONBLOCK).open(&self.path);
        let Some(file) = opened.ok().filter(|file| file.metadata().is_ok_and(|metadata| metadata.is_file())) else {
            return Vec::new();
        };
        let limit = (self.limit * (FRAME_MAX + 1)) as u64;
        let mut raw = Vec::new();
        if file.take(limit + 1).read_to_end(&mut raw).is_err() || raw.len() as u64 > limit {
            return Vec::new();
        }
        let lines: Vec<&[u8]> = raw.strip_suffix(b"\n").unwrap_or(&raw).split(|byte| *byte == b'\n').collect();
        let newest = &lines[lines.len().saturating_sub(self.limit)..];
        newest.iter().map(|line| parse_json(line, FRAME_MAX, None).ok()).collect::<Option<_>>().unwrap_or_default()
    }

    pub fn add(&self, record: Value) -> io::Result<()> {
        let closed = record.as_object().is_some_and(|map| {
            map.len() == ACTIVITY_FIELDS.len() && ACTIVITY_FIELDS.iter().all(|key| map.contains_key(*key))
        });
        if !closed {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let _guard = self.lock.lock().unwrap();
        let mut records = self.list();
        records.push(record);
        let newest = &records[records.len().saturating_sub(self.limit)..];
        let directory = self.path.parent().ok_or(io::ErrorKind::InvalidInput)?;
        if let Some(parent) = directory.parent() {
            fs::create_dir_all(parent)?;
        }
        match fs::DirBuilder::new().mode(0o700).create(directory) {
            Err(error) if error.kind() != io::ErrorKind::AlreadyExists => return Err(error),
            _ => {}
        }
        let suffix: String = sys::random_bytes::<8>()?.iter().map(|byte| format!("{byte:02x}")).collect();
        let temporary = directory.join(format!(".activity.{suffix}"));
        let written = (|| {
            let mut output = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&temporary)?;
            for item in newest {
                output.write_all(item.encode().as_bytes())?;
                output.write_all(b"\n")?;
            }
            fs::rename(&temporary, &self.path)
        })();
        if written.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        written
    }
}

/// One connected client. Frames are serialised whole; nothing is sent after disconnect.
pub struct Client {
    sink: Mutex<Box<dyn Write + Send>>,
    alive: AtomicBool,
}

impl Client {
    pub fn new(sink: Box<dyn Write + Send>) -> Arc<Client> {
        Arc::new(Client { sink: Mutex::new(sink), alive: AtomicBool::new(true) })
    }

    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::SeqCst)
    }

    pub fn send(&self, value: &Value) -> Result<()> {
        let mut payload = value.encode().into_bytes();
        payload.push(b'\n');
        if payload.len() > FRAME_MAX {
            return protocol("OSQ_E_PROTOCOL_SIZE");
        }
        let mut sink = self.sink.lock().unwrap();
        if self.is_alive() {
            if let Err(error) = sink.write_all(&payload) {
                self.alive.store(false, Ordering::SeqCst);
                return Err(error.into());
            }
        }
        Ok(())
    }
}

pub struct Config {
    pub home: PathBuf,
    pub account: String,
    pub session: Session,
    pub backend: String,
    pub broker_argv: Vec<String>,
    pub activity_path: PathBuf,
    pub approval_ttl: Duration,
    pub cancel_grace: Duration,
    pub task_timeout: Duration,
    /// Program run as `<auth> models` (`auth.status`) and `<auth> acp --stdio` (`auth.logout`).
    pub auth_program: String,
    /// When false, `task.start` skips the sign-in check.
    pub require_auth: bool,
}

impl Config {
    /// The fixed production configuration for the calling user, rooted at `home`
    /// (the account's own home when `None`).
    pub fn for_home(home: Option<&Path>) -> io::Result<Config> {
        let uid = sys::uid();
        let account = sys::account_by_uid(uid).ok_or(io::ErrorKind::NotFound)?;
        let home = home.unwrap_or(&account.home).canonicalize()?;
        let variable = |name: &str| std::env::var_os(name).map(|value| value.to_string_lossy().into_owned());
        let candidate = Session {
            runtime_dir: variable("XDG_RUNTIME_DIR"),
            bus_address: variable("DBUS_SESSION_BUS_ADDRESS"),
        };
        let session = if launch::child_environment(&home, &account.name, uid, &candidate).is_ok() {
            candidate
        } else {
            Session::default()
        };
        Ok(Config {
            activity_path: home.join(".local/state/osq-agy/activity.jsonl"),
            home,
            account: account.name,
            session,
            backend: AGY.to_string(),
            broker_argv: BROKER_ARGV.map(String::from).to_vec(),
            approval_ttl: Duration::from_secs(30),
            cancel_grace: Duration::from_secs(1),
            task_timeout: Duration::from_secs(900),
            auth_program: AUTH.to_string(),
            require_auth: true,
        })
    }
}

struct Task {
    id: String,
    process: Option<Arc<Process>>,
    cancelled: bool,
    terminate_started: bool,
    terminate_done: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Decision {
    Approve,
    Reject,
    Expired,
    Reset,
    Cancelled,
}

struct Pending {
    task_id: String,
    action_id: String,
    digest: String,
    decision: Option<Decision>,
    expires: Instant,
}

struct State {
    clients: Vec<Arc<Client>>,
    lease: Option<Arc<Client>>,
    mode: &'static str,
    task: Option<Task>,
    pending: Option<Pending>,
    ever_connected: bool,
}

impl State {
    fn holds_lease(&self, client: &Arc<Client>) -> bool {
        self.lease.as_ref().is_some_and(|lease| Arc::ptr_eq(lease, client)) && client.is_alive()
    }

    fn decide_pending(&mut self, decision: Decision) -> bool {
        match self.pending.as_mut().filter(|pending| pending.decision.is_none()) {
            Some(pending) => {
                pending.decision = Some(decision);
                true
            }
            None => false,
        }
    }
}

pub struct Daemon {
    config: Config,
    state: Mutex<State>,
    changed: Condvar,
    activity: Activity,
}

fn now_seconds() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|elapsed| elapsed.as_secs() as i64).unwrap_or(0)
}

impl Daemon {
    pub fn new(config: Config) -> Arc<Daemon> {
        let activity = Activity::new(config.activity_path.clone(), ACTIVITY_LIMIT);
        let state = State { clients: Vec::new(), lease: None, mode: NORMAL, task: None, pending: None, ever_connected: false };
        Arc::new(Daemon { config, state: Mutex::new(state), changed: Condvar::new(), activity })
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }

    pub fn mode(&self) -> &'static str {
        self.state().mode
    }

    pub fn activity(&self) -> &Activity {
        &self.activity
    }

    fn event(&self, client: &Client, name: &str, fields: Vec<(&str, Value)>) -> Result<()> {
        let mut map: BTreeMap<String, Value> = fields.into_iter().map(|(key, value)| (key.to_string(), value)).collect();
        map.insert("version".to_string(), Value::int(1));
        map.insert("event".to_string(), Value::str(name));
        client.send(&Value::Object(map))
    }

    /// Send task text as `task.output` events, each within the frame limit.
    pub fn output(&self, client: &Client, task_id: &str, text: &str) -> Result<()> {
        let frame = |text: &str| vec![("task_id", Value::str(task_id)), ("text", Value::str(text))];
        let overhead = {
            let mut map: BTreeMap<String, Value> = frame("").into_iter().map(|(key, value)| (key.to_string(), value)).collect();
            map.insert("version".to_string(), Value::int(1));
            map.insert("event".to_string(), Value::str("task.output"));
            Value::Object(map).encode().len() + 1
        };
        let (mut chunk, mut size) = (String::new(), overhead);
        for character in text.chars() {
            let length = json::escaped_len(character);
            if size + length > FRAME_MAX {
                if chunk.is_empty() {
                    return protocol("OSQ_E_PROTOCOL_SIZE");
                }
                self.event(client, "task.output", frame(&chunk))?;
                chunk.clear();
                size = overhead;
            }
            chunk.push(character);
            size += length;
        }
        if !chunk.is_empty() {
            self.event(client, "task.output", frame(&chunk))?;
        }
        Ok(())
    }

    pub fn connect(&self, client: &Arc<Client>) {
        let mut state = self.state();
        state.clients.push(client.clone());
        state.ever_connected = true;
    }

    /// Drop a client. Losing the lease holder resets the mode and rejects a waiting approval.
    pub fn disconnect(&self, client: &Arc<Client>) {
        let mut state = self.state();
        client.alive.store(false, Ordering::SeqCst);
        state.clients.retain(|other| !Arc::ptr_eq(other, client));
        if state.lease.as_ref().is_some_and(|lease| Arc::ptr_eq(lease, client)) {
            state.lease = None;
            state.mode = NORMAL;
            if state.decide_pending(Decision::Reject) {
                self.changed.notify_all();
            }
        }
    }

    pub fn idle(&self) -> bool {
        let state = self.state();
        state.ever_connected && state.clients.is_empty() && state.task.is_none()
    }

    /// Handle one request and send its response. `Err` means the connection is unusable.
    pub fn handle(self: &Arc<Self>, client: &Arc<Client>, request: &Request) -> Result<()> {
        let respond = |key: &str, value: Value| {
            client.send(&Value::object([("version", Value::int(1)), ("id", Value::str(&request.id)), (key, value)]))
        };
        let sent = self.dispatch(client, request).and_then(|result| respond("result", result));
        match sent {
            Err(Error::Protocol(code)) => respond("error", Value::object([("code", Value::str(code))])),
            other => other,
        }
    }

    fn dispatch(self: &Arc<Self>, client: &Arc<Client>, request: &Request) -> Result<Value> {
        Ok(match request.method.as_str() {
            "client.hello" => {
                let mut state = self.state();
                if state.lease.as_ref().is_some_and(|lease| !Arc::ptr_eq(lease, client)) {
                    return protocol("OSQ_E_GUI_LEASE_BUSY");
                }
                state.lease = Some(client.clone());
                Value::object([("mode", Value::str(state.mode)), ("lease", Value::Bool(true))])
            }
            "status.get" => {
                let state = self.state();
                Value::object([("active", Value::Bool(state.task.is_some())), ("mode", Value::str(state.mode))])
            }
            "mode.get" => Value::object([("mode", Value::str(self.mode()))]),
            "mode.set" => {
                let mut state = self.state();
                if !state.holds_lease(client) {
                    return protocol("OSQ_E_GUI_LEASE_REQUIRED");
                }
                state.mode = if request.text("mode") == ALL_ACCEPT { ALL_ACCEPT } else { NORMAL };
                Value::object([("mode", Value::str(state.mode))])
            }
            "activity.list" => {
                let records = self.activity.list();
                let newest = records[records.len().saturating_sub(ACTIVITY_RESPONSE_LIMIT)..].to_vec();
                Value::object([("records", Value::Array(newest))])
            }
            "auth.status" => Value::object([("signed_in", Value::Bool(self.auth_status()))]),
            "auth.logout" => {
                {
                    // Reset before the helper runs: it may block, and nothing may be approved meanwhile.
                    let mut state = self.state();
                    state.mode = NORMAL;
                    if state.decide_pending(Decision::Reset) {
                        self.changed.notify_all();
                    }
                }
                if !self.auth_logout() {
                    return protocol("OSQ_E_AUTH_FAILED");
                }
                Value::object([("signed_in", Value::Bool(false)), ("mode", Value::str(NORMAL))])
            }
            "task.start" => {
                if self.config.require_auth && !self.auth_status() {
                    return protocol("OSQ_E_SIGNED_OUT");
                }
                let cwd = canonical_cwd(request.params.get("cwd").and_then(Value::as_str), &self.config.home)?;
                let model = request.params.get("model").and_then(Value::as_str).map(String::from);
                let task_id = sys::uuid4()?;
                {
                    let mut state = self.state();
                    if state.task.is_some() {
                        return protocol("OSQ_E_BUSY");
                    }
                    state.task = Some(Task {
                        id: task_id.clone(),
                        process: None,
                        cancelled: false,
                        terminate_started: false,
                        terminate_done: false,
                    });
                }
                let (daemon, client, prompt, id) =
                    (self.clone(), client.clone(), request.text("prompt").to_string(), task_id.clone());
                std::thread::spawn(move || daemon.run_task(&id, &client, &prompt, model.as_deref(), &cwd));
                Value::object([("task_id", Value::str(&task_id))])
            }
            "task.cancel" => {
                self.cancel(request.text("task_id"))?;
                Value::object([("cancelled", Value::Bool(true))])
            }
            method => {
                let decision = if method == "action.approve" { Decision::Approve } else { Decision::Reject };
                self.decide(client, request, decision)?;
                Value::object([("accepted", Value::Bool(true))])
            }
        })
    }

    fn child_environment(&self) -> Vec<(String, String)> {
        launch::child_environment(&self.config.home, &self.config.account, sys::uid(), &self.config.session)
            .unwrap_or_else(|_| base_environment(&self.config.home, &self.config.account))
    }

    /// Sign-in check via `agy models`; true when exit status is 0.
    fn auth_status(&self) -> bool {
        let child = Command::new(&self.config.auth_program)
            .args(["models"])
            .env_clear()
            .envs(self.child_environment())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
        let Ok(child) = child else { return false };
        let process = Process::new(child);
        match process.wait_timeout(AUTH_TIMEOUT) {
            Some(status) => status.code() == Some(0),
            None => {
                process.kill();
                false
            }
        }
    }

    /// Sign out via ACP JSON-RPC (`initialize` + `logout`), verifying the id=2 success response.
    fn auth_logout(&self) -> bool {
        let Ok(mut child) = Command::new(&self.config.auth_program)
            .args(["acp", "--stdio"])
            .env_clear()
            .envs(self.child_environment())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        else {
            return false;
        };
        let (Some(mut stdin), Some(mut stdout)) = (child.stdin.take(), child.stdout.take()) else {
            let process = Process::new(child);
            process.kill();
            return false;
        };
        let process = Process::new(child);
        let payload = concat!(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":1,"clientCapabilities":{}}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":2,"method":"logout","params":{}}"#,
            "\n",
        );
        std::thread::spawn(move || {
            let _ = stdin.write_all(payload.as_bytes());
        });
        let deadline = Instant::now() + AUTH_TIMEOUT;
        let mut output = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                process.kill();
                return false;
            }
            let Ok(ready) = sys::poll_readable(&[stdout.as_raw_fd()], remaining) else {
                process.kill();
                return false;
            };
            if !ready[0] {
                process.kill();
                return false;
            }
            match stdout.read(&mut chunk) {
                Ok(0) => break,
                Ok(count) => {
                    output.extend_from_slice(&chunk[..count]);
                    if output.len() > FRAME_MAX {
                        process.kill();
                        return false;
                    }
                }
                Err(_) => {
                    process.kill();
                    return false;
                }
            }
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        let Some(status) = process.wait_timeout(remaining) else {
            process.kill();
            return false;
        };
        if !status.success() {
            return false;
        }
        let Ok(text) = std::str::from_utf8(&output) else { return false };
        text.lines().any(|line| {
            json::parse_padded(line).ok().is_some_and(|value| {
                value.as_object().is_some_and(|map| {
                    map.get("id").and_then(Value::as_i64) == Some(2)
                        && map.contains_key("result")
                        && !map.contains_key("error")
                })
            })
        })
    }

    pub fn cancel(&self, task_id: &str) -> Result<()> {
        let process = {
            let mut state = self.state();
            let Some(task) = state.task.as_mut().filter(|task| task.id == task_id) else {
                return protocol("OSQ_E_TASK_NOT_FOUND");
            };
            task.cancelled = true;
            let process = task.process.clone();
            if state.pending.as_ref().is_some_and(|pending| pending.task_id == task_id) && state.decide_pending(Decision::Cancelled) {
                self.changed.notify_all();
            }
            process
        };
        if let Some(process) = process {
            self.terminate_task(task_id, &process);
        }
        Ok(())
    }

    /// Terminate a task's process group exactly once; later callers wait for the first.
    fn terminate_task(&self, task_id: &str, process: &Arc<Process>) {
        let current = |state: &State| {
            state.task.as_ref().is_some_and(|task| {
                task.id == task_id && task.process.as_ref().is_some_and(|other| Arc::ptr_eq(other, process))
            })
        };
        let mut state = self.state();
        if !current(&state) {
            return;
        }
        if state.task.as_ref().is_some_and(|task| task.terminate_started) {
            while current(&state) && !state.task.as_ref().is_some_and(|task| task.terminate_done) {
                state = self.changed.wait(state).unwrap();
            }
            return;
        }
        if let Some(task) = state.task.as_mut() {
            task.terminate_started = true;
        }
        drop(state);
        self.terminate(process);
        let mut state = self.state();
        if current(&state) {
            if let Some(task) = state.task.as_mut() {
                task.terminate_done = true;
            }
        }
        self.changed.notify_all();
    }

    /// SIGTERM the process group, then SIGKILL it if the backend outlives the grace period.
    fn terminate(&self, process: &Process) {
        if !matches!(sys::kill_group(process.pid, SIGTERM), Ok(true)) {
            return;
        }
        if process.wait_timeout(self.config.cancel_grace).is_some() {
            return;
        }
        let _ = sys::kill_group(process.pid, SIGKILL);
        let _ = process.wait_timeout(self.config.cancel_grace);
    }

    fn run_task(&self, task_id: &str, client: &Arc<Client>, prompt: &str, model: Option<&str>, cwd: &Path) {
        let started = Instant::now();
        let mut process = None;
        let outcome = self.run_backend(task_id, client, prompt, model, cwd, &mut process);
        let mut error = "OK";
        if let Err(failure) = outcome {
            if let Some(process) = process.as_ref().filter(|process| process.try_wait().is_none()) {
                self.terminate_task(task_id, process);
            }
            let cancelled = self.state().task.as_ref().is_some_and(|task| task.id == task_id && task.cancelled);
            error = match failure {
                _ if cancelled => "OSQ_E_CANCELLED",
                Error::Protocol(code) => code,
                Error::Io => "OSQ_E_BACKEND_FAILED",
            };
        }
        let mode = {
            let mut state = self.state();
            if state.task.as_ref().is_some_and(|task| task.id == task_id) {
                state.task = None;
            }
            state.mode
        };
        let _ = self.activity.add(activity_record(task_id, "-", "-", mode, "task.run", error, started));
        let _ = match (outcome, error) {
            (Ok(false), _) => Ok(()),
            (Ok(true), _) => self.event(client, "task.completed", vec![("task_id", Value::str(task_id))]),
            (Err(_), code) => {
                self.event(client, "task.failed", vec![("task_id", Value::str(task_id)), ("error_code", Value::str(code))])
            }
        };
    }

    /// Run the backend to completion. `Ok(false)` means the task was superseded and stays silent.
    fn run_backend(
        &self, task_id: &str, client: &Arc<Client>, prompt: &str, model: Option<&str>, cwd: &Path, slot: &mut Option<Arc<Process>>,
    ) -> Result<bool> {
        let mut child = spawn_backend(&self.config.backend, model, cwd, &self.child_environment())?;
        let pipes = (child.stdin.take(), child.stdout.take(), child.stderr.take());
        let process = Arc::new(Process::new(child));
        *slot = Some(process.clone());
        let cancelled = {
            let mut state = self.state();
            match state.task.as_mut().filter(|task| task.id == task_id) {
                Some(task) => {
                    task.process = Some(process.clone());
                    task.cancelled
                }
                None => {
                    drop(state);
                    self.terminate(&process);
                    return Ok(false);
                }
            }
        };
        if cancelled {
            self.terminate_task(task_id, &process);
            return protocol("OSQ_E_CANCELLED");
        }
        let formatted = format_stream_input(prompt);
        let result = self.read_backend(task_id, &process, pipes, &formatted)?;
        if let Some(action) = result.get("action") {
            self.approve_action(task_id, action)?;
        }
        self.output(client, task_id, result.get("text").and_then(Value::as_str).unwrap_or_default())?;
        Ok(true)
    }

    fn task_cancelled(&self) -> bool {
        self.state().task.as_ref().is_some_and(|task| task.cancelled)
    }

    /// Feed the prompt and read AGY stream-json until the backend exits. Returns the final task result.
    fn read_backend(&self, task_id: &str, process: &Arc<Process>, pipes: crate::launch::Pipes, input: &[u8]) -> Result<Value> {
        let (Some(mut stdin), Some(stdout), Some(stderr)) = pipes else { return Err(Error::Io) };
        let owned_input = input.to_vec();
        std::thread::spawn(move || {
            let _ = stdin.write_all(&owned_input);
        });
        struct Stream {
            fd: RawFd,
            reader: Box<dyn Read>,
            buffer: Vec<u8>,
            diagnostics: bool,
            open: bool,
        }
        let mut streams = [
            Stream { fd: stdout.as_raw_fd(), reader: Box::new(stdout), buffer: Vec::new(), diagnostics: false, open: true },
            Stream { fd: stderr.as_raw_fd(), reader: Box::new(stderr), buffer: Vec::new(), diagnostics: true, open: true },
        ];
        let stop = |code: &'static str| -> Result<Value> {
            self.terminate_task(task_id, process);
            protocol(code)
        };
        let deadline = Instant::now() + self.config.task_timeout;
        let mut saw_init = false;
        let mut last = None;
        let mut chunk = vec![0u8; 65536];
        while streams.iter().any(|stream| stream.open) {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return stop("OSQ_E_BACKEND_TIMEOUT");
            }
            let fds: Vec<RawFd> = streams.iter().filter(|stream| stream.open).map(|stream| stream.fd).collect();
            let ready = sys::poll_readable(&fds, remaining.min(Duration::from_millis(100)))?;
            if self.task_cancelled() {
                return stop("OSQ_E_CANCELLED");
            }
            if !ready.contains(&true) {
                if process.try_wait().is_some() {
                    break;
                }
                continue;
            }
            let mut ready = ready.into_iter();
            for stream in streams.iter_mut().filter(|stream| stream.open) {
                if !ready.next().unwrap_or(false) {
                    continue;
                }
                let count = stream.reader.read(&mut chunk)?;
                if count == 0 {
                    stream.open = false;
                    continue;
                }
                stream.buffer.extend_from_slice(&chunk[..count]);
                if stream.buffer.len() > BACKEND_FRAME_MAX {
                    return stop("OSQ_E_BACKEND_MALFORMED");
                }
                if stream.diagnostics {
                    return stop("OSQ_E_AGY_POLICY");
                }
                while let Some(end) = stream.buffer.iter().position(|byte| *byte == b'\n') {
                    let line: Vec<u8> = stream.buffer.drain(..=end).collect();
                    backend_event(&line[..end], &mut saw_init, &mut last)?;
                }
            }
        }
        if self.task_cancelled() {
            return protocol("OSQ_E_CANCELLED");
        }
        if streams.iter().any(|stream| !stream.buffer.is_empty()) {
            return protocol("OSQ_E_BACKEND_MALFORMED");
        }
        let status = process.wait_timeout(Duration::from_secs(1)).ok_or(Error::Io)?;
        match last {
            Some(result) if status.success() => Ok(result),
            _ => protocol("OSQ_E_BACKEND_MALFORMED"),
        }
    }

    /// Gate one proposed action on approval (or all-accept mode), then dispatch it.
    pub fn approve_action(&self, task_id: &str, action: &Value) -> Result<()> {
        if !policy::is_valid_action(action) {
            return protocol("OSQ_E_ACTION_POLICY");
        }
        let (action_id, request_id) = (sys::uuid4()?, sys::uuid4()?);
        let digest = crate::sha256::hex(action.encode().as_bytes());
        let mut broker = None;
        let mode = {
            let mut state = self.state();
            let mode = state.mode;
            let Some(lease) = state.lease.clone().filter(|lease| lease.is_alive()) else {
                return protocol("OSQ_E_APPROVAL_UNAVAILABLE");
            };
            if mode == NORMAL {
                state.pending = Some(Pending {
                    task_id: task_id.to_string(),
                    action_id: action_id.clone(),
                    digest: digest.clone(),
                    decision: None,
                    expires: Instant::now() + self.config.approval_ttl,
                });
                let announced = self.event(&lease, "approval.required", vec![
                    ("task_id", Value::str(task_id)),
                    ("action_id", Value::str(&action_id)),
                    ("digest", Value::str(&digest)),
                    ("expires_in_ms", Value::int(self.config.approval_ttl.as_millis() as i64)),
                    ("action", action.clone()),
                ]);
                if let Err(error) = announced {
                    state.pending = None;
                    return Err(error);
                }
                let decision = loop {
                    let Some(pending) = state.pending.as_mut().filter(|pending| pending.action_id == action_id) else {
                        break Decision::Reset;
                    };
                    if let Some(decision) = pending.decision {
                        break decision;
                    }
                    let remaining = pending.expires.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        pending.decision = Some(Decision::Expired);
                        self.changed.notify_all();
                        break Decision::Expired;
                    }
                    state = self.changed.wait_timeout(state, remaining).unwrap().0;
                };
                if state.pending.as_ref().is_some_and(|pending| pending.action_id == action_id) {
                    state.pending = None;
                }
                match decision {
                    Decision::Approve => {}
                    Decision::Expired => return protocol("OSQ_E_APPROVAL_EXPIRED"),
                    Decision::Reset => return protocol("OSQ_E_APPROVAL_UNAVAILABLE"),
                    Decision::Cancelled => return protocol("OSQ_E_CANCELLED"),
                    Decision::Reject => return protocol("OSQ_E_APPROVAL_REJECTED"),
                }
            }
            if state.task.as_ref().is_some_and(|task| task.id == task_id && task.cancelled) {
                return protocol("OSQ_E_CANCELLED");
            }
            if mode == ALL_ACCEPT {
                broker = Some(self.start_broker());
            }
            mode
        };
        self.dispatch_broker(task_id, &action_id, &request_id, action, mode, broker)
    }

    fn decide(&self, client: &Arc<Client>, request: &Request, decision: Decision) -> Result<()> {
        let mut state = self.state();
        if !state.holds_lease(client) {
            return protocol("OSQ_E_GUI_LEASE_REQUIRED");
        }
        let Some(pending) = state.pending.as_mut().filter(|pending| pending.decision.is_none()) else {
            return protocol("OSQ_E_APPROVAL_REPLAYED");
        };
        let bound = [("task_id", &pending.task_id), ("action_id", &pending.action_id), ("digest", &pending.digest)];
        if bound.iter().any(|(key, expected)| request.text(key) != expected.as_str()) {
            return protocol("OSQ_E_APPROVAL_MISMATCH");
        }
        let expired = Instant::now() >= pending.expires;
        pending.decision = Some(if expired { Decision::Expired } else { decision });
        self.changed.notify_all();
        if expired {
            return protocol("OSQ_E_APPROVAL_EXPIRED");
        }
        Ok(())
    }

    fn start_broker(&self) -> io::Result<Child> {
        let (program, arguments) = self.config.broker_argv.split_first().ok_or(io::ErrorKind::InvalidInput)?;
        Command::new(program)
            .args(arguments)
            .env_clear()
            .envs(BROKER_ENV)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
    }

    /// Send the closed request to the broker and record the outcome.
    fn dispatch_broker(
        &self, task_id: &str, action_id: &str, request_id: &str, action: &Value, mode: &str, broker: Option<io::Result<Child>>,
    ) -> Result<()> {
        let started = Instant::now();
        let mut request = action.as_object().cloned().unwrap_or_default();
        request.insert("schema_version".to_string(), Value::int(1));
        request.insert("request_id".to_string(), Value::str(request_id));
        let payload = Value::Object(request).encode();
        let succeeded = match broker.unwrap_or_else(|| self.start_broker()) {
            Err(_) => false,
            Ok(mut child) => {
                if let Some(mut stdin) = child.stdin.take() {
                    let _ = stdin.write_all(payload.as_bytes());
                }
                let process = Process::new(child);
                match process.wait_timeout(BROKER_TIMEOUT) {
                    Some(status) => status.success(),
                    None => {
                        process.kill();
                        false
                    }
                }
            }
        };
        let error = if succeeded { "OK" } else { "OSQ_E_BROKER_DENIED" };
        let verb = action.get("verb").and_then(Value::as_str).unwrap_or_default();
        let _ = self.activity.add(activity_record(task_id, action_id, request_id, mode, verb, error, started));
        if succeeded {
            Ok(())
        } else {
            protocol(error)
        }
    }
}

fn activity_record(task_id: &str, action_id: &str, request_id: &str, mode: &str, verb: &str, error: &str, started: Instant) -> Value {
    Value::object([
        ("timestamp", Value::int(now_seconds())),
        ("task_id", Value::str(task_id)),
        ("action_id", Value::str(action_id)),
        ("request_id", Value::str(request_id)),
        ("mode", Value::str(mode)),
        ("verb", Value::str(verb)),
        ("result", Value::str(if error == "OK" { "success" } else { "failed" })),
        ("duration_ms", Value::int(started.elapsed().as_millis() as i64)),
        ("error_code", Value::str(error)),
    ])
}

/// Check one AGY stream-json line and advance the stream framing state machine.
fn backend_event(line: &[u8], saw_init: &mut bool, last: &mut Option<Value>) -> Result<()> {
    const MALFORMED: &str = "OSQ_E_BACKEND_MALFORMED";
    let event = parse_json(line, BACKEND_FRAME_MAX, Some(MALFORMED))?;
    let kind = event.get("event").and_then(Value::as_str).filter(|kind| BACKEND_EVENTS.contains(kind));
    let Some(kind) = kind.filter(|_| event.as_object().is_some()) else { return protocol(MALFORMED) };
    if last.is_some() {
        return protocol(MALFORMED);
    }
    match kind {
        "init" if !*saw_init => {
            *saw_init = true;
            Ok(())
        }
        "step_update" if *saw_init => Ok(()),
        "result" if *saw_init => {
            let Some(result) = extract_result(&event) else { return protocol(MALFORMED) };
            *last = Some(result);
            Ok(())
        }
        _ => protocol(MALFORMED),
    }
}

/// Closes the connection when a write fails (a timeout can cut a frame short), which
/// also wakes the reader so the client is disconnected instead of left half-served.
struct HangUpOnError(UnixStream);

impl Write for HangUpOnError {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        self.0.write(buffer).inspect_err(|_| {
            let _ = self.0.shutdown(std::net::Shutdown::Both);
        })
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

/// Serve one connection until the peer closes it or breaks the protocol.
pub fn client_loop(daemon: &Arc<Daemon>, mut stream: UnixStream) {
    if sys::peer_uid(stream.as_raw_fd()).ok() != Some(sys::uid()) {
        return;
    }
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let Ok(writer) = stream.try_clone() else { return };
    let client = Client::new(Box::new(HangUpOnError(writer)));
    daemon.connect(&client);
    let _ = read_frames(daemon, &client, &mut stream);
    daemon.disconnect(&client);
    let _ = stream.shutdown(std::net::Shutdown::Both);
}

fn read_frames(daemon: &Arc<Daemon>, client: &Arc<Client>, stream: &mut UnixStream) -> Result<()> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let count = stream.read(&mut chunk)?;
        if count == 0 {
            return Ok(());
        }
        buffer.extend_from_slice(&chunk[..count]);
        while let Some(end) = buffer.iter().position(|byte| *byte == b'\n') {
            let line: Vec<u8> = buffer.drain(..=end).collect();
            if end > FRAME_MAX {
                return protocol("OSQ_E_PROTOCOL_SIZE");
            }
            match parse_request(&line[..end]) {
                Ok(request) => daemon.handle(client, &request)?,
                Err(Error::Protocol(code)) => client.send(&Value::object([
                    ("version", Value::int(1)),
                    ("id", Value::str("-")),
                    ("error", Value::object([("code", Value::str(code))])),
                ]))?,
                Err(Error::Io) => return Err(Error::Io),
            }
        }
        if buffer.len() > FRAME_MAX {
            return protocol("OSQ_E_PROTOCOL_SIZE");
        }
    }
}

/// Take the systemd-activated listening socket and verify it is exactly the
/// caller's private `osq-agyd.sock`.
fn activation_socket() -> Option<UnixListener> {
    let variable = |name: &str| std::env::var(name).ok();
    if variable("LISTEN_PID") != Some(std::process::id().to_string()) || variable("LISTEN_FDS").as_deref() != Some("1") {
        return None;
    }
    if !sys::is_stream_socket(3) {
        return None;
    }
    // SAFETY: systemd passed descriptor 3 to this process (LISTEN_PID matches) and
    // it was just confirmed to be an open stream socket; nothing else owns it.
    #[allow(unsafe_code)]
    let adopted = unsafe { UnixListener::from_raw_fd(3) };
    // systemd passes the socket inheritable. Keep a close-on-exec duplicate and
    // close descriptor 3, so no backend, helper, or broker ever holds the listener.
    let listener = adopted.try_clone().ok()?;
    drop(adopted);
    let expected = PathBuf::from(format!("/run/user/{}/osq-agyd.sock", sys::uid()));
    if listener.local_addr().ok()?.as_pathname() != Some(expected.as_path()) {
        return None;
    }
    let metadata = fs::symlink_metadata(&expected).ok()?;
    let private = metadata.file_type().is_socket() && metadata.uid() == sys::uid() && metadata.mode() & 0o7777 == 0o600;
    private.then_some(listener)
}

/// Accept connections until the last client has gone and no task is running.
fn serve(listener: &UnixListener, daemon: &Arc<Daemon>) -> io::Result<()> {
    listener.set_nonblocking(true)?;
    loop {
        if !sys::poll_readable(&[listener.as_raw_fd()], Duration::from_secs(1))?[0] {
            if daemon.idle() {
                return Ok(());
            }
            continue;
        }
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false)?;
                let daemon = daemon.clone();
                std::thread::spawn(move || client_loop(&daemon, stream));
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            Err(error) => return Err(error),
        }
    }
}

pub fn main() -> i32 {
    if std::env::args_os().count() != 1 {
        return 64;
    }
    let Some(listener) = activation_socket() else { return 65 };
    let Ok(config) = Config::for_home(None) else { return 65 };
    match serve(&listener, &Daemon::new(config)) {
        Ok(()) => 0,
        Err(_) => 65,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{print_lines, quote, wait_for, TempDir};
    use std::thread;

    const WAIT: Duration = Duration::from_secs(10);
    const REBOOT: &str = r#"{"verb":"power.reboot","params":{}}"#;
    const DONE: [&str; 3] = [
        r#"{"event":"init","conversation_id":"t","init":{"cwd":"/home/developer","tools":[],"permission_mode":"request-review"}}"#,
        r#"{"event":"step_update","step_update":{"conversation_id":"t","step_index":0,"state":"DONE","step_type":"agent_response"}}"#,
        r#"{"event":"result","result":{"conversation_id":"t","status":"SUCCESS","response":"{\"schema_version\":1,\"text\":\"done\"}","structured_output":{"schema_version":1,"text":"done"}}}"#,
    ];

    /// A client whose frames are captured instead of sent.
    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<Vec<u8>>>);

    impl Write for Capture {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Capture {
        fn frames(&self) -> Vec<Vec<u8>> {
            let raw = self.0.lock().unwrap().clone();
            raw.split_inclusive(|byte| *byte == b'\n').map(<[u8]>::to_vec).collect()
        }

        fn messages(&self) -> Vec<Value> {
            self.frames().iter().map(|frame| json::parse(std::str::from_utf8(&frame[..frame.len() - 1]).unwrap()).unwrap()).collect()
        }

        fn events(&self, name: &str) -> Vec<Value> {
            self.messages().into_iter().filter(|message| message.get("event").and_then(Value::as_str) == Some(name)).collect()
        }

        fn wait_events(&self, name: &str, count: usize) -> Vec<Value> {
            wait_for(name, WAIT, || self.events(name).len() >= count);
            self.events(name)
        }

        fn last(&self) -> Value {
            self.messages().pop().unwrap()
        }

        fn last_error(&self) -> String {
            self.last().get("error").and_then(|error| error.get("code")).and_then(Value::as_str).unwrap_or("<no error>").to_string()
        }
    }

    fn client() -> (Arc<Client>, Capture) {
        let capture = Capture::default();
        (Client::new(Box::new(capture.clone())), capture)
    }

    fn frame(method: &str, params: &str, id: &str) -> Vec<u8> {
        format!(r#"{{"version":1,"id":"{id}","method":"{method}","params":{params}}}"#).into_bytes()
    }

    fn request(method: &str, params: &str) -> Request {
        parse_request(&frame(method, params, "r1")).unwrap()
    }

    fn code(raw: &[u8]) -> &'static str {
        match parse_request(raw) {
            Err(Error::Protocol(code)) => code,
            other => panic!("expected a protocol error, got {other:?}"),
        }
    }

    fn config(directory: &TempDir) -> Config {
        let mut config = Config::for_home(Some(directory.path())).unwrap();
        config.session = Session::default();
        config.activity_path = directory.join("activity");
        config.require_auth = false;
        config.backend = "/nonexistent/backend".to_string();
        config.broker_argv = vec!["/nonexistent/broker".to_string()];
        config.auth_program = "/nonexistent/auth".to_string();
        config
    }

    fn recording_broker(directory: &TempDir, extra: &str) -> Vec<String> {
        let capture = quote(directory.join("broker.jsonl").to_str().unwrap());
        vec![directory.script("broker", &format!("cat >> {capture}\necho >> {capture}\n{extra}"))]
    }

    fn broker_requests(directory: &TempDir) -> Vec<Value> {
        let text = fs::read_to_string(directory.join("broker.jsonl")).unwrap_or_default();
        text.lines().map(|line| json::parse(line).unwrap()).collect()
    }

    fn leased(config: Config) -> (Arc<Daemon>, Arc<Client>, Capture) {
        let daemon = Daemon::new(config);
        let (client, capture) = client();
        daemon.connect(&client);
        daemon.handle(&client, &request("client.hello", "{}")).unwrap();
        (daemon, client, capture)
    }

    fn approve_in_thread(daemon: &Arc<Daemon>, task_id: &'static str, action: &str) -> thread::JoinHandle<Result<()>> {
        let (daemon, action) = (daemon.clone(), json::parse(action).unwrap());
        thread::spawn(move || daemon.approve_action(task_id, &action))
    }

    fn approval(capture: &Capture, count: usize) -> String {
        let event = capture.wait_events("approval.required", count).pop().unwrap();
        let field = |key: &str| event.get(key).and_then(Value::as_str).unwrap().to_string();
        format!(r#"{{"task_id":"{}","action_id":"{}","digest":"{}"}}"#, field("task_id"), field("action_id"), field("digest"))
    }

    fn placeholder_task(id: &str, process: Option<Arc<Process>>, cancelled: bool) -> Task {
        Task { id: id.to_string(), process, cancelled, terminate_started: false, terminate_done: false }
    }

    #[test]
    fn closed_protocol_accepts_exact_methods() {
        let digest = "a".repeat(64);
        let approval = format!(r#"{{"task_id":"task-1","action_id":"action-1","digest":"{digest}"}}"#);
        let canonical = [
            ("client.hello", "{}"), ("status.get", "{}"), ("auth.status", "{}"), ("auth.logout", "{}"),
            ("task.start", r#"{"prompt":"hello"}"#),
            ("task.start", r#"{"prompt":"hello","cwd":"/home/x"}"#),
            ("task.start", r#"{"prompt":"hello","model":"gemini-4-neon-xhigh"}"#),
            ("task.start", r#"{"prompt":"hello","cwd":"/home/x","model":"gemini-3.8-flash-medium"}"#),
            ("task.cancel", r#"{"task_id":"task-1"}"#), ("mode.get", "{}"), ("mode.set", r#"{"mode":"all-accept"}"#),
            ("action.approve", approval.as_str()), ("action.reject", approval.as_str()), ("activity.list", "{}"),
        ];
        let mut seen = std::collections::BTreeSet::new();
        for (method, params) in canonical {
            assert_eq!(parse_request(&frame(method, params, "r1")).unwrap().method, method);
            seen.insert(method);
        }
        assert_eq!(seen.len(), EMPTY_METHODS.len() + PARAM_METHODS.len());
    }

    #[test]
    fn hostile_protocol_corpus_fails_closed() {
        let ok = frame("status.get", "{}", "r1");
        let text = String::from_utf8(ok.clone()).unwrap();
        let mut oversize = vec![b'{'];
        oversize.resize(FRAME_MAX + 1, b'x');
        let deep = format!("{}0{}", "[".repeat(1100), "]".repeat(1100));
        let approval = |extra: &str| format!(r#"{{"task_id":"t","action_id":"a","digest":"{}"{extra}}}"#, "a".repeat(64));
        let cases: Vec<(&str, Vec<u8>, &str)> = vec![
            ("empty", vec![], "OSQ_E_PROTOCOL_SIZE"),
            ("utf8", vec![0xff], "OSQ_E_PROTOCOL_JSON"),
            ("trailing", [&ok[..], b" "].concat(), "OSQ_E_PROTOCOL_TRAILING"),
            ("leading", [b" ", &ok[..]].concat(), "OSQ_E_PROTOCOL_JSON"),
            ("duplicate", br#"{"version":1,"version":1,"id":"r","method":"status.get","params":{}}"#.to_vec(), "OSQ_E_PROTOCOL_DUPLICATE"),
            ("unknown", text.replace("}}", r#"},"argv":["sh"]}"#).into_bytes(), "OSQ_E_PROTOCOL_FIELDS"),
            ("array", b"[]".to_vec(), "OSQ_E_PROTOCOL_FIELDS"),
            ("version_bool", text.replace("\"version\":1", "\"version\":true").into_bytes(), "OSQ_E_PROTOCOL_VERSION"),
            ("version_float", text.replace("\"version\":1", "\"version\":1.0").into_bytes(), "OSQ_E_PROTOCOL_VERSION"),
            ("id", frame("status.get", "{}", "a b"), "OSQ_E_PROTOCOL_ID"),
            ("method", frame("shell.exec", "{}", "r1"), "OSQ_E_PROTOCOL_METHOD"),
            ("params_type", frame("status.get", "[]", "r1"), "OSQ_E_PROTOCOL_METHOD"),
            ("params_extra", frame("status.get", r#"{"x":1}"#, "r1"), "OSQ_E_PROTOCOL_PARAMS"),
            ("prompt_missing", frame("task.start", r#"{"cwd":"/"}"#, "r1"), "OSQ_E_PROTOCOL_PARAMS"),
            ("prompt_empty", frame("task.start", r#"{"prompt":""}"#, "r1"), "OSQ_E_PROTOCOL_PARAMS"),
            ("prompt_type", frame("task.start", r#"{"prompt":7}"#, "r1"), "OSQ_E_PROTOCOL_PARAMS"),
            ("cwd_type", frame("task.start", r#"{"prompt":"x","cwd":["/"]}"#, "r1"), "OSQ_E_PROTOCOL_PARAMS"),
            ("model_bad", frame("task.start", r#"{"prompt":"x","model":"BadModel"}"#, "r1"), "OSQ_E_PROTOCOL_PARAMS"),
            ("model_type", frame("task.start", r#"{"prompt":"x","model":7}"#, "r1"), "OSQ_E_PROTOCOL_PARAMS"),
            ("start_extra", frame("task.start", r#"{"prompt":"x","argv":[]}"#, "r1"), "OSQ_E_PROTOCOL_PARAMS"),
            ("cancel_id", frame("task.cancel", r#"{"task_id":"a/b"}"#, "r1"), "OSQ_E_PROTOCOL_PARAMS"),
            ("mode", frame("mode.set", r#"{"mode":"danger"}"#, "r1"), "OSQ_E_PROTOCOL_PARAMS"),
            ("approve_extra", frame("action.approve", &approval(r#","mode":"all-accept""#), "r1"), "OSQ_E_PROTOCOL_PARAMS"),
            ("approve_digest", frame("action.approve", &approval("").replace('a', "A"), "r1"), "OSQ_E_PROTOCOL_PARAMS"),
            ("oversize", oversize, "OSQ_E_PROTOCOL_SIZE"),
            ("deep_json", deep.into_bytes(), "OSQ_E_PROTOCOL_JSON"),
            ("surrogate", frame("task.start", r#"{"prompt":"\ud800"}"#, "r1"), "OSQ_E_PROTOCOL_JSON"),
        ];
        for (label, raw, expected) in cases {
            assert_eq!(code(&raw), expected, "{label}");
        }
    }

    #[test]
    fn cwd_stays_beneath_real_home() {
        let directory = TempDir::new();
        let home = directory.join("home");
        fs::create_dir_all(home.join("work")).unwrap();
        fs::write(home.join("file"), "").unwrap();
        std::os::unix::fs::symlink(directory.path(), home.join("escape")).unwrap();
        std::os::unix::fs::symlink(home.join("work"), home.join("inside")).unwrap();
        assert_eq!(canonical_cwd(None, &home).unwrap(), home);
        assert_eq!(canonical_cwd(home.join("work").to_str(), &home).unwrap(), home.join("work"));
        assert_eq!(canonical_cwd(home.join("inside").to_str(), &home).unwrap(), home.join("work"));
        let outside = [
            "../".to_string(),
            "relative".to_string(),
            directory.path().to_str().unwrap().to_string(),
            home.join("escape").to_str().unwrap().to_string(),
            home.join("file").to_str().unwrap().to_string(),
            home.join("missing").to_str().unwrap().to_string(),
            format!("{}/work/../..", home.display()),
            format!("{}x", home.display()),
        ];
        for value in outside {
            assert_eq!(canonical_cwd(Some(&value), &home), Err(Error::Protocol("OSQ_E_CWD_DENIED")), "{value}");
        }
    }

    #[test]
    fn partial_and_multiple_frames_share_one_bounded_connection() {
        let directory = TempDir::new();
        let daemon = Daemon::new(config(&directory));
        let read_line = |stream: &mut UnixStream| {
            let mut line = Vec::new();
            let mut byte = [0u8; 1];
            while stream.read(&mut byte).unwrap() == 1 && byte[0] != b'\n' {
                line.push(byte[0]);
            }
            json::parse(std::str::from_utf8(&line).unwrap()).unwrap()
        };
        let (mut local, remote) = UnixStream::pair().unwrap();
        let server = { let daemon = daemon.clone(); thread::spawn(move || client_loop(&daemon, remote)) };
        let (first, second) = (frame("status.get", "{}", "one"), frame("mode.get", "{}", "two"));
        local.write_all(&first[..7]).unwrap();
        thread::sleep(Duration::from_millis(20));
        local.write_all(&[&first[7..], b"\n", &second[..], b"\nnot json\n"].concat()).unwrap();
        let ids: Vec<Value> = (0..3).map(|_| read_line(&mut local)).collect();
        assert_eq!(ids[0].get("id").unwrap().as_str(), Some("one"));
        assert_eq!(ids[0].get("result").unwrap().encode(), r#"{"active":false,"mode":"normal"}"#);
        assert_eq!(ids[1].get("id").unwrap().as_str(), Some("two"));
        assert_eq!(ids[2].encode(), r#"{"error":{"code":"OSQ_E_PROTOCOL_JSON"},"id":"-","version":1}"#);
        assert!(!daemon.idle());
        drop(local);
        server.join().unwrap();
        assert!(daemon.idle());

        let (mut local, remote) = UnixStream::pair().unwrap();
        let server = { let daemon = daemon.clone(); thread::spawn(move || client_loop(&daemon, remote)) };
        let _ = local.write_all(&vec![b'x'; FRAME_MAX + 2]);
        assert_eq!(local.read(&mut [0u8; 16]).unwrap_or(0), 0);
        server.join().unwrap();
    }

    #[test]
    fn serve_accepts_clients_and_exits_when_idle() {
        let directory = TempDir::new();
        let listener = UnixListener::bind(directory.join("socket")).unwrap();
        let daemon = Daemon::new(config(&directory));
        let server = { let daemon = daemon.clone(); thread::spawn(move || serve(&listener, &daemon)) };
        let mut stream = UnixStream::connect(directory.join("socket")).unwrap();
        stream.write_all(&[&frame("client.hello", "{}", "h")[..], b"\n"].concat()).unwrap();
        let mut reply = [0u8; 256];
        let count = stream.read(&mut reply).unwrap();
        assert_eq!(&reply[..count], b"{\"id\":\"h\",\"result\":{\"lease\":true,\"mode\":\"normal\"},\"version\":1}\n");
        drop(stream);
        server.join().unwrap().unwrap();
    }

    #[test]
    fn lease_mode_and_disconnect_reset() {
        let directory = TempDir::new();
        let (daemon, first, first_capture) = leased(config(&directory));
        let (second, second_capture) = client();
        daemon.connect(&second);
        daemon.handle(&second, &request("mode.set", r#"{"mode":"all-accept"}"#)).unwrap();
        assert_eq!(second_capture.last_error(), "OSQ_E_GUI_LEASE_REQUIRED");
        daemon.handle(&first, &request("mode.set", r#"{"mode":"all-accept"}"#)).unwrap();
        assert_eq!(first_capture.last().encode(), r#"{"id":"r1","result":{"mode":"all-accept"},"version":1}"#);
        assert_eq!(daemon.mode(), "all-accept");
        daemon.handle(&second, &request("client.hello", "{}")).unwrap();
        assert_eq!(second_capture.last_error(), "OSQ_E_GUI_LEASE_BUSY");
        daemon.handle(&first, &request("client.hello", "{}")).unwrap();
        assert_eq!(first_capture.last_error(), "<no error>");
        daemon.disconnect(&first);
        assert_eq!(daemon.mode(), "normal");
        assert!(daemon.state().lease.is_none());
        let before = first_capture.frames().len();
        daemon.handle(&first, &request("mode.get", "{}")).unwrap();
        assert_eq!(first_capture.frames().len(), before);
        daemon.handle(&second, &request("client.hello", "{}")).unwrap();
        assert_eq!(second_capture.last().encode(), r#"{"id":"r1","result":{"lease":true,"mode":"normal"},"version":1}"#);
    }

    #[test]
    fn normal_approval_is_bound_and_broker_request_is_closed() {
        let directory = TempDir::new();
        let mut config = config(&directory);
        config.broker_argv = recording_broker(&directory, "");
        let (daemon, client, capture) = leased(config);
        let action = r#"{"verb":"package.install","params":{"packages":["curl"]}}"#;
        let worker = approve_in_thread(&daemon, "task-1", action);
        let exact = approval(&capture, 1);
        let prompt = capture.events("approval.required").pop().unwrap();
        assert_eq!(prompt.get("action").unwrap().encode(), r#"{"params":{"packages":["curl"]},"verb":"package.install"}"#);
        assert_eq!(prompt.get("digest").unwrap().as_str().unwrap(), crate::sha256::hex(prompt.get("action").unwrap().encode().as_bytes()));
        assert_eq!(prompt.get("expires_in_ms").unwrap().as_i64(), Some(30000));
        assert!(broker_requests(&directory).is_empty());

        let digest = exact.rsplit_once("\"digest\":\"").unwrap().0.to_string() + "\"digest\":\"" + &"0".repeat(64) + "\"}";
        daemon.handle(&client, &request("action.approve", &digest)).unwrap();
        assert_eq!(capture.last_error(), "OSQ_E_APPROVAL_MISMATCH");
        let (stranger, stranger_capture) = self::client();
        daemon.connect(&stranger);
        daemon.handle(&stranger, &request("action.approve", &exact)).unwrap();
        assert_eq!(stranger_capture.last_error(), "OSQ_E_GUI_LEASE_REQUIRED");
        assert!(broker_requests(&directory).is_empty());

        daemon.handle(&client, &request("action.approve", &exact)).unwrap();
        assert_eq!(capture.last().get("result").unwrap().encode(), r#"{"accepted":true}"#);
        assert_eq!(worker.join().unwrap(), Ok(()));
        let requests = broker_requests(&directory);
        assert_eq!(requests.len(), 1);
        let sent = requests[0].as_object().unwrap();
        assert_eq!(sent.keys().map(String::as_str).collect::<Vec<_>>(), ["params", "request_id", "schema_version", "verb"]);
        assert_eq!(sent["verb"].as_str(), Some("package.install"));
        assert_eq!(sent["schema_version"].as_i64(), Some(1));
        assert!(policy::is_uuid(sent["request_id"].as_str().unwrap()));
        assert_eq!(BROKER_ARGV, ["/usr/bin/sudo", "-n", "/usr/lib/osq/osq-agy-broker"]);

        daemon.handle(&client, &request("action.approve", &exact)).unwrap();
        assert_eq!(capture.last_error(), "OSQ_E_APPROVAL_REPLAYED");
        let records = daemon.activity().list();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].get("verb").unwrap().as_str(), Some("package.install"));
        assert_eq!(records[0].get("mode").unwrap().as_str(), Some("normal"));
        assert_eq!(records[0].get("error_code").unwrap().as_str(), Some("OK"));
        assert_eq!(daemon.approve_action("task-1", &json::parse(r#"{"verb":"shell.exec","params":{}}"#).unwrap()), protocol("OSQ_E_ACTION_POLICY"));
    }

    #[test]
    fn reject_expiry_all_accept_and_disconnect_fail_closed() {
        let directory = TempDir::new();
        let mut config = config(&directory);
        config.approval_ttl = Duration::from_millis(50);
        config.broker_argv = recording_broker(&directory, "");
        let (daemon, client, capture) = leased(config);

        let worker = approve_in_thread(&daemon, "task-1", REBOOT);
        daemon.handle(&client, &request("action.reject", &approval(&capture, 1))).unwrap();
        assert_eq!(worker.join().unwrap(), protocol("OSQ_E_APPROVAL_REJECTED"));

        assert_eq!(approve_in_thread(&daemon, "task-2", REBOOT).join().unwrap(), protocol("OSQ_E_APPROVAL_EXPIRED"));
        assert!(daemon.state().pending.is_none());
        assert!(broker_requests(&directory).is_empty());

        daemon.handle(&client, &request("mode.set", r#"{"mode":"all-accept"}"#)).unwrap();
        let prompts = capture.events("approval.required").len();
        assert_eq!(daemon.approve_action("task-3", &json::parse(REBOOT).unwrap()), Ok(()));
        assert_eq!(capture.events("approval.required").len(), prompts);
        assert_eq!(broker_requests(&directory).len(), 1);
        assert_eq!(daemon.activity().list()[0].get("mode").unwrap().as_str(), Some("all-accept"));

        daemon.disconnect(&client);
        assert_eq!(daemon.approve_action("task-4", &json::parse(REBOOT).unwrap()), protocol("OSQ_E_APPROVAL_UNAVAILABLE"));
        assert_eq!(broker_requests(&directory).len(), 1);
    }

    #[test]
    fn broker_refusal_and_absence_deny_the_action() {
        let directory = TempDir::new();
        let mut config = config(&directory);
        config.broker_argv = vec![directory.script("refuse", "cat > /dev/null\nexit 66")];
        let (daemon, client, _) = leased(config);
        daemon.handle(&client, &request("mode.set", r#"{"mode":"all-accept"}"#)).unwrap();
        assert_eq!(daemon.approve_action("task-1", &json::parse(REBOOT).unwrap()), protocol("OSQ_E_BROKER_DENIED"));
        assert_eq!(daemon.activity().list()[0].get("error_code").unwrap().as_str(), Some("OSQ_E_BROKER_DENIED"));

        let other = TempDir::new();
        let (daemon, client, _) = leased(self::config(&other));
        daemon.handle(&client, &request("mode.set", r#"{"mode":"all-accept"}"#)).unwrap();
        assert_eq!(daemon.approve_action("task-1", &json::parse(REBOOT).unwrap()), protocol("OSQ_E_BROKER_DENIED"));
    }

    #[test]
    fn expiry_decision_wakes_waiter_with_stable_error() {
        let directory = TempDir::new();
        let (daemon, client, capture) = leased(config(&directory));
        let worker = approve_in_thread(&daemon, "task-expiry", REBOOT);
        let exact = approval(&capture, 1);
        daemon.state().pending.as_mut().unwrap().expires = Instant::now() - Duration::from_millis(1);
        daemon.handle(&client, &request("action.approve", &exact)).unwrap();
        assert_eq!(capture.last_error(), "OSQ_E_APPROVAL_EXPIRED");
        assert_eq!(worker.join().unwrap(), protocol("OSQ_E_APPROVAL_EXPIRED"));
    }

    #[test]
    fn all_accept_spawn_is_atomic_and_wait_does_not_block_disconnect() {
        let directory = TempDir::new();
        let (entered, release) = (directory.join("entered"), directory.join("release"));
        let hold = format!(
            ": > {}\nwhile [ ! -e {} ]; do sleep 0.01; done",
            quote(entered.to_str().unwrap()), quote(release.to_str().unwrap())
        );
        let mut config = config(&directory);
        config.broker_argv = recording_broker(&directory, &hold);
        let (daemon, client, _) = leased(config);
        daemon.handle(&client, &request("mode.set", r#"{"mode":"all-accept"}"#)).unwrap();
        let worker = approve_in_thread(&daemon, "task-race", REBOOT);
        wait_for("broker start", WAIT, || entered.exists());
        let closer = { let (daemon, client) = (daemon.clone(), client.clone()); thread::spawn(move || daemon.disconnect(&client)) };
        wait_for("disconnect", WAIT, || closer.is_finished());
        assert_eq!(daemon.mode(), "normal");
        assert!(daemon.state().lease.is_none());
        assert!(!worker.is_finished());
        fs::write(&release, "").unwrap();
        assert_eq!(worker.join().unwrap(), Ok(()));
        assert_eq!(broker_requests(&directory).len(), 1);
    }

    #[test]
    fn multibyte_output_frames_stay_within_wire_limit() {
        let directory = TempDir::new();
        let daemon = Daemon::new(config(&directory));
        for value in ["😀".repeat(65536), "a\"\\\n\u{7f}é😀".repeat(9000), "x".repeat(FRAME_MAX), "x".to_string()] {
            let (client, capture) = client();
            daemon.output(&client, "task-emoji", &value).unwrap();
            let frames = capture.frames();
            assert!(frames.iter().all(|frame| frame.len() <= FRAME_MAX));
            assert!(frames[..frames.len() - 1].iter().all(|frame| frame.len() + 12 > FRAME_MAX));
            let text: String = capture.messages().iter().map(|message| message.get("text").unwrap().as_str().unwrap().to_string()).collect();
            assert_eq!(text, value);
        }
        let (client, capture) = client();
        daemon.output(&client, "t", "").unwrap();
        assert!(capture.frames().is_empty());
    }

    #[test]
    fn logout_resets_before_blocking_helper_and_wakes_approval() {
        let directory = TempDir::new();
        let (entered, release, stdin_log) = (directory.join("entered"), directory.join("release"), directory.join("acp.stdin"));
        let mut config = config(&directory);
        config.broker_argv = recording_broker(&directory, "");
        config.auth_program = directory.script("auth", &format!(
            "printf '%s ' \"$@\" > {}\ncat > {}\nwhile [ ! -e {} ]; do sleep 0.01; done\nprintf '%s\\n' '{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{{}}}}' '{{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{{}}}}'",
            quote(entered.to_str().unwrap()), quote(stdin_log.to_str().unwrap()), quote(release.to_str().unwrap())
        ));
        let (daemon, client, capture) = leased(config);
        let worker = approve_in_thread(&daemon, "task-logout", REBOOT);
        approval(&capture, 1);
        daemon.state().mode = ALL_ACCEPT;
        let logout = {
            let (daemon, client) = (daemon.clone(), client.clone());
            thread::spawn(move || daemon.handle(&client, &request("auth.logout", "{}")))
        };
        wait_for("logout helper", WAIT, || entered.exists());
        assert_eq!(daemon.mode(), "normal");
        assert_eq!(worker.join().unwrap(), protocol("OSQ_E_APPROVAL_UNAVAILABLE"));
        assert!(broker_requests(&directory).is_empty());
        assert!(!logout.is_finished());
        fs::write(&release, "").unwrap();
        logout.join().unwrap().unwrap();
        assert_eq!(fs::read_to_string(&entered).unwrap(), "acp --stdio ");
        assert!(fs::read_to_string(&stdin_log).unwrap().contains("\"method\":\"logout\""));
        assert_eq!(capture.last().get("result").unwrap().encode(), r#"{"mode":"normal","signed_in":false}"#);
    }

    #[test]
    fn auth_helper_status_and_acp_logout_map_to_closed_results() {
        let directory = TempDir::new();
        let mut config = config(&directory);
        config.auth_program = directory.script("auth", r#"
if [ "$1" = "models" ]; then exit 0; fi
if [ "$1" = "acp" ] && [ "$2" = "--stdio" ]; then
  cat >/dev/null
  printf '%s\n' '{"jsonrpc":"2.0","id":2,"error":{"code":-32603,"message":"fail"}}'
  exit 0
fi
exit 1
"#);
        let (daemon, client, capture) = leased(config);
        daemon.handle(&client, &request("auth.status", "{}")).unwrap();
        assert_eq!(capture.last().get("result").unwrap().encode(), r#"{"signed_in":true}"#);
        daemon.handle(&client, &request("auth.logout", "{}")).unwrap();
        assert_eq!(capture.last_error(), "OSQ_E_AUTH_FAILED");

        let other = TempDir::new();
        let (daemon, client, capture) = leased(self::config(&other));
        daemon.handle(&client, &request("auth.status", "{}")).unwrap();
        assert_eq!(capture.last().get("result").unwrap().encode(), r#"{"signed_in":false}"#);
        assert_eq!(AUTH, "/usr/lib/osq/agy/agy");
    }

    #[test]
    fn corrupt_nested_activity_is_isolated_and_replaced() {
        let directory = TempDir::new();
        let path = directory.join("state/osq/activity");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, format!("{}{}\n", "[".repeat(1100), "]".repeat(1100))).unwrap();
        let activity = Activity::new(path.clone(), ACTIVITY_LIMIT);
        assert!(activity.list().is_empty());
        let record = activity_record("task", "-", "-", "normal", "task.run", "OSQ_E_BACKEND_MALFORMED", Instant::now());
        activity.add(record.clone()).unwrap();
        assert_eq!(activity.list(), vec![record.clone()]);
        assert!(activity.add(Value::object([("timestamp", Value::int(1))])).is_err());
        let mut extra = record.as_object().unwrap().clone();
        extra.insert("prompt".to_string(), Value::str("secret"));
        assert!(activity.add(Value::Object(extra)).is_err());
        assert_eq!(activity.list().len(), 1);
        let leftovers: Vec<_> = fs::read_dir(path.parent().unwrap()).unwrap().map(|entry| entry.unwrap().file_name()).collect();
        assert_eq!(leftovers, ["activity"]);

        let trap = Activity::new(directory.join("trap"), ACTIVITY_LIMIT);
        std::os::unix::fs::symlink(&path, directory.join("trap")).unwrap();
        assert!(trap.list().is_empty());
        fs::remove_file(directory.join("trap")).unwrap();
        assert!(std::process::Command::new("mkfifo").arg(directory.join("trap")).status().unwrap().success());
        assert!(trap.list().is_empty());
        fs::remove_file(directory.join("trap")).unwrap();
        fs::write(directory.join("trap"), vec![b'\n'; ACTIVITY_LIMIT * (FRAME_MAX + 1) + 1]).unwrap();
        assert!(trap.list().is_empty());

        let fresh = Activity::new(directory.join("a/b/activity"), ACTIVITY_LIMIT);
        fresh.add(record).unwrap();
        assert_eq!(fs::metadata(directory.join("a/b")).unwrap().mode() & 0o7777, 0o700);
    }

    #[test]
    fn cancel_pending_approval_wakes_waiter_and_denies_late_decisions() {
        let directory = TempDir::new();
        let mut config = config(&directory);
        config.broker_argv = recording_broker(&directory, "");
        let (daemon, client, capture) = leased(config);
        daemon.state().task = Some(placeholder_task("task-cancel", None, false));
        let worker = approve_in_thread(&daemon, "task-cancel", REBOOT);
        let exact = approval(&capture, 1);
        assert_eq!(daemon.cancel("other-task"), protocol("OSQ_E_TASK_NOT_FOUND"));
        daemon.handle(&client, &request("task.cancel", r#"{"task_id":"task-cancel"}"#)).unwrap();
        assert_eq!(capture.last().get("result").unwrap().encode(), r#"{"cancelled":true}"#);
        for method in ["action.approve", "action.reject"] {
            daemon.handle(&client, &request(method, &exact)).unwrap();
            assert_eq!(capture.last_error(), "OSQ_E_APPROVAL_REPLAYED", "{method}");
        }
        assert_eq!(worker.join().unwrap(), protocol("OSQ_E_CANCELLED"));
        assert!(broker_requests(&directory).is_empty());
        assert!(capture.events("task.completed").is_empty());

        daemon.state().task = Some(placeholder_task("task-late", None, false));
        let worker = approve_in_thread(&daemon, "task-late", REBOOT);
        let exact = approval(&capture, 2);
        daemon.state().task.as_mut().unwrap().cancelled = true;
        daemon.handle(&client, &request("action.approve", &exact)).unwrap();
        assert_eq!(worker.join().unwrap(), protocol("OSQ_E_CANCELLED"));
        assert!(broker_requests(&directory).is_empty());
    }

    #[test]
    fn process_group_termination_has_one_owner() {
        let directory = TempDir::new();
        let mut config = config(&directory);
        config.cancel_grace = Duration::from_millis(300);
        let daemon = Daemon::new(config);
        let stubborn = directory.script("stubborn", "trap '' TERM\nsleep 30");
        let child = spawn_backend(&stubborn, None, directory.path(), &daemon.child_environment()).unwrap();
        let process = Arc::new(Process::new(child));
        thread::sleep(Duration::from_millis(100));
        daemon.state().task = Some(placeholder_task("task-race", Some(process.clone()), true));
        let terminate = |daemon: &Arc<Daemon>, process: &Arc<Process>| {
            let (daemon, process) = (daemon.clone(), process.clone());
            thread::spawn(move || daemon.terminate_task("task-race", &process))
        };
        let started = Instant::now();
        let first = terminate(&daemon, &process);
        wait_for("termination owner", WAIT, || daemon.state().task.as_ref().unwrap().terminate_started);
        let second = terminate(&daemon, &process);
        thread::sleep(Duration::from_millis(100));
        assert!(!first.is_finished() && !second.is_finished());
        assert!(process.try_wait().is_none());
        first.join().unwrap();
        second.join().unwrap();
        assert!(started.elapsed() >= Duration::from_millis(300));
        assert!(daemon.state().task.as_ref().unwrap().terminate_done);
        let status = process.try_wait().unwrap();
        assert_eq!(std::os::unix::process::ExitStatusExt::signal(&status), Some(SIGKILL));
        daemon.terminate_task("another-task", &process);
    }

    fn run_once(directory: &TempDir, backend: &str, adjust: impl FnOnce(&mut Config)) -> (String, Arc<Daemon>, Capture) {
        let mut config = config(directory);
        config.backend = backend.to_string();
        adjust(&mut config);
        let (daemon, client, capture) = leased(config);
        daemon.handle(&client, &request("task.start", r#"{"prompt":"probe"}"#)).unwrap();
        assert_eq!(capture.last_error(), "<no error>");
        wait_for("task end", WAIT, || !capture.events("task.failed").is_empty() || !capture.events("task.completed").is_empty());
        assert!(daemon.state().task.is_none());
        let failed = capture.events("task.failed");
        let outcome = failed.first().map(|event| event.get("error_code").unwrap().as_str().unwrap().to_string());
        (outcome.unwrap_or("completed".to_string()), daemon, capture)
    }

    #[test]
    fn malformed_backend_output_fails_the_task_and_is_recorded() {
        let directory = TempDir::new();
        let deep = format!("{}0{}", "[".repeat(1100), "]".repeat(1100));
        let surrogate = r#"{"event":"result","result":{"conversation_id":"t","status":"SUCCESS","response":"{\"schema_version\":1,\"text\":\"\\ud800\"}"}}"#;
        let error_status = r#"{"event":"result","result":{"conversation_id":"t","status":"ERROR","response":"","error":"boom"}}"#;
        let mismatch = r#"{"event":"result","result":{"conversation_id":"t","status":"SUCCESS","response":"{\"schema_version\":1,\"text\":\"a\"}","structured_output":{"schema_version":1,"text":"b"}}}"#;
        let bad_action = r#"{"event":"result","result":{"conversation_id":"t","status":"SUCCESS","structured_output":{"schema_version":1,"text":"x","action":{"verb":"shell.exec","params":{}}}}}"#;
        let cases: [(&str, Vec<&str>); 11] = [
            ("deep", vec![DONE[0], DONE[1], &deep, DONE[2]]),
            ("missing_init", vec![DONE[1], DONE[2]]),
            ("duplicate_init", vec![DONE[0], DONE[0], DONE[2]]),
            ("trailing_after_result", vec![DONE[0], DONE[2], DONE[1]]),
            ("surrogate", vec![DONE[0], DONE[1], surrogate]),
            ("error_status", vec![DONE[0], DONE[1], error_status]),
            ("mismatch", vec![DONE[0], DONE[1], mismatch]),
            ("event_list", vec![DONE[0], r#"{"event":["step_update"]}"#, DONE[2]]),
            ("not_object", vec![DONE[0], "[]", DONE[2]]),
            ("duplicate", vec![DONE[0], r#"{"event":"step_update","event":"step_update"}"#, DONE[2]]),
            ("bad_action", vec![DONE[0], DONE[1], bad_action]),
        ];
        for (index, (label, lines)) in cases.iter().enumerate() {
            let backend = directory.script(&format!("backend-{index}"), &print_lines(lines));
            let (outcome, daemon, capture) = run_once(&directory, &backend, |_| {});
            assert_eq!(outcome, "OSQ_E_BACKEND_MALFORMED", "{label}");
            assert!(capture.events("task.completed").is_empty() && capture.events("task.output").is_empty(), "{label}");
            let record = daemon.activity().list().pop().unwrap();
            assert_eq!(record.get("result").unwrap().as_str(), Some("failed"), "{label}");
            assert_eq!(record.get("error_code").unwrap().as_str(), Some("OSQ_E_BACKEND_MALFORMED"), "{label}");
        }
        assert_eq!(daemon_records(&directory), cases.len());

        let partial = directory.script("partial", &format!("{}printf '%s' {}", print_lines(&DONE), quote(DONE[2])));
        assert_eq!(run_once(&directory, &partial, |_| {}).0, "OSQ_E_BACKEND_MALFORMED");
        let nonzero = directory.script("nonzero", &format!("{}exit 3", print_lines(&DONE)));
        assert_eq!(run_once(&directory, &nonzero, |_| {}).0, "OSQ_E_BACKEND_MALFORMED");
        let flood = directory.script("flood", "head -c 600000 /dev/zero | tr '\\0' x");
        assert_eq!(run_once(&directory, &flood, |_| {}).0, "OSQ_E_BACKEND_MALFORMED");
        let noisy = directory.script("noisy", &format!("echo warning >&2\n{}", print_lines(&DONE)));
        assert_eq!(run_once(&directory, &noisy, |_| {}).0, "OSQ_E_AGY_POLICY");
        assert_eq!(run_once(&directory, "/nonexistent/backend", |_| {}).0, "OSQ_E_BACKEND_FAILED");
    }

    fn daemon_records(directory: &TempDir) -> usize {
        Activity::new(directory.join("activity"), ACTIVITY_LIMIT).list().len()
    }

    #[test]
    fn fake_backend_fixed_argv_environment_stream_and_activity() {
        let directory = TempDir::new();
        fs::create_dir(directory.join("work")).unwrap();
        let capture_file = |name: &str| quote(directory.join(name).to_str().unwrap());
        let backend = directory.script("backend", &format!(
            "printf '%s\\n' \"$@\" > {}\npwd > {}\nenv > {}\ncat > {}\n{}",
            capture_file("argv"), capture_file("cwd"), capture_file("env"), capture_file("stdin"), print_lines(&DONE)
        ));
        let mut config = config(&directory);
        config.backend = backend;
        let (daemon, client, capture) = leased(config);
        let work = directory.join("work");
        let params = format!(r#"{{"prompt":"secret prompt","cwd":"{}","model":"gemini-4-neon-xhigh"}}"#, work.display());
        daemon.handle(&client, &request("task.start", &params)).unwrap();
        let task_id = capture.last().get("result").unwrap().get("task_id").unwrap().as_str().unwrap().to_string();
        assert!(policy::is_uuid(&task_id));
        capture.wait_events("task.completed", 1);
        let messages = capture.messages();
        assert_eq!(messages[messages.len() - 2].encode(), format!(r#"{{"event":"task.output","task_id":"{task_id}","text":"done","version":1}}"#));
        assert_eq!(messages[messages.len() - 1].encode(), format!(r#"{{"event":"task.completed","task_id":"{task_id}","version":1}}"#));
        assert!(daemon.state().task.is_none());

        let read = |name: &str| fs::read_to_string(directory.join(name)).unwrap();
        let mut expected_argv: Vec<&str> = policy::AGY_ARGS.to_vec();
        expected_argv.extend(["--model", "gemini-4-neon-xhigh"]);
        assert_eq!(read("argv").lines().collect::<Vec<_>>(), expected_argv);
        assert_eq!(read("cwd").trim_end(), work.to_str().unwrap());
        assert_eq!(read("stdin"), "{\"event\":\"user\",\"message\":{\"content\":\"secret prompt\"}}\n");
        let environment = read("env");
        let fixed = daemon.child_environment();
        assert_eq!(fixed.iter().map(|(name, _)| name.as_str()).collect::<Vec<_>>(), ["HOME", "USER", "LOGNAME", "PATH", "LANG", "LC_ALL"]);
        for line in environment.lines() {
            let name = line.split('=').next().unwrap();
            assert!(fixed.iter().any(|(known, _)| known == name) || ["PWD", "OLDPWD", "SHLVL", "_"].contains(&name), "{line}");
        }
        let records = daemon.activity().list();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].get("task_id").unwrap().as_str(), Some(task_id.as_str()));
        assert_eq!(records[0].get("result").unwrap().as_str(), Some("success"));
        assert!(!fs::read_to_string(directory.join("activity")).unwrap().contains("secret prompt"));

        daemon.handle(&client, &request("task.start", r#"{"prompt":"x","cwd":"/"}"#)).unwrap();
        assert_eq!(capture.last_error(), "OSQ_E_CWD_DENIED");
        daemon.handle(&client, &request("activity.list", "{}")).unwrap();
        assert_eq!(capture.last().get("result").unwrap().get("records").unwrap().as_array().unwrap().len(), 1);
    }

    #[test]
    fn task_with_action_runs_the_broker_only_after_approval() {
        let directory = TempDir::new();
        let with_action = r#"{"event":"result","result":{"conversation_id":"t","status":"SUCCESS","structured_output":{"schema_version":1,"text":"installing","action":{"verb":"package.install","params":{"packages":["curl"]}}}}}"#;
        let backend = directory.script("backend", &print_lines(&[DONE[0], DONE[1], with_action]));
        let mut config = config(&directory);
        config.backend = backend;
        config.broker_argv = recording_broker(&directory, "");
        let (daemon, client, capture) = leased(config);
        daemon.handle(&client, &request("task.start", r#"{"prompt":"install curl"}"#)).unwrap();
        let exact = approval(&capture, 1);
        assert!(broker_requests(&directory).is_empty());
        assert!(capture.events("task.output").is_empty());
        daemon.handle(&client, &request("status.get", "{}")).unwrap();
        assert_eq!(capture.last().get("result").unwrap().encode(), r#"{"active":true,"mode":"normal"}"#);
        daemon.handle(&client, &request("action.approve", &exact)).unwrap();
        capture.wait_events("task.completed", 1);
        assert_eq!(broker_requests(&directory).len(), 1);
        assert_eq!(capture.events("task.output")[0].get("text").unwrap().as_str(), Some("installing"));
        let verbs: Vec<String> = daemon.activity().list().iter().map(|record| record.get("verb").unwrap().as_str().unwrap().to_string()).collect();
        assert_eq!(verbs, ["package.install", "task.run"]);

        daemon.handle(&client, &request("task.start", r#"{"prompt":"install curl"}"#)).unwrap();
        daemon.handle(&client, &request("action.reject", &approval(&capture, 2))).unwrap();
        let failed = capture.wait_events("task.failed", 1);
        assert_eq!(failed[0].get("error_code").unwrap().as_str(), Some("OSQ_E_APPROVAL_REJECTED"));
        assert_eq!(broker_requests(&directory).len(), 1);
        assert_eq!(capture.events("task.output").len(), 1);
    }

    #[test]
    fn signed_out_busy_and_timeout_codes() {
        let directory = TempDir::new();
        let arguments = directory.join("auth-arguments");
        let mut signed_out = config(&directory);
        signed_out.require_auth = true;
        signed_out.auth_program = directory.script("auth", &format!("printf '%s ' \"$@\" > {}\nexit 1", quote(arguments.to_str().unwrap())));
        let (daemon, client, capture) = leased(signed_out);
        daemon.handle(&client, &request("task.start", r#"{"prompt":"x"}"#)).unwrap();
        assert_eq!(capture.last_error(), "OSQ_E_SIGNED_OUT");
        assert_eq!(fs::read_to_string(&arguments).unwrap(), "models ");
        assert!(daemon.state().task.is_none());

        let mut slow = config(&directory);
        slow.backend = directory.script("slow", "sleep 30");
        slow.task_timeout = Duration::from_millis(100);
        slow.cancel_grace = Duration::from_millis(200);
        let (daemon, client, capture) = leased(slow);
        daemon.handle(&client, &request("task.start", r#"{"prompt":"x"}"#)).unwrap();
        daemon.handle(&client, &request("task.start", r#"{"prompt":"x"}"#)).unwrap();
        assert_eq!(capture.last_error(), "OSQ_E_BUSY");
        let failed = capture.wait_events("task.failed", 1);
        assert_eq!(failed[0].get("error_code").unwrap().as_str(), Some("OSQ_E_BACKEND_TIMEOUT"));
        assert!(daemon.state().task.is_none());
        daemon.handle(&client, &request("task.start", r#"{"prompt":"x"}"#)).unwrap();
        assert_eq!(capture.last_error(), "<no error>");
        capture.wait_events("task.failed", 2);
    }

    #[test]
    fn cancel_process_group_and_bounded_redacted_activity() {
        let directory = TempDir::new();
        let pid_file = directory.join("child.pid");
        let mut config = config(&directory);
        config.backend = directory.script("backend", &format!("sleep 30 &\necho $! > {}\nwait", quote(pid_file.to_str().unwrap())));
        let (daemon, client, capture) = leased(config);
        daemon.handle(&client, &request("task.start", r#"{"prompt":"token=CANARY"}"#)).unwrap();
        let task_id = capture.last().get("result").unwrap().get("task_id").unwrap().as_str().unwrap().to_string();
        wait_for("backend child", WAIT, || fs::read_to_string(&pid_file).is_ok_and(|text| text.ends_with('\n')));
        let child: u32 = fs::read_to_string(&pid_file).unwrap().trim().parse().unwrap();
        daemon.handle(&client, &request("task.cancel", &format!(r#"{{"task_id":"{task_id}"}}"#))).unwrap();
        let failed = capture.wait_events("task.failed", 1);
        assert_eq!(failed[0].get("error_code").unwrap().as_str(), Some("OSQ_E_CANCELLED"));
        wait_for("group exit", WAIT, || !Path::new(&format!("/proc/{child}")).exists());
        daemon.handle(&client, &request("task.cancel", &format!(r#"{{"task_id":"{task_id}"}}"#))).unwrap();
        assert_eq!(capture.last_error(), "OSQ_E_TASK_NOT_FOUND");

        for index in 0..105 {
            let record = activity_record(&format!("t{index}"), "-", "-", "normal", "task.run", "OK", Instant::now());
            daemon.activity().add(record).unwrap();
        }
        let records = daemon.activity().list();
        assert_eq!(records.len(), 100);
        assert_eq!(records[0].get("task_id").unwrap().as_str(), Some("t5"));
        daemon.handle(&client, &request("activity.list", "{}")).unwrap();
        let listed = capture.last();
        let listed = listed.get("result").unwrap().get("records").unwrap().as_array().unwrap();
        assert_eq!((listed.len(), listed[0].get("task_id").unwrap().as_str()), (32, Some("t73")));
        assert!(!fs::read_to_string(directory.join("activity")).unwrap().contains("CANARY"));
        assert_eq!(fs::metadata(directory.join("activity")).unwrap().mode() & 0o7777, 0o600);
    }
}
