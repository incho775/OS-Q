//! Closed privileged action broker. Runs as root through one fixed sudoers rule.
//!
//! It accepts one JSON request on stdin, maps it to one fixed absolute argv,
//! and records every decision through `logger`. No shell is involved and the
//! caller's environment never reaches a child.

use crate::json::{self, JsonError, Value};
use crate::policy::{self, EMPTY_VERBS, SERVICE_VERBS};
use std::collections::HashSet;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Instant;

pub const MAX_REQUEST: usize = 16 * 1024;
pub const ALLOWLIST: &str = "/usr/share/osq-agy/allowed-services";
pub const ENV: [(&str, &str); 4] = [
    ("PATH", "/usr/sbin:/usr/bin:/sbin:/bin"),
    ("LANG", "C"),
    ("LC_ALL", "C"),
    ("DEBIAN_FRONTEND", "noninteractive"),
];
const APT: [&str; 14] = [
    "/usr/bin/apt-get",
    "-o", "Dir::Etc::sourcelist=/etc/apt/sources.list.d/osq.sources",
    "-o", "Dir::Etc::sourceparts=-",
    "-o", "Acquire::AllowInsecureRepositories=false",
    "-o", "Acquire::AllowDowngradeToInsecureRepositories=false",
    "-o", "APT::Get::AllowUnauthenticated=false",
    "--no-remove", "--no-install-recommends", "-y",
];
const SYSTEMCTL: &str = "/usr/bin/systemctl";
const LOGGER: [&str; 6] = ["/usr/bin/logger", "--tag", "osq-agy-broker", "--priority", "authpriv.notice", "--"];

#[derive(Debug, PartialEq, Eq)]
pub struct Denied {
    pub code: &'static str,
    pub status: i32,
}

fn denied(code: &'static str) -> Denied {
    Denied { code, status: 65 }
}

#[derive(Debug)]
pub struct Request {
    pub request_id: String,
    pub verb: String,
    pub params: Value,
}

pub fn read_request(stream: &mut dyn Read) -> Result<Request, Denied> {
    let mut raw = Vec::new();
    let read = stream.take(MAX_REQUEST as u64 + 1).read_to_end(&mut raw);
    if read.is_err() || raw.is_empty() || raw.len() > MAX_REQUEST {
        return Err(denied("BROKER_REQUEST_SIZE"));
    }
    let text = std::str::from_utf8(&raw).map_err(|_| denied("BROKER_INVALID_JSON"))?;
    let value = json::parse(text).map_err(|error| match error {
        JsonError::Duplicate => denied("BROKER_DUPLICATE_FIELD"),
        JsonError::Trailing => denied("BROKER_TRAILING_DATA"),
        JsonError::Syntax => denied("BROKER_INVALID_JSON"),
    })?;
    validate_request(&value)
}

fn validate_request(request: &Value) -> Result<Request, Denied> {
    let fields = request.as_object().filter(|map| {
        map.len() == 4 && ["schema_version", "request_id", "verb", "params"].iter().all(|key| map.contains_key(*key))
    });
    let fields = fields.ok_or(denied("BROKER_INVALID_FIELDS"))?;
    if fields["schema_version"].as_i64() != Some(1) {
        return Err(denied("BROKER_SCHEMA_VERSION"));
    }
    let request_id = fields["request_id"].as_str().filter(|id| policy::is_uuid(id)).ok_or(denied("BROKER_REQUEST_ID"))?;
    let params = &fields["params"];
    let verb = fields["verb"].as_str().filter(|verb| {
        *verb == "package.install" || SERVICE_VERBS.contains(verb) || EMPTY_VERBS.contains(verb)
    });
    let (Some(verb), Some(map)) = (verb, params.as_object()) else { return Err(denied("BROKER_VERB")) };
    if verb == "package.install" {
        let packages = map.get("packages").and_then(Value::as_array).filter(|list| map.len() == 1 && (1..=16).contains(&list.len()));
        let packages = packages.ok_or(denied("BROKER_PACKAGE_PARAMS"))?;
        if !packages.iter().all(|name| name.as_str().is_some_and(policy::is_package_name)) {
            return Err(denied("BROKER_PACKAGE_NAME"));
        }
        if policy::package_list(params).is_none() {
            return Err(denied("BROKER_PACKAGE_DUPLICATE"));
        }
    } else if SERVICE_VERBS.contains(&verb) {
        if policy::service_unit(params).is_none() {
            return Err(denied("BROKER_SERVICE_PARAMS"));
        }
    } else if !map.is_empty() {
        return Err(denied("BROKER_EMPTY_PARAMS"));
    }
    Ok(Request { request_id: request_id.to_string(), verb: verb.to_string(), params: params.clone() })
}

/// Read the service allowlist. It must be a root-owned 0644 regular file reached
/// without following a symlink, and may not name a critical service.
pub fn load_allowlist(path: &Path) -> Result<HashSet<String>, Denied> {
    let unavailable = |_| denied("BROKER_ALLOWLIST_UNAVAILABLE");
    let file = std::fs::OpenOptions::new().read(true).custom_flags(crate::sys::O_NOFOLLOW).open(path).map_err(unavailable)?;
    let metadata = file.metadata().map_err(unavailable)?;
    if !metadata.is_file() || metadata.uid() != 0 || metadata.gid() != 0 || metadata.mode() & 0o7777 != 0o644 {
        return Err(denied("BROKER_ALLOWLIST_METADATA"));
    }
    let mut raw = Vec::new();
    file.take(MAX_REQUEST as u64 + 1).read_to_end(&mut raw).map_err(unavailable)?;
    parse_allowlist(&raw)
}

fn parse_allowlist(raw: &[u8]) -> Result<HashSet<String>, Denied> {
    let invalid = denied("BROKER_ALLOWLIST_INVALID");
    if raw.is_empty() || raw.len() > MAX_REQUEST {
        return Err(invalid);
    }
    let Ok(text) = std::str::from_utf8(raw) else { return Err(invalid) };
    let mut units = HashSet::new();
    for unit in text.lines() {
        if !policy::is_service_name(unit) || policy::is_critical_service(unit) || !units.insert(unit.to_string()) {
            return Err(invalid);
        }
    }
    Ok(units)
}

/// Map a validated request to its fixed argv and the identifiers for the audit record.
pub fn action(request: &Request, allowed: &HashSet<String>) -> Result<(Vec<String>, String), Denied> {
    let owned = |argv: &[&str]| argv.iter().map(|item| item.to_string()).collect::<Vec<String>>();
    let verb = request.verb.as_str();
    if verb == "package.install" {
        let packages = policy::package_list(&request.params).ok_or(denied("BROKER_PACKAGE_PARAMS"))?;
        return Ok((owned(&[&APT[..], &["install", "--"], &packages].concat()), packages.join(",")));
    }
    if verb == "package.upgrade" {
        return Ok((owned(&[&APT[..], &["upgrade"]].concat()), "-".to_string()));
    }
    if let Some(operation) = verb.strip_prefix("service.") {
        let unit = policy::service_unit(&request.params).ok_or(denied("BROKER_SERVICE_PARAMS"))?;
        if !allowed.contains(unit) || policy::is_critical_service(unit) {
            return Err(Denied { code: "BROKER_SERVICE_DENIED", status: 66 });
        }
        return Ok((owned(&[SYSTEMCTL, operation, "--", unit]), unit.to_string()));
    }
    let operation = verb.strip_prefix("power.").ok_or(denied("BROKER_VERB"))?;
    Ok((owned(&[SYSTEMCTL, "--no-block", operation]), "-".to_string()))
}

/// Run one fixed argv and return its exit status. Injected so tests never run real tools.
pub type Exec<'a> = &'a mut dyn FnMut(&[String]) -> i32;

struct Audit<'a> {
    caller_uid: &'a str,
    request_id: &'a str,
    verb: &'a str,
    identifiers: &'a str,
}

fn audit(exec: Exec, record: &Audit, result: &str, duration_ms: u128, error_code: &str) -> Result<(), Denied> {
    let mut argv: Vec<String> = LOGGER.iter().map(|item| item.to_string()).collect();
    argv.extend([
        format!("caller_uid={}", record.caller_uid),
        format!("request_id={}", record.request_id),
        format!("verb={}", record.verb),
        format!("identifiers={}", record.identifiers),
        format!("result={result}"),
        format!("duration_ms={duration_ms}"),
        format!("error_code={error_code}"),
    ]);
    if exec(&argv) != 0 {
        return Err(Denied { code: "BROKER_AUDIT_FAILED", status: 70 });
    }
    Ok(())
}

/// The caller must be the `admin` account arriving through sudo, and the broker must be root.
pub fn caller_uid(sudo_uid: Option<&str>, sudo_user: Option<&str>, euid: u32, admin_uid: Option<u32>) -> Result<u32, Denied> {
    let refused = Denied { code: "BROKER_CALLER_DENIED", status: 77 };
    let Some(uid) = sudo_uid.and_then(|text| text.parse::<u32>().ok()) else { return Err(refused) };
    if euid != 0 || sudo_user != Some("admin") || admin_uid != Some(uid) {
        return Err(refused);
    }
    Ok(uid)
}

pub fn run(
    argument_count: usize,
    caller: Result<u32, Denied>,
    input: &mut dyn Read,
    allowlist: impl FnOnce() -> Result<HashSet<String>, Denied>,
    exec: Exec,
) -> i32 {
    if argument_count != 1 {
        return 64;
    }
    let started = Instant::now();
    let (mut uid, mut request_id, mut verb, mut identifiers) = ("-".to_string(), "-".to_string(), "-".to_string(), "-".to_string());
    let outcome = (|| {
        uid = caller?.to_string();
        let request = read_request(input)?;
        (request_id, verb) = (request.request_id.clone(), request.verb.clone());
        let allowed = allowlist()?;
        let (command, names) = action(&request, &allowed)?;
        identifiers = names;
        let record = Audit { caller_uid: &uid, request_id: &request_id, verb: &verb, identifiers: &identifiers };
        audit(exec, &record, "started", 0, "OK")?;
        if exec(&command) != 0 {
            return Err(Denied { code: "BROKER_TRANSACTION_FAILED", status: 69 });
        }
        audit(exec, &record, "success", started.elapsed().as_millis(), "OK")
    })();
    match outcome {
        Ok(()) => 0,
        Err(refusal) => {
            let record = Audit { caller_uid: &uid, request_id: &request_id, verb: &verb, identifiers: &identifiers };
            let _ = audit(exec, &record, "denied", started.elapsed().as_millis(), refusal.code);
            refusal.status
        }
    }
}

fn execute(argv: &[String]) -> i32 {
    Command::new(&argv[0])
        .args(&argv[1..])
        .env_clear()
        .envs(ENV)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .ok()
        .and_then(|status| status.code())
        .unwrap_or(127)
}

pub fn main() -> i32 {
    let variable = |name: &str| std::env::var(name).ok();
    let caller = caller_uid(
        variable("SUDO_UID").as_deref(),
        variable("SUDO_USER").as_deref(),
        crate::sys::euid(),
        crate::sys::account_by_name("admin").map(|account| account.uid),
    );
    run(
        std::env::args_os().count(),
        caller,
        &mut std::io::stdin().lock(),
        || load_allowlist(Path::new(ALLOWLIST)),
        &mut execute,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempDir;
    use std::os::unix::fs::PermissionsExt;

    const REQUEST_ID: &str = "01234567-89ab-cdef-0123-456789abcdef";

    fn encoded(verb: &str, params: &str, extra: &str) -> Vec<u8> {
        format!(r#"{{"schema_version":1,"request_id":"{REQUEST_ID}","verb":"{verb}","params":{params}{extra}}}"#).into_bytes()
    }

    fn read(raw: &[u8]) -> Result<Request, Denied> {
        read_request(&mut &raw[..])
    }

    fn fstrim() -> HashSet<String> {
        HashSet::from(["fstrim.service".to_string()])
    }

    #[test]
    fn parser_accepts_only_closed_requests() {
        for raw in [
            encoded("package.install", r#"{"packages":["curl","libfoo+1.2"]}"#, ""),
            encoded("package.upgrade", "{}", ""),
            encoded("service.start", r#"{"unit":"fstrim.service"}"#, ""),
            encoded("service.stop", r#"{"unit":"fstrim.service"}"#, ""),
            encoded("service.restart", r#"{"unit":"fstrim.service"}"#, ""),
            encoded("power.reboot", "{}", ""),
            encoded("power.poweroff", "{}", ""),
        ] {
            assert_eq!(read(&raw).unwrap().request_id, REQUEST_ID);
        }
    }

    #[test]
    fn hostile_corpus_is_denied() {
        let plain = encoded("package.upgrade", "{}", "");
        let mut trailing = plain.clone();
        trailing.push(b'\n');
        let mut oversize = vec![b'{'];
        oversize.resize(MAX_REQUEST + 1, b'x');
        let cases: Vec<(&str, Vec<u8>, &str)> = vec![
            ("empty", vec![], "BROKER_REQUEST_SIZE"),
            ("invalid_utf8", vec![0xff], "BROKER_INVALID_JSON"),
            ("trailing", trailing, "BROKER_TRAILING_DATA"),
            ("leading", [b" ", &plain[..]].concat(), "BROKER_INVALID_JSON"),
            ("duplicate_root", format!(r#"{{"schema_version":1,"schema_version":1,"request_id":"{REQUEST_ID}","verb":"package.upgrade","params":{{}}}}"#).into_bytes(), "BROKER_DUPLICATE_FIELD"),
            ("duplicate_nested", encoded("package.install", r#"{"packages":["curl"],"packages":["git"]}"#, ""), "BROKER_DUPLICATE_FIELD"),
            ("unknown", encoded("package.upgrade", "{}", r#","argv":["/bin/sh"]"#), "BROKER_INVALID_FIELDS"),
            ("shell", encoded("package.upgrade", "{}", r#","shell":"sh""#), "BROKER_INVALID_FIELDS"),
            ("environment", encoded("package.upgrade", "{}", r#","environment":{"PATH":"/tmp"}"#), "BROKER_INVALID_FIELDS"),
            ("mode", encoded("package.upgrade", "{}", r#","mode":"all-accept""#), "BROKER_INVALID_FIELDS"),
            ("path", encoded("package.upgrade", "{}", r#","path":"/tmp/x""#), "BROKER_INVALID_FIELDS"),
            ("version_bool", String::from_utf8(plain.clone()).unwrap().replace("\"schema_version\":1,", "\"schema_version\":true,").into_bytes(), "BROKER_SCHEMA_VERSION"),
            ("remove", encoded("package.remove", r#"{"packages":["curl"]}"#, ""), "BROKER_VERB"),
            ("autoremove", encoded("package.autoremove", "{}", ""), "BROKER_VERB"),
            ("params_type", encoded("package.upgrade", "[]", ""), "BROKER_VERB"),
            ("package_injection", encoded("package.install", r#"{"packages":["--allow-remove-essential"]}"#, ""), "BROKER_PACKAGE_NAME"),
            ("package_path", encoded("package.install", r#"{"packages":["../curl"]}"#, ""), "BROKER_PACKAGE_NAME"),
            ("package_type", encoded("package.install", r#"{"packages":[["curl"]]}"#, ""), "BROKER_PACKAGE_NAME"),
            ("package_duplicate", encoded("package.install", r#"{"packages":["curl","curl"]}"#, ""), "BROKER_PACKAGE_DUPLICATE"),
            ("package_empty", encoded("package.install", r#"{"packages":[]}"#, ""), "BROKER_PACKAGE_PARAMS"),
            ("package_extra", encoded("package.install", r#"{"packages":["curl"],"argv":["sh"]}"#, ""), "BROKER_PACKAGE_PARAMS"),
            ("service_path", encoded("service.start", r#"{"unit":"../ssh.service"}"#, ""), "BROKER_SERVICE_PARAMS"),
            ("service_command", encoded("service.start", r#"{"unit":"ssh.service;reboot.service"}"#, ""), "BROKER_SERVICE_PARAMS"),
            ("power_params", encoded("power.reboot", r#"{"force":true}"#, ""), "BROKER_EMPTY_PARAMS"),
            ("uppercase_uuid", String::from_utf8(plain.clone()).unwrap().replace(REQUEST_ID, &REQUEST_ID.to_uppercase()).into_bytes(), "BROKER_REQUEST_ID"),
            ("version_float", String::from_utf8(plain.clone()).unwrap().replace("\"schema_version\":1,", "\"schema_version\":1.0,").into_bytes(), "BROKER_SCHEMA_VERSION"),
            ("oversize", oversize, "BROKER_REQUEST_SIZE"),
        ];
        for (label, raw, code) in cases {
            assert_eq!(read(&raw).unwrap_err().code, code, "{label}");
        }
    }

    #[test]
    fn every_verb_maps_to_fixed_absolute_argv_without_shell() {
        let cases = [
            ("package.install", r#"{"packages":["curl"]}"#, vec!["install", "--", "curl"], "curl"),
            ("package.upgrade", "{}", vec!["upgrade"], "-"),
            ("service.start", r#"{"unit":"fstrim.service"}"#, vec!["/usr/bin/systemctl", "start", "--", "fstrim.service"], "fstrim.service"),
            ("service.stop", r#"{"unit":"fstrim.service"}"#, vec!["/usr/bin/systemctl", "stop", "--", "fstrim.service"], "fstrim.service"),
            ("service.restart", r#"{"unit":"fstrim.service"}"#, vec!["/usr/bin/systemctl", "restart", "--", "fstrim.service"], "fstrim.service"),
            ("power.reboot", "{}", vec!["/usr/bin/systemctl", "--no-block", "reboot"], "-"),
            ("power.poweroff", "{}", vec!["/usr/bin/systemctl", "--no-block", "poweroff"], "-"),
        ];
        for (verb, params, tail, names) in cases {
            let (command, identifiers) = action(&read(&encoded(verb, params, "")).unwrap(), &fstrim()).unwrap();
            assert_eq!(identifiers, names, "{verb}");
            assert!(command.ends_with(&tail.iter().map(|item| item.to_string()).collect::<Vec<_>>()), "{verb}: {command:?}");
            assert!(!["/bin/sh", "/bin/bash", "/usr/bin/env", "/usr/bin/python3"].contains(&command[0].as_str()));
            if verb.starts_with("package.") {
                assert_eq!(command[..APT.len()], APT.map(String::from), "{verb}");
                assert!(command.contains(&"--no-remove".to_string()));
                assert!(command.contains(&"Dir::Etc::sourcelist=/etc/apt/sources.list.d/osq.sources".to_string()));
            } else {
                assert_eq!(command.len(), tail.len(), "{verb}");
            }
        }
    }

    #[test]
    fn unlisted_and_critical_services_are_denied() {
        for unit in ["ssh.service", "lightdm.service", "osq-ready.service", "osq-agyd.service", "apt-daily.service", "cups.service"] {
            let request = read(&encoded("service.start", &format!(r#"{{"unit":"{unit}"}}"#), "")).unwrap();
            let refusal = action(&request, &HashSet::from([unit.to_string()])).unwrap_err();
            assert_eq!((refusal.code, refusal.status), ("BROKER_SERVICE_DENIED", 66), "{unit}");
        }
        let request = read(&encoded("service.start", r#"{"unit":"cron.service"}"#, "")).unwrap();
        assert_eq!(action(&request, &fstrim()).unwrap_err().code, "BROKER_SERVICE_DENIED");
    }

    #[test]
    fn allowlist_must_be_a_closed_root_owned_file() {
        assert_eq!(parse_allowlist(b"fstrim.service\n").unwrap(), fstrim());
        assert_eq!(parse_allowlist(b"fstrim.service\ncron.service\n").unwrap().len(), 2);
        for raw in [&b""[..], b"\n", b"fstrim.service\n\n", b"ssh.service\n", b"fstrim.service\nfstrim.service\n", b"../x.service\n", b"\xff\n", b"fstrim.service extra\n"] {
            assert_eq!(parse_allowlist(raw).unwrap_err().code, "BROKER_ALLOWLIST_INVALID", "{raw:?}");
        }
        let directory = TempDir::new();
        let path = directory.join("allowed-services");
        assert_eq!(load_allowlist(&path).unwrap_err().code, "BROKER_ALLOWLIST_UNAVAILABLE");
        std::fs::write(&path, "fstrim.service\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let link = directory.join("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert_eq!(load_allowlist(&link).unwrap_err().code, "BROKER_ALLOWLIST_UNAVAILABLE");
        if crate::sys::euid() == 0 {
            assert_eq!(load_allowlist(&path).unwrap(), fstrim());
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o664)).unwrap();
        }
        // Either not root-owned (unprivileged run) or group-writable (root run).
        assert_eq!(load_allowlist(&path).unwrap_err().code, "BROKER_ALLOWLIST_METADATA");
    }

    #[test]
    fn caller_must_be_admin_through_sudo_as_root() {
        assert_eq!(caller_uid(Some("1001"), Some("admin"), 0, Some(1001)), Ok(1001));
        for (uid, user, euid, admin) in [
            (None, Some("admin"), 0, Some(1001)),
            (Some("x"), Some("admin"), 0, Some(1001)),
            (Some("-1"), Some("admin"), 0, Some(1001)),
            (Some("1001"), Some("root"), 0, Some(1001)),
            (Some("1001"), None, 0, Some(1001)),
            (Some("1001"), Some("admin"), 1001, Some(1001)),
            (Some("1001"), Some("admin"), 0, Some(1000)),
            (Some("1001"), Some("admin"), 0, None),
        ] {
            let refusal = caller_uid(uid, user, euid, admin).unwrap_err();
            assert_eq!((refusal.code, refusal.status), ("BROKER_CALLER_DENIED", 77));
        }
    }

    fn run_with(arguments: usize, caller: Result<u32, Denied>, raw: &[u8], status: impl Fn(&[String]) -> i32) -> (i32, Vec<Vec<String>>) {
        let mut calls = Vec::new();
        let code = run(arguments, caller, &mut &raw[..], || Ok(fstrim()), &mut |argv: &[String]| {
            calls.push(argv.to_vec());
            status(argv)
        });
        (code, calls)
    }

    #[test]
    fn allowed_transaction_runs_only_fixed_tools_and_audits_without_secrets() {
        let raw = encoded("package.install", r#"{"packages":["curl"]}"#, "");
        let (code, calls) = run_with(1, Ok(1001), &raw, |_| 0);
        assert_eq!(code, 0);
        assert_eq!(calls.iter().map(|argv| argv[0].as_str()).collect::<Vec<_>>(), ["/usr/bin/logger", "/usr/bin/apt-get", "/usr/bin/logger"]);
        assert_eq!(calls[1][calls[1].len() - 3..], ["install", "--", "curl"]);
        assert_eq!(calls[0][..6], LOGGER.map(String::from));
        assert_eq!(calls[0][6..], [
            "caller_uid=1001", &format!("request_id={REQUEST_ID}"), "verb=package.install", "identifiers=curl",
            "result=started", "duration_ms=0", "error_code=OK",
        ]);
        assert_eq!(calls[2][10], "result=success");
        let joined = calls.concat().join(" ");
        for forbidden in ["raw_request", "approval", "mode=", "output=", "secret", "token"] {
            assert!(!joined.contains(forbidden), "{forbidden}");
        }
    }

    #[test]
    fn children_receive_only_the_fixed_environment() {
        let directory = TempDir::new();
        let output = directory.join("env");
        let script = directory.script("dump", &format!("env > '{}'", output.display()));
        // This test process has a rich environment (PATH, HOME, CARGO_*); none of it may pass.
        assert!(std::env::vars_os().count() > ENV.len());
        assert_eq!(execute(&[script]), 0);
        let seen = std::fs::read_to_string(&output).unwrap();
        for line in seen.lines() {
            let (name, value) = line.split_once('=').unwrap();
            assert!(ENV.contains(&(name, value)) || ["PWD", "OLDPWD", "SHLVL", "_"].contains(&name), "{line}");
        }
        assert_eq!(execute(&["/nonexistent/tool".to_string()]), 127);
        assert_eq!(execute(&[directory.script("fail", "exit 9")]), 9);
    }

    #[test]
    fn refusals_fail_closed_with_stable_statuses() {
        let raw = encoded("package.upgrade", "{}", "");
        assert_eq!(run_with(2, Ok(1001), &raw, |_| 0), (64, vec![]));

        let refused = Denied { code: "BROKER_CALLER_DENIED", status: 77 };
        let (code, calls) = run_with(1, Err(refused), &raw, |_| 0);
        assert_eq!(code, 77);
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0][6..], [
            "caller_uid=-", "request_id=-", "verb=-", "identifiers=-", "result=denied",
            calls[0][11].as_str(), "error_code=BROKER_CALLER_DENIED",
        ]);

        let (code, calls) = run_with(1, Ok(1001), &encoded("service.start", r#"{"unit":"cron.service"}"#, ""), |_| 0);
        assert_eq!((code, calls.len()), (66, 1));
        assert!(calls[0].contains(&"error_code=BROKER_SERVICE_DENIED".to_string()));

        let (code, calls) = run_with(1, Ok(1001), &raw, |argv| i32::from(argv[0] == "/usr/bin/apt-get"));
        assert_eq!(code, 69);
        assert_eq!(calls.iter().map(|argv| argv[0].as_str()).collect::<Vec<_>>(), ["/usr/bin/logger", "/usr/bin/apt-get", "/usr/bin/logger"]);
        assert!(calls[2].contains(&"error_code=BROKER_TRANSACTION_FAILED".to_string()));

        // No action runs when the audit record cannot be written first.
        let (code, calls) = run_with(1, Ok(1001), &raw, |_| 1);
        assert_eq!(code, 70);
        assert!(calls.iter().all(|argv| argv[0] == "/usr/bin/logger"));

        let mut called = false;
        let code = run(1, Ok(1001), &mut &raw[..], || Err(denied("BROKER_ALLOWLIST_UNAVAILABLE")), &mut |argv: &[String]| {
            called |= argv[0] != "/usr/bin/logger";
            0
        });
        assert_eq!((code, called), (65, false));
    }
}
