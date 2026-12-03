//! The closed action vocabulary shared by the daemon, launcher, and broker.

use crate::json::Value;
use std::collections::HashSet;

pub const AGY: &str = "/usr/lib/osq/agy/agy";
pub const AGY_SETTINGS: &str = "/etc/osq-agy/settings.json";
pub const AGY_TASK_SCHEMA: &str = "/usr/share/osq-agy/task-result.schema.json";
/// Fixed backend arguments. Nothing a caller sends can add to or change them
/// except an optional validated `--model` slug appended by the launcher.
pub const AGY_ARGS: [&str; 10] = [
    "--input-format", "stream-json",
    "--output-format", "stream-json",
    "--json-schema", AGY_TASK_SCHEMA,
    "--sandbox",
    "--disable-slash-commands",
    "--settings", AGY_SETTINGS,
];
pub const SERVICE_VERBS: [&str; 3] = ["service.start", "service.stop", "service.restart"];
pub const EMPTY_VERBS: [&str; 3] = ["package.upgrade", "power.reboot", "power.poweroff"];
pub const TEXT_MAX_CHARS: usize = 65536;
const CRITICAL_WORDS: [&str; 19] = [
    "agy", "apt", "auth", "avahi", "bluetooth", "codex", "cups", "dbus", "display", "dpkg", "init",
    "lightdm", "network", "osq", "packagekit", "polkit", "ssh", "sudo", "systemd",
];

fn all(text: &str, allowed: impl Fn(u8) -> bool) -> bool {
    text.bytes().all(allowed)
}

/// `[A-Za-z0-9._-]{1,64}`
pub fn is_id(text: &str) -> bool {
    (1..=64).contains(&text.len()) && all(text, |byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}

/// `[a-z][a-z0-9._-]{0,63}`
pub fn is_model_name(text: &str) -> bool {
    (1..=64).contains(&text.len())
        && text.as_bytes()[0].is_ascii_lowercase()
        && all(text, |byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"._-".contains(&byte))
}

/// `[a-z0-9][a-z0-9+.-]{0,127}`
pub fn is_package_name(text: &str) -> bool {
    let lower = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    (1..=128).contains(&text.len()) && lower(text.as_bytes()[0]) && all(text, |byte| lower(byte) || b"+.-".contains(&byte))
}

/// `[A-Za-z0-9][A-Za-z0-9:_.@-]{0,127}\.service`
pub fn is_service_name(text: &str) -> bool {
    let Some(stem) = text.strip_suffix(".service") else { return false };
    (1..=128).contains(&stem.len())
        && stem.as_bytes()[0].is_ascii_alphanumeric()
        && all(stem, |byte| byte.is_ascii_alphanumeric() || b":_.@-".contains(&byte))
}

/// Lowercase canonical UUID.
pub fn is_uuid(text: &str) -> bool {
    text.len() == 36
        && text.bytes().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte),
        })
}

/// `[0-9a-f]{64}`
pub fn is_sha256_hex(text: &str) -> bool {
    text.len() == 64 && all(text, |byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// True when a unit name contains a protected word delimited by `-_.@` or the
/// ends of the name, in any letter case.
pub fn is_critical_service(unit: &str) -> bool {
    let lower = unit.to_ascii_lowercase();
    let boundary = |byte: Option<&u8>| byte.is_none_or(|byte| b"-_.@".contains(byte));
    CRITICAL_WORDS.iter().any(|word| {
        lower.match_indices(word).any(|(start, _)| {
            let bytes = lower.as_bytes();
            let before = if start == 0 { None } else { bytes.get(start - 1) };
            boundary(before) && boundary(bytes.get(start + word.len()))
        })
    })
}

fn only_keys(value: &Value, expected: &[&str]) -> bool {
    value.as_object().is_some_and(|map| map.len() == expected.len() && expected.iter().all(|key| map.contains_key(*key)))
}

/// Unique, well-formed package names, 1 to 16 of them.
pub fn package_list(params: &Value) -> Option<Vec<&str>> {
    if !only_keys(params, &["packages"]) {
        return None;
    }
    let items = params.get("packages")?.as_array()?;
    let names: Vec<&str> = items.iter().map(Value::as_str).collect::<Option<_>>()?;
    let unique: HashSet<&str> = names.iter().copied().collect();
    ((1..=16).contains(&names.len()) && unique.len() == names.len() && names.iter().all(|name| is_package_name(name)))
        .then_some(names)
}

pub fn service_unit(params: &Value) -> Option<&str> {
    if !only_keys(params, &["unit"]) {
        return None;
    }
    params.get("unit")?.as_str().filter(|unit| is_service_name(unit))
}

/// `{"verb": ..., "params": ...}` with a known verb and exactly its parameters.
pub fn is_valid_action(action: &Value) -> bool {
    if !only_keys(action, &["verb", "params"]) {
        return false;
    }
    let (Some(verb), Some(params)) = (action.get("verb").and_then(Value::as_str), action.get("params")) else {
        return false;
    };
    if verb == "package.install" {
        package_list(params).is_some()
    } else if SERVICE_VERBS.contains(&verb) {
        service_unit(params).is_some()
    } else {
        EMPTY_VERBS.contains(&verb) && params.as_object().is_some_and(|map| map.is_empty())
    }
}

/// The backend's final message: `schema_version` 1, bounded `text`, optional `action`.
pub fn is_valid_task_result(result: &Value) -> bool {
    let Some(map) = result.as_object() else { return false };
    if map.keys().any(|key| !["schema_version", "text", "action"].contains(&key.as_str())) {
        return false;
    }
    let text_ok = map
        .get("text")
        .and_then(Value::as_str)
        .is_some_and(|text| (1..=TEXT_MAX_CHARS).contains(&text.chars().count()));
    map.get("schema_version").and_then(Value::as_i64) == Some(1) && text_ok && map.get("action").is_none_or(is_valid_action)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::parse;

    #[test]
    fn name_classes_match_the_frozen_patterns() {
        assert!(is_id("task-1") && is_id(&"a".repeat(64)) && !is_id("") && !is_id(&"a".repeat(65)) && !is_id("a/b"));
        assert!(is_model_name("gemini-4-neon-xhigh") && is_model_name("gemini-3.8-flash-medium"));
        for bad in ["", "-bad", "Gemini", "gemini 4", "gemini/4", &"a".repeat(65)] {
            assert!(!is_model_name(bad), "{bad}");
        }
        assert!(is_package_name("libfoo+1.2") && is_package_name(&"a".repeat(128)));
        for name in ["", "--allow-remove-essential", "../curl", "Curl", "+x", &"a".repeat(129), "a b", "a\n"] {
            assert!(!is_package_name(name), "{name}");
        }
        assert!(is_service_name("fstrim.service") && is_service_name("a@b:c_d-e.f.service"));
        for unit in ["../ssh.service", "ssh.service;reboot.service", ".service", "-x.service", "x.socket", "x.service\n"] {
            assert!(!is_service_name(unit), "{unit}");
        }
        assert!(is_uuid("01234567-89ab-cdef-0123-456789abcdef"));
        assert!(!is_uuid("01234567-89AB-cdef-0123-456789abcdef") && !is_uuid("0123456789abcdef0123456789abcdef0000"));
        assert!(is_sha256_hex(&"a".repeat(64)) && !is_sha256_hex(&"A".repeat(64)) && !is_sha256_hex(&"a".repeat(63)));
    }

    #[test]
    fn critical_services_are_recognised_by_delimited_word() {
        for unit in ["ssh.service", "lightdm.service", "osq-ready.service", "osq-agyd.service", "agy-helper.service",
                     "apt-daily.service", "cups.service", "SSH.service", "user@dbus.service", "x-systemd_y.service"] {
            assert!(is_critical_service(unit), "{unit}");
        }
        for unit in ["fstrim.service", "sshx.service", "adapter.service", "initial.service"] {
            assert!(!is_critical_service(unit), "{unit}");
        }
    }

    #[test]
    fn task_results_are_closed() {
        let ok = |text: &str| is_valid_task_result(&parse(text).unwrap());
        assert!(ok(r#"{"schema_version":1,"text":"done"}"#));
        assert!(ok(r#"{"schema_version":1,"text":"x","action":{"verb":"package.install","params":{"packages":["curl"]}}}"#));
        assert!(ok(r#"{"schema_version":1,"text":"x","action":{"verb":"service.stop","params":{"unit":"fstrim.service"}}}"#));
        assert!(ok(r#"{"schema_version":1,"text":"x","action":{"verb":"power.reboot","params":{}}}"#));
        assert!(ok(&format!(r#"{{"schema_version":1,"text":"{}"}}"#, "x".repeat(65536))));
        let many = vec!["\"p\""; 17].join(",");
        for text in [
            "{}".to_string(),
            "[]".to_string(),
            r#"{"schema_version":true,"text":"no"}"#.to_string(),
            r#"{"schema_version":1.0,"text":"no"}"#.to_string(),
            r#"{"schema_version":2,"text":"no"}"#.to_string(),
            r#"{"schema_version":1,"text":""}"#.to_string(),
            r#"{"schema_version":1,"text":7}"#.to_string(),
            format!(r#"{{"schema_version":1,"text":"{}"}}"#, "x".repeat(65537)),
            r#"{"schema_version":1,"text":"no","argv":["sh"]}"#.to_string(),
            r#"{"schema_version":1,"text":"no","action":null}"#.to_string(),
            r#"{"schema_version":1,"text":"no","action":{"verb":"package.remove","params":{}}}"#.to_string(),
            r#"{"schema_version":1,"text":"no","action":{"verb":"power.reboot","params":{"path":"/"}}}"#.to_string(),
            r#"{"schema_version":1,"text":"no","action":{"verb":"power.reboot","params":[]}}"#.to_string(),
            r#"{"schema_version":1,"text":"no","action":{"verb":"power.reboot"}}"#.to_string(),
            r#"{"schema_version":1,"text":"no","action":{"verb":"power.reboot","params":{},"mode":"x"}}"#.to_string(),
            r#"{"schema_version":1,"text":"no","action":{"verb":"service.start","params":{"unit":"../ssh.service"}}}"#.to_string(),
            r#"{"schema_version":1,"text":"no","action":{"verb":"package.install","params":{"packages":["curl","curl"]}}}"#.to_string(),
            r#"{"schema_version":1,"text":"no","action":{"verb":"package.install","params":{"packages":[["curl"]]}}}"#.to_string(),
            r#"{"schema_version":1,"text":"no","action":{"verb":"package.install","params":{"packages":[]}}}"#.to_string(),
            format!(r#"{{"schema_version":1,"text":"no","action":{{"verb":"package.install","params":{{"packages":[{many}]}}}}}}"#),
            r#"{"schema_version":1,"text":"no","action":{"verb":"package.install","params":{"packages":["curl"],"argv":["sh"]}}}"#.to_string(),
        ] {
            assert!(!ok(&text), "{text:.120}");
        }
    }
}
