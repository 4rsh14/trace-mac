//! macOS replacement for the Windows Firewall event channel.
//!
//! Windows delivered structured rule operations through
//! `Microsoft-Windows-Windows Firewall With Advanced Security/Firewall`
//! with a modifying application and record ID. macOS has no such
//! channel, so we poll `socketfilterfw --getglobalstate` plus
//! `socketfilterfw --listapps` and synthesize rules to diff: the
//! global enabled / block-all switches become synthetic `global`
//! rules, and each listed app becomes a rule keyed by its path.
//! Every key that appears is a Rule added, every one that disappears
//! is a Rule deleted, and a changed state is a Rule modified. The
//! reads are unprivileged; without them we report "Firewall offline"
//! and retry, exactly like the original's EvtSubscribe retry loop.
//!
//! Assumption (documented): `socketfilterfw --listapps` reports a
//! per-app `(state = N)` where `1` means "allow incoming connections"
//! and `2` means "block incoming connections" for that app (matching
//! System Settings > Network > Firewall > Options). We therefore
//! treat `state == 2` as "blocked" and any other present state as
//! "allowed"; a missing state line is reported as "unknown".

use crate::*;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::AtomicBool;

pub static ALERTS: AtomicBool = AtomicBool::new(true);

const SOCKETFILTERFW: &str = "/usr/libexec/ApplicationFirewall/socketfilterfw";

type RuleKey = String;

#[derive(Clone)]
struct RuleInfo {
    table: String,
    op: String,
    detail: String,
}

/// One `--getglobalstate` snapshot as synthetic rules:
/// `global` (firewall on/off) and, when reported,
/// `global:block-all` (block all incoming connections on/off).
fn parse_global_state(text: &str) -> HashMap<RuleKey, RuleInfo> {
    let mut rules: HashMap<RuleKey, RuleInfo> = HashMap::new();
    for raw in text.lines() {
        let line = raw.trim();
        let lower = line.to_ascii_lowercase();
        if lower.contains("firewall is disabled") || lower.contains("firewall is enabled") {
            let state = if lower.contains("firewall is disabled") {
                "disabled"
            } else {
                "enabled"
            };
            rules.insert(
                "global".to_string(),
                RuleInfo {
                    table: "Global".to_string(),
                    op: "Global firewall state".to_string(),
                    detail: format!(
                        "Source: socketfilterfw --getglobalstate\nGlobal: {state}\nState: {state}"
                    ),
                },
            );
        } else if lower.contains("block all incoming") {
            let value = lower.rsplit(':').next().unwrap_or("").trim();
            let state = if value.contains("disabled") {
                Some("disabled")
            } else if value.contains("enabled") {
                Some("enabled")
            } else {
                None
            };
            if let Some(state) = state {
                rules.insert(
                    "global:block-all".to_string(),
                    RuleInfo {
                        table: "Global".to_string(),
                        op: "Block all incoming".to_string(),
                        detail: format!(
                            "Source: socketfilterfw --getglobalstate\nBlock all incoming connections: {state}\nState: {state}"
                        ),
                    },
                );
            }
        }
    }
    rules
}

struct AppPending {
    path: String,
    state: Option<i32>,
    bundle: Option<String>,
}

fn flush_app(rules: &mut HashMap<RuleKey, RuleInfo>, app: AppPending) {
    if app.path.is_empty() {
        return;
    }
    let state_word = match app.state {
        Some(2) => "blocked",
        Some(_) => "allowed",
        None => "unknown",
    };
    let code = app
        .state
        .map(|n| n.to_string())
        .unwrap_or_else(|| "?".to_string());
    let mut detail = format!(
        "Source: socketfilterfw --listapps\nPath: {}\nState: {} (state = {})",
        app.path, state_word, code
    );
    if let Some(bundle) = &app.bundle {
        detail.push_str(&format!("\nBundle ID: {}", bundle));
    }
    rules.insert(
        app.path.clone(),
        RuleInfo {
            table: "Application Firewall".to_string(),
            op: app.path,
            detail,
        },
    );
}

fn parse_state_code(line: &str) -> Option<i32> {
    let lower = line.to_ascii_lowercase();
    let pos = lower.find("state")?;
    let rest = &line[pos + "state".len()..];
    let rest = rest.split('=').nth(1)?;
    let num: String = rest
        .trim_start()
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    if num.is_empty() {
        return None;
    }
    num.parse().ok()
}

fn parse_bundle_line(line: &str) -> Option<String> {
    let lower = line.to_ascii_lowercase();
    for prefix in ["bundleid:", "bundle id:", "bundle:"] {
        if lower.starts_with(prefix) {
            let value = line[prefix.len()..].trim();
            if !value.is_empty() {
                return Some(value.to_string());
            }
        }
    }
    None
}

/// Parse `socketfilterfw --listapps` output into rules keyed by app
/// path. Accepts both the multi-line form
/// (`1 : /path/App.app` newline `(state = 2)` newline `bundleID: ...`)
/// and the state printed on the header line itself.
fn parse_listapps(text: &str) -> HashMap<RuleKey, RuleInfo> {
    let mut rules: HashMap<RuleKey, RuleInfo> = HashMap::new();
    let mut pending: Option<AppPending> = None;
    for raw in text.lines() {
        let line = raw.trim();
        if let Some((num, rest)) = line.split_once(" : ") {
            if !num.is_empty() && num.bytes().all(|b| b.is_ascii_digit()) {
                if let Some(app) = pending.take() {
                    flush_app(&mut rules, app);
                }
                let (path, state) = match rest.find("(state") {
                    Some(idx) => (rest[..idx].trim().to_string(), parse_state_code(rest)),
                    None => (rest.trim().to_string(), None),
                };
                pending = Some(AppPending {
                    path,
                    state,
                    bundle: None,
                });
                continue;
            }
        }
        if let Some(code) = parse_state_code(line) {
            if let Some(app) = &mut pending {
                app.state = Some(code);
            }
            continue;
        }
        if let Some(bundle) = parse_bundle_line(line) {
            if let Some(app) = &mut pending {
                app.bundle = Some(bundle);
            }
            continue;
        }
    }
    if let Some(app) = pending.take() {
        flush_app(&mut rules, app);
    }
    rules
}

fn run_socketfilterfw(args: &[&str]) -> Result<String, String> {
    let out = std::process::Command::new(SOCKETFILTERFW)
        .args(args)
        .output()
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(if err.is_empty() {
            "socketfilterfw failed".to_string()
        } else {
            err
        });
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn snapshot() -> Result<HashMap<RuleKey, RuleInfo>, String> {
    let global = run_socketfilterfw(&["--getglobalstate"])?;
    let mut rules = parse_global_state(&global);
    if rules.is_empty() {
        return Err("unrecognized socketfilterfw --getglobalstate output".to_string());
    }
    let apps = run_socketfilterfw(&["--listapps"])?;
    rules.extend(parse_listapps(&apps));
    Ok(rules)
}

pub fn history() -> Vec<Entry> {
    // No historical channel on macOS: the first snapshot becomes the
    // baseline. The original preloaded 120 Windows events; here the
    // live diff starts after this snapshot is taken.
    let _ = snapshot();
    Vec::new()
}

fn emit(tx: &Sender<Msg>, info: &RuleInfo, op: &str, alert: bool) {
    let mut e = Entry::new(
        "Firewall",
        "socketfilterfw",
        0,
        op,
        info.op.clone(),
        "Recorded",
    );
    e.detail = info.detail.clone();
    e.alert = alert;
    let _ = tx.send(Msg::Event(e));
}

/// Mirrors `firewall::listen`: a retrying subscription loop. The UI
/// shows "Firewall live" while diffing succeeds and
/// "Firewall offline (<error>) • retrying" otherwise.
pub fn listen(tx: Sender<Msg>) {
    let mut prev: Option<HashMap<RuleKey, RuleInfo>> = None;
    loop {
        match snapshot() {
            Ok(current) => {
                let _ = tx.send(Msg::Status(0, "Firewall live".into()));
                if let Some(old) = &prev {
                    let old_keys: HashSet<&RuleKey> = old.keys().collect();
                    let new_keys: HashSet<&RuleKey> = current.keys().collect();
                    for key in new_keys.difference(&old_keys) {
                        let info = &current[*key];
                        emit(&tx, info, "Rule added", true);
                        if ALERTS.load(std::sync::atomic::Ordering::Relaxed) {
                            platform::Notifier::notify(
                                "Trace • Rule added",
                                &format!("{}\n{}", info.table, info.op),
                            );
                        }
                    }
                    for key in old_keys.difference(&new_keys) {
                        let info = &old[*key];
                        emit(&tx, info, "Rule deleted", true);
                        if ALERTS.load(std::sync::atomic::Ordering::Relaxed) {
                            platform::Notifier::notify(
                                "Trace • Rule deleted",
                                &format!("{}\n{}", info.table, info.op),
                            );
                        }
                    }
                    for key in new_keys.intersection(&old_keys) {
                        if current[*key].detail != old[*key].detail {
                            let info = &current[*key];
                            emit(&tx, info, "Rule modified", true);
                            if ALERTS.load(std::sync::atomic::Ordering::Relaxed) {
                                platform::Notifier::notify(
                                    "Trace • Rule modified",
                                    &format!("{}\n{}", info.table, info.op),
                                );
                            }
                        }
                    }
                } else {
                    // First successful snapshot: baseline only, like the
                    // original which loaded history without alerting.
                }
                prev = Some(current);
            }
            Err(e) => {
                let short = e
                    .lines()
                    .next()
                    .unwrap_or("socketfilterfw unavailable")
                    .to_string();
                let _ = tx.send(Msg::Status(
                    0,
                    format!("Firewall offline ({}) • retrying", short),
                ));
            }
        }
        thread::sleep(Duration::from_secs(2));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GLOBAL_ENABLED: &str = "\
Firewall is enabled. (State = 0)
Block all incoming connections: disabled
";

    const GLOBAL_DISABLED: &str = "\
Firewall is disabled. (State = 1)
Block all incoming connections: enabled
";

    const LISTAPPS: &str = "\
Total number of apps = 2

1 : /Applications/Firefox.app
\t(state = 1)
\tbundleID: org.mozilla.firefox

2 : /Applications/Google Chrome.app
\t(state = 2)
\tbundleID: com.google.Chrome
";

    fn merge(global: &str, apps: &str) -> HashMap<RuleKey, RuleInfo> {
        let mut rules = parse_global_state(global);
        rules.extend(parse_listapps(apps));
        rules
    }

    #[test]
    fn parses_global_enabled_and_block_all() {
        let rules = parse_global_state(GLOBAL_ENABLED);
        assert_eq!(rules.len(), 2);
        assert!(
            rules["global"].detail.contains("enabled"),
            "{}",
            rules["global"].detail
        );
        assert!(
            rules["global:block-all"].detail.contains("disabled"),
            "{}",
            rules["global:block-all"].detail
        );
    }

    #[test]
    fn parses_global_disabled_flips_both_switches() {
        let rules = parse_global_state(GLOBAL_DISABLED);
        assert!(
            rules["global"].detail.contains("disabled"),
            "{}",
            rules["global"].detail
        );
        assert!(
            rules["global:block-all"].detail.contains("enabled"),
            "{}",
            rules["global:block-all"].detail
        );
    }

    #[test]
    fn parses_listapps_states_and_bundle_ids() {
        let rules = parse_listapps(LISTAPPS);
        assert_eq!(rules.len(), 2);
        let firefox = &rules["/Applications/Firefox.app"];
        assert!(firefox.detail.contains("allowed"), "{}", firefox.detail);
        assert!(firefox.detail.contains("(state = 1)"), "{}", firefox.detail);
        assert!(
            firefox.detail.contains("org.mozilla.firefox"),
            "{}",
            firefox.detail
        );
        let chrome = &rules["/Applications/Google Chrome.app"];
        assert!(chrome.detail.contains("blocked"), "{}", chrome.detail);
        assert!(chrome.detail.contains("(state = 2)"), "{}", chrome.detail);
    }

    #[test]
    fn parses_listapps_inline_state() {
        let text = "Total number of apps = 1\n1 : /Applications/Safari.app (state = 2)\n";
        let rules = parse_listapps(text);
        let safari = &rules["/Applications/Safari.app"];
        assert!(safari.detail.contains("blocked"), "{}", safari.detail);
    }

    #[test]
    fn diff_detects_enable_disable_add_delete_and_state_change() {
        let before = merge(GLOBAL_ENABLED, LISTAPPS);
        let after_apps = "\
Total number of apps = 2

1 : /Applications/Firefox.app
\t(state = 2)
\tbundleID: org.mozilla.firefox

2 : /Applications/Safari.app
\t(state = 1)
";
        let after = merge(GLOBAL_DISABLED, after_apps);

        // Global enable/disable and block-all flips are modifications.
        assert_ne!(before["global"].detail, after["global"].detail);
        assert_ne!(
            before["global:block-all"].detail,
            after["global:block-all"].detail
        );
        // Firefox state 1 -> 2 is a modification.
        let path = "/Applications/Firefox.app";
        assert_ne!(before[path].detail, after[path].detail);
        assert!(
            after[path].detail.contains("blocked"),
            "{}",
            after[path].detail
        );
        // Chrome vanished (deleted), Safari appeared (added).
        assert!(before.contains_key("/Applications/Google Chrome.app"));
        assert!(!after.contains_key("/Applications/Google Chrome.app"));
        assert!(after.contains_key("/Applications/Safari.app"));
        assert!(!before.contains_key("/Applications/Safari.app"));
    }

    #[test]
    fn parsers_reject_garbage() {
        assert!(parse_global_state("").is_empty());
        assert!(parse_global_state("nothing familiar here").is_empty());
        assert!(parse_listapps("Total number of apps = 0\n").is_empty());
    }
}
