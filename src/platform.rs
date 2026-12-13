//! macOS replacement for the Linux `platform.rs`.
//!
//! Linux read `/proc/<pid>/stat` and `/proc/net/tcp{,6}` directly.
//! macOS has no /proc, so we shell out to the standard tools:
//! `ps -axo pid=,ppid=,comm=` for the process snapshot and
//! `lsof -nP -iTCP -sTCP:ESTABLISHED` for established connections
//! (parsed into the same (pid, local, remote) tuples). Diffing
//! successive snapshots preserves the original semantics: a pid or
//! socket tuple that appears/disappears emits Started/Exited and
//! TCP opened/ended events. Like the Linux version, this is
//! read-only and degrades gracefully (other users' processes may be
//! partially hidden without root).

use crate::*;
use std::collections::HashSet;

type Result<T> = std::result::Result<T, String>;
type Socket = (u32, String, String);

pub fn elevated() -> bool {
    unsafe { libc::geteuid() == 0 }
}

fn run_output(prog: &str, args: &[&str]) -> Result<String> {
    let out = std::process::Command::new(prog)
        .args(args)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .output()
        .map_err(|e| format!("{}: {}", prog, e))?;
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// PID -> (comm, ppid). `ps` comm is a path on macOS; we keep only
/// the file-name component, matching the Linux comm semantics.
pub fn processes() -> Result<Processes> {
    let text = run_output("ps", &["-axo", "pid=,ppid=,comm="])?;
    parse_ps(&text)
}

pub fn parse_ps(text: &str) -> Result<Processes> {
    let mut names = Processes::new();
    for line in text.lines() {
        // ps right-aligns pid/ppid with multi-space gaps; split on
        // whitespace *runs* (`split_whitespace`) and rejoin the tail
        // as comm, which may itself contain spaces. (A plain
        // `splitn(3, char::is_whitespace)` splits on every single
        // space, yielding empty fields and dropping every row.)
        let mut toks = line.split_whitespace();
        let (Some(pid_s), Some(ppid_s)) = (toks.next(), toks.next()) else {
            continue;
        };
        let comm_raw: String = toks.collect::<Vec<_>>().join(" ");
        if comm_raw.is_empty() {
            continue;
        }
        let Ok(pid) = pid_s.parse::<u32>() else { continue };
        let Ok(ppid) = ppid_s.parse::<u32>() else { continue };
        if pid == 0 {
            continue;
        }
        // comm may be "(kernel_task)"-style or a full path; trim both.
        let comm_path = comm_raw.trim().trim_matches(|c| c == '(' || c == ')');
        let comm = std::path::Path::new(comm_path)
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| comm_path.to_string());
        names.insert(pid, (comm, ppid));
    }
    Ok(names)
}

/// Established TCP connections: (pid, local, remote) from
/// `lsof -nP -iTCP -sTCP:ESTABLISHED +c 0`:
/// COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME
/// NAME is "192.168.1.2:54321->93.184.216.34:443 (ESTABLISHED)".
pub fn sockets() -> Result<HashSet<Socket>> {
    let text = run_output(
        "lsof",
        &["-nP", "-iTCP", "-sTCP:ESTABLISHED", "+c", "0"],
    )?;
    parse_lsof(&text)
}

pub fn parse_lsof(text: &str) -> Result<HashSet<Socket>> {
    let mut rows = HashSet::new();
    for line in text.lines().skip(1) {
        // NAME is the last field group; find the " (ESTABLISHED)" tail.
        let Some(rest) = line.rsplit_once("->") else { continue };
        let (head, tail) = rest;
        let Some(remote) = tail.split_whitespace().next() else { continue };
        let Some(local) = head.split_whitespace().last() else { continue };
        let Some(pid) = head.split_whitespace().nth(1).and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        if pid == 0 {
            continue;
        }
        rows.insert((pid, local.to_string(), remote.to_string()));
    }
    Ok(rows)
}

pub fn watch(tx: Sender<Msg>) {
    let mut old = Processes::new();
    let mut previous: HashSet<Socket> = HashSet::new();
    let mut first = true;
    loop {
        let names = match processes() {
            Ok(n) => n,
            Err(e) => {
                let _ = tx.send(Msg::Status(1, format!("Process error {e}")));
                thread::sleep(Duration::from_secs(1));
                continue;
            }
        };
        if tx.send(Msg::Snapshot(names.clone())).is_err() {
            break;
        }
        let emit = |e| {
            let _ = tx.send(Msg::Event(e));
        };
        if !old.is_empty() {
            for (&pid, (name, parent)) in &names {
                if old.get(&pid) != names.get(&pid) {
                    let owner = names.get(parent).map(|p| p.0.as_str()).unwrap_or("Unknown");
                    emit(Entry::new(
                        "Process",
                        name,
                        pid,
                        "Started",
                        format!("Parent: {} ({})", owner, parent),
                        "Observed",
                    ));
                    if *parent != 0 {
                        emit(Entry::new(
                            "Process",
                            owner,
                            *parent,
                            "Child started",
                            format!("{} ({})", name, pid),
                            "Observed",
                        ));
                    }
                }
            }
            for (&pid, (name, _)) in &old {
                if !names.contains_key(&pid) {
                    emit(Entry::new(
                        "Process",
                        name,
                        pid,
                        "Exited",
                        name.clone(),
                        "Observed",
                    ));
                }
            }
        }
        match sockets() {
            Ok(current) => {
                for (new, set, table) in [
                    (true, current.difference(&previous), &names),
                    (false, previous.difference(&current), &old),
                ] {
                    for (pid, local, remote) in set {
                        let mut e = Entry::new(
                            "Network",
                            table.get(pid).map(|p| p.0.as_str()).unwrap_or("Unknown"),
                            *pid,
                            if !new {
                                "TCP ended"
                            } else if first {
                                "TCP active"
                            } else {
                                "TCP opened"
                            },
                            remote.clone(),
                            "Observed",
                        );
                        e.detail = format!(
                            "Local endpoint: {}\nRemote endpoint: {}\nSource: lsof sampling (750 ms)",
                            local, remote
                        );
                        emit(e);
                    }
                }
                previous = current;
                first = false;
                let _ = tx.send(Msg::Status(1, "TCP + processes".into()));
            }
            Err(e) => {
                let _ = tx.send(Msg::Status(1, format!("TCP error {e}")));
            }
        }
        old = names;
        thread::sleep(Duration::from_millis(750));
    }
}

/// Desktop notification via AppleScript (`display notification`),
/// the macOS counterpart of notify-send / tray balloons.
pub struct Notifier;

impl Notifier {
    pub fn new() -> Self {
        Self
    }
    pub fn alert(&self, title: &str, body: &str) -> bool {
        Self::notify(title, body)
    }
    pub fn notify(title: &str, body: &str) -> bool {
        let script = format!(
            "display notification {} with title {}",
            apple_quote(body),
            apple_quote(title)
        );
        std::process::Command::new("osascript")
            .arg("-e")
            .arg(script)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }
}

fn apple_quote(s: &str) -> String {
    // AppleScript string literal: escape backslashes and quotes.
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}

/// File picker via AppleScript's native open dialog (no zenity on
/// macOS). `filename` is the starting directory.
pub fn choose_file(dir: &std::path::Path, _filters: &[&str]) -> Option<std::path::PathBuf> {
    let script = format!(
        "POSIX path of (choose file with prompt \"Trace\" default location \"{}\")",
        apple_quote_inner(dir.to_string_lossy().as_ref())
    );
    let out = std::process::Command::new("osascript")
        .arg("-e")
        .arg(script)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let text = text.trim();
    if text.is_empty() {
        None
    } else {
        Some(std::path::PathBuf::from(text))
    }
}

fn apple_quote_inner(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

pub fn choose_log(dir: &std::path::Path) -> Option<std::path::PathBuf> {
    choose_file(dir, &["Trace logs (*.jsonl)"])
}

pub fn open_folder(dir: &std::path::Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    std::process::Command::new("open")
        .arg(dir)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ps_lines() {
        let text = "\
  101     1 /usr/sbin/system_profiler
    1     0 /sbin/launchd
  999   101 /Applications/Telegram.app/Contents/MacOS/Telegram
";
        let names = parse_ps(text).unwrap();
        assert_eq!(names.len(), 3);
        assert_eq!(names[&1].0, "launchd");
        assert_eq!(names[&999], ("Telegram".to_string(), 101));
    }

    #[test]
    fn parses_lsof_lines() {
        let text = "\
COMMAND   PID  USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME
Telegram 28453 arshia  512u  IPv4 0x1234      0t0  TCP 192.168.1.20:54588->108.177.14.84:443 (ESTABLISHED)
rapportd    400 arshia   10u  IPv6 0x5678      0t0  TCP [fe80::1]:49152->[fe80::2]:49153 (ESTABLISHED)
";
        let rows = parse_lsof(text).unwrap();
        assert!(rows.contains(&(
            28453,
            "192.168.1.20:54588".into(),
            "108.177.14.84:443".into()
        )));
        assert!(rows.contains(&(
            400,
            "[fe80::1]:49152".into(),
            "[fe80::2]:49153".into()
        )));
    }

    #[test]
    fn apple_quotes_escape() {
        assert_eq!(apple_quote("a\"b\\c"), "\"a\\\"b\\\\c\"");
    }
}
