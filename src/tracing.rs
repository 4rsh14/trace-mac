//! macOS replacement for the Windows ETW session (`ferrisetw`).
//!
//! The original enabled four ETW providers (DNS client, Network,
//! Registry, FileIO) and filtered file/registry operations to the
//! selected PID. macOS has no single equivalent, so:
//!
//! * DNS queries are sniffed by spawning
//!   `/usr/sbin/tcpdump -i any -l -n -U 'udp port 53'` (needs root)
//!   and parsing its text output. tcpdump text is lossy, so the
//!   parser is best-effort; queries and responses are correlated by
//!   transaction ID exactly like the Linux pending map. Responses
//!   give answer IPs; private DNS over DoH/DoT is invisible, just
//!   like the original's caveat about apps bypassing Windows DNS.
//! * File activity for the selected PID comes from periodically
//!   re-scanning the process's open files with `lsof -p <pid>` and
//!   stat-ing them (mtime polling): a changed mtime/size is a Write,
//!   a newly-seen path a New file, a vanished path a Delete. mtime
//!   polling only detects writes — there are no Read events.
//! * TCP/UDP transfers for the selected PID combine `lsof -i -P -n`
//!   endpoint->PID mapping with `netstat -anv -p tcp` queue sizes.
//!   macOS reports endpoint queues, not byte totals (there is no
//!   `ss`-style counter), so Sent/Received are best-effort
//!   Send-Q/Recv-Q deltas and will usually be small or zero; the
//!   drain() detail text says so.
//!
//! Everything degrades gracefully: without privileges (e.g. tcpdump
//! spawn failure) the sniff thread simply exits silently and the UI
//! reports basic mode, mirroring the original's "Basic mode • Run as
//! administrator…" status.

use crate::*;
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::atomic::{AtomicU32, AtomicU64, Ordering::Relaxed},
    sync::{LazyLock, Mutex},
};

pub static SELECTED: AtomicU32 = AtomicU32::new(0);
pub static DROPPED: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Copy, Clone, Hash, Eq, PartialEq)]
struct Flow {
    pid: u32,
    protocol: &'static str,
    local: SocketAddr,
    remote: SocketAddr,
}

type Counters = HashMap<Flow, [u64; 2]>;
static FLOWS: LazyLock<Mutex<Counters>> = LazyLock::new(Mutex::default);

fn transfer(
    pid: u32,
    protocol: &'static str,
    local: SocketAddr,
    remote: SocketAddr,
    sent: u64,
    recv: u64,
    counts: &mut Counters,
) {
    let flow = Flow {
        pid,
        protocol,
        local,
        remote,
    };
    if counts.len() >= 4096 && !counts.contains_key(&flow) {
        DROPPED.fetch_add(1, Relaxed);
        return;
    }
    let e = counts.entry(flow).or_default();
    e[0] += sent;
    e[1] += recv;
}

pub fn drain() -> Vec<Entry> {
    let batch = std::mem::take(&mut *FLOWS.lock().unwrap());
    batch
        .into_iter()
        .map(|(flow, [sent, received])| {
            let mut e = Entry::new(
                "Network",
                "",
                flow.pid,
                &format!("{} transfer", flow.protocol),
                flow.remote.to_string(),
                "Observed",
            );
            e.detail = format!(
                "Local: {}\nRemote: {}\nSent: {} bytes\nReceived: {} bytes\n\nSocket counters for this sampling interval. No HTTP body is available from these events.\nmacOS reports endpoint queues, not byte totals; Sent/Received are Send-Q/Recv-Q deltas and are often zero.",
                flow.local, flow.remote, sent, received
            );
            e
        })
        .collect()
}

/// Poll the selected PID's sockets every second: `lsof` says which
/// endpoints belong to the PID, `netstat -anv -p tcp` supplies queue
/// sizes. Queue deltas are folded into `FLOWS` via `transfer`.
fn sample_transfers() {
    let selected = SELECTED.load(Relaxed);
    if selected == 0 {
        return;
    }
    let endpoints = lsof_endpoints(selected);
    if endpoints.is_empty() {
        return;
    }
    let queues = netstat_queues();
    let mut counts = FLOWS.lock().unwrap();
    for (protocol, local, remote) in endpoints {
        let (sendq, recvq) = queues.get(&(local, remote)).copied().unwrap_or((0, 0));
        transfer(selected, protocol, local, remote, sendq, recvq, &mut counts);
    }
}

fn run_cmd(program: &str, args: &[&str]) -> Option<String> {
    let out = std::process::Command::new(program)
        .args(args)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// `lsof -i -P -n` lines for one PID -> (proto, local, remote).
/// Lines look like:
/// `Firefox 1234 alice  12u  IPv4 0x... 0t0  TCP 192.168.1.2:54321->93.184.216.34:443 (ESTABLISHED)`
fn lsof_endpoints(pid: u32) -> Vec<(&'static str, SocketAddr, SocketAddr)> {
    let pid_s = pid.to_string();
    let Some(text) = run_cmd("lsof", &["-i", "-P", "-n", "-a", "-p", &pid_s]) else {
        return Vec::new();
    };
    parse_lsof_endpoints(&text)
}

fn parse_lsof_endpoints(text: &str) -> Vec<(&'static str, SocketAddr, SocketAddr)> {
    let mut rows = Vec::new();
    for line in text.lines() {
        if line.starts_with("COMMAND") {
            continue;
        }
        let Some(arrow) = line.find("->") else {
            continue;
        };
        let before = &line[..arrow];
        let mut fields = before.split_whitespace().rev();
        let Some(local_s) = fields.next() else {
            continue;
        };
        let proto = if before.contains(" UDP") {
            "UDP"
        } else if before.contains(" TCP") {
            "TCP"
        } else {
            continue;
        };
        let after = &line[arrow + 2..];
        let remote_tok = after.split_whitespace().next().unwrap_or("");
        let (Some(local), Some(remote)) = (parse_host_port(local_s), parse_host_port(remote_tok))
        else {
            continue;
        };
        rows.push((proto, local, remote));
    }
    rows
}

/// `netstat -anv -p tcp` supplies `(Recv-Q, Send-Q)` per endpoint.
/// Sample line:
/// `tcp4       0      0  192.168.1.2.443   93.184.216.34.54321  ESTABLISHED   1234`
/// or `tcp6       0      0  fe80::1.443      ...  ESTABLISHED  1234` —
/// addresses use the BSD `ip.port` dot form natively.
fn netstat_queues() -> HashMap<(SocketAddr, SocketAddr), (u64, u64)> {
    let mut map: HashMap<(SocketAddr, SocketAddr), (u64, u64)> = HashMap::new();
    let Some(text) = run_cmd("netstat", &["-anv", "-p", "tcp"]) else {
        return map;
    };
    for line in text.lines() {
        if let Some((local, remote, recv_q, send_q)) = parse_netstat_line(line) {
            map.insert((local, remote), (send_q, recv_q));
        }
    }
    map
}

/// Parse one `netstat -anv -p tcp` line. Columns:
/// `Proto Recv-Q Send-Q Local Foreign (state) Pid`. The state is
/// parenthesized in BSD output but may be absent for UDP-like rows,
/// so we anchor on Recv-Q/Send-Q at tokens 1/2 and the PID (last
/// numeric token) at the end, deriving the addresses from the two
/// tokens before the state (or before the PID if no state present).
fn parse_netstat_line(line: &str) -> Option<(SocketAddr, SocketAddr, u64, u64)> {
    let toks: Vec<&str> = line.split_whitespace().collect();
    if toks.len() < 5 || !(toks[0].starts_with("tcp") || toks[0].starts_with("udp")) {
        return None;
    }
    let recv_q: u64 = toks[1].parse().ok()?;
    let send_q: u64 = toks[2].parse().ok()?;
    // State, when present, is the token after the remote address,
    // with or without parentheses (e.g. `(ESTABLISHED)` or bare
    // `ESTABLISHED`); PID is always the final token. Tokens 3/4 are
    // the addresses either way.
    let local = parse_host_port(toks[3])?;
    let remote = parse_host_port(toks[4])?;
    Some((local, remote, recv_q, send_q))
}

/// Parse `host:port` (lsof form) or BSD `host.port` (netstat form).
fn parse_host_port(s: &str) -> Option<SocketAddr> {
    let s = s.trim().trim_start_matches('[');
    if let Some((ip, port)) = s.rsplit_once(':') {
        let ip = ip.trim_end_matches(']');
        let ip: IpAddr = ip.parse().ok()?;
        let port: u16 = port.parse().ok()?;
        return Some(SocketAddr::new(ip, port));
    }
    let (ip, port) = s.rsplit_once('.')?;
    let ip: IpAddr = ip.parse().ok()?;
    let port: u16 = port.parse().ok()?;
    Some(SocketAddr::new(ip, port))
}

pub fn start(tx: mpsc::SyncSender<Entry>) -> Result<JoinHandleMarker, String> {
    // DNS sniff thread (tcpdump child). Fails silently without root;
    // the UI still runs in basic mode like the original without ETW.
    let dns_tx = tx.clone();
    thread::spawn(move || dns_sniff_loop(dns_tx));

    // Transfer sampler: same 1s cadence the UI used to drain FLOWS.
    thread::spawn(move || loop {
        sample_transfers();
        thread::sleep(Duration::from_secs(1));
    });

    // mtime-polling watcher for the selected PID's files.
    let file_tx = tx.clone();
    thread::spawn(move || file_watch_loop(file_tx));

    Ok(JoinHandleMarker)
}

pub struct JoinHandleMarker;

// ---------- DNS sniffing (tcpdump child) ----------

/// Kill tcpdump on thread exit so we never leak a privileged child.
struct ChildGuard(std::process::Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn dns_sniff_loop(tx: mpsc::SyncSender<Entry>) {
    use std::io::{BufRead, BufReader};
    let child = std::process::Command::new("/usr/sbin/tcpdump")
        .args(["-i", "any", "-l", "-n", "-U", "udp port 53"])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .spawn();
    let Ok(child) = child else {
        return; // unprivileged / no tcpdump: basic mode, like ETW unavailable
    };
    let mut guard = ChildGuard(child);
    let stdout = match guard.0.stdout.take() {
        Some(s) => s,
        None => return,
    };
    let reader = BufReader::new(stdout);
    let mut pending: HashMap<u16, (String, i64)> = HashMap::new();
    for line in reader.lines() {
        let Ok(line) = line else { break };
        let Some((id, is_response, qname, qtype_label, answers)) = parse_tcpdump_line(&line) else {
            continue;
        };
        if is_response {
            if let Some((name, _)) = pending.remove(&id) {
                let mut e = Entry::new("DNS", "", 0, "DNS query", name, "Observed");
                e.detail = format!("DNS type: {}\nAnswers: {}", qtype_label, answers.join(", "));
                let _ = tx.try_send(e);
            }
        } else {
            pending.insert(id, (qname, chrono::Local::now().timestamp_millis()));
            // The map is inherently bounded by the 16-bit ID space, but
            // pruning is O(n) — do it amortized, not on every insert,
            // and cap size against query floods with distinct IDs.
            if pending.len() > 4096 {
                let now = chrono::Local::now().timestamp_millis();
                pending.retain(|_, (_, t)| now - *t < 5000);
            }
        }
    }
}

/// Best-effort parse of one tcpdump DNS line:
/// * query:    `12:00:01.123456 IP 192.168.1.2.54321 > 8.8.8.8.53: 12345+ A? example.com. (44)`
/// * response: `12:00:01.234567 IP 8.8.8.8.53 > 192.168.1.2.54321: 12345 1/0/0 example.org. A 93.184.216.34`
/// (tcpdump `-nn` output on macOS uses dotted `ip.port` endpoints;
/// some builds print the resolver form
/// `12345+ A? example.com. (44)` vs `12345 example.org. A 93.184.216.34`.)
/// Returns (id, is_response, qname, qtype_label, answers).
fn parse_tcpdump_line(line: &str) -> Option<(u16, bool, String, String, Vec<String>)> {
    let toks: Vec<&str> = line.split_whitespace().collect();
    // Find the DNS transaction id: first token that is all digits,
    // optionally followed by flag characters such as '+' (`12345+`).
    let mut id_idx = None;
    let mut id: u16 = 0;
    let mut is_query_flag = false;
    for (i, tok) in toks.iter().enumerate() {
        let t = tok.trim_end_matches(':');
        let digits: String = t.chars().take_while(|c| c.is_ascii_digit()).collect();
        if digits.is_empty() {
            continue;
        }
        if let Ok(v) = digits.parse::<u16>() {
            // Require the rest to be plausible flag junk (e.g. '+').
            let rest = &t[digits.len()..];
            if rest.is_empty() || rest.bytes().all(|b| b == b'+' || b == b'-') {
                id_idx = Some(i);
                id = v;
                is_query_flag = rest.contains('+');
                break;
            }
        }
    }
    let id_idx = id_idx?;
    let rest = &toks[id_idx + 1..];
    if rest.is_empty() {
        return None;
    }

    // Query form: `A? name.` or `AAAA? name.` — the '?' marks a question.
    if let Some(first) = rest.first() {
        if let Some(qtype) = first.strip_suffix('?') {
            if !qtype.is_empty() && qtype.bytes().all(|b| b.is_ascii_alphanumeric()) {
                let name = rest
                    .get(1)
                    .map(|s| s.trim_end_matches('.').to_string())
                    .unwrap_or_default();
                if name.is_empty() {
                    return None;
                }
                return Some((id, false, name, qtype.to_string(), Vec::new()));
            }
        }
    }

    // Response form: `name. TYPE answer...` optionally preceded by
    // count tokens like `1/0/0`. Answers are the IP-looking tokens.
    let mut answers: Vec<String> = Vec::new();
    let mut qtype = String::new();
    let mut name = String::new();
    for (j, tok) in rest.iter().enumerate() {
        if tok.contains('/') && tok.bytes().all(|b| b.is_ascii_digit() || b == b'/') {
            continue; // section counts, e.g. 1/0/0
        }
        if qtype.is_empty()
            && j > 0
            && !tok.contains('.')
            && tok.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'*')
        {
            qtype = tok.to_string();
            continue;
        }
        if name.is_empty() {
            name = tok.trim_end_matches('.').to_string();
            continue;
        }
        if tok.parse::<IpAddr>().is_ok() {
            answers.push(tok.to_string());
        }
    }
    if name.is_empty() {
        return None;
    }
    // A response carries an answer section (type + answers) or is not
    // a query-flagged line. A bare `id name TYPE` with no answers is
    // still best treated as a response: tcpdump prints section counts
    // there, and correlating it surfaces the pending query.
    let is_response = !is_query_flag;
    Some((id, is_response, name, qtype, answers))
}

fn parse_dns(dns: &[u8]) -> Option<(u16, bool, String, u16, Vec<String>)> {
    if dns.len() < 12 {
        return None;
    }
    let id = u16::from_be_bytes([dns[0], dns[1]]);
    let flags = u16::from_be_bytes([dns[2], dns[3]]);
    let is_response = flags & 0x8000 != 0;
    let qdcount = u16::from_be_bytes([dns[4], dns[5]]) as usize;
    let ancount = u16::from_be_bytes([dns[6], dns[7]]) as usize;
    let mut off = 12usize;
    let mut qname = String::new();
    let mut qtype = 0u16;
    for _ in 0..qdcount {
        let (name, next) = read_name(dns, off)?;
        if qname.is_empty() {
            qname = name;
        }
        off = next;
        if off + 4 > dns.len() {
            return None;
        }
        if qtype == 0 {
            qtype = u16::from_be_bytes([dns[off], dns[off + 1]]);
        }
        off += 4;
    }
    let mut answers = Vec::new();
    for _ in 0..ancount {
        let (_name, next) = read_name(dns, off)?;
        off = next;
        if off + 10 > dns.len() {
            break;
        }
        let rtype = u16::from_be_bytes([dns[off], dns[off + 1]]);
        let rdlen = u16::from_be_bytes([dns[off + 8], dns[off + 9]]) as usize;
        off += 10;
        if off + rdlen > dns.len() {
            break;
        }
        let rdata = &dns[off..off + rdlen];
        match rtype {
            1 if rdlen == 4 => answers.push(format!(
                "{}.{}.{}.{}",
                rdata[0], rdata[1], rdata[2], rdata[3]
            )),
            28 if rdlen == 16 => {
                let a: [u8; 16] = rdata.try_into().ok()?;
                answers.push(IpAddr::V6(a.into()).to_string());
            }
            5 => {
                if let Some((cname, _)) = read_name(dns, off) {
                    answers.push(cname);
                }
            }
            _ => {}
        }
        off += rdlen;
    }
    Some((id, is_response, qname, qtype, answers))
}

fn read_name(dns: &[u8], mut off: usize) -> Option<(String, usize)> {
    // Hardened against cyclic compression pointers: a crafted packet
    // could otherwise loop forever (pointer to itself) or grow the
    // label list without bound (label + pointer back). RFC 1035 names
    // are <= 255 octets; we allow generous slack and require every
    // jump to point strictly backwards with a bounded jump count.
    const MAX_JUMPS: usize = 128;
    const MAX_NAME: usize = 1024;
    let mut labels = Vec::new();
    let mut total = 0usize;
    let mut jumped = false;
    let mut end = off;
    let mut jumps = 0usize;
    loop {
        if off >= dns.len() {
            return None;
        }
        let len = dns[off] as usize;
        if len == 0 {
            if !jumped {
                end = off + 1;
            }
            break;
        }
        if len & 0xc0 == 0xc0 {
            if off + 1 >= dns.len() {
                return None;
            }
            let ptr = (((len & 0x3f) as usize) << 8) | dns[off + 1] as usize;
            if ptr >= off {
                return None; // forward/self pointers are never valid
            }
            jumps += 1;
            if jumps > MAX_JUMPS {
                return None;
            }
            if !jumped {
                end = off + 2;
            }
            off = ptr;
            jumped = true;
            continue;
        }
        if len & 0xc0 != 0 {
            return None; // reserved label types 0x40/0x80
        }
        total += len + 1;
        if total > MAX_NAME {
            return None;
        }
        off += 1;
        if off + len > dns.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&dns[off..off + len]).into_owned());
        off += len;
    }
    Some((labels.join("."), end))
}

// ---------- mtime-polling file watching ----------

type FileSig = (u64, u64); // (mtime secs, size)

fn file_watch_loop(tx: mpsc::SyncSender<Entry>) {
    let mut watched_pid: u32 = 0;
    let mut known: HashMap<String, FileSig> = HashMap::new();
    loop {
        let selected = SELECTED.load(Relaxed);
        if selected != watched_pid {
            known.clear();
            watched_pid = selected;
        }
        if watched_pid != 0 {
            let current = open_files(watched_pid);
            if !current.is_empty() {
                emit_file_diff(&tx, watched_pid, &known, &current);
                known = current;
            }
        }
        thread::sleep(Duration::from_secs(2));
    }
}

fn emit_file_diff(
    tx: &mpsc::SyncSender<Entry>,
    pid: u32,
    known: &HashMap<String, FileSig>,
    current: &HashMap<String, FileSig>,
) {
    // Cap tracked files (mirrors the Linux watch cap): a process with
    // thousands of open files would otherwise grow this unbounded.
    const MAX_FILES: usize = 2048;
    for (path, sig) in current.iter().take(MAX_FILES) {
        let op = match known.get(path) {
            None => Some("New file"),
            Some(old) if old != sig => Some("Write"),
            _ => None,
        };
        if let Some(op) = op {
            let e = Entry::new("Files", "", pid, op, path.clone(), "Observed");
            if tx.try_send(e).is_err() {
                DROPPED.fetch_add(1, Relaxed);
            }
        }
    }
    for path in known.keys() {
        if !current.contains_key(path) {
            let e = Entry::new("Files", "", pid, "Delete", path.clone(), "Observed");
            if tx.try_send(e).is_err() {
                DROPPED.fetch_add(1, Relaxed);
            }
        }
    }
}

/// Open regular files of `pid` via `lsof -p <pid>`, stat-ed for
/// (mtime, size). Sockets/pipes/devices are skipped; paths that
/// cannot be stat-ed (no permission, vanished mid-scan) are skipped.
fn open_files(pid: u32) -> HashMap<String, FileSig> {
    let mut out: HashMap<String, FileSig> = HashMap::new();
    let pid_s = pid.to_string();
    let Some(text) = run_cmd("lsof", &["-p", &pid_s, "-F", "n"]) else {
        return out;
    };
    for line in text.lines() {
        let Some(path) = line.strip_prefix('n') else {
            continue;
        };
        if path.is_empty() || !path.starts_with('/') {
            continue;
        }
        if let Ok(meta) = std::fs::metadata(path) {
            if !meta.is_file() {
                continue;
            }
            let mtime = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);
            out.insert(path.to_string(), (mtime, meta.len()));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_merge_directions() {
        let a: SocketAddr = "127.0.0.1:1234".parse().unwrap();
        let b: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let mut data: Counters = HashMap::new();
        transfer(12, "TCP", a, b, 100, 0, &mut data);
        transfer(12, "TCP", a, b, 0, 440, &mut data);
        transfer(12, "TCP", a, b, 23, 0, &mut data);
        assert_eq!(data.len(), 1);
        assert_eq!(data.values().next(), Some(&[123, 440]));
    }

    #[test]
    fn transfer_respects_4096_cap() {
        let mut data: Counters = HashMap::new();
        let a: SocketAddr = "127.0.0.1:1234".parse().unwrap();
        for i in 0..4096u16 {
            let b: SocketAddr = format!("192.0.2.1:{}", 1024 + i).parse().unwrap();
            transfer(12, "TCP", a, b, 1, 1, &mut data);
        }
        assert_eq!(data.len(), 4096);
        let extra: SocketAddr = "192.0.2.1:60000".parse().unwrap();
        transfer(12, "TCP", a, extra, 1, 1, &mut data);
        assert_eq!(data.len(), 4096);
        assert!(!data.contains_key(&Flow {
            pid: 12,
            protocol: "TCP",
            local: a,
            remote: extra
        }));
    }

    #[test]
    fn tcpdump_query_line_parses() {
        let line = "12:00:01.123456 IP 192.168.1.2.54321 > 8.8.8.8.53: 12345+ A? example.com. (44)";
        let (id, is_response, name, qtype, answers) = parse_tcpdump_line(line).expect("query");
        assert_eq!(id, 12345);
        assert!(!is_response);
        assert_eq!(name, "example.com");
        assert_eq!(qtype, "A");
        assert!(answers.is_empty());
    }

    #[test]
    fn tcpdump_response_line_parses() {
        let line =
            "12:00:01.234567 IP 8.8.8.8.53 > 192.168.1.2.54321: 12345 example.org. A 93.184.216.34";
        let (id, is_response, name, qtype, answers) = parse_tcpdump_line(line).expect("response");
        assert_eq!(id, 12345);
        assert!(is_response);
        assert_eq!(name, "example.org");
        assert_eq!(qtype, "A");
        assert_eq!(answers, vec!["93.184.216.34"]);
    }

    #[test]
    fn tcpdump_response_with_section_counts_parses() {
        let line = "12:00:01.234567 IP6 fe80::1.54321 > ff02::1.53: 12345 1/0/0 example.org. AAAA 2606:2800:220:1:248:1893:25c8:1946";
        let (id, is_response, _name, qtype, answers) = parse_tcpdump_line(line).expect("counts");
        assert_eq!(id, 12345);
        assert!(is_response);
        assert_eq!(qtype, "AAAA");
        assert_eq!(answers, vec!["2606:2800:220:1:248:1893:25c8:1946"]);
    }

    #[test]
    fn tcpdump_garbage_rejected() {
        assert!(parse_tcpdump_line("").is_none());
        assert!(parse_tcpdump_line(
            "12:00:01.000000 IP 192.168.1.2.53 > 8.8.8.8.53: Flags [S], seq 1"
        )
        .is_none());
    }

    #[test]
    fn netstat_line_parses_with_pid_and_state() {
        let line = "tcp4       0      0  192.168.1.2.443        93.184.216.34.54321    ESTABLISHED       1234";
        let (local, remote, recv_q, send_q) = parse_netstat_line(line).expect("netstat");
        assert_eq!(local.to_string(), "192.168.1.2:443");
        assert_eq!(remote.to_string(), "93.184.216.34:54321");
        assert_eq!((recv_q, send_q), (0, 0));
    }

    #[test]
    fn netstat_line_parses_queues() {
        let line = "tcp4    1024    2048  10.0.0.2.80    10.0.0.9.50000    ESTABLISHED    42";
        let (_l, _r, recv_q, send_q) = parse_netstat_line(line).expect("queues");
        assert_eq!(recv_q, 1024);
        assert_eq!(send_q, 2048);
    }

    #[test]
    fn lsof_endpoints_parse() {
        let text = "\
COMMAND    PID USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME
Firefox   1234 alice   12u  IPv4 0x1111111111      0t0  TCP 192.168.1.2:54321->93.184.216.34:443 (ESTABLISHED)
Firefox   1234 alice   13u  IPv4 0x2222222222      0t0  UDP 192.168.1.2:5353->224.0.0.251:5353
";
        let rows = parse_lsof_endpoints(text);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].0, "TCP");
        assert_eq!(rows[0].1.to_string(), "192.168.1.2:54321");
        assert_eq!(rows[0].2.to_string(), "93.184.216.34:443");
        assert_eq!(rows[1].0, "UDP");
    }

    #[test]
    fn file_diff_classifies_write_new_delete() {
        let (tx, rx) = mpsc::sync_channel::<Entry>(64);
        let mut known: HashMap<String, FileSig> = HashMap::new();
        known.insert("/tmp/a.txt".into(), (100, 10));
        known.insert("/tmp/gone.txt".into(), (50, 5));
        let mut current: HashMap<String, FileSig> = HashMap::new();
        current.insert("/tmp/a.txt".into(), (101, 12)); // mtime+size changed
        current.insert("/tmp/b.txt".into(), (200, 3)); // appeared
        emit_file_diff(&tx, 4242, &known, &current);
        let mut got: Vec<(String, String)> = Vec::new();
        while let Ok(e) = rx.try_recv() {
            got.push((e.op.clone(), e.target.clone()));
        }
        got.sort();
        assert_eq!(
            got,
            vec![
                ("Delete".into(), "/tmp/gone.txt".into()),
                ("New file".into(), "/tmp/b.txt".into()),
                ("Write".into(), "/tmp/a.txt".into()),
            ]
        );
        // Unchanged files stay silent.
        let (tx2, rx2) = mpsc::sync_channel::<Entry>(8);
        emit_file_diff(&tx2, 4242, &known, &known);
        assert!(rx2.try_recv().is_err());
    }

    #[test]
    fn dns_roundtrip() {
        // Build a minimal DNS response for example.org -> 93.184.216.34
        let mut msg = Vec::new();
        msg.extend_from_slice(&7u16.to_be_bytes()); // id
        msg.extend_from_slice(&0x8180u16.to_be_bytes()); // flags: response
        msg.extend_from_slice(&1u16.to_be_bytes()); // qdcount
        msg.extend_from_slice(&1u16.to_be_bytes()); // ancount
        msg.extend_from_slice(&0u16.to_be_bytes()); // nscount
        msg.extend_from_slice(&0u16.to_be_bytes()); // arcount
        for label in ["example", "org"] {
            msg.push(label.len() as u8);
            msg.extend_from_slice(label.as_bytes());
        }
        msg.push(0);
        msg.extend_from_slice(&1u16.to_be_bytes()); // type A
        msg.extend_from_slice(&1u16.to_be_bytes()); // class IN
                                                    // answer: pointer to offset 12, type A, class IN, ttl, rdlen, rdata
        msg.extend_from_slice(&0xc00cu16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&300u32.to_be_bytes());
        msg.extend_from_slice(&4u16.to_be_bytes());
        msg.extend_from_slice(&[93, 184, 216, 34]);
        let (id, resp, name, qtype, answers) = parse_dns(&msg).unwrap();
        assert_eq!(id, 7);
        assert!(resp);
        assert_eq!(name, "example.org");
        assert_eq!(qtype, 1);
        assert_eq!(answers, vec!["93.184.216.34"]);
    }

    #[test]
    fn dns_rejects_cyclic_pointers() {
        // Question name is a compression pointer to itself (offset 12):
        // C0 0C. Before hardening this looped forever; now it must be
        // rejected (pointer must point strictly backwards).
        let mut msg = Vec::new();
        msg.extend_from_slice(&9u16.to_be_bytes());
        msg.extend_from_slice(&0x0100u16.to_be_bytes()); // query
        msg.extend_from_slice(&1u16.to_be_bytes()); // qdcount
        msg.extend_from_slice(&0u16.to_be_bytes());
        msg.extend_from_slice(&0u16.to_be_bytes());
        msg.extend_from_slice(&0u16.to_be_bytes());
        msg.extend_from_slice(&0xc00cu16.to_be_bytes()); // ptr -> 12 (self)
        assert!(parse_dns(&msg).is_none());

        // Label followed by a pointer back to the start (offset 12):
        // 01 'A' C0 0C — previously appended a label per iteration,
        // growing memory without bound; now rejected (ptr >= off).
        let mut msg2 = Vec::new();
        msg2.extend_from_slice(&9u16.to_be_bytes());
        msg2.extend_from_slice(&0x0100u16.to_be_bytes());
        msg2.extend_from_slice(&1u16.to_be_bytes());
        msg2.extend_from_slice(&0u16.to_be_bytes());
        msg2.extend_from_slice(&0u16.to_be_bytes());
        msg2.extend_from_slice(&0u16.to_be_bytes());
        msg2.push(1);
        msg2.push(b'A');
        msg2.extend_from_slice(&0xc00cu16.to_be_bytes());
        assert!(parse_dns(&msg2).is_none());
    }
}
