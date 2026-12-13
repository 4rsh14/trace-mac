//! Process classification (macOS `ps` port): split the flat process
//! list into **User** (our uid), **System** (another uid, usually root
//! services) and **Kernel** (kernel threads), plus cheap per-process
//! resource counters (cumulative CPU ticks, RSS, nice) for a
//! task-manager view.
//!
//! Data comes from a single `ps -axo ...` run per scan — there is no
//! `/proc` on macOS. This module is deliberately standalone: it
//! depends only on `std` and `libc`, touches nothing else in the
//! crate, and can be dropped in as `mod procclass;` without changing
//! any existing type. The `HashMap<u32, (String, u32)>` snapshot keeps
//! working via [`to_comm_ppid_map`] until the UI is rewired onto
//! [`ProcInfo`].
//!
//! # Scope semantics
//!
//! [`Scope`] is decided in exactly this order:
//!
//! 1. [`Scope::Kernel`] — the task is a kernel thread. Best signal is
//!    `PF_KTHREAD` (`0x20_0000`) in `flags` (always 0 from `ps` on
//!    macOS; kept for API compatibility); corroborating signals, in
//!    order: `comm` in bracketed form (`[kworker/0:1]`) and
//!    `ppid == 2` (children of `kthreadd` on Linux). On macOS this
//!    branch essentially never fires: kernel threads do not appear in
//!    `ps` at all (pid 0, `kernel_task`, is not listed), so the Kernel
//!    bucket stays empty on this platform. `pid < 3` is *not*
//!    sufficient on its own: pid 1 is `launchd`, a userspace daemon,
//!    and lands in [`Scope::System`] via its uid.
//! 2. [`Scope::User`] — not a kernel thread and the process's
//!    effective uid (the `uid=` column of `ps`) equals the caller's
//!    euid.
//! 3. [`Scope::System`] — everything else: a different uid (typically
//!    0), or the uid could not be read. Conservative default:
//!    unknown-owner processes are never claimed as the user's.
//!
//! Session membership is recorded ([`ProcInfo::session`], the `sess=`
//! column of `ps`) and the self session is a [`classify_pid`]/[`scan`]
//! parameter, but it does **not** gate [`Scope::User`]: daemons
//! double-forked by `launchd` leave the graphical session yet are
//! unambiguously the user's processes, and session-less contexts
//! (cron, `sshd`) would misfile them. Compare [`ProcInfo::in_session`]
//! if a future UI wants a "Foreground session" refinement. Note the
//! session stored here is the same quantity `getsid()` returns (see
//! [`self_session`]); on macOS `ps` reports `pgid`/`sess` as 0 for
//! processes when they are unavailable and for pid 1.
//!
//! # Resource counters
//!
//! [`ProcInfo::cpu_ticks`] is the `ps` `time=` column (cumulative CPU
//! time since process start, `[[dd-]hh:]mm:ss.xx`) converted to ticks
//! at [`ticks_per_sec`]. Percentage CPU between two snapshots is a
//! delta of that counter: [`cpu_percent`] (or
//! [`ProcInfo::cpu_percent_since`]). Because pids wrap and are reused,
//! compare [`ProcInfo::start_time_ticks`] before diffing counters
//! across snapshots — a changed start time means the pid was recycled
//! and the delta is meaningless. On macOS `ps` has no cheap start
//! column in the scan format, so `start_time_ticks` is `0` and pid
//! reuse cannot be detected this way (the UI should treat a backwards
//! tick counter — which already yields 0% — as the reuse signal).
//!
//! [`ProcInfo::rss_bytes`] is the `ps` `rss=` column (KiB) converted
//! to bytes. Kernel threads and zombies legitimately report 0.
//!
//! [`ProcInfo::nice`] is the `ps` `nice=` column, −20..=19.
//!
//! # Races
//!
//! A scan is a single `ps` invocation, so there is no per-process
//! read race: a process that exits mid-scan simply is absent from
//! the result (or yields `None` from [`classify_pid`]), mirroring
//! the Linux `/proc` scan's best-effort behaviour.
//!
//! # Example (wiring sketch)
//!
//! ```ignore
//! let snap = procclass::scan_current();
//! for info in snap.values().filter(|p| p.scope == procclass::Scope::User) {
//!     let pct = prev.get(&info.pid)
//!         .map(|p| info.cpu_percent_since(p, elapsed_secs))
//!         .unwrap_or(0.0);
//! }
//! ```

use std::collections::HashMap;

/// `PF_KTHREAD` in Linux `task_struct.flags`: the process is a kernel
/// thread. Always 0 on macOS (no `ps` column reports it); the constant
/// and the flag-based branch of [`is_kernel_thread`] are kept so the
/// public API matches the Linux build.
pub const PF_KTHREAD: u64 = 0x20_0000;

/// Which bucket a process belongs to. Declaration order is also the
/// intended display/grouping order: `User < System < Kernel`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Scope {
    /// Runs as the current user (effective uid == our euid) and is not
    /// a kernel thread. Session apps and `launchd` user agents alike.
    #[default]
    User,
    /// Runs as another uid (in practice uid 0: `launchd`, `sshd`,
    /// daemons), and is not a kernel thread. Also the bucket for
    /// processes whose uid could not be read.
    System,
    /// Kernel thread: `PF_KTHREAD` set, bracketed comm, or parented
    /// to `kthreadd` (pid 2). Essentially unreachable from `ps` on
    /// macOS (kernel threads are not listed); retained for API parity
    /// with the Linux build.
    Kernel,
}

impl Scope {
    /// All scopes, in display order.
    pub const ALL: [Scope; 3] = [Scope::User, Scope::System, Scope::Kernel];

    /// Short label for UI tabs/group headers: `"User"`, `"System"`,
    /// `"Kernel"`.
    pub fn as_str(self) -> &'static str {
        match self {
            Scope::User => "User",
            Scope::System => "System",
            Scope::Kernel => "Kernel",
        }
    }
}

/// One classified process. All fields are plain snapshots; nothing
/// here is updated in place.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProcInfo {
    /// Process id (also the key in [`scan`] results; pid 0 excluded).
    pub pid: u32,
    /// Command name from `ps` (`comm=` column): the file-name
    /// component of whatever `ps` reports (macOS `ps` may print a full
    /// path; only the basename is kept). Unlike Linux `/proc`, names
    /// are not truncated to 15 bytes. May contain spaces.
    pub comm: String,
    /// Parent pid (`ppid=` column); 0 for pid 1.
    pub ppid: u32,
    /// Effective uid (`uid=` column), or `None` when the column could
    /// not be read for that line. Effective uid is what matches
    /// `geteuid()` comparisons and decides [`Scope::User`] vs
    /// [`Scope::System`].
    pub uid: Option<u32>,
    /// Classification bucket. See the module docs for the exact rules.
    pub scope: Scope,
    /// Cumulative CPU consumed since process start, converted from
    /// the `ps` `time=` column to ticks (`USER_HZ` = [`ticks_per_sec`]).
    /// Diff across snapshots for %CPU; see [`cpu_percent`].
    pub cpu_ticks: u64,
    /// Resident set size in bytes (`ps` `rss=` KiB converted). 0 for
    /// kernel threads and zombies.
    pub rss_bytes: u64,
    /// Nice value (`nice=` column), −20..=19.
    pub nice: i32,
    /// Session id (`sess=` column): the pid of the session leader —
    /// the same quantity `getsid()` returns for the calling process.
    /// `ps` on macOS reports 0 for pid 1 and when unavailable.
    /// Recorded for optional session-aware filtering; it does not
    /// affect [`Scope`]. See [`ProcInfo::in_session`].
    pub session: u32,
    /// Process group id (`pgid=` column, 0 when unavailable).
    pub pgrp: u32,
    /// Single-letter state (first character of the `stat=` column):
    /// `R`, `S`, `Z`, `T`, … `'\0'` when absent/unparseable.
    pub state: char,
    /// Linux `flags` word, including [`PF_KTHREAD`]. Always 0 on
    /// macOS: `ps` exposes no equivalent column. Kept so callers can
    /// apply their own heuristics without re-reading `ps`.
    pub flags: u64,
    /// Process start time in ticks since boot. Always 0 on macOS (the
    /// scan format carries no start column); kept for API parity with
    /// the Linux build. A changed value would mean the pid was
    /// recycled — on macOS detect reuse via a backwards
    /// [`ProcInfo::cpu_ticks`] counter instead.
    pub start_time_ticks: u64,
}

impl ProcInfo {
    /// True when this process is in the given session (`sess=` equals
    /// `self_session`, typically from [`self_session`]).
    /// Informational only — [`Scope::User`] does not require it.
    pub fn in_session(&self, self_session: u32) -> bool {
        self_session != 0 && self.session == self_session
    }

    /// %CPU since `prev` (an earlier snapshot of the same pid), over
    /// `elapsed_secs` wall-clock seconds, assuming a single-core
    /// 100%-per-core scale (two busy threads ≈ 200%). Returns 0.0 for
    /// non-positive elapsed time, a zero/negative tick delta (idle,
    /// or pid recycled — also check `start_time_ticks`), or an
    /// unusable tick rate. Thin wrapper over [`cpu_percent`].
    pub fn cpu_percent_since(&self, prev: &ProcInfo, elapsed_secs: f64) -> f64 {
        cpu_percent(
            prev.cpu_ticks,
            self.cpu_ticks,
            elapsed_secs,
            ticks_per_sec(),
        )
    }
}

/// %CPU between two cumulative tick counters:
/// `(curr - prev) / (elapsed_secs * ticks_per_sec) * 100`.
/// Single-core scale: 100% = one fully busy core. Returns 0.0 when
/// `elapsed_secs <= 0.0`, `ticks_per_sec == 0`, or `curr < prev`
/// (counter reset / pid reuse — check start times first).
pub fn cpu_percent(prev_ticks: u64, curr_ticks: u64, elapsed_secs: f64, ticks_per_sec: u64) -> f64 {
    if ticks_per_sec == 0 || elapsed_secs.partial_cmp(&0.0) != Some(std::cmp::Ordering::Greater) {
        return 0.0;
    }
    let Some(delta) = curr_ticks.checked_sub(prev_ticks) else {
        return 0.0;
    };
    delta as f64 / (elapsed_secs * ticks_per_sec as f64) * 100.0
}

/// User-space clock ticks per second (`USER_HZ`, usually 100) via
/// `sysconf(_SC_CLK_TCK)`; falls back to 100 when unavailable.
pub fn ticks_per_sec() -> u64 {
    // SAFETY: sysconf takes a scalar constant (no pointer arguments);
    // the signed result is range-checked before use.
    let tck = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    u64::try_from(tck).ok().filter(|&v| v > 0).unwrap_or(100)
}

/// System page size in bytes via `sysconf(_SC_PAGESIZE)`; falls back
/// to 4096. Kept for API parity with the Linux build (the macOS `ps`
/// path reports RSS already in KiB, so no page conversion is needed).
pub fn page_size() -> u64 {
    // SAFETY: sysconf takes a scalar constant (no pointer arguments);
    // the signed result is range-checked before use.
    let ps = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    u64::try_from(ps).ok().filter(|&v| v > 0).unwrap_or(4096)
}

/// Effective uid of the calling process (`geteuid()`).
pub fn self_euid() -> u32 {
    // libc::geteuid() already returns u32 (uid_t).
    // SAFETY: geteuid takes no arguments and cannot fail.
    unsafe { libc::geteuid() }
}

/// Session id of the calling process (`getsid(0)`; same quantity the
/// `ps` `sess=` column reports). 0 when unavailable, which makes
/// [`ProcInfo::in_session`] always false — scopes are unaffected.
pub fn self_session() -> u32 {
    // SAFETY: getsid(0) takes a scalar pid; 0 means the caller itself.
    // A negative return (error) converts to 0 via try_from.
    let sid = unsafe { libc::getsid(0) };
    u32::try_from(sid).unwrap_or(0)
}

/// The subset of one `ps` process row this module needs (the macOS
/// replacement for a parsed `/proc/<pid>/stat`). Field names keep
/// their Linux meanings; the mapping from `ps` columns is:
///
/// * `comm` — basename of the `comm=` column (the only field that may
///   contain spaces, hence it is parsed last);
/// * `state` — first character of `stat=`;
/// * `utime` — total CPU ticks (the whole `time=` value; `ps` does
///   not split user/system), `stime` — always 0;
/// * `priority` — `120 + nice` (the value Linux /proc field 18 would
///   show), so existing consumers keep working;
/// * `flags` — always 0 (no macOS `ps` column; see module docs);
/// * `start_time_ticks` — always 0 (see module docs);
/// * `rss_pages` — RSS bytes divided by the page size supplied to
///   [`parse_ps_line_with_page_size`] (legacy field; prefer
///   [`to_proc_info`]/[`classify_from_texts`]' `rss_bytes`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedStat {
    pub pid: u32,
    pub comm: String,
    /// `stat=` column, single letter (`R`, `S`, `Z`, …). `'\0'` if absent.
    pub state: char,
    /// `ppid=` column.
    pub ppid: u32,
    /// `pgid=` column (0 when unavailable).
    pub pgrp: u32,
    /// `sess=` column (0 when unavailable).
    pub session: u32,
    /// Always 0 on macOS (no equivalent `ps` column).
    pub flags: u64,
    /// Total CPU ticks from the `time=` column.
    pub utime: u64,
    /// Always 0 on macOS (`ps` does not split user/system time).
    pub stime: u64,
    /// `120 + nice`, matching Linux /proc field 18 semantics.
    pub priority: i32,
    /// `nice=` column.
    pub nice: i32,
    /// Always 0 on macOS (see module docs).
    pub start_time_ticks: u64,
    /// RSS bytes / page size (see struct docs); signed like the Linux
    /// field 24, non-negative values only in practice.
    pub rss_pages: i64,
}

/// Convert a `ps` `time=` value (`[[dd-]hh:]mm:ss.xx`, hundredths
/// resolution) to ticks at `ticks_per_sec`:
/// `total_centiseconds * ticks_per_sec / 100`, saturating. Unparseable
/// input yields 0.
fn ps_time_to_ticks(text: &str, ticks_per_sec: u64) -> u64 {
    let text = text.trim();
    if text.is_empty() {
        return 0;
    }
    // Split off the fractional (hundredths) part first.
    let (whole, hundredths): (&str, u64) = match text.split_once('.') {
        Some((w, f)) => {
            let mut frac = f.to_string();
            frac.truncate(2);
            while frac.len() < 2 {
                frac.push('0');
            }
            (w, frac.parse().unwrap_or(0))
        }
        None => (text, 0),
    };
    let mut total_secs: u64 = 0;
    let mut day_secs: u64 = 0;
    for part in whole.split(':') {
        // A segment may still carry a leading "dd-" day count. Days
        // are accumulated separately so the *60 below (which walks
        // h:m:s positions) never scales them.
        let seg = match part.split_once('-') {
            Some((days, rest)) => {
                let d: u64 = days.parse().unwrap_or(0);
                day_secs = day_secs.saturating_add(d.saturating_mul(86_400));
                rest
            }
            None => part,
        };
        let v: u64 = match seg.parse() {
            Ok(v) => v,
            Err(_) => return 0,
        };
        total_secs = total_secs.saturating_mul(60).saturating_add(v);
    }
    total_secs = total_secs.saturating_add(day_secs);
    total_secs
        .saturating_mul(100)
        .saturating_add(hundredths)
        .saturating_mul(ticks_per_sec)
        / 100
}

/// Strip any directory component from a `ps comm` value (`ps` on
/// macOS prints the full path for some processes). Bracketed kernel
/// names (`[kworker/0:1]`) are returned unchanged.
fn comm_basename(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.starts_with('[') && trimmed.ends_with(']') && trimmed.len() > 2 {
        return trimmed.to_string();
    }
    match trimmed.rfind('/') {
        Some(i) if i + 1 < trimmed.len() => trimmed[i + 1..].to_string(),
        _ => trimmed.to_string(),
    }
}

/// Parse one `ps` row in SCAN_FORMAT order:
/// `pid ppid uid pgid sess time rss nice stat comm`
/// (see [`SCAN_FORMAT`]). `comm` is the remainder after the ninth
/// field and may contain spaces; it is reduced to its basename.
/// `page_size` only feeds the legacy [`ParsedStat::rss_pages`] field.
///
/// Returns `None` when `pid` or `ppid` do not parse, or the row has
/// fewer than the nine leading fields. Other fields degrade to
/// `0`/`None`-equivalent defaults instead of failing the row.
pub fn parse_ps_line_with_page_size(line: &str, page_size: u64) -> Option<ParsedStat> {
    let mut it = line.split_whitespace();
    let pid: u32 = it.next()?.parse().ok()?;
    let ppid: u32 = it.next()?.parse().ok()?;
    let _row_uid: Option<u32> = it.next().and_then(|s| s.parse().ok()); // kept in ParsedStatus; see classify_from_texts
    let pgrp: u32 = it.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let session: u32 = it.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let time_text = it.next()?;
    let rss_kb: u64 = it.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let nice: i32 = it.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let stat_text = it.next()?;
    // comm is the rest of the line (may contain spaces). Walk the
    // first nine whitespace-separated tokens by byte position so
    // internal spacing (ps right-aligns numeric columns) is ignored
    // and the remainder keeps its spaces verbatim.
    let mut comm_raw = "";
    {
        let mut pos = 0usize;
        let bytes = line.as_bytes();
        for _ in 0..9 {
            while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
                pos += 1;
            }
            if pos >= bytes.len() {
                break;
            }
            while pos < bytes.len() && !bytes[pos].is_ascii_whitespace() {
                pos += 1;
            }
        }
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos < bytes.len() {
            comm_raw = line[pos..].trim_end();
        }
    }
    let cpu_ticks = ps_time_to_ticks(time_text, ticks_per_sec());
    let rss_bytes = rss_kb.saturating_mul(1024);
    let rss_pages = if page_size > 0 {
        i64::try_from(rss_bytes / page_size).unwrap_or(i64::MAX)
    } else {
        0
    };
    Some(ParsedStat {
        pid,
        comm: comm_basename(comm_raw),
        state: stat_text.chars().next().unwrap_or('\0'),
        ppid,
        pgrp,
        session,
        flags: 0,
        utime: cpu_ticks,
        stime: 0,
        priority: 120 + nice,
        nice,
        start_time_ticks: 0,
        rss_pages,
    })
}

/// Parse one `ps` row (see [`parse_ps_line_with_page_size`]) using
/// the live [`page_size`].
pub fn parse_ps_line(line: &str) -> Option<ParsedStat> {
    parse_ps_line_with_page_size(line, page_size())
}

/// Parse a single `ps` row (SCAN_FORMAT order: pid ppid uid pgid
/// sess time rss nice stat comm) into [`ParsedStat`]; kept for API
/// parity with the Linux `/proc/<pid>/stat` parser of the same name.
/// This is the function [`classify_from_texts`] uses on its first
/// argument.
pub fn parse_stat(text: &str) -> Option<ParsedStat> {
    parse_ps_line(text)
}

/// Convert one parsed `ps` row plus its uid/rss columns into a
/// [`ProcInfo`] with the scope computed against `euid` (priority /
/// `rss_pages` legacy fields are ignored here; RSS comes from the
/// `rss_kb` column). `uid` `None` (unreadable column) classifies as
/// [`Scope::System`], matching Linux semantics.
pub fn parsed_stat_to_proc_info(
    st: &ParsedStat,
    uid: Option<u32>,
    rss_kb: u64,
    euid: u32,
) -> ProcInfo {
    let kernel = is_kernel_thread(st.pid, &st.comm, st.ppid, st.flags);
    ProcInfo {
        pid: st.pid,
        comm: st.comm.clone(),
        ppid: st.ppid,
        uid,
        scope: scope_for(uid, euid, kernel),
        cpu_ticks: st.utime.saturating_add(st.stime),
        rss_bytes: rss_kb.saturating_mul(1024),
        nice: st.nice,
        session: st.session,
        pgrp: st.pgrp,
        state: st.state,
        flags: st.flags,
        start_time_ticks: st.start_time_ticks,
    }
}

/// Convert a [`ParsedStat`] into a [`ProcInfo`] using its legacy
/// fields only (uid unknown → [`Scope::System`] unless kernel).
/// Prefer [`parsed_stat_to_proc_info`] when uid/rss columns are knowable.
pub fn to_proc_info(st: &ParsedStat, euid: u32, page_size: u64) -> ProcInfo {
    let rss_bytes = if st.rss_pages > 0 {
        (st.rss_pages as u64).saturating_mul(page_size)
    } else {
        0
    };
    let kernel = is_kernel_thread(st.pid, &st.comm, st.ppid, st.flags);
    ProcInfo {
        pid: st.pid,
        comm: st.comm.clone(),
        ppid: st.ppid,
        uid: None,
        scope: scope_for(None, euid, kernel),
        cpu_ticks: st.utime.saturating_add(st.stime),
        rss_bytes,
        nice: st.nice,
        session: st.session,
        pgrp: st.pgrp,
        state: st.state,
        flags: st.flags,
        start_time_ticks: st.start_time_ticks,
    }
}

/// The subset of a `ps -o uid=,rss=` row this module needs (the
/// macOS replacement for a parsed `/proc/<pid>/status`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParsedStatus {
    /// Effective uid (`uid=` column). `None` when absent/unparseable.
    pub uid: Option<u32>,
    /// `rss=` column converted to bytes, or 0 when absent.
    pub vm_rss_bytes: u64,
}

/// Parse a `ps -o uid=,rss=` row: two whitespace-separated integers
/// (uid RSS-KiB). Also accepts the legacy Linux `/proc/<pid>/status`
/// grammar (`Uid:`/`VmRSS:` lines) for fixture compatibility. Never
/// fails: missing/unparseable input leaves the defaults. Never panics.
///
/// ```text
/// 501   12288
/// └┬┘ └─┬─┘
/// uid  rss KiB
/// ```
pub fn parse_status(text: &str) -> ParsedStatus {
    // Legacy Linux /proc/<pid>/status grammar (fixture compat).
    if text.contains("Uid:") || text.contains("VmRSS:") {
        let mut out = ParsedStatus::default();
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                out.uid = rest
                    .split_whitespace()
                    .nth(1)
                    .and_then(|s| s.parse::<u32>().ok());
            } else if let Some(rest) = line.strip_prefix("VmRSS:") {
                if let Some(kb) = rest
                    .split_whitespace()
                    .next()
                    .and_then(|s| s.parse::<u64>().ok())
                {
                    out.vm_rss_bytes = kb.saturating_mul(1024);
                }
            }
        }
        return out;
    }
    // macOS `ps -o uid=,rss=` row.
    let mut it = text.split_whitespace();
    let uid = it.next().and_then(|s| s.parse::<u32>().ok());
    let rss_kb = it.next().and_then(|s| s.parse::<u64>().ok());
    ParsedStatus {
        uid,
        vm_rss_bytes: rss_kb.map(|kb| kb.saturating_mul(1024)).unwrap_or(0),
    }
}

/// Kernel-thread test, best signal first:
/// [`PF_KTHREAD`] set in `flags`, bracketed `comm` (`[kworker/0:1]`),
/// or parented to `kthreadd` (`ppid == 2` while `pid != 2`).
/// `pid < 3` alone proves nothing (pid 1 is userspace `launchd`).
pub fn is_kernel_thread(pid: u32, comm: &str, ppid: u32, flags: u64) -> bool {
    flags & PF_KTHREAD != 0
        || (comm.starts_with('[') && comm.ends_with(']'))
        || (ppid == 2 && pid != 2)
}

/// Pure scope decision: kernel threads are [`Scope::Kernel`];
/// otherwise a readable uid equal to `euid` is [`Scope::User`] and
/// anything else (different uid, or unreadable) is [`Scope::System`].
pub fn scope_for(uid: Option<u32>, euid: u32, kernel: bool) -> Scope {
    if kernel {
        Scope::Kernel
    } else if uid == Some(euid) {
        Scope::User
    } else {
        Scope::System
    }
}

/// Pure core of [`classify_pid`]: build a [`ProcInfo`] from `ps`
/// text. `stat_text` is one row in SCAN_FORMAT order
/// (`pid ppid uid pgid sess time rss nice stat comm`, see
/// [`parse_stat`]); `status_text`, when present, is an optional
/// `ps -o uid=,rss=` row whose uid overrides the main row's uid
/// column and whose RSS is used when the main row reports 0.
/// `page_size` only feeds the legacy [`ParsedStat::rss_pages`] field
/// (RSS already arrives in KiB). `self_session` is currently only
/// recorded-for-comparison context — it does not change the scope
/// (see module docs); it is accepted so the signature is stable if a
/// session-aware refinement lands later.
///
/// Returns `None` when `stat_text` does not parse.
pub fn classify_from_texts(
    stat_text: &str,
    status_text: Option<&str>,
    euid: u32,
    self_session: u32,
    page_size: u64,
) -> Option<ProcInfo> {
    let _ = self_session; // recorded on ProcInfo::session; not a scope input
    let st = parse_stat(stat_text)?;
    // Re-derive the uid/rss columns from the same row (parse_stat
    // keeps only the legacy fields; classify needs the raw columns).
    let (row_uid, row_rss_kb) = {
        let mut it = stat_text.split_whitespace();
        let _ = it.next(); // pid
        let _ = it.next(); // ppid
        let uid = it.next().and_then(|s| s.parse::<u32>().ok());
        let _ = it.next(); // pgid
        let _ = it.next(); // sess
        let _ = it.next(); // time
        let rss = it.next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
        (uid, rss)
    };
    let status = status_text.map(parse_status);
    let uid = status.as_ref().and_then(|s| s.uid).or(row_uid);
    let mut rss_bytes = row_rss_kb.saturating_mul(1024);
    if rss_bytes == 0 {
        if let Some(bytes) = status.as_ref().map(|s| s.vm_rss_bytes).filter(|&b| b > 0) {
            rss_bytes = bytes;
        }
    }
    let kernel = is_kernel_thread(st.pid, &st.comm, st.ppid, st.flags);
    let _ = page_size; // legacy rss_pages only; RSS above is already bytes
    Some(ProcInfo {
        pid: st.pid,
        comm: st.comm,
        ppid: st.ppid,
        uid,
        scope: scope_for(uid, euid, kernel),
        cpu_ticks: st.utime.saturating_add(st.stime),
        rss_bytes,
        nice: st.nice,
        session: st.session,
        pgrp: st.pgrp,
        state: st.state,
        flags: st.flags,
        start_time_ticks: st.start_time_ticks,
    })
}

/// `ps -axo` column format used by [`scan`]/[`classify_pid`]. Order
/// matters: the first nine columns are fixed single tokens and `comm`
/// is last (it may contain spaces — see [`parse_ps_line`]). A trailing
/// `pgid=`/`sess=` pair reports 0 on macOS when unavailable instead of
/// failing the whole row.
pub const SCAN_FORMAT: &str = "pid=,ppid=,uid=,pgid=,sess=,time=,rss=,nice=,stat=,comm=";

/// Parse whole `ps -axo` output (one row per line, SCAN_FORMAT order)
/// into classified [`ProcInfo`]s keyed by pid. Unparseable lines and
/// pid 0 are skipped. Returns an empty map when `text` has no rows.
fn parse_ps_output(text: &str, euid: u32) -> HashMap<u32, ProcInfo> {
    let mut out = HashMap::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let Some(info) = classify_from_texts(line, None, euid, 0, page_size()) else {
            continue;
        };
        if info.pid != 0 {
            out.insert(info.pid, info);
        }
    }
    out
}

/// Run `ps` with `args` and return stdout lossily decoded; `None`
/// when the spawn fails or `ps` exits non-zero.
fn run_ps(args: &[&str]) -> Option<String> {
    let out = std::process::Command::new("/bin/ps")
        .args(args)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Classify one process by running `ps -p <pid>` with the scan
/// format (see [`SCAN_FORMAT`]).
///
/// `euid` is the caller's effective uid ([`self_euid`] when unsure);
/// `self_session` is the caller's session ([`self_session`]). Neither
/// needs a privileged caller. Returns `None` when the process has
/// exited or `ps` output does not parse; pid 0 returns `None`.
pub fn classify_pid(pid: u32, euid: u32, self_session: u32) -> Option<ProcInfo> {
    if pid == 0 {
        return None;
    }
    let pid_arg = pid.to_string();
    let text = run_ps(&["-p", &pid_arg, "-o", SCAN_FORMAT])?;
    let row = text.lines().next()?;
    classify_from_texts(row, None, euid, self_session, page_size())
}

/// Scan every process with one `ps -axo` invocation and classify
/// them all. Processes that exit mid-scan are simply absent; pid 0
/// is skipped. Returns an empty map when `ps` cannot be run.
pub fn scan(euid: u32, self_session: u32) -> HashMap<u32, ProcInfo> {
    let _ = self_session; // see classify_from_texts; scan is session-agnostic
    let Some(text) = run_ps(&["-axo", SCAN_FORMAT]) else {
        return HashMap::new();
    };
    parse_ps_output(&text, euid)
}

/// [`scan`] with the caller's own euid/session ([`self_euid`] /
/// [`self_session`]) — the usual wiring entry point.
pub fn scan_current() -> HashMap<u32, ProcInfo> {
    scan(self_euid(), self_session())
}

/// Transitional bridge to the pre-existing snapshot type
/// (`HashMap<u32, (String, u32)>`, pid -> (comm, ppid)): lets the
/// current UI keep compiling while it migrates to [`ProcInfo`].
/// Drop once `Msg::Snapshot` carries `HashMap<u32, ProcInfo>`.
pub fn to_comm_ppid_map(infos: &HashMap<u32, ProcInfo>) -> HashMap<u32, (String, u32)> {
    infos
        .iter()
        .map(|(&pid, p)| (pid, (p.comm.clone(), p.ppid)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    // Realistic macOS `ps -axo pid=,ppid=,uid=,pgid=,sess=,time=,rss=,nice=,stat=,comm=`
    // rows (SCAN_FORMAT order). launchd is pid 1, uid 0, System. The
    // python row is a user process with a path-ful comm (basename kept)
    // and a spaced comm variant to prove "rest of line" parsing.
    const LAUNCHD_PS: &str = "1 0 0 0 0 12:34.56 15204 0 Ss /sbin/launchd";
    const USERAPP_PS: &str = "50908 50907 501 50907 50907 0:00.02 12224 0 R /usr/bin/python3";
    const USERAPP_SPACED_PS: &str = "50909 50907 501 50907 50907 1:02:03.50 4096 5 S /Applications/My App.app/Contents/MacOS/My App";
    const ROOTDAEMON_PS: &str = "812 1 0 812 812 0:00.30 3600 0 Ss /usr/sbin/sshd";
    const OTHERUSER_PS: &str = "7777 1500 502 1500 1500 0:00.03 40 5 S otherapp";
    const KWORKER_PS: &str = "55 2 0 0 0 0:00.00 0 -20 I [kworker/0:1]";

    const EUID: u32 = 501;
    const SESSION: u32 = 50907;

    #[test]
    fn launchd_pid1_is_system_not_kernel() {
        // pid < 3 must NOT imply kernel: pid 1 is userspace launchd.
        let info = classify_from_texts(LAUNCHD_PS, None, EUID, SESSION, 4096).unwrap();
        assert_eq!(info.scope, Scope::System);
        assert_eq!(info.uid, Some(0));
        assert_eq!(info.comm, "launchd"); // basename of /sbin/launchd
        assert_eq!(info.flags & PF_KTHREAD, 0);
        assert_eq!(info.state, 'S');
        assert_eq!(info.nice, 0);
        assert_eq!(info.rss_bytes, 15204 * 1024);
        // 12:34.56 = 754.56 s -> ticks at ticks_per_sec (usually 100).
        assert_eq!(
            info.cpu_ticks,
            ps_time_to_ticks("12:34.56", ticks_per_sec())
        );
    }

    #[test]
    fn root_daemon_is_system() {
        let info = classify_from_texts(ROOTDAEMON_PS, None, EUID, SESSION, 4096).unwrap();
        assert_eq!(info.scope, Scope::System);
        assert_eq!(info.uid, Some(0));
        assert_eq!(info.cpu_ticks, ps_time_to_ticks("0:00.30", ticks_per_sec()));
        assert_eq!(info.rss_bytes, 3600 * 1024);
    }

    #[test]
    fn user_app_is_user() {
        let info = classify_from_texts(USERAPP_PS, None, EUID, SESSION, 4096).unwrap();
        assert_eq!(info.scope, Scope::User);
        assert_eq!(info.uid, Some(EUID));
        assert_eq!(info.comm, "python3");
        assert_eq!(info.cpu_ticks, ps_time_to_ticks("0:00.02", ticks_per_sec()));
        assert_eq!(info.rss_bytes, 12224 * 1024);
        assert_eq!(info.session, SESSION);
        assert!(info.in_session(SESSION));
        assert!(!info.in_session(999));
        assert_eq!(info.start_time_ticks, 0); // documented macOS limitation
    }

    #[test]
    fn same_uid_outside_session_is_still_user() {
        // launchd --user-agent style: our uid, different session => User
        // (session does not gate the scope).
        let ps = "7000 1500 501 1500 0 0:00.05 400 0 S /usr/bin/pipewire";
        let info = classify_from_texts(ps, None, EUID, SESSION, 4096).unwrap();
        assert_eq!(info.scope, Scope::User);
        assert!(!info.in_session(SESSION));
    }

    #[test]
    fn unknown_uid_defaults_to_system() {
        // Unreadable uid column ("-" placeholders from ps): never claim
        // as user. pid/ppid stay parseable so the row still classifies.
        let ps = "4242 1 - 1 1 0:00.01 10 0 S mystery";
        let info = classify_from_texts(ps, None, EUID, SESSION, 4096).unwrap();
        assert_eq!(info.uid, None);
        assert_eq!(info.scope, Scope::System);
    }

    #[test]
    fn other_user_is_system_even_when_not_root() {
        let info = classify_from_texts(OTHERUSER_PS, None, EUID, SESSION, 4096).unwrap();
        assert_eq!(info.scope, Scope::System);
        assert_eq!(info.nice, 5);
    }

    #[test]
    fn bracketed_comm_and_ppid2_are_kernel_signals() {
        assert!(is_kernel_thread(55, "[kworker/0:1]", 2, 0));
        assert!(is_kernel_thread(56, "migration/3", 2, 0)); // ppid==2 heuristic
        assert!(!is_kernel_thread(1, "launchd", 0, 0x40_0100)); // pid<3 alone: no
        assert!(!is_kernel_thread(2, "kthreadd", 0, 0)); // would need flags (macOS never sets them)
        assert!(is_kernel_thread(2, "kthreadd", 0, 2129984));
        // End-to-end via bracketed comm with no flags: comm basename
        // keeps the bracketed form intact, so Kernel still fires.
        let info = classify_from_texts(KWORKER_PS, None, EUID, SESSION, 4096).unwrap();
        assert_eq!(info.scope, Scope::Kernel);
        assert_eq!(info.comm, "[kworker/0:1]");
        assert_eq!(info.nice, -20);
    }

    #[test]
    fn comm_with_spaces_and_paths_parse() {
        // comm may contain spaces and a full path; only the basename
        // survives, and the spaced name does not shift other fields.
        let info = classify_from_texts(USERAPP_SPACED_PS, None, EUID, SESSION, 4096).unwrap();
        assert_eq!(info.comm, "My App");
        assert_eq!(info.ppid, 50907);
        assert_eq!(info.state, 'S');
        assert_eq!(info.nice, 5);
        // 1:02:03.50 = 3723.50 s -> 372350 centiseconds (scaled to tps).
        let expected = ps_time_to_ticks("1:02:03.50", ticks_per_sec());
        assert_eq!(info.cpu_ticks, expected);
        let st = parse_stat(USERAPP_SPACED_PS).unwrap();
        assert_eq!(st.comm, "My App");
        assert_eq!(st.utime, expected);
        assert_eq!(st.priority, 125); // 120 + nice
    }

    #[test]
    fn ps_time_conversion_formats() {
        // Fixed 100 tps here so expectations are host-independent;
        // the live tps on macOS is 100 (see ticks_per_sec).
        let t = 100u64;
        assert_eq!(ps_time_to_ticks("0:00.00", t), 0);
        assert_eq!(ps_time_to_ticks("0:00.02", t), 2);
        assert_eq!(ps_time_to_ticks("0:10", t), 1_000); // no fraction
        assert_eq!(ps_time_to_ticks("12:34.56", t), 75_456);
        assert_eq!(ps_time_to_ticks("1:02:03.50", t), 372_350);
        // Day form [[dd-]hh:]mm:ss.xx: 2d 03:04:05 = 183845 s.
        assert_eq!(ps_time_to_ticks("2-03:04:05.00", t), 18_384_500);
        assert_eq!(ps_time_to_ticks("garbage", t), 0);
        assert_eq!(ps_time_to_ticks("", t), 0);
        // Scaled by a different ticks_per_sec.
        assert_eq!(ps_time_to_ticks("0:01.00", 50), 50);
    }

    #[test]
    fn status_rss_fallback_when_row_rss_zero() {
        // Row rss=0 with a `ps -o uid=,rss=` status row: status RSS wins,
        // and the status uid overrides the row uid.
        let ps = "3131 100 501 100 100 0:00.00 0 0 S fresh";
        let info = classify_from_texts(ps, Some("502 2048"), EUID, SESSION, 4096).unwrap();
        assert_eq!(info.rss_bytes, 2048 * 1024);
        assert_eq!(info.uid, Some(502));
        assert_eq!(info.scope, Scope::System); // uid override pushed it out of User
    }

    #[test]
    fn parse_status_columns() {
        // macOS `ps -o uid=,rss=` row.
        let s = parse_status("501 12288\n");
        assert_eq!(s.uid, Some(501));
        assert_eq!(s.vm_rss_bytes, 12288 * 1024);
        assert_eq!(parse_status(""), ParsedStatus::default());
        // Legacy Linux /proc/<pid>/status grammar still parses:
        // real=1000 effective=0 (setuid): effective column wins.
        let legacy = parse_status("Uid:\t1000\t0\t0\t0\nVmRSS:\t  512 kB\n");
        assert_eq!(legacy.uid, Some(0));
        assert_eq!(legacy.vm_rss_bytes, 512 * 1024);
    }

    #[test]
    fn malformed_inputs_return_none() {
        assert!(parse_stat("").is_none());
        assert!(parse_stat("garbage without numbers").is_none());
        assert!(parse_stat("x 1 501 1 1 0:00.00 0 0 S cmd").is_none()); // bad pid
        assert!(parse_stat("1 x 501 1 1 0:00.00 0 0 S cmd").is_none()); // bad ppid
        assert!(classify_from_texts("nope", None, EUID, SESSION, 4096).is_none());
        assert!(classify_pid(0, EUID, SESSION).is_none());
    }

    #[test]
    fn cpu_percent_math() {
        // 150 ticks in 1.0 s @100 tps = 150% (1.5 cores).
        assert_eq!(cpu_percent(100, 250, 1.0, 100), 150.0);
        // 50 ticks in 0.5 s @100 tps = 100%.
        assert_eq!(cpu_percent(0, 50, 0.5, 100), 100.0);
        // No progress, backwards counter (pid reuse), bad inputs.
        assert_eq!(cpu_percent(100, 100, 1.0, 100), 0.0);
        assert_eq!(cpu_percent(250, 100, 1.0, 100), 0.0);
        assert_eq!(cpu_percent(0, 100, 0.0, 100), 0.0);
        assert_eq!(cpu_percent(0, 100, 1.0, 0), 0.0);
        assert_eq!(cpu_percent(0, 100, -1.0, 100), 0.0);
    }

    #[test]
    fn cpu_percent_since_uses_procinfo() {
        let a = classify_from_texts(
            "900 100 501 100 100 0:01.00 10 0 R busy",
            None,
            EUID,
            SESSION,
            4096,
        )
        .unwrap();
        let b = classify_from_texts(
            "900 100 501 100 100 0:03.00 10 0 R busy",
            None,
            EUID,
            SESSION,
            4096,
        )
        .unwrap();
        assert_eq!(a.cpu_ticks, ps_time_to_ticks("0:01.00", ticks_per_sec()));
        assert_eq!(b.cpu_ticks, ps_time_to_ticks("0:03.00", ticks_per_sec()));
        assert_eq!(
            b.cpu_percent_since(&a, 2.0),
            cpu_percent(a.cpu_ticks, b.cpu_ticks, 2.0, ticks_per_sec())
        );
    }

    #[test]
    fn scope_order_and_labels() {
        assert!(Scope::User < Scope::System && Scope::System < Scope::Kernel);
        assert_eq!(Scope::Kernel.as_str(), "Kernel");
        assert_eq!(Scope::ALL.len(), 3);
        assert_eq!(scope_for(Some(EUID), EUID, false), Scope::User);
        assert_eq!(scope_for(Some(0), EUID, true), Scope::Kernel); // kernel beats uid
        assert_eq!(scope_for(None, EUID, false), Scope::System);
    }

    #[test]
    fn legacy_bridge_map_and_ps_output_parse() {
        let text = format!("{LAUNCHD_PS}\n{USERAPP_PS}\n\n{ROOTDAEMON_PS}\n");
        let all = parse_ps_output(&text, EUID);
        assert_eq!(all.len(), 3);
        let legacy = to_comm_ppid_map(&all);
        assert_eq!(legacy.get(&50908), Some(&("python3".to_string(), 50907)));
        assert_eq!(legacy.get(&1), Some(&("launchd".to_string(), 0)));
    }

    #[test]
    fn scan_current_finds_self_as_user() {
        // Live `ps` check (mirrors the Linux /proc live test): the
        // current process must appear, as User, with our euid. Kernel
        // threads do not appear in macOS `ps`, so no pid-2 assertion.
        let snap = scan_current();
        let me = snap.get(&std::process::id()).expect("self in scan");
        assert_eq!(me.scope, Scope::User);
        assert_eq!(me.uid, Some(self_euid()));
    }
}
