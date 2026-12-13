//! Portable macOS system metrics: CPU, memory/swap, disks, load average
//! and uptime. Live data comes from Mach (`host_processor_info` for
//! per-CPU ticks), `vm_stat(1)` + `sysctl vm.swapusage` for memory,
//! `getloadavg(3)` for load, `clock_gettime(CLOCK_UPTIME_RAW)` for
//! uptime, and one POSIX `statvfs(2)` call per queried path. No root:
//! every live entry point degrades to `None`/empty/`0.0` when its
//! source is unavailable, so a UI panel can simply hide itself.
//!
//! The module is layered, exactly as on Linux:
//!
//! * pure `parse_*(&str)` functions over text captured from the tools
//!   above — unit-testable with fixture strings, no host dependency;
//! * thin `sample_*()` readers that fetch the live source and call the
//!   parser (or, for CPU, call Mach directly);
//! * rates are never stored: diff two samples (`usage_since`,
//!   `disk_rate`) with your own poll interval. The first sample after
//!   startup therefore has no rate to show yet.
//!
//! # macOS text formats (parser contracts)
//!
//! * [`parse_cpu_line`] / [`parse_stat`] accept one Mach CSV line per
//!   core, `user,system,idle,nice` (the `processor_cpu_load_info`
//!   tick order), optionally prefixed by a label such as `cpu0` /
//!   `cpu0:`. [`parse_stat`] treats each CSV line as one core in file
//!   order and synthesises the aggregate as the per-field sum. For
//!   compatibility with Linux fixtures it also accepts the legacy
//!   whitespace form (`cpu`/`cpuN` followed by up to ten counters,
//!   Linux column order); those lines keep their old semantics
//!   (aggregate line wins, indexed cores sorted numerically).
//! * [`parse_meminfo`] parses `vm_stat` output (page counts), with an
//!   optional trailing `sysctl vm.swapusage` line.
//! * [`parse_loadavg`] accepts both `/proc/loadavg` text and the
//!   `sysctl -n vm.loadavg` form `{ 0.10 0.20 0.30 }`.
//! * [`parse_diskstats`] keeps the Linux `/proc/diskstats` grammar for
//!   API compatibility, but there is no macOS source feeding it:
//!   [`disk_io`] always returns `None` on macOS (see its docs).

use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

/// Mach `host_processor_info` flavour for per-processor CPU load info
/// (`PROCESSOR_CPU_LOAD_INFO`): each entry is four `natural_t` ticks —
/// user, system, idle, nice. The flavour argument is a
/// `processor_flavor_t` (`c_int`) in the libc binding.
#[cfg(target_os = "macos")]
const PROCESSOR_CPU_LOAD_INFO: libc::c_int = 2;

/// Number of ticks in one `processor_cpu_load_info_data_t` entry
/// (`CPU_STATE_MAX` on current macOS: user, system, idle, nice).
#[cfg(target_os = "macos")]
const CPU_TICKS_PER_CORE: usize = 4;

// `mach_port_deallocate` is not bound in libc 0.2.191, but it is
// exported by libSystem on macOS; declare it here so the send right
// obtained from `mach_host_self` is actually released.
#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn mach_port_deallocate(
        task: libc::mach_port_t,
        name: libc::mach_port_t,
    ) -> libc::kern_return_t;
}

/// Cumulative CPU ticks from one core (or an aggregate). On macOS the
/// source is `processor_cpu_load_info`: `user`, `system`, `idle` and
/// `nice` are live; `iowait`, `irq`, `softirq`, `steal`, `guest` and
/// `guest_nice` have no Mach equivalent and are always `0`. Units are
/// Mach ticks (typically 100/s per core); only differences between
/// samples are meaningful.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CpuTimes {
    pub user: u64,
    pub nice: u64,
    pub system: u64,
    pub idle: u64,
    pub iowait: u64,
    pub irq: u64,
    pub softirq: u64,
    pub steal: u64,
    /// Included in `user` by the kernel; kept for completeness.
    pub guest: u64,
    /// Included in `nice` by the kernel; kept for completeness.
    pub guest_nice: u64,
}

impl CpuTimes {
    /// Total ticks across the fields Mach does not double-count:
    /// `guest`/`guest_nice` are already part of `user`/`nice`.
    pub fn total(&self) -> u64 {
        self.user
            .saturating_add(self.nice)
            .saturating_add(self.system)
            .saturating_add(self.idle)
            .saturating_add(self.iowait)
            .saturating_add(self.irq)
            .saturating_add(self.softirq)
            .saturating_add(self.steal)
    }

    /// Idle ticks, `iowait` included (the core was idle, waiting on I/O).
    pub fn idle_all(&self) -> u64 {
        self.idle.saturating_add(self.iowait)
    }

    /// Busy fraction in `[0.0, 1.0]` since `prev`, or `None` when no
    /// time elapsed or the counters went backwards (reset/hotplug).
    pub fn usage_since(&self, prev: &CpuTimes) -> Option<f32> {
        let total = self.total().checked_sub(prev.total())?;
        let idle = self.idle_all().checked_sub(prev.idle_all())?;
        if total == 0 {
            return None;
        }
        Some(total.saturating_sub(idle) as f32 / total as f32)
    }
}

/// One CPU snapshot: the aggregate plus per-core lines, `cores[i]`
/// being processor `i` in Mach order. On Linux these were the
/// `cpu`/`cpuN` lines of `/proc/stat`; the meaning is unchanged.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct CpuSample {
    pub total: CpuTimes,
    pub cores: Vec<CpuTimes>,
}

impl CpuSample {
    /// Number of per-core entries in this sample.
    pub fn core_count(&self) -> usize {
        self.cores.len()
    }

    /// Busy fraction since `prev`, from the aggregate.
    pub fn usage_since(&self, prev: &CpuSample) -> Option<f32> {
        self.total.usage_since(&prev.total)
    }

    /// Per-core busy fractions since `prev`, aligned by core index and
    /// padded with `None` where `prev` had no counterpart (CPU hotplug).
    pub fn per_core_usage_since(&self, prev: &CpuSample) -> Vec<Option<f32>> {
        self.cores
            .iter()
            .enumerate()
            .map(|(i, core)| prev.cores.get(i).and_then(|p| core.usage_since(p)))
            .collect()
    }
}

/// Map one Mach `processor_cpu_load_info_data_t` (`[user, system,
/// idle, nice]`) onto [`CpuTimes`]; every other field is `0`.
#[cfg(target_os = "macos")]
fn cpu_times_from_mach(ticks: [u32; CPU_TICKS_PER_CORE]) -> CpuTimes {
    CpuTimes {
        user: u64::from(ticks[0]),
        system: u64::from(ticks[1]),
        idle: u64::from(ticks[2]),
        nice: u64::from(ticks[3]),
        ..CpuTimes::default()
    }
}

/// Per-field saturating sum over cores (the aggregate [`CpuSample::total`]).
fn sum_cpu_times(cores: &[CpuTimes]) -> CpuTimes {
    let mut out = CpuTimes::default();
    for c in cores {
        out.user = out.user.saturating_add(c.user);
        out.nice = out.nice.saturating_add(c.nice);
        out.system = out.system.saturating_add(c.system);
        out.idle = out.idle.saturating_add(c.idle);
        out.iowait = out.iowait.saturating_add(c.iowait);
        out.irq = out.irq.saturating_add(c.irq);
        out.softirq = out.softirq.saturating_add(c.softirq);
        out.steal = out.steal.saturating_add(c.steal);
        out.guest = out.guest.saturating_add(c.guest);
        out.guest_nice = out.guest_nice.saturating_add(c.guest_nice);
    }
    out
}

/// `Some(None)` for the legacy Linux `cpu` aggregate label,
/// `Some(Some(n))` for `cpuN`, `None` for anything else.
fn cpu_label(label: &str) -> Option<Option<usize>> {
    if label == "cpu" {
        return Some(None);
    }
    let n = label.strip_prefix("cpu")?;
    if n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    n.parse().ok().map(Some)
}

/// Parse one Mach CSV cpu line: `user,system,idle,nice` (Mach tick
/// order), optionally prefixed by a label such as `cpu0` or `cpu0:`.
/// Fields beyond the fourth are ignored; fewer than four parseable
/// fields is `None`. All non-Mach counters read as zero.
fn parse_mach_csv_line(line: &str) -> Option<CpuTimes> {
    let mut parts = line.split(',');
    let first = parts.next()?;
    // The first field may carry a label prefix ("cpu0 100" / "cpu0:100");
    // keep only the token after the last whitespace or ':'.
    let first_num = first
        .split(|c: char| c.is_whitespace() || c == ':')
        .last()
        .unwrap_or(first)
        .trim();
    let field = |s: &str| s.trim().parse::<u64>().ok();
    Some(CpuTimes {
        user: field(first_num)?,
        system: field(parts.next()?)?,
        idle: field(parts.next()?)?,
        nice: field(parts.next()?)?,
        ..CpuTimes::default()
    })
}

/// Parse one cpu line. Two grammars are accepted:
///
/// * Mach CSV: `user,system,idle,nice` (see [`parse_mach_csv_line`]) —
///   the native macOS adapter format;
/// * legacy Linux `/proc/stat` form: `cpu ...` or `cpuN ...` followed
///   by up to ten whitespace-separated counters in Linux column order
///   (user nice system idle iowait irq softirq steal guest
///   guest_nice). Missing trailing fields read as zero; tokens beyond
///   the tenth counter are ignored.
///
/// `None` for a non-cpu label, an unparseable CSV line, or no counters.
pub fn parse_cpu_line(line: &str) -> Option<CpuTimes> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.contains(',') {
        return parse_mach_csv_line(trimmed);
    }
    let mut it = trimmed.split_whitespace();
    cpu_label(it.next()?)?;
    let fields: Vec<&str> = it.collect();
    if fields.is_empty() {
        return None;
    }
    let n = |i: usize| fields.get(i).and_then(|s| s.parse().ok()).unwrap_or(0);
    Some(CpuTimes {
        user: n(0),
        nice: n(1),
        system: n(2),
        idle: n(3),
        iowait: n(4),
        irq: n(5),
        softirq: n(6),
        steal: n(7),
        guest: n(8),
        guest_nice: n(9),
    })
}

/// Parse a whole CPU text snapshot.
///
/// Mach form: one CSV line per core (`user,system,idle,nice`; see
/// [`parse_cpu_line`]). Cores keep file order (Mach processor order)
/// and `total` is their per-field sum.
///
/// Legacy Linux form is also accepted for fixture compatibility:
/// `cpu`/`cpuN` whitespace lines, the aggregate line used as `total`
/// and indexed cores sorted numerically. `None` when nothing parses.
pub fn parse_stat(text: &str) -> Option<CpuSample> {
    let mut legacy_total = None;
    let mut indexed_cores: Vec<(usize, CpuTimes)> = Vec::new();
    let mut csv_cores: Vec<CpuTimes> = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.contains(',') {
            if let Some(times) = parse_mach_csv_line(trimmed) {
                csv_cores.push(times);
            }
            continue;
        }
        let mut it = trimmed.split_whitespace();
        let Some(kind) = it.next().and_then(cpu_label) else {
            continue;
        };
        let Some(times) = parse_cpu_line(trimmed) else {
            continue;
        };
        match kind {
            None => legacy_total = Some(times),
            Some(i) => indexed_cores.push((i, times)),
        }
    }
    indexed_cores.sort_by_key(|(i, _)| *i);
    let mut cores: Vec<CpuTimes> = indexed_cores.into_iter().map(|(_, t)| t).collect();
    cores.extend(csv_cores);
    if let Some(total) = legacy_total {
        return Some(CpuSample { total, cores });
    }
    if cores.is_empty() {
        return None;
    }
    let total = sum_cpu_times(&cores);
    Some(CpuSample { total, cores })
}

/// Memory and swap (all values in bytes), from `vm_stat` page counts
/// converted with the system page size, plus swap from
/// `sysctl vm.swapusage`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MemInfo {
    /// Total physical memory: (free + active + inactive +
    /// speculative + wired-down + compressor-occupied) pages.
    pub total_bytes: u64,
    /// Memory available for new workloads without swapping:
    /// (free + inactive + speculative) pages — the closest macOS
    /// analogue of Linux `MemAvailable`.
    pub available_bytes: u64,
    /// `Pages free` (not including inactive/speculative pages).
    pub free_bytes: u64,
    /// File-backed pages — the closest macOS analogue of Linux
    /// `Cached` (page cache). Informational only.
    pub cached_bytes: u64,
    /// `vm.swapusage` total; `0` means no swap configured/reported.
    pub swap_total_bytes: u64,
    /// `vm.swapusage` free (`total - used` when not reported directly).
    pub swap_free_bytes: u64,
}

impl MemInfo {
    /// Bytes actually in use: `total - available` (reclaimable pages
    /// counted free, unlike `total - free`).
    pub fn used_bytes(&self) -> u64 {
        self.total_bytes.saturating_sub(self.available_bytes)
    }

    /// Used fraction in `[0.0, 1.0]`; `0.0` when `total` is `0`.
    pub fn used_frac(&self) -> f32 {
        if self.total_bytes == 0 {
            0.0
        } else {
            self.used_bytes() as f32 / self.total_bytes as f32
        }
    }

    pub fn swap_used_bytes(&self) -> u64 {
        self.swap_total_bytes.saturating_sub(self.swap_free_bytes)
    }

    /// Swap used fraction in `[0.0, 1.0]`; `0.0` when there is no swap.
    pub fn swap_used_frac(&self) -> f32 {
        if self.swap_total_bytes == 0 {
            0.0
        } else {
            self.swap_used_bytes() as f32 / self.swap_total_bytes as f32
        }
    }

    pub fn swap_present(&self) -> bool {
        self.swap_total_bytes > 0
    }
}

/// Parse a sized sysctl token such as `2048.00M`, `1.00G` or a bare
/// byte count into bytes (`K`/`M`/`G`/`T` suffixes are powers of 1024).
fn parse_sized_bytes(tok: &str) -> Option<u64> {
    let (num, mult): (&str, u64) = match tok.chars().last() {
        Some('K' | 'k') => (&tok[..tok.len() - 1], 1024),
        Some('M' | 'm') => (&tok[..tok.len() - 1], 1024u64.pow(2)),
        Some('G' | 'g') => (&tok[..tok.len() - 1], 1024u64.pow(3)),
        Some('T' | 't') => (&tok[..tok.len() - 1], 1024u64.pow(4)),
        _ => (tok, 1),
    };
    let v: f64 = num.parse().ok()?;
    if !v.is_finite() || v < 0.0 {
        return None;
    }
    Some((v * mult as f64) as u64)
}

/// Parse `sysctl vm.swapusage` output, e.g.
/// `total = 2048.00M  used = 1024.00M  free = 1024.00M  (encrypted)`,
/// into `(total_bytes, free_bytes)`. `free` falls back to
/// `total - used` when not reported. `None` when `total` is absent or
/// unparseable.
fn parse_swapusage(text: &str) -> Option<(u64, u64)> {
    let toks: Vec<&str> = text.split_whitespace().collect();
    let value_after = |key: &str| -> Option<u64> {
        let i = toks.iter().position(|t| *t == key)?;
        if toks.get(i + 1).copied() != Some("=") {
            return None;
        }
        parse_sized_bytes(toks.get(i + 2)?)
    };
    let total = value_after("total")?;
    let used = value_after("used");
    let free = value_after("free").or_else(|| used.map(|u| total.saturating_sub(u)));
    Some((total, free.unwrap_or(0)))
}

/// Parse `vm_stat` output (page counts) converting with `page_size`
/// bytes per page; see [`parse_meminfo`] for the field mapping. An
/// optional `sysctl vm.swapusage` line in the same text fills the
/// swap fields. `None` when the summed page total is zero.
fn parse_meminfo_pages(text: &str, page_size: u64) -> Option<MemInfo> {
    let (mut free, mut active, mut inactive, mut speculative) = (0u64, 0u64, 0u64, 0u64);
    let (mut wired, mut compressor, mut file_backed) = (0u64, 0u64, 0u64);
    for line in text.lines() {
        let Some((key, val)) = line.split_once(':') else {
            continue;
        };
        // vm_stat values are page counts with a trailing '.' and no unit.
        let pages = val
            .split_whitespace()
            .next()
            .and_then(|s| s.trim_end_matches('.').parse::<u64>().ok());
        let Some(pages) = pages else {
            continue;
        };
        match key.trim() {
            "Pages free" => free = pages,
            "Pages active" => active = pages,
            "Pages inactive" => inactive = pages,
            "Pages speculative" => speculative = pages,
            "Pages wired down" => wired = pages,
            "Pages occupied by compressor" => compressor = pages,
            "File-backed pages" => file_backed = pages,
            _ => {}
        }
    }
    let to_bytes = |pages: u64| pages.saturating_mul(page_size);
    let total_pages = free
        .saturating_add(active)
        .saturating_add(inactive)
        .saturating_add(speculative)
        .saturating_add(wired)
        .saturating_add(compressor);
    if total_pages == 0 {
        return None;
    }
    let available_pages = free.saturating_add(inactive).saturating_add(speculative);
    let (swap_total, swap_free) = parse_swapusage(text).unwrap_or((0, 0));
    Some(MemInfo {
        total_bytes: to_bytes(total_pages),
        available_bytes: to_bytes(available_pages),
        free_bytes: to_bytes(free),
        cached_bytes: to_bytes(file_backed),
        swap_total_bytes: swap_total,
        swap_free_bytes: swap_free,
    })
}

/// System page size in bytes via `sysconf(_SC_PAGESIZE)`; falls back
/// to 4096. Used to convert `vm_stat` page counts to bytes.
fn page_size() -> u64 {
    // SAFETY: sysconf takes a scalar constant (no pointer arguments);
    // the signed result is range-checked before use.
    let ps = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    u64::try_from(ps).ok().filter(|&v| v > 0).unwrap_or(4096)
}

/// Parse `vm_stat` output (see [`parse_meminfo_pages`]) using the
/// live page size. An optional trailing `sysctl vm.swapusage` line
/// in `text` fills the swap fields (the live reader appends one).
/// `None` when the summed page total is zero/missing.
pub fn parse_meminfo(text: &str) -> Option<MemInfo> {
    parse_meminfo_pages(text, page_size())
}

/// Space on one filesystem, from `statvfs(2)` (see [`disk_at`]).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DiskInfo {
    /// Path that was queried (`"/"` or `$HOME` in [`disks`]).
    pub path: PathBuf,
    /// `f_blocks * f_frsize`.
    pub total_bytes: u64,
    /// `f_bavail * f_frsize` — usable by unprivileged processes, i.e.
    /// excluding the root-only reserve (typically 5%).
    pub avail_bytes: u64,
    /// `f_bfree * f_frsize` — includes the root reserve.
    pub free_bytes: u64,
    /// `(total - free) / total`, `df`-style, in `[0.0, 1.0]`.
    pub used_frac: f32,
}

impl DiskInfo {
    pub fn used_bytes(&self) -> u64 {
        self.total_bytes.saturating_sub(self.free_bytes)
    }
}

fn disk_info(path: PathBuf, total: u64, free: u64, avail: u64) -> DiskInfo {
    let used_frac = if total == 0 {
        0.0
    } else {
        total.saturating_sub(free) as f32 / total as f32
    };
    DiskInfo {
        path,
        total_bytes: total,
        avail_bytes: avail,
        free_bytes: free,
        used_frac,
    }
}

/// Query one path with `statvfs(2)`; `None` if the path contains a NUL
/// byte or the syscall fails. `statvfs` is POSIX and behaves the same
/// on macOS as on Linux.
///
/// This is one of the module's few `unsafe` sites, confined to the
/// call below (marked SAFETY).
pub fn disk_at(path: &Path) -> Option<DiskInfo> {
    let cpath = CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut st = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: `cpath` is a valid NUL-terminated string for the duration
    // of the call, and `st` is a valid out-pointer that statvfs writes
    // to on success.
    if unsafe { libc::statvfs(cpath.as_ptr(), st.as_mut_ptr()) } != 0 {
        return None;
    }
    // SAFETY: the successful call above has fully initialised `*st`.
    let st = unsafe { st.assume_init() };
    // Block counts are `u64` (fsblkcnt_t) on Linux but `u32`
    // (c_uint) in the Darwin binding; normalise with `as u64`.
    let frsize: u64 = if st.f_frsize != 0 {
        st.f_frsize as u64
    } else {
        st.f_bsize as u64
    };
    let mul = |n: u64| n.saturating_mul(frsize);
    Some(disk_info(
        path.to_path_buf(),
        mul(st.f_blocks as u64),
        mul(st.f_bfree as u64),
        mul(st.f_bavail as u64),
    ))
}

/// The filesystems worth showing: `"/"` and `$HOME` (when `HOME` is set
/// and not `"/"` itself). When both live on the same filesystem their
/// `statvfs` numbers are identical and the duplicate is collapsed, so
/// the result has at most one entry per distinct (size, free) pair.
pub fn disks() -> Vec<DiskInfo> {
    let mut out: Vec<DiskInfo> = Vec::new();
    let mut seen: Vec<(u64, u64, u64)> = Vec::new();
    let mut add = |d: DiskInfo| {
        let key = (d.total_bytes, d.free_bytes, d.avail_bytes);
        if !seen.contains(&key) {
            seen.push(key);
            out.push(d);
        }
    };
    if let Some(root) = disk_at(Path::new("/")) {
        add(root);
    }
    if let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) {
        let home = PathBuf::from(home);
        if home.as_path() != Path::new("/") {
            if let Some(d) = disk_at(&home) {
                add(d);
            }
        }
    }
    out
}

/// `/proc/diskstats` counts in 512-byte sectors, always, whatever the
/// device's physical/logical block size.
const SECTOR_BYTES: u64 = 512;

/// Is `name` a whole disk (vs. a partition or a virtual aggregate)?
/// Counting partitions, `loop`/`dm-*`/`md*` alongside their underlying
/// disks would double-count traffic, so system totals use whole disks
/// only.
fn is_whole_disk(name: &str) -> bool {
    if name.starts_with("loop")
        || name.starts_with("ram")
        || name.starts_with("zram")
        || name.starts_with("dm-")
    {
        return false;
    }
    // Partitions spelled "<disk>p<N>": nvme0n1p1, mmcblk0p2.
    if let Some(p) = name.rfind('p') {
        let suf = &name[p + 1..];
        if !suf.is_empty()
            && suf.bytes().all(|b| b.is_ascii_digit())
            && name[..p].bytes().last().is_some_and(|b| b.is_ascii_digit())
        {
            return false;
        }
    }
    // Partitions spelled "<letters><N>": sda1, vda2, xvda3, md0.
    // Whole disks nvme0n1 / mmcblk0 also end in digits — spare them.
    if name.bytes().last().is_some_and(|b| b.is_ascii_digit()) {
        let base = name.trim_end_matches(|c: char| c.is_ascii_digit());
        if base.bytes().last().is_some_and(|b| b.is_ascii_alphabetic())
            && !base.ends_with("blk")
            && !base.contains("nvme")
        {
            return false;
        }
    }
    true
}

/// Parse `/proc/diskstats` into cumulative `(read_bytes, write_bytes)`
/// summed over whole disks (see [`is_whole_disk`]). `None` when no
/// whole-disk line parses.
///
/// Retained for API compatibility with the Linux build: macOS has no
/// `/proc/diskstats` equivalent reachable without IOKit FFI (which is
/// out of scope for this std+libc module), so [`disk_io`] never feeds
/// this parser on macOS.
pub fn parse_diskstats(text: &str) -> Option<(u64, u64)> {
    let (mut read_sectors, mut write_sectors) = (0u64, 0u64);
    let mut any = false;
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        // major minor name reads_completed reads_merged sectors_read
        // ms_reading writes_completed writes_merged sectors_written ...
        if f.len() < 10 || !is_whole_disk(f[2]) {
            continue;
        }
        let (Ok(rsec), Ok(wsec)) = (f[5].parse::<u64>(), f[9].parse::<u64>()) else {
            continue;
        };
        any = true;
        read_sectors = read_sectors.saturating_add(rsec);
        write_sectors = write_sectors.saturating_add(wsec);
    }
    any.then(|| {
        (
            read_sectors.saturating_mul(SECTOR_BYTES),
            write_sectors.saturating_mul(SECTOR_BYTES),
        )
    })
}

/// Bytes/sec between two [`disk_io`] samples. A direction whose counter
/// went backwards (reboot/reset) or a non-positive/NaN elapsed time
/// yields `0.0` rather than a spike.
pub fn disk_rate(prev: (u64, u64), cur: (u64, u64), elapsed_secs: f64) -> (f64, f64) {
    if !(elapsed_secs > 0.0) {
        return (0.0, 0.0);
    }
    let rate = |from: u64, to: u64| {
        to.checked_sub(from)
            .map(|d| d as f64 / elapsed_secs)
            .unwrap_or(0.0)
    };
    (rate(prev.0, cur.0), rate(prev.1, cur.1))
}

/// Parse a load-average text: either Linux `/proc/loadavg`
/// (`load1 load5 load15 running/total last_pid`) or the macOS
/// `sysctl -n vm.loadavg` form (`{ 0.10 0.20 0.30 }`). Braces are
/// ignored; the first three whitespace-separated floats win.
pub fn parse_loadavg(text: &str) -> Option<(f32, f32, f32)> {
    let cleaned: String = text.chars().filter(|c| *c != '{' && *c != '}').collect();
    let mut it = cleaned.split_whitespace();
    let one = it.next()?.parse().ok()?;
    let five = it.next()?.parse().ok()?;
    let fifteen = it.next()?.parse().ok()?;
    Some((one, five, fifteen))
}

/// Parse `/proc/uptime`: seconds since boot (suspend time included on
/// Linux), the sum over CPUs of idle time following. Retained for API
/// compatibility; the live macOS reader ([`uptime_secs`]) uses
/// `clock_gettime(CLOCK_UPTIME_RAW)` instead.
pub fn parse_uptime(text: &str) -> Option<f64> {
    text.split_whitespace().next()?.parse().ok()
}

/// Run the first program (in `programs`) that spawns and exits
/// successfully, returning its stdout lossily decoded.
fn run_command(programs: &[&str], args: &[&str]) -> Option<String> {
    for prog in programs {
        if let Ok(out) = std::process::Command::new(prog).args(args).output() {
            if out.status.success() {
                return Some(String::from_utf8_lossy(&out.stdout).into_owned());
            }
        }
    }
    None
}

/// Sample per-CPU ticks via Mach `host_processor_info`
/// (`PROCESSOR_CPU_LOAD_INFO`) and sum the cores for the aggregate.
/// `None` when the Mach call fails or reports no processors.
///
/// This is the module's main `unsafe` site; each FFI call is confined
/// to a small `unsafe` block with a SAFETY comment.
///
/// On non-macOS hosts (e.g. the Linux CI box running unit tests) there
/// is no Mach to sample from, so this returns `None`; the parser tests
/// exercise the CPU code through the `parse_*` functions instead.
#[cfg(not(target_os = "macos"))]
pub fn sample_cpu() -> Option<CpuSample> {
    None
}

/// macOS implementation of [`sample_cpu`]; see above.
#[cfg(target_os = "macos")]
#[allow(deprecated)]
pub fn sample_cpu() -> Option<CpuSample> {
    // SAFETY: mach_host_self returns a send right owned by the caller;
    // it is released with mach_port_deallocate on every path below.
    let host = unsafe { libc::mach_host_self() };
    let mut out_ptr: *mut libc::integer_t = std::ptr::null_mut();
    let mut out_count: libc::natural_t = 0;
    let mut out_info_count: libc::mach_msg_type_number_t = 0;
    // SAFETY: `host` is the valid host port obtained above and all
    // out-pointers are valid stack slots. Argument order per the libc
    // binding: (host, flavour, out_processor_count, out_processor_info,
    // out_processor_infoCnt). On KERN_SUCCESS (0), `out_ptr` points to
    // a vm allocation of `out_info_count` integer_t (4 bytes each)
    // owned by the caller (freed below) and `out_count` is the number
    // of processors; on failure no allocation is transferred.
    #[allow(deprecated)]
    let ret = unsafe {
        libc::host_processor_info(
            host,
            PROCESSOR_CPU_LOAD_INFO,
            &mut out_count,
            &mut out_ptr,
            &mut out_info_count,
        )
    };
    if ret != 0 {
        // SAFETY: releasing the host send right obtained above.
        unsafe {
            mach_port_deallocate(libc::mach_task_self(), host);
        }
        return None;
    }
    // The allocation is `out_info_count` integer_t values; the element
    // count read from the buffer is `out_info_count` (kept independent
    // of `out_count`, the processor count, so the vm_deallocate size
    // and the slice length always agree with the kernel allocation).
    let count = out_info_count as usize;
    if out_ptr.is_null() || count == 0 {
        if !out_ptr.is_null() {
            // SAFETY: allocation transferred by the successful call
            // above; size is `out_info_count * sizeof(integer_t)`
            // (4 bytes per element).
            unsafe {
                libc::vm_deallocate(
                    libc::mach_task_self(),
                    out_ptr as libc::vm_address_t,
                    (count * std::mem::size_of::<libc::integer_t>()) as libc::vm_size_t,
                );
            }
        }
        // SAFETY: releasing the host send right obtained above.
        unsafe {
            mach_port_deallocate(libc::mach_task_self(), host);
        }
        return None;
    }
    // SAFETY: on success the kernel transferred a readable allocation
    // of `count` integer_t values; copy them out before freeing.
    let ticks: Vec<libc::integer_t> =
        unsafe { std::slice::from_raw_parts(out_ptr, count) }.to_vec();
    // SAFETY: pairs with the allocation transferred by the successful
    // host_processor_info call; `count * sizeof(integer_t)` is the
    // exact allocation size the kernel reported.
    unsafe {
        libc::vm_deallocate(
            libc::mach_task_self(),
            out_ptr as libc::vm_address_t,
            (count * std::mem::size_of::<libc::integer_t>()) as libc::vm_size_t,
        );
    }
    // SAFETY: releasing the host send right obtained above.
    unsafe {
        mach_port_deallocate(libc::mach_task_self(), host);
    }
    let cores: Vec<CpuTimes> = ticks
        .chunks_exact(CPU_TICKS_PER_CORE)
        .map(|c| cpu_times_from_mach([c[0] as u32, c[1] as u32, c[2] as u32, c[3] as u32]))
        .collect();
    if cores.is_empty() {
        return None;
    }
    let total = sum_cpu_times(&cores);
    Some(CpuSample { total, cores })
}

/// Sample memory from `vm_stat`, merging swap from
/// `sysctl vm.swapusage` when available; `None` if `vm_stat` is
/// unavailable or unparseable.
pub fn sample_mem() -> Option<MemInfo> {
    let mut text = run_command(&["/usr/bin/vm_stat", "vm_stat"], &[])?;
    if let Some(swap) = run_command(&["/usr/sbin/sysctl", "sysctl"], &["-n", "vm.swapusage"]) {
        text.push('\n');
        text.push_str(&swap);
    }
    parse_meminfo_pages(&text, page_size())
}

/// Cumulative `(read_bytes, write_bytes)` over all whole disks.
///
/// Always `None` on macOS: there is no `/proc/diskstats` source, and
/// the IOKit statistics that could replace it are outside this
/// module's std+libc remit. Callers (and the UI disk-I/O line) must
/// treat `None` as "hide the rate", as on any other degraded source.
/// [`parse_diskstats`]/[`disk_rate`] remain for API compatibility.
pub fn disk_io() -> Option<(u64, u64)> {
    None
}

/// 1/5/15-minute load averages via `getloadavg(3)`, falling back to
/// parsing `sysctl -n vm.loadavg`; `(0.0, 0.0, 0.0)` when unavailable.
pub fn loadavg() -> (f32, f32, f32) {
    let mut buf = [0.0f64; 3];
    // SAFETY: `buf` is a valid writable `[f64; 3]` out-array and 3 is
    // its element count; getloadavg writes at most that many doubles
    // and returns how many it wrote.
    let n = unsafe { libc::getloadavg(buf.as_mut_ptr(), 3) };
    if n >= 3 {
        return (buf[0] as f32, buf[1] as f32, buf[2] as f32);
    }
    if let Some(text) = run_command(&["/usr/sbin/sysctl", "sysctl"], &["-n", "vm.loadavg"]) {
        if let Some(v) = parse_loadavg(&text) {
            return v;
        }
    }
    if n > 0 {
        return (
            buf[0] as f32,
            if n > 1 { buf[1] as f32 } else { 0.0 },
            if n > 2 { buf[2] as f32 } else { 0.0 },
        );
    }
    (0.0, 0.0, 0.0)
}

/// Parse `sysctl -n kern.boottime` output
/// (`{ sec = 1700000000, usec = 123456 }`) into epoch seconds.
fn parse_boottime(text: &str) -> Option<f64> {
    let rest = &text[text.find("sec")? + 3..];
    let after_eq = &rest[rest.find('=')? + 1..];
    after_eq
        .split_whitespace()
        .next()?
        .trim_end_matches(',')
        .parse()
        .ok()
}

/// Seconds since boot (sleep time included) via
/// `clock_gettime(CLOCK_UPTIME_RAW)`; falls back to
/// `kern.boottime` vs. the wall clock, then `0.0`.
pub fn uptime_secs() -> f64 {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid writable `timespec` out-pointer for
    // clock_gettime; the clock id is a scalar constant.
    // `CLOCK_UPTIME_RAW` exists only on macOS; Linux uses
    // `CLOCK_BOOTTIME` next, with the same "seconds since boot,
    // suspend included" semantics.
    #[cfg(target_os = "macos")]
    if unsafe { libc::clock_gettime(libc::CLOCK_UPTIME_RAW, &mut ts) } == 0 {
        let secs = ts.tv_sec as f64 + ts.tv_nsec as f64 / 1_000_000_000.0;
        if secs > 0.0 {
            return secs;
        }
    }
    // Linux: `CLOCK_BOOTTIME` is the closest analogue (seconds since
    // boot, suspend time included — same semantics as macOS
    // CLOCK_UPTIME_RAW, and what /proc/uptime reports). The
    // kern.boottime sysctl fallback below only exists on macOS.
    #[cfg(target_os = "linux")]
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) } == 0 {
        let secs = ts.tv_sec as f64 + ts.tv_nsec as f64 / 1_000_000_000.0;
        if secs > 0.0 {
            return secs;
        }
    }
    if let Some(text) = run_command(&["/usr/sbin/sysctl", "sysctl"], &["-n", "kern.boottime"]) {
        if let Some(boot) = parse_boottime(&text) {
            if let Ok(now) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
                let diff = now.as_secs_f64() - boot;
                if diff > 0.0 {
                    return diff;
                }
            }
        }
    }
    0.0
}

/// Everything in one call, for a poller/UI tick. Rates still need two
/// snapshots plus their timestamps (see [`CpuSample::usage_since`] and
/// [`disk_rate`]).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Snapshot {
    pub cpu: Option<CpuSample>,
    pub mem: Option<MemInfo>,
    pub disks: Vec<DiskInfo>,
    /// Cumulative `(read_bytes, write_bytes)` over whole disks.
    /// Always `None` on macOS (see [`disk_io`]).
    pub disk_io: Option<(u64, u64)>,
    pub loadavg: (f32, f32, f32),
    pub uptime_secs: f64,
}

/// Take a [`Snapshot`] of all metrics.
pub fn sample() -> Snapshot {
    Snapshot {
        cpu: sample_cpu(),
        mem: sample_mem(),
        disks: disks(),
        disk_io: disk_io(),
        loadavg: loadavg(),
        uptime_secs: uptime_secs(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Mach CSV cores (user,system,idle,nice), aggregate summed by the
    // parser: total 800 ticks, idle 600. Previous sample: total 400,
    // idle 300 -> delta total 400, idle 300, busy 100/400 = 0.25.
    const STAT: &str = "\
50,50,300,0
50,50,300,0
";
    const STAT_PREV: &str = "\
25,25,150,0
25,25,150,0
";

    #[test]
    fn cpu_csv_usage_basic() {
        let cur = parse_stat(STAT).unwrap();
        let prev = parse_stat(STAT_PREV).unwrap();
        assert_eq!(cur.core_count(), 2);
        // Mach order maps to user/system/idle/nice; the rest stay 0.
        assert_eq!(
            cur.cores[0],
            CpuTimes {
                user: 50,
                system: 50,
                idle: 300,
                ..CpuTimes::default()
            }
        );
        assert_eq!(cur.total.user, 100);
        assert_eq!(cur.total.system, 100);
        assert_eq!(cur.total.idle, 600);
        assert_eq!(cur.total.nice, 0);
        assert_eq!(cur.total.iowait, 0);
        assert_eq!(cur.total.total(), 800);
        assert_eq!(cur.total.idle_all(), 600);
        assert_eq!(cur.usage_since(&prev), Some(0.25));
    }

    #[test]
    fn cpu_usage_no_elapsed_is_none() {
        let cur = parse_stat(STAT).unwrap();
        assert_eq!(cur.usage_since(&cur), None);
    }

    #[test]
    fn cpu_usage_backwards_is_none() {
        let cur = parse_stat(STAT_PREV).unwrap();
        let prev = parse_stat(STAT).unwrap();
        assert_eq!(cur.usage_since(&prev), None);
    }

    #[test]
    fn cpu_per_core_usage_and_hotplug_padding() {
        let cur = parse_stat(STAT).unwrap();
        let prev = parse_stat(STAT_PREV).unwrap();
        assert_eq!(
            cur.per_core_usage_since(&prev),
            vec![Some(0.25), Some(0.25)]
        );
        // A prev sample with fewer cores pads with None (hotplug).
        let mut short_prev = parse_stat(STAT_PREV).unwrap();
        short_prev.cores.truncate(1);
        assert_eq!(
            cur.per_core_usage_since(&short_prev),
            vec![Some(0.25), None]
        );
    }

    #[test]
    fn parse_cpu_line_csv_and_legacy() {
        // Mach CSV: user,system,idle,nice.
        let t = parse_cpu_line("10,20,30,40").unwrap();
        assert_eq!((t.user, t.system, t.idle, t.nice), (10, 20, 30, 40));
        assert_eq!(t.total(), 100);
        assert_eq!(t.iowait + t.irq + t.guest, 0);
        // Labelled CSV keeps the same mapping.
        let labelled = parse_cpu_line("cpu0: 10,20,30,40").unwrap();
        assert_eq!(labelled, t);
        // Too few CSV fields / garbage.
        assert_eq!(parse_cpu_line("1,2,3"), None);
        assert_eq!(parse_cpu_line("a,b,c,d"), None);
        assert_eq!(parse_cpu_line(""), None);
        // Legacy Linux whitespace form still parses (fixture compat):
        // columns user nice system idle ...
        let legacy = parse_cpu_line("cpu 1 2 3 4").unwrap();
        assert_eq!(
            (legacy.user, legacy.nice, legacy.system, legacy.idle),
            (1, 2, 3, 4)
        );
        let short = parse_cpu_line("cpu 1 2").unwrap();
        assert_eq!((short.user, short.nice, short.system), (1, 2, 0));
        assert_eq!(short.total(), 3);
        assert_eq!(parse_cpu_line("cpu"), None);
        assert_eq!(parse_cpu_line("bogus 1 2 3 4"), None);
    }

    #[test]
    fn parse_stat_empty_and_garbage_is_none() {
        assert_eq!(parse_stat(""), None);
        assert_eq!(parse_stat("\n\n"), None);
        assert_eq!(parse_stat("not a stat file\n"), None);
        assert_eq!(parse_stat("a,b,c,d\n"), None);
        // A single CSV line is a one-core sample whose total is itself.
        let s = parse_stat("10,20,30,40\n").unwrap();
        assert_eq!(s.core_count(), 1);
        assert_eq!(s.total, s.cores[0].clone());
    }

    // vm_stat fixture (pages): free 1000, active 4000, inactive 2000,
    // speculative 500, wired 1500, compressor-occupied 1000,
    // file-backed 3000. Total = 10000 pages, available = 3500 pages.
    const VM_STAT: &str = "\
Mach Virtual Memory Statistics: (page size of 4096 bytes)
Pages free:                               1000.
Pages active:                             4000.
Pages inactive:                           2000.
Pages speculative:                         500.
Pages throttled:                             0.
Pages wired down:                       1500.
Pages purgeable:                         100.
\"Translation faults\":                 99999999.
File-backed pages:                      3000.
Anonymous pages:                      3000.
Pages stored in compressor:           1000.
Pages occupied by compressor:         1000.
Decompressions:                          500.
Compressions:                            600.
Pageins:                               12345.
Pageouts:                                100.
Swapins:                                   0.
Swapouts:                                   0.
";

    #[test]
    fn meminfo_vm_stat_parse() {
        let m = parse_meminfo_pages(VM_STAT, 4096).unwrap();
        assert_eq!(m.total_bytes, 10_000 * 4096);
        assert_eq!(m.available_bytes, 3_500 * 4096);
        assert_eq!(m.free_bytes, 1_000 * 4096);
        assert_eq!(m.cached_bytes, 3_000 * 4096); // file-backed pages
        assert_eq!(m.used_bytes(), 6_500 * 4096);
        assert!(
            (m.used_frac() - 0.65).abs() < 1e-6,
            "used_frac={}",
            m.used_frac()
        );
        // vm_stat alone carries no swap.
        assert!(!m.swap_present());
        assert_eq!(m.swap_used_bytes(), 0);
        assert_eq!(m.swap_used_frac(), 0.0);
    }

    #[test]
    fn meminfo_swapusage_and_public_parse() {
        // Appended sysctl vm.swapusage line fills the swap fields.
        let text =
            format!("{VM_STAT}total = 2048.00M  used = 1024.00M  free = 1024.00M  (encrypted)\n");
        let m = parse_meminfo_pages(&text, 4096).unwrap();
        assert!(m.swap_present());
        assert_eq!(m.swap_total_bytes, 2048 * 1024 * 1024);
        assert_eq!(m.swap_free_bytes, 1024 * 1024 * 1024);
        assert_eq!(m.swap_used_bytes(), 1024 * 1024 * 1024);
        assert_eq!(m.swap_used_frac(), 0.5);
        // Unit scaling incl. G, and free = total - used fallback.
        let (total, free) = parse_swapusage("total = 1.00G  used = 512.00M").unwrap();
        assert_eq!(total, 1024 * 1024 * 1024);
        assert_eq!(free, total - 512 * 1024 * 1024);
        assert_eq!(parse_swapusage("garbage"), None);
        // Public parse_meminfo converts with the live page size, so
        // the expectation scales with the host page size.
        let pub_m = parse_meminfo(VM_STAT).unwrap();
        assert_eq!(pub_m.total_bytes, 10_000 * page_size());
        assert_eq!(pub_m.available_bytes, 3_500 * page_size());
    }

    #[test]
    fn meminfo_missing_total_is_none() {
        assert_eq!(parse_meminfo_pages("", 4096), None);
        assert_eq!(parse_meminfo_pages("garbage\n", 4096), None);
        // All-zero page counts sum to zero total -> None.
        assert_eq!(
            parse_meminfo_pages("Pages free: 0.\nPages active: 0.\n", 4096),
            None
        );
        assert_eq!(parse_meminfo(""), None);
    }

    // Whole disks only: sda (200000/400000 sectors) + nvme0n1
    // (100000/200000) + mmcblk0 (50000/60000). Partitions, loop0 and
    // dm-0 must not be counted. (Linux grammar kept for compat;
    // disk_io() itself is None on macOS.)
    const DISKSTATS: &str = "\
   8       0 sda 1000 100 200000 5000 2000 200 400000 6000 0 11000 9000
   8       1 sda1 900 90 180000 4500 1800 180 360000 5400 0 9900 8100
 259       0 nvme0n1 500 50 100000 3000 1000 100 200000 4000 0 7000 6000
 259       1 nvme0n1p1 400 40 90000 2700 900 90 180000 3600 0 6300 5400
   7       0 loop0 10 0 1024 5 10 0 2048 5 0 10 10
 253       0 dm-0 700 0 140000 3500 1400 0 280000 4200 0 7700 6300
 179       0 mmcblk0 100 10 50000 1000 200 20 60000 1200 0 2200 1800
 179       1 mmcblk0p1 90 9 45000 900 180 18 54000 1080 0 1980 1620
";

    #[test]
    fn diskstats_sums_whole_disks_only() {
        // (200000+100000+50000)*512 read, (400000+200000+60000)*512 written.
        assert_eq!(parse_diskstats(DISKSTATS), Some((179_200_000, 337_920_000)));
    }

    #[test]
    fn diskstats_empty_and_garbage_is_none() {
        assert_eq!(parse_diskstats(""), None);
        assert_eq!(parse_diskstats("garbage\n"), None);
        // Partitions only -> nothing whole to sum.
        assert_eq!(
            parse_diskstats("8 1 sda1 1 1 512 1 1 1 512 1 0 0 0\n"),
            None
        );
    }

    #[test]
    fn whole_disk_classification() {
        for (name, whole) in [
            ("sda", true),
            ("sda1", false),
            ("vda", true),
            ("xvdb2", false),
            ("hdc", true),
            ("nvme0n1", true),
            ("nvme0n1p3", false),
            ("nvme1n1", true),
            ("mmcblk0", true),
            ("mmcblk1p1", false),
            ("loop0", false),
            ("ram0", false),
            ("zram0", false),
            ("dm-0", false),
            ("md0", false),
            ("sr0", false),
        ] {
            assert_eq!(is_whole_disk(name), whole, "name={name}");
        }
    }

    #[test]
    fn disk_rate_basic_and_guards() {
        let (r, w) = disk_rate((0, 0), (179_200_000, 337_920_000), 2.0);
        assert_eq!((r, w), (89_600_000.0, 168_960_000.0));
        // Counter reset (reboot) reads as 0, not a huge spike.
        assert_eq!(disk_rate((1000, 1000), (10, 10), 1.0), (0.0, 0.0));
        // Zero / NaN elapsed time.
        assert_eq!(disk_rate((0, 0), (100, 100), 0.0), (0.0, 0.0));
        assert_eq!(disk_rate((0, 0), (100, 100), f64::NAN), (0.0, 0.0));
    }

    #[test]
    fn disk_info_used_frac_math() {
        let d = disk_info(PathBuf::from("/x"), 4_096_000, 1_024_000, 512_000);
        assert_eq!(d.total_bytes, 4_096_000);
        assert_eq!(d.used_bytes(), 3_072_000);
        assert_eq!(d.used_frac, 0.75);
        // avail (unprivileged) < free (incl. root reserve) is expected.
        assert!(d.avail_bytes < d.free_bytes);
        let zero = disk_info(PathBuf::from("/x"), 0, 0, 0);
        assert_eq!(zero.used_frac, 0.0);
    }

    #[test]
    fn loadavg_and_uptime_parse() {
        // Linux /proc/loadavg form.
        assert_eq!(
            parse_loadavg("0.52 0.58 0.59 2/1234 5678\n"),
            Some((0.52, 0.58, 0.59))
        );
        // macOS `sysctl -n vm.loadavg` form.
        assert_eq!(
            parse_loadavg("{ 0.10 0.20 0.30 }\n"),
            Some((0.10, 0.20, 0.30))
        );
        assert_eq!(parse_loadavg("0.52 0.58\n"), None);
        assert_eq!(parse_loadavg(""), None);
        assert_eq!(parse_uptime("3348.99 51428.91\n"), Some(3348.99));
        assert_eq!(parse_uptime("nope\n"), None);
        assert_eq!(parse_uptime(""), None);
        // kern.boottime fallback parser.
        assert_eq!(
            parse_boottime("{ sec = 1700000000, usec = 123456 }\n"),
            Some(1_700_000_000.0)
        );
    }

    // Live smoke tests (host-dependent by nature): only invariants
    // are asserted, never exact values, and every source is allowed
    // to be unavailable (None) on a degraded host.
    #[test]
    fn live_samples_are_sane_on_macos() {
        // On macOS a successful sample must be sane; off-macOS
        // `sample_cpu` is a stub returning None, so this stays a
        // no-op there rather than weakening the parsers.
        #[cfg(target_os = "macos")]
        if let Some(cpu) = sample_cpu() {
            assert!(cpu.total.total() > 0);
            assert!(!cpu.cores.is_empty());
            assert_eq!(cpu.core_count(), cpu.cores.len());
        }
        if let Some(mem) = sample_mem() {
            assert!(mem.total_bytes > 0);
            assert!(mem.available_bytes <= mem.total_bytes);
            assert!((0.0..=1.0).contains(&mem.used_frac()));
        }
        // Documented macOS limitation: no disk-I/O source in std+libc.
        assert!(disk_io().is_none());
        let (l1, l5, l15) = loadavg();
        assert!(l1 >= 0.0 && l5 >= 0.0 && l15 >= 0.0);
        assert!(uptime_secs() > 0.0);
    }

    #[test]
    fn live_disks_include_root() {
        let root = disk_at(Path::new("/")).expect("statvfs / must work");
        assert!(root.total_bytes > 0);
        assert!(root.avail_bytes <= root.free_bytes);
        assert!(root.free_bytes <= root.total_bytes);
        assert!((0.0..=1.0).contains(&root.used_frac));
        assert!(disks().iter().any(|d| d.path == Path::new("/")));
    }
}
