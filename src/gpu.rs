//! GPU usage, btop-style. Vendors are tried in order, all
//! unprivileged:
//!
//! 1. NVIDIA via `nvidia-smi` (util, VRAM, temperature, power,
//!    per-process VRAM) — the original path, unchanged. Rare on
//!    modern macOS, but kept for eGPU/legacy installs.
//! 2. AMD/Intel (and Apple Silicon) via
//!    `system_profiler SPDisplaysDataType` for identity — Chipset
//!    Model, VRAM, Vendor, Total Number of Cores — merged with
//!    `ioreg -rn IOAccelerator` PerformanceStatistics utilization
//!    when available (`GPU Activity(%)`, `Device Utilization %`,
//!    `In use system memory`).
//!
//! Everything is best-effort: unreadable fields degrade to 0.0 and
//! a vendor with no readable metric stays silent, so the UI only
//! shows a panel when we actually have data — same graceful
//! degradation as the rest of the app.
//!
//! Limitations: `util_mem`, per-process VRAM and `power_w` are
//! NVIDIA-only; on the system_profiler/ioreg path they stay 0,
//! temperature is usually absent, and processes are always empty.

use std::process::Command;
use std::time::Duration;

#[derive(Clone, Debug, Default)]
pub struct GpuInfo {
    pub name: String,
    pub util_gpu: f32,
    pub util_mem: f32,
    pub vram_used_mib: f32,
    pub vram_total_mib: f32,
    pub temp_c: f32,
    pub power_w: f32,
    /// (pid, process name, VRAM MiB) sorted by memory desc.
    pub processes: Vec<(u32, String, f32)>,
}

impl GpuInfo {
    pub fn present(&self) -> bool {
        !self.name.is_empty()
    }
}

fn parse_f(s: &str) -> f32 {
    s.trim().parse().unwrap_or(0.0)
}

/// AMD/Intel/Apple distinction for fallback naming, derived from
/// `system_profiler` Vendor / Chipset Model strings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Vendor {
    Nvidia,
    Amd,
    Intel,
    Apple,
    Other,
}

impl Vendor {
    fn fallback_name(self) -> &'static str {
        match self {
            Vendor::Nvidia => "NVIDIA GPU",
            Vendor::Amd => "AMD GPU",
            Vendor::Intel => "Intel GPU",
            Vendor::Apple => "Apple GPU",
            Vendor::Other => "GPU",
        }
    }
}

fn vendor_from_text(s: &str) -> Vendor {
    let l = s.to_ascii_lowercase();
    if l.contains("nvidia") || l.contains("geforce") {
        Vendor::Nvidia
    } else if l.contains("amd") || l.contains("radeon") || l.contains("ati") {
        Vendor::Amd
    } else if l.contains("intel") {
        Vendor::Intel
    } else if l.contains("apple") {
        Vendor::Apple
    } else {
        Vendor::Other
    }
}

fn query_nvidia() -> Option<GpuInfo> {
    let out = Command::new("nvidia-smi")
        .args([
            "--query-gpu=name,utilization.gpu,utilization.memory,memory.used,memory.total,temperature.gpu,power.draw",
            "--format=csv,noheader,nounits",
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let first = text.lines().next()?;
    let f: Vec<&str> = first.split(',').collect();
    if f.len() < 7 {
        return None;
    }
    let mut info = GpuInfo {
        name: f[0].trim().to_string(),
        util_gpu: parse_f(f[1]),
        util_mem: parse_f(f[2]),
        vram_used_mib: parse_f(f[3]),
        vram_total_mib: parse_f(f[4]),
        temp_c: parse_f(f[5]),
        power_w: parse_f(f[6]),
        processes: Vec::new(),
    };

    if let Ok(pout) = Command::new("nvidia-smi")
        .args([
            "--query-compute-apps=pid,process_name,used_memory",
            "--format=csv,noheader,nounits",
        ])
        .output()
    {
        if pout.status.success() {
            let ptext = String::from_utf8_lossy(&pout.stdout);
            for line in ptext.lines() {
                let p: Vec<&str> = line.split(',').collect();
                if p.len() >= 3 {
                    if let Ok(pid) = p[0].trim().parse::<u32>() {
                        info.processes
                            .push((pid, p[1].trim().to_string(), parse_f(p[2])));
                    }
                }
            }
            info.processes
                .sort_by(|a, b| b.2.partial_cmp(&a.2).unwrap_or(std::cmp::Ordering::Equal));
        }
    }
    Some(info)
}

// ---------- system_profiler + ioreg (AMD / Intel / Apple Silicon) ----------

/// One GPU stanza from `system_profiler SPDisplaysDataType`.
/// Fields are extracted by `key:` prefix, case-insensitive:
/// `Chipset Model:`, `VRAM:`, `Vendor:`, `Total Number of Cores:`.
#[derive(Clone, Default)]
struct DisplayGpu {
    name: String,
    vendor_text: String,
    vram_mib: Option<f32>,
    cores: Option<u32>,
}

fn prop_value<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let t = line.trim_start();
    if t.len() < key.len() {
        return None;
    }
    if t[..key.len()].eq_ignore_ascii_case(key) {
        let rest = t[key.len()..].trim_start();
        if let Some(v) = rest.strip_prefix(':') {
            return Some(v.trim());
        }
        // Keys with a parenthesized qualifier, e.g. `VRAM (Total):`.
        if rest.starts_with('(') {
            if let Some(close) = rest.find(')') {
                let after = rest[close + 1..].trim_start();
                if let Some(v) = after.strip_prefix(':') {
                    return Some(v.trim());
                }
            }
        }
    }
    None
}

/// Parse a size like `8 GB`, `1536 MB`, `24 GB:` into MiB.
fn parse_size_mib(s: &str) -> Option<f32> {
    let t = s.trim().trim_end_matches(':').trim();
    let num_end = t
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(t.len());
    let num: f32 = t[..num_end].trim().parse().ok()?;
    let unit = t[num_end..].trim().to_ascii_uppercase();
    let factor = if unit.starts_with("GB") {
        1024.0
    } else if unit.starts_with("MB") {
        1.0
    } else if unit.starts_with("TB") {
        1_048_576.0
    } else if unit.starts_with("KB") {
        1.0 / 1024.0
    } else {
        return None;
    };
    Some(num * factor)
}

fn parse_system_profiler(text: &str) -> Vec<DisplayGpu> {
    let mut gpus: Vec<DisplayGpu> = Vec::new();
    let mut cur: Option<DisplayGpu> = None;
    for line in text.lines() {
        if let Some(v) = prop_value(line, "Chipset Model") {
            if let Some(g) = cur.take() {
                if !g.name.is_empty() || g.vram_mib.is_some() {
                    gpus.push(g);
                }
            }
            cur = Some(DisplayGpu {
                name: v.to_string(),
                ..Default::default()
            });
            continue;
        }
        let Some(g) = &mut cur else { continue };
        if let Some(v) = prop_value(line, "Vendor") {
            g.vendor_text = v.to_string();
        } else if let Some(v) = prop_value(line, "VRAM") {
            g.vram_mib = parse_size_mib(v);
        } else if let Some(v) = prop_value(line, "Total Number of Cores") {
            if let Ok(n) = v.trim().trim_end_matches(':').parse::<u32>() {
                g.cores = Some(n);
            }
        }
    }
    if let Some(g) = cur.take() {
        if !g.name.is_empty() || g.vram_mib.is_some() {
            gpus.push(g);
        }
    }
    gpus
}

/// Utilization from `ioreg -rn IOAccelerator`. `PerformanceStatistics`
/// is a dict like `{ "GPU Activity(%)" = 12; "Device Utilization %" = 34; "In use system memory" = 1073741824; }`.
/// We take the first PerformanceStatistics block in the dump.
fn parse_ioreg_stats(text: &str) -> Option<(f32, Option<f32>)> {
    let util = extract_ioreg_number(text, "GPU Activity(%)")
        .or_else(|| extract_ioreg_number(text, "Device Utilization %"))
        .or_else(|| extract_ioreg_number(text, "Device Utilization%"));
    let mem_used = extract_ioreg_number(text, "In use system memory");
    util.map(|u| (u, mem_used))
}

fn extract_ioreg_number(text: &str, key: &str) -> Option<f32> {
    let idx = text.find(key)?;
    let rest = &text[idx + key.len()..];
    let after_eq = rest.split('=').nth(1)?;
    let num: String = after_eq
        .trim_start()
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.' || *c == '-')
        .collect();
    if num.is_empty() || num == "." {
        return None;
    }
    num.parse::<f32>().ok().filter(|v| v.is_finite())
}

fn query_apple() -> Option<GpuInfo> {
    let sp = Command::new("system_profiler")
        .args(["SPDisplaysDataType"])
        .output()
        .ok()?;
    if !sp.status.success() {
        return None;
    }
    let sp_text = String::from_utf8_lossy(&sp.stdout);
    let mut gpus = parse_system_profiler(&sp_text);
    if gpus.is_empty() {
        return None;
    }
    let gpu = gpus.remove(0);

    let mut util_gpu = 0.0f32;
    let mut vram_used = 0.0f32;
    if let Ok(io) = Command::new("ioreg")
        .args(["-rn", "IOAccelerator"])
        .output()
    {
        if io.status.success() {
            let text = String::from_utf8_lossy(&io.stdout);
            if let Some((util, mem_used_bytes)) = parse_ioreg_stats(&text) {
                util_gpu = util;
                if let Some(bytes) = mem_used_bytes {
                    vram_used = bytes / 1_048_576.0;
                }
            }
        }
    }

    let vendor = vendor_from_text(&format!("{} {}", gpu.name, gpu.vendor_text));
    let name = if gpu.name.trim().is_empty() {
        vendor.fallback_name().to_string()
    } else {
        gpu.name.clone()
    };
    Some(GpuInfo {
        name,
        util_gpu,
        util_mem: 0.0,
        vram_used_mib: vram_used,
        vram_total_mib: gpu.vram_mib.unwrap_or(0.0),
        temp_c: 0.0,
        power_w: 0.0,
        processes: Vec::new(),
    })
}

/// Try vendors in order: NVIDIA (`nvidia-smi`) -> system_profiler +
/// ioreg (AMD / Intel / Apple Silicon). `None` when nothing readable
/// was found.
pub fn query() -> Option<GpuInfo> {
    query_nvidia().or_else(query_apple)
}

/// Background poller: queries every 2 seconds and sends updates over
/// the channel. Exits silently when no vendor path works.
pub fn poll_loop(tx: std::sync::mpsc::Sender<Option<GpuInfo>>) {
    loop {
        let _ = tx.send(query());
        std::thread::sleep(Duration::from_secs(2));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn approx(a: f32, b: f32) {
        assert!((a - b).abs() < 0.01, "{a} != {b}");
    }

    const SP_M3: &str = "\
Graphics/Displays:

    Apple M3:

      Chipset Model: Apple M3
      Type: GPU
      Bus: Built-In
      Total Number of Cores: 10
      Vendor: Apple (0x106b)
      Metal Support: Metal 3
      Disconnected: No
";

    const SP_AMD: &str = "\
Graphics/Displays:

    AMD Radeon RX 560:

      Chipset Model: AMD Radeon RX 560
      Type: GPU
      Bus: PCIe
      PCIe Lane Width: x16
      VRAM (Total): 8 GB
      Vendor: AMD (0x1002)
      Metal Support: Metal 2
";

    const SP_INTEL: &str = "\
Graphics/Displays:

    Intel UHD Graphics 630:

      Chipset Model: Intel UHD Graphics 630
      Type: GPU
      Bus: Built-In
      VRAM (Dynamic, Max): 1536 MB
      Vendor: Intel
      Metal Support: Metal 2
";

    const IOREG_SAMPLE: &str = r#"
+-o IOAccelerator@0  <class IOAccelerator, id 0x1001, registered, matched>
    {
      "PerformanceStatistics" = {"GPU Activity(%)"=12;"Device Utilization %"=34;"In use system memory"=1073741824;"idle time"=0}
    }
"#;

    #[test]
    fn parse_handles_na_power() {
        // GTX 1050 Ti reports [N/A] for power.draw — must parse as 0.
        let csv = "NVIDIA GeForce GTX 1050 Ti, 5, 2, 457, 4096, 36, [N/A]";
        let f: Vec<&str> = csv.split(',').collect();
        assert_eq!(f[6].trim(), "[N/A]");
        assert_eq!(parse_f(f[6]), 0.0);
        assert_eq!(parse_f(f[3]), 457.0);
    }

    #[test]
    fn vendor_text_classification() {
        assert_eq!(vendor_from_text("NVIDIA GeForce GTX 1080"), Vendor::Nvidia);
        assert_eq!(vendor_from_text("AMD Radeon Pro 560X"), Vendor::Amd);
        assert_eq!(vendor_from_text("Intel"), Vendor::Intel);
        assert_eq!(vendor_from_text("Apple M3"), Vendor::Apple);
        assert_eq!(vendor_from_text("Mystery GPU"), Vendor::Other);
    }

    #[test]
    fn system_profiler_apple_silicon() {
        let gpus = parse_system_profiler(SP_M3);
        assert_eq!(gpus.len(), 1);
        let g = &gpus[0];
        assert_eq!(g.name, "Apple M3");
        assert_eq!(g.vendor_text, "Apple (0x106b)");
        assert_eq!(
            vendor_from_text(&format!("{} {}", g.name, g.vendor_text)),
            Vendor::Apple
        );
        assert_eq!(g.cores, Some(10));
        assert!(
            g.vram_mib.is_none(),
            "Apple Silicon has no discrete VRAM line"
        );
    }

    #[test]
    fn system_profiler_amd_vram() {
        let gpus = parse_system_profiler(SP_AMD);
        assert_eq!(gpus.len(), 1);
        let g = &gpus[0];
        assert_eq!(g.name, "AMD Radeon RX 560");
        approx(g.vram_mib.unwrap(), 8192.0);
        assert_eq!(vendor_from_text(&g.vendor_text), Vendor::Amd);
    }

    #[test]
    fn system_profiler_intel_dynamic_vram() {
        let gpus = parse_system_profiler(SP_INTEL);
        assert_eq!(gpus.len(), 1);
        approx(gpus[0].vram_mib.unwrap(), 1536.0);
        assert_eq!(vendor_from_text(&gpus[0].vendor_text), Vendor::Intel);
    }

    #[test]
    fn system_profiler_parses_size_units() {
        approx(parse_size_mib("8 GB").unwrap(), 8192.0);
        approx(parse_size_mib("1536 MB").unwrap(), 1536.0);
        approx(parse_size_mib("1024 MB:").unwrap(), 1024.0);
        approx(parse_size_mib("2 TB").unwrap(), 2_097_152.0);
        assert!(parse_size_mib("unknown").is_none());
    }

    #[test]
    fn system_profiler_multiple_gpus() {
        let text = format!("{}\n{}", SP_M3, SP_INTEL);
        let gpus = parse_system_profiler(&text);
        assert_eq!(gpus.len(), 2);
        assert_eq!(gpus[0].name, "Apple M3");
        assert_eq!(gpus[1].name, "Intel UHD Graphics 630");
    }

    #[test]
    fn ioreg_performance_statistics_parse() {
        let (util, mem_used) = parse_ioreg_stats(IOREG_SAMPLE).expect("stats");
        approx(util, 12.0); // "GPU Activity(%)" preferred
        approx(mem_used.unwrap(), 1_073_741_824.0);
    }

    #[test]
    fn ioreg_falls_back_to_device_utilization() {
        let text = r#"{"Device Utilization %"=57;"In use system memory"=536870912}"#;
        let (util, mem) = parse_ioreg_stats(text).expect("stats");
        approx(util, 57.0);
        approx(mem.unwrap() / 1_048_576.0, 512.0);
    }

    #[test]
    fn parsers_reject_garbage() {
        assert!(parse_system_profiler("").is_empty());
        assert!(parse_system_profiler("no GPUs here").is_empty());
        assert!(parse_ioreg_stats("").is_none());
        assert!(parse_ioreg_stats("{}").is_none());
        assert!(parse_ioreg_stats(r#"{"GPU Activity(%)"="unknown"}"#).is_none());
    }
}
