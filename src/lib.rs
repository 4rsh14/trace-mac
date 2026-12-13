use chrono::Local;
// Only the GUI entry point needs egui types; on non-macOS hosts the
// lib is still compiled (tests), so keep the egui import there too
// (linux gets wayland/x11 features via Cargo.toml target-dependencies
// so winit compiles), but run()/main are macOS-only below.
#[cfg(any(target_os = "macos", target_os = "linux"))]
use eframe::egui::{self, *};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::mpsc::{self, Receiver, Sender},
    thread,
    time::Duration,
};

mod firewall;
mod gpu;
mod platform;
mod procclass;
mod requests;
mod sysmetrics;
mod tracing;
// The egui UI itself is only reachable on macOS and Linux (where the
// target-gated wayland/x11 features above make winit compilable);
// elsewhere (pure test hosts) the module would not compile.
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod ui;

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct Entry {
    time: i64,
    kind: String,
    app: String,
    pid: u32,
    op: String,
    target: String,
    result: String,
    detail: String,
    #[serde(skip)]
    alert: bool,
}

impl Entry {
    fn new(kind: &str, app: &str, pid: u32, op: &str, target: String, result: &str) -> Self {
        Self {
            time: Local::now().timestamp_millis(),
            kind: kind.into(),
            app: app.into(),
            pid,
            op: op.into(),
            target,
            result: result.into(),
            detail: String::new(),
            alert: false,
        }
    }
    fn stamp(&self, full: bool) -> String {
        chrono::DateTime::from_timestamp_millis(self.time)
            .unwrap_or_default()
            .with_timezone(&Local)
            .format(if full {
                "%Y-%m-%d %H:%M:%S%.3f %:z"
            } else {
                "%H:%M:%S%.3f"
            })
            .to_string()
    }
}

type Processes = HashMap<u32, (String, u32)>;

enum Msg {
    Warning(String),
    Event(Entry),
    Status(usize, String),
    Snapshot(Processes),
    Gpu(Option<gpu::GpuInfo>),
    System(sysmetrics::Snapshot, HashMap<u32, procclass::ProcInfo>),
}

/// macOS entry point. On Linux the binary is not the deliverable
/// (tests only), so `run()` is a stub returning Ok; see main.rs.
#[cfg(target_os = "linux")]
pub fn run() -> eframe::Result {
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn run() -> eframe::Result {
    let image = image::load_from_memory(include_bytes!("../assets/Trace.png"))
        .expect("embedded icon")
        .into_rgba8();
    let icon = IconData {
        width: image.width(),
        height: image.height(),
        rgba: image.into_raw(),
    };
    let options = eframe::NativeOptions {
        viewport: ViewportBuilder::default()
            .with_icon(icon)
            .with_inner_size([1380., 880.])
            .with_min_inner_size([1020., 660.]),
        ..Default::default()
    };
    eframe::run_native(
        "Trace • macOS activity monitor",
        options,
        Box::new(|cc| Ok(Box::new(ui::Desk::new(cc)))),
    )
}
