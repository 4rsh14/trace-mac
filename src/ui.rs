use crate::*;
use std::{io, io::Write, path::PathBuf, sync::atomic::Ordering::Relaxed};

const BG: Color32 = Color32::from_rgb(14, 18, 23);
const PANEL: Color32 = Color32::from_rgb(21, 26, 33);
const BORDER: Color32 = Color32::from_rgb(48, 59, 71);
const DIM: Color32 = Color32::from_rgb(160, 175, 192);
const WHITE: Color32 = Color32::from_rgb(236, 241, 247);
const CYAN: Color32 = Color32::from_rgb(66, 221, 244);
const GREEN: Color32 = Color32::from_rgb(91, 229, 155);
const BLUE: Color32 = Color32::from_rgb(32, 57, 81);
const RED: Color32 = Color32::from_rgb(255, 135, 112);
const TYPES: [&str; 7] = [
    "All", "Firewall", "Network", "DNS", "Files", "Registry", "Process",
];

fn color(k: &str) -> Color32 {
    match k {
        "Firewall" => RED,
        "Registry" => Color32::from_rgb(215, 149, 255),
        "Files" => Color32::from_rgb(255, 195, 83),
        "Process" => GREEN,
        _ => CYAN,
    }
}

fn text(p: &Painter, at: Pos2, s: &str, size: f32, c: Color32, w: f32) {
    let mut job = egui::text::LayoutJob::simple_singleline(
        s.replace(['\r', '\n'], " "),
        FontId::proportional(size),
        c,
    );
    job.wrap = egui::text::TextWrapping::truncate_at_width(w.max(1.));
    let g = p.layout_job(job);
    p.galley(at - vec2(0., g.size().y / 2.), g, c);
}

fn card(p: &Painter, r: Rect, line: Color32, fill: Color32) {
    p.rect(r, 8., fill, Stroke::new(1.0_f32, line), StrokeKind::Inside);
}

fn directory() -> PathBuf {
    // macOS equivalent of %LOCALAPPDATA%\TraceDesk on Windows and
    // $XDG_DATA_HOME on Linux: ~/Library/Application Support/TraceDesk
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_default()
        .join("Library/Application Support/TraceDesk")
}

fn save(data: &[&Entry]) -> std::io::Result<PathBuf> {
    let dir = directory();
    std::fs::create_dir_all(&dir)?;
    let path = dir.join(format!(
        "Trace-{}.jsonl",
        Local::now().format("%Y%m%d-%H%M%S-%3f")
    ));
    let mut file = std::io::BufWriter::new(std::fs::File::create_new(&path)?);
    for e in data {
        serde_json::to_writer(&mut file, e)?;
        file.write_all(b"\n")?;
    }
    file.flush()?;
    Ok(path)
}

fn load_log(path: &std::path::Path) -> std::io::Result<Vec<Entry>> {
    use std::io::BufRead;
    let file = std::fs::File::open(path)?;
    if file.metadata()?.len() > 128 * 1024 * 1024 {
        return Err(std::io::Error::other("File exceeds 128 MB"));
    }
    let mut events = Vec::new();
    for line in std::io::BufReader::new(file).lines() {
        let e: Entry = serde_json::from_str(&line?)?;
        if !(0..=253402300799999).contains(&e.time) || events.len() >= 100000 {
            return Err(std::io::Error::other(
                "Invalid timestamp or over 100,000 events",
            ));
        }
        events.push(e);
    }
    if events.is_empty() {
        return Err(std::io::Error::other("Empty event log"));
    }
    events.sort_by_key(|e| e.time);
    Ok(events)
}

pub struct Desk {
    inspector: requests::Inspector,
    last_flow: std::time::Instant,
    cursor: usize,
    replay: bool,
    rx: Receiver<Msg>,
    fast: Receiver<Entry>,
    _trace: Option<tracing::JoinHandleMarker>,
    notifier: platform::Notifier,
    status: [String; 3],
    names: Processes,
    rows: VecDeque<Entry>,
    fire: VecDeque<Entry>,
    frozen: Option<Vec<Entry>>,
    pid: u32,
    selected: String,
    filter: usize,
    rules: bool,
    query: String,
    search: String,
    details: Option<Entry>,
    alerts: bool,
    last: Option<Entry>,
    message: String,
    span: i64,
    gpu: Option<gpu::GpuInfo>,
    gpu_history: VecDeque<f32>,
    sudo: Option<SudoPrompt>,
    sudo_rx: Option<Receiver<io::Result<()>>>,
    tab: Tab,
    sys: Option<sysmetrics::Snapshot>,
    sys_prev: Option<sysmetrics::Snapshot>,
    sys_at: std::time::Instant,
    procs: HashMap<u32, procclass::ProcInfo>,
    procs_prev: HashMap<u32, procclass::ProcInfo>,
    procs_at: std::time::Instant,
    scope_filter: Option<procclass::Scope>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Activity,
    System,
}

struct SudoPrompt {
    password: String,
    error: String,
}

impl Desk {
    pub fn new(cc: &eframe::CreationContext) -> Self {
        // Load a nicer desktop font when available (macOS equivalent of
        // C:\Windows\Fonts\segoeui.ttf on the original).
        let mut fonts = FontDefinitions::default();
        for path in [
            "/System/Library/Fonts/HelveticaNeue.ttc",
            "/System/Library/Fonts/Supplemental/Arial.ttf",
            "/Library/Fonts/Arial.ttf",
        ] {
            if let Ok(bytes) = std::fs::read(path) {
                fonts
                    .font_data
                    .insert("MacFont".into(), FontData::from_owned(bytes).into());
                fonts
                    .families
                    .get_mut(&FontFamily::Proportional)
                    .unwrap()
                    .insert(0, "MacFont".into());
                cc.egui_ctx.set_fonts(fonts);
                break;
            }
        }
        let mut v = Visuals::dark();
        v.panel_fill = BG;
        v.window_fill = PANEL;
        v.extreme_bg_color = BG;
        v.override_text_color = Some(WHITE);
        v.widgets.inactive.bg_fill = PANEL;
        v.widgets.inactive.weak_bg_fill = PANEL;
        v.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER);
        v.selection.bg_fill = BLUE;
        cc.egui_ctx.set_visuals(v);
        cc.egui_ctx.style_mut(|s| {
            s.spacing.button_padding = vec2(10., 6.);
            s.spacing.interact_size.y = 28.;
            s.text_styles
                .insert(TextStyle::Body, FontId::proportional(15.));
            s.text_styles
                .insert(TextStyle::Button, FontId::proportional(14.));
        });
        let (tx, rx) = mpsc::channel();
        let other = tx.clone();
        thread::spawn(move || firewall::listen(other));
        let gpu_tx = tx.clone();
        thread::spawn(move || loop {
            let _ = gpu_tx.send(Msg::Gpu(gpu::query()));
            thread::sleep(Duration::from_secs(2));
        });
        let sys_tx = tx.clone();
        thread::spawn(move || loop {
            let snap = sysmetrics::sample();
            let procs = procclass::scan_current();
            if sys_tx.send(Msg::System(snap, procs)).is_err() {
                break;
            }
            thread::sleep(Duration::from_secs(1));
        });
        thread::spawn(move || platform::watch(tx));
        let (sender, fast) = mpsc::sync_channel(8000);
        let trace = tracing::start(sender);
        let elevated = platform::elevated();
        let status = match &trace {
            Ok(_) if elevated => "Tracing active".into(),
            Ok(_) => "Basic mode • Run with sudo for DNS sniffing and other users' processes".into(),
            Err(err) => format!("Tracing unavailable: {err}"),
        };
        Self {
            inspector: Default::default(),
            last_flow: std::time::Instant::now(),
            rx,
            fast,
            _trace: trace.ok(),
            notifier: platform::Notifier::new(),
            status: ["Firewall starting".into(), "Sampling".into(), status],
            names: HashMap::new(),
            rows: VecDeque::new(),
            fire: VecDeque::new(),
            frozen: None,
            cursor: 0,
            replay: false,
            pid: 0,
            selected: "All processes".into(),
            filter: 1,
            rules: false,
            search: String::new(),
            query: String::new(),
            details: None,
            alerts: true,
            last: None,
            message: String::new(),
            span: 0,
            gpu: None,
            gpu_history: VecDeque::new(),
            sudo: None,
            sudo_rx: None,
            tab: Tab::Activity,
            sys: None,
            sys_prev: None,
            sys_at: std::time::Instant::now(),
            procs: HashMap::new(),
            procs_prev: HashMap::new(),
            procs_at: std::time::Instant::now(),
            scope_filter: None,
        }
    }

    fn replay_file(&mut self, path: &std::path::Path) {
        match load_log(path) {
            Ok(events) => {
                self.select(0, "All processes".into());
                self.span = 0;
                self.cursor = events.len();
                self.frozen = Some(events);
                self.replay = true;
                self.message = "Reviewing saved events".into();
            }
            Err(err) => self.message = format!("Cannot load log: {err}"),
        }
    }

    fn ingest(&mut self, mut e: Entry) {
        if e.app.is_empty() {
            e.app = self
                .names
                .get(&e.pid)
                .map(|x| x.0.clone())
                .unwrap_or_else(|| format!("PID {}", e.pid));
        }
        if e.kind == "Firewall" {
            if e.alert {
                self.last = Some(e.clone());
            }
            self.fire.push_front(e);
            self.fire.truncate(2000);
        } else {
            self.rows.push_front(e);
            self.rows.truncate(20000);
        }
    }

    fn select(&mut self, pid: u32, name: String) {
        self.pid = pid;
        self.selected = name;
        self.filter = 0;
        self.rules = false;
        self.query.clear();
        tracing::SELECTED.store(pid, Relaxed);
    }

    fn top(&mut self, ctx: &Context) {
        TopBottomPanel::top("top").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.set_height(46.);
                let (r, _) = ui.allocate_exact_size(vec2(39., 30.), Sense::hover());
                let pts = [
                    (0., 15.),
                    (8., 15.),
                    (12., 4.),
                    (18., 28.),
                    (24., 9.),
                    (28., 15.),
                    (37., 15.),
                ];
                ui.painter().add(Shape::line(
                    pts.into_iter().map(|(x, y)| r.min + vec2(x, y)).collect(),
                    Stroke::new(2.6_f32, CYAN),
                ));
                ui.label(RichText::new("Trace").strong().size(25.));
                ui.add_space(10.);
                if ui
                    .selectable_label(self.tab == Tab::Activity, "Activity")
                    .on_hover_text("Firewall, network, processes activity")
                    .clicked()
                {
                    self.tab = Tab::Activity;
                }
                if ui
                    .selectable_label(self.tab == Tab::System, "System")
                    .on_hover_text("CPU, RAM, disk, GPU and processes by scope")
                    .clicked()
                {
                    self.tab = Tab::System;
                }
                ui.add_space(10.);
                let live = self.status[0] == "Firewall live";
                if ui
                    .selectable_label(
                        self.filter == 1,
                        RichText::new(format!("• {}", self.status[0]))
                            .color(if live { GREEN } else { RED }),
                    )
                    .on_hover_text("View system-wide firewall events")
                    .clicked()
                {
                    self.select(0, "All processes".into());
                    self.filter = 1;
                    self.span = 0;
                    self.frozen = None;
                    self.replay = false;
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui
                        .button("Export")
                        .on_hover_text("Save filtered events as JSON Lines")
                        .clicked()
                    {
                        self.message = "export".into();
                    }
                    if ui
                        .button(if self.frozen.is_none() {
                            "Pause view"
                        } else {
                            "Resume"
                        })
                        .on_hover_text("Capture and alerts continue while paused")
                        .clicked()
                    {
                        self.replay = false;
                        self.message.clear();
                        self.frozen = if self.frozen.is_none() {
                            Some(self.fire.iter().chain(&self.rows).cloned().collect())
                        } else {
                            None
                        };
                    }
                    if ui
                        .button("Replay")
                        .on_hover_text("Select a Trace JSONL export")
                        .clicked()
                        && let Some(path) = platform::choose_log(&directory())
                    {
                        self.replay_file(&path);
                    }
                    if ui
                        .button(RichText::new("Requests").color(CYAN))
                        .on_hover_text(
                            "Inspect HTTP requests and responses from HAR or a live HTTP log",
                        )
                        .clicked()
                    {
                        self.inspector.open = true;
                    }
                    if ui.button("Test alert").clicked() {
                        self.message = if self.notifier.alert(
                            "Trace • Test alert",
                            "Firewall notifications are enabled for this test.",
                        ) {
                            "Test sent via notification"
                        } else {
                            "notifications unavailable"
                        }
                        .into();
                    }
                    if ui.checkbox(&mut self.alerts, "Firewall alerts").changed() {
                        firewall::ALERTS.store(self.alerts, Relaxed);
                    }
                    if !platform::elevated()
                        && ui
                            .button("sudo")
                            .on_hover_text("Authenticate to unlock DNS sniffing and the firewall feed (restart after authenticating)")
                            .clicked()
                    {
                        self.start_sudo();
                    }
                });
            });
            if let Some(e) = self.last.clone() {
                ui.horizontal(|ui| {
                    if ui.button("Dismiss").clicked() {
                        self.last = None;
                    }
                    if ui
                        .link(RichText::new(format!(
                            "{} {} {} {}",
                            e.stamp(false),
                            e.op,
                            e.app,
                            e.target
                        )).color(RED))
                        .clicked()
                    {
                        self.details = Some(e);
                    }
                });
            }
        });
        TopBottomPanel::bottom("status").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.set_height(27.);
                ui.colored_label(DIM, &self.status[1]);
                ui.separator();
                ui.colored_label(
                    if self._trace.is_some() { GREEN } else { DIM },
                    &self.status[2],
                )
                .on_hover_text("File events follow the selected PID. Network and DNS events cover all processes.");
                let drops = tracing::DROPPED.load(Relaxed);
                if drops > 0 {
                    ui.colored_label(RED, format!("{drops} events dropped"));
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.small_button("Open exports").clicked()
                        && let Err(error) = platform::open_folder(&directory())
                    {
                        self.message = error.to_string();
                    }
                    if !self.message.is_empty()
                        && self.message != "export"
                        && ui.link(&self.message).clicked()
                    {
                        self.message.clear();
                    }
                });
            });
        });
    }

    fn sidebar(&mut self, ctx: &Context) {
        SidePanel::left("processes")
            .resizable(true)
            .default_width(291.)
            .width_range(230.0..=395.)
            .show(ctx, |ui| {
                ui.add_space(10.);
                ui.label(RichText::new("Processes").size(21.).strong());
                ui.add_space(8.);
                ui.add(
                    TextEdit::singleline(&mut self.search)
                        .hint_text("Search process or PID...")
                        .desired_width(f32::INFINITY),
                );
                ui.add_space(6.);
                if ui
                    .add_sized(
                        [ui.available_width(), 32.],
                        Button::new(format!("All processes ({})", self.names.len()))
                            .selected(self.pid == 0),
                    )
                    .clicked()
                {
                    self.select(0, "All processes".into());
                }
                ui.add_space(4.);
                let q = self.search.to_lowercase();
                let mut list: Vec<(u32, String)> = self
                    .names
                    .iter()
                    .filter(|(pid, (n, _))| {
                        q.is_empty()
                            || n.to_lowercase().contains(&q)
                            || pid.to_string().contains(&q)
                    })
                    .map(|(&pid, (n, _))| (pid, n.clone()))
                    .collect();
                let now = Local::now().timestamp_millis();
                let mut counts: HashMap<u32, [u32; 24]> = HashMap::new();
                for e in &self.rows {
                    let age = (now - e.time).max(0) / 1000;
                    if age < 24 {
                        counts.entry(e.pid).or_default()[23 - age as usize] += 1;
                    }
                }
                list.sort_by_cached_key(|(pid, n)| {
                    (!counts.contains_key(pid), n.to_lowercase(), *pid)
                });
                ui.spacing_mut().item_spacing.y = 0.;
                ScrollArea::vertical()
                    .id_salt("apps")
                    .auto_shrink([false, false])
                    .show_rows(ui, 52., list.len(), |ui, range| {
                        for i in range {
                            let (pid, n) = &list[i];
                            let (r, response) = ui.allocate_exact_size(
                                vec2(ui.available_width(), 52.),
                                Sense::click(),
                            );
                            if response.clicked() {
                                self.select(*pid, n.clone());
                            }
                            let p = ui.painter();
                            let y = r.center().y;
                            let x = r.left();
                            if self.pid == *pid {
                                p.rect_filled(r, 4., BLUE);
                                p.rect_filled(
                                    Rect::from_min_size(r.min, vec2(3., 52.)),
                                    2.,
                                    CYAN,
                                );
                            } else if response.hovered() {
                                p.rect_filled(r, 3., PANEL);
                            }
                            p.hline(r.x_range(), r.bottom(), Stroke::new(0.6_f32, BORDER));
                            // Fallback avatar: Windows used the executable's
                            // icon via SHGetFileInfo; Linux uses the first
                            // letter in a circle.
                            p.circle_filled(pos2(x + 24., y), 13., BORDER);
                            p.text(
                                pos2(x + 24., y),
                                egui::Align2::CENTER_CENTER,
                                n.chars().next().unwrap_or('?'),
                                FontId::proportional(15.),
                                DIM,
                            );
                            text(p, pos2(x + 47., y - 9.), n, 15., WHITE, r.width() - 119.);
                            text(
                                p,
                                pos2(x + 47., y + 10.),
                                &format!("PID {pid}"),
                                12.,
                                DIM,
                                120.,
                            );
                            let values = counts.get(pid).copied().unwrap_or_default();
                            let max = (*values.iter().max().unwrap()).max(2) as f32;
                            let points: Vec<Pos2> = values
                                .iter()
                                .enumerate()
                                .map(|(j, &v)| {
                                    pos2(
                                        r.right() - 65. + j as f32 * 2.55,
                                        y + 7. - 17. * v as f32 / max,
                                    )
                                })
                                .collect();
                            p.add(Shape::line(
                                points,
                                Stroke::new(
                                    1.3_f32,
                                    if counts.contains_key(pid) {
                                        CYAN
                                    } else {
                                        BORDER
                                    },
                                ),
                            ));
                            response.on_hover_text(format!(
                                "{} • PID {}\nEvents per second over the last 24 seconds",
                                n, pid
                            ));
                        }
                    });
            });
    }
}

impl Desk {
    fn start_sudo(&mut self) {
        self.sudo = Some(SudoPrompt {
            password: String::new(),
            error: String::new(),
        });
    }

    fn submit_sudo(&mut self) {
        let Some(prompt) = &mut self.sudo else { return };
        let password = std::mem::take(&mut prompt.password);
        let (tx, rx) = mpsc::channel();
        self.sudo_rx = Some(rx);
        thread::spawn(move || {
            use std::io::Write;
            let result = std::process::Command::new("sudo")
                .args(["-S", "-p", ""])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .and_then(|mut child| {
                    if let Some(mut stdin) = child.stdin.take() {
                        let _ = writeln!(stdin, "{}", password);
                    }
                    child.wait().map(|_| ())
                });
            let _ = tx.send(result);
        });
    }

    fn sudo_panel(&mut self, ctx: &Context) {
        if let Some(rx) = &self.sudo_rx {
            match rx.try_recv() {
                Ok(Ok(())) => {
                    self.sudo_rx = None;
                    self.sudo = None;
                    self.message = "sudo authenticated — restart Trace for full mode".into();
                }
                Ok(Err(e)) => {
                    self.sudo_rx = None;
                    if let Some(p) = &mut self.sudo {
                        p.error = format!("Authentication failed: {e}");
                    }
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.sudo_rx = None;
                    if let Some(p) = &mut self.sudo {
                        p.error = "Authentication failed".into();
                    }
                }
                Err(_) => {}
            }
        }
        let Some(prompt) = &mut self.sudo else { return };
        let mut cancel = false;
        let mut submit = false;
        TopBottomPanel::top("sudo").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.colored_label(RED, "sudo:");
                ui.add(
                    TextEdit::singleline(&mut prompt.password)
                        .password(true)
                        .hint_text("password")
                        .desired_width(220.),
                );
                if ui.button("Authenticate").clicked() {
                    submit = true;
                }
                if ui.button("Cancel").clicked() {
                    cancel = true;
                }
                if !prompt.error.is_empty() {
                    ui.colored_label(RED, &prompt.error);
                }
            });
        });
        if submit {
            self.submit_sudo();
        }
        if cancel {
            self.sudo = None;
            self.sudo_rx = None;
        }
    }

    fn gpu_panel(&mut self, ctx: &Context) {
        let Some(g) = self.gpu.clone() else { return };
        if !g.present() {
            return;
        }
        TopBottomPanel::bottom("gpu")
            .resizable(true)
            .default_height(150.)
            .min_height(80.)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("GPU").size(17.).strong());
                    ui.colored_label(DIM, &g.name);
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if g.power_w > 0.0 {
                            ui.colored_label(DIM, format!("{:.0} W", g.power_w));
                        }
                        ui.colored_label(WHITE, format!("{:.0}°C", g.temp_c));
                        ui.colored_label(CYAN, format!("{:.0}%", g.util_gpu));
                    });
                });
                ui.horizontal(|ui| {
                    ui.label(RichText::new("VRAM").size(12.).color(DIM));
                    let frac = if g.vram_total_mib > 0.0 {
                        (g.vram_used_mib / g.vram_total_mib).clamp(0.0, 1.0)
                    } else {
                        0.0
                    };
                    let (rect, _) = ui.allocate_exact_size(
                        vec2((ui.available_width() * 0.45).max(80.0), 10.),
                        Sense::hover(),
                    );
                    let p = ui.painter_at(rect);
                    p.rect_filled(rect, 3., PANEL);
                    if frac > 0.0 {
                        let fill = Rect::from_min_size(
                            rect.min,
                            vec2(rect.width() * frac, rect.height()),
                        );
                        p.rect_filled(fill, 3., CYAN);
                    }
                    p.rect_stroke(rect, 3., Stroke::new(1.0_f32, BORDER), StrokeKind::Inside);
                    text(
                        &p,
                        rect.right_center() - vec2(0., 0.),
                        &format!("{:.0} / {:.0} MiB", g.vram_used_mib, g.vram_total_mib),
                        11.,
                        DIM,
                        110.,
                    );
                    // util history sparkline (last 60 samples ≈ 2 min)
                    let (hist, _) = ui.allocate_exact_size(
                        vec2(ui.available_width().max(40.), 22.),
                        Sense::hover(),
                    );
                    let hp = ui.painter_at(hist);
                    if self.gpu_history.len() >= 2 {
                        let n = self.gpu_history.len() as f32;
                        let pts: Vec<Pos2> = self
                            .gpu_history
                            .iter()
                            .enumerate()
                            .map(|(i, v)| {
                                pos2(
                                    hist.left() + hist.width() * (i as f32 / (n - 1.0).max(1.0)),
                                    hist.bottom() - hist.height() * (*v / 100.0).clamp(0.0, 1.0),
                                )
                            })
                            .collect();
                        hp.add(Shape::line(pts, Stroke::new(1.4_f32, GREEN)));
                    }
                });
                if !g.processes.is_empty() {
                    ui.label(RichText::new("Top GPU processes").size(12.).color(DIM));
                    ScrollArea::vertical()
                        .id_salt("gpu-procs")
                        .max_height(64.)
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            for (pid, name, mib) in g.processes.iter().take(8) {
                                ui.horizontal(|ui| {
                                    ui.add_sized(
                                        [56., 16.],
                                        Label::new(RichText::new(format!("{:.0} MiB", mib)).color(WHITE).size(12.)),
                                    );
                                    let short: String = name.chars().rev().take(28).collect::<String>().chars().rev().collect();
                                    ui.add(Label::new(RichText::new(short).color(DIM).size(12.)).truncate());
                                    ui.colored_label(DIM, format!("PID {pid}"));
                                });
                            }
                        });
                }
            });
    }
}

fn graph(
    ui: &mut Ui,
    data: &[&Entry],
    name: &str,
    pid: u32,
    paused: bool,
) -> Option<Entry> {
    let mut clicked = None;
    let (r, _) = ui.allocate_exact_size(
        vec2(
            ui.available_width(),
            (ui.available_height() * 0.53).max(248.),
        ),
        Sense::hover(),
    );
    let p = ui.painter_at(r);
    card(&p, r, BORDER, Color32::from_rgb(15, 20, 26));
    for i in 1..(r.width() / 22.) as i32 {
        for j in 1..(r.height() / 22.) as i32 {
            p.circle_filled(r.min + vec2(i as f32 * 22., j as f32 * 22.), 0.85, BORDER);
        }
    }
    let mut seen = HashSet::new();
    let nodes: Vec<&Entry> = data
        .iter()
        .copied()
        .filter(|e| seen.insert((&e.app, &e.target)))
        .take((r.height() / 58.).clamp(3., 5.) as usize)
        .collect();
    let w = r.width();
    let source = Rect::from_center_size(
        pos2(r.left() + w * 0.155, r.center().y),
        vec2(w * 0.26, 85.),
    );
    card(&p, source, CYAN, Color32::from_rgb(20, 37, 51));
    let center = source.left_center() + vec2(29., 0.);
    for x in [-1., 1.] {
        for y in [-1., 1.] {
            p.rect_filled(
                Rect::from_center_size(center + vec2(x * 8., y * 8.), Vec2::splat(14.)),
                1.,
                CYAN,
            );
        }
    }
    text(
        &p,
        source.left_center() + vec2(55., -11.),
        name,
        17.,
        WHITE,
        source.width() - 60.,
    );
    let sub = if pid == 0 {
        "macOS".into()
    } else {
        format!("PID {pid}")
    };
    text(
        &p,
        source.left_center() + vec2(55., 12.),
        &sub,
        14.,
        DIM,
        source.width() - 58.,
    );
    if nodes.is_empty() {
        text(
            &p,
            r.center() - vec2(80., 0.),
            "No matching activity yet",
            16.,
            DIM,
            300.,
        );
    }
    let step = (r.height() - 12.) / nodes.len().max(1) as f32;
    for (i, e) in nodes.iter().enumerate() {
        let c = color(&e.kind);
        let y = r.top() + 6. + step * (0.5 + i as f32);
        let node = Rect::from_center_size(
            pos2(r.right() - w * 0.226, y),
            vec2(w * 0.415, (step - 7.).min(62.)),
        );
        let a = source.right_center();
        let b = node.left_center();
        let dx = (b.x - a.x) * 0.5;
        let curve = epaint::CubicBezierShape::from_points_stroke(
            [a, a + vec2(dx, 0.), b - vec2(dx, 0.), b],
            false,
            Color32::TRANSPARENT,
            Stroke::new(1.65_f32, c),
        );
        let middle = curve.sample(0.5);
        let t = if paused {
            0.82
        } else {
            ui.input(|i| i.time as f32 / 3. + y * 0.01).fract()
        };
        let dot = curve.sample(t);
        p.add(curve);
        p.circle_filled(dot, 6., c.gamma_multiply(0.25));
        p.circle_filled(dot, 3., WHITE);
        p.add(Shape::convex_polygon(
            vec![b, b - vec2(10., 6.), b - vec2(10., -6.)],
            c,
            Stroke::NONE,
        ));
        let op = p.layout_no_wrap(e.op.clone(), FontId::proportional(13.), c);
        let label = Rect::from_center_size(middle, op.size() + vec2(16., 7.));
        card(&p, label, c, BG);
        p.galley(label.min + vec2(8., 3.5), op, c);
        let hit = ui.interact(node, ui.id().with(("node", i)), Sense::click());
        card(&p, node, if hit.hovered() { c } else { BORDER }, PANEL);
        let icon = node.left_center() + vec2(24., 0.);
        let stroke = Stroke::new(1.55_f32, c);
        match e.kind.as_str() {
            "Network" | "DNS" => {
                p.circle_stroke(icon, 10., stroke);
                p.add(epaint::EllipseShape::stroke(icon, vec2(5., 10.), stroke));
                p.line_segment([icon - vec2(10., 0.), icon + vec2(10., 0.)], stroke);
            }
            "Firewall" => {
                p.add(Shape::closed_line(
                    vec![
                        icon + vec2(-9., -7.),
                        icon - vec2(0., 11.),
                        icon + vec2(9., -7.),
                        icon + vec2(8., 4.),
                        icon + vec2(0., 11.),
                        icon + vec2(-8., 4.),
                    ],
                    stroke,
                ));
            }
            _ => {
                p.rect_stroke(
                    Rect::from_center_size(icon, vec2(16., 20.)),
                    2.,
                    stroke,
                    StrokeKind::Middle,
                );
                p.line_segment([icon - vec2(4., 0.), icon + vec2(4., 0.)], stroke);
            }
        }
        text(
            &p,
            icon + vec2(21., -9.),
            &e.target,
            15.,
            WHITE,
            node.width() - 53.,
        );
        text(
            &p,
            icon + vec2(21., 10.),
            &format!("{} • {} • {}", e.kind, e.app, e.stamp(false)),
            12.5,
            DIM,
            node.width() - 53.,
        );
        if hit.on_hover_text(&e.target).clicked() {
            clicked = Some((*e).clone());
        }
    }
    clicked
}

fn table(ui: &mut Ui, events: &[&Entry]) -> Option<Entry> {
    let mut click = None;
    let (head, _) =
        ui.allocate_exact_size(vec2(ui.available_width(), 28.), Sense::hover());
    ui.painter().rect_filled(head, 3., PANEL);
    let w = head.width();
    let cols = [8., 119., w * 0.30, w * 0.46, w - 97., w];
    for (i, title) in [
        "Time",
        "Process",
        "Operation",
        "Path / Destination",
        "Result",
    ]
    .iter()
    .enumerate()
    {
        text(
            ui.painter(),
            head.left_center() + vec2(cols[i], 0.),
            title,
            13.,
            DIM,
            cols[i + 1] - cols[i],
        );
    }
    ui.spacing_mut().item_spacing.y = 0.;
    ScrollArea::vertical()
        .id_salt("log")
        .auto_shrink([false, false])
        .show_rows(ui, 31., events.len(), |ui, range| {
            for i in range {
                let e = events[i];
                let (r, hit) =
                    ui.allocate_exact_size(vec2(ui.available_width(), 31.), Sense::click());
                let p = ui.painter();
                let at = r.left_center();
                let c = color(&e.kind);
                if hit.hovered() {
                    p.rect_filled(r, 2., BLUE);
                } else if i % 2 == 0 {
                    p.rect_filled(r, 0., Color32::from_rgb(17, 22, 28));
                }
                p.text(
                    at + vec2(8., 0.),
                    egui::Align2::LEFT_CENTER,
                    e.stamp(false),
                    FontId::monospace(12.5),
                    WHITE,
                );
                text(
                    p,
                    at + vec2(cols[1], 0.),
                    &e.app,
                    13.5,
                    WHITE,
                    cols[2] - cols[1] - 6.,
                );
                p.circle_filled(at + vec2(cols[2] + 3., 0.), 3.5, c);
                text(
                    p,
                    at + vec2(cols[2] + 13., 0.),
                    &e.op,
                    13.5,
                    c,
                    cols[3] - cols[2] - 16.,
                );
                text(
                    p,
                    at + vec2(cols[3], 0.),
                    &e.target,
                    13.5,
                    WHITE,
                    cols[4] - cols[3] - 10.,
                );
                text(
                    p,
                    at + vec2(cols[4], 0.),
                    &e.result,
                    13.,
                    match e.result.as_str() {
                        "Success" => GREEN,
                        "Recorded" | "Observed" => DIM,
                        _ => RED,
                    },
                    88.,
                );
                if hit.on_hover_text(&e.target).clicked() {
                    click = Some(e.clone());
                }
            }
        });
    click
}

impl eframe::App for Desk {
    fn update(&mut self, ctx: &Context, _: &mut eframe::Frame) {
        ctx.request_repaint_after(Duration::from_millis(if ctx.input(|i| i.focused) {
            45
        } else {
            220
        }));
        for _ in 0..3000 {
            match self.rx.try_recv() {
                Ok(Msg::Snapshot(n)) => {
                    self.names = n;
                }
                Ok(Msg::Warning(s)) => self.message = s,
                Ok(Msg::Status(i, s)) => self.status[i] = s,
                Ok(Msg::Event(e)) => self.ingest(e),
                Ok(Msg::Gpu(g)) => {
                    self.gpu_history.push_back(g.as_ref().map(|x| x.util_gpu).unwrap_or(0.0));
                    self.gpu_history.truncate(60);
                    self.gpu = g;
                }
                Ok(Msg::System(snap, procs)) => {
                    self.sys_prev = self.sys.take();
                    self.procs_prev = std::mem::take(&mut self.procs);
                    self.procs = procs;
                    self.sys = Some(snap);
                    self.sys_at = std::time::Instant::now();
                    self.procs_at = self.sys_at;
                }
                Err(_) => break,
            }
        }
        for _ in 0..2000 {
            if let Ok(e) = self.fast.try_recv() {
                self.ingest(e)
            } else {
                break;
            }
        }
        if let Some(path) = ctx
            .input(|i| i.raw.dropped_files.first().and_then(|f| f.path.clone()))
        {
            self.replay_file(&path);
        }
        if self.last_flow.elapsed() >= Duration::from_secs(1) {
            for event in tracing::drain() {
                self.ingest(event);
            }
            self.last_flow = std::time::Instant::now();
        }
        self.top(ctx);
        self.sudo_panel(ctx);
        self.sidebar(ctx);
        if self.tab == Tab::Activity {
            self.gpu_panel(ctx);
        }
        if self.tab == Tab::System {
            CentralPanel::default().show(ctx, |ui| self.system_view(ui));
        } else {
            self.activity_view(ctx);
        }
    }
}

impl Desk {
    fn activity_view(&mut self, ctx: &Context) {
        CentralPanel::default().show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Activity map").strong().size(21.));
                if self.frozen.is_some() {
                    ui.colored_label(
                        RED,
                        if self.replay { "Replay" } else { "Paused view" },
                    );
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ComboBox::from_id_salt("span")
                        .selected_text(match self.span {
                            30 => "Last 30 seconds",
                            300 => "Last 5 minutes",
                            _ => "Retained events",
                        })
                        .show_ui(ui, |ui| {
                            for (n, s) in [
                                (0, "Retained events"),
                                (30, "Last 30 seconds"),
                                (300, "Last 5 minutes"),
                            ] {
                                ui.selectable_value(&mut self.span, n, s);
                            }
                        });
                    if self.filter == 1 {
                        ui.checkbox(&mut self.rules, "Rules only");
                    }
                    ui.add(
                        TextEdit::singleline(&mut self.query)
                            .desired_width(200.)
                            .hint_text("Filter path, app, rule..."),
                    );
                });
            });
            ui.add_space(6.);
            let q = self.query.to_lowercase();
            if self.replay && let Some(events) = &self.frozen {
                ui.horizontal(|ui| {
                    ui.label(events[self.cursor - 1].stamp(true));
                    ui.spacing_mut().slider_width =
                        (ui.available_width() - 140.).max(150.);
                    ui.add(Slider::new(&mut self.cursor, 1..=events.len()).text("events"));
                });
            }
            let mut rows: Vec<&Entry> = match &self.frozen {
                Some(v) if self.replay => v[..self.cursor].iter().collect(),
                Some(v) => v.iter().collect(),
                None => self.fire.iter().chain(&self.rows).collect(),
            };
            let now = if self.frozen.is_some() {
                rows.iter().map(|e| e.time).max().unwrap_or_default()
            } else {
                Local::now().timestamp_millis()
            };
            rows.retain(|e| {
                (self.pid == 0
                    || (e.pid == self.pid && e.app == self.selected)
                    || (e.kind == "Firewall"
                        && e.app.eq_ignore_ascii_case(&self.selected)))
                    && (self.filter == 0 || e.kind == TYPES[self.filter])
                    && (self.filter != 1 || !self.rules || e.op.to_lowercase().contains("rule"))
                    && (self.span == 0 || now - e.time <= self.span * 1000)
                    && (q.is_empty()
                        || [&e.app, &e.target, &e.op, &e.detail]
                            .iter()
                            .any(|s| s.to_lowercase().contains(&q)))
            });
            rows.sort_by_key(|e| std::cmp::Reverse(e.time));
            if self.message == "export" {
                self.message = match save(&rows) {
                    Ok(_) => format!("Saved {} events", rows.len()),
                    Err(e) => e.to_string(),
                };
            }
            if let Some(e) = graph(ui, &rows, &self.selected, self.pid, self.frozen.is_some()) {
                self.details = Some(e);
            }
            ui.add_space(6.);
            ui.horizontal(|ui| {
                ui.label(RichText::new("Event log").size(19.).strong());
                ui.colored_label(DIM, rows.len().to_string());
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    for (index, k) in TYPES.iter().enumerate().rev() {
                        ui.selectable_value(
                            &mut self.filter,
                            index,
                            RichText::new(*k)
                                .color(if index == 0 { WHITE } else { color(k) }),
                        );
                    }
                });
            });
            ui.add_space(4.);
            if let Some(e) = table(ui, &rows) {
                self.details = Some(e);
            }
        });
        self.inspector.show(ctx);
        if let Some(e) = self.details.clone() {
            let mut open = true;
            Window::new("Event details")
                .open(&mut open)
                .default_width(620.)
                .max_height(540.)
                .show(ctx, |ui| {
                    ui.colored_label(
                        color(&e.kind),
                        format!("{} / {} / {}", e.kind, e.op, e.result),
                    );
                    let info = format!(
                        "{}\n{} {}\n{}\n\n{}",
                        e.stamp(true),
                        e.app,
                        if e.pid == 0 {
                            "• PID not reported".into()
                        } else {
                            format!("• PID {}", e.pid)
                        },
                        e.target,
                        e.detail
                    );
                    if e.kind == "Network" {
                        ui.colored_label(DIM, "macOS reports endpoints; byte totals are approximate. For HTTP bodies, open a HAR capture or follow an HTTP log.");
                        if ui.button("Inspect requests").clicked() {
                            self.inspector.open = true;
                            self.details = None;
                        }
                    }
                    if ui.button("Copy details").clicked() {
                        ctx.copy_text(info.clone());
                    }
                    ScrollArea::vertical().max_height(450.).show(ui, |ui| {
                        ui.add(
                            Label::new(RichText::new(info).monospace())
                                .wrap()
                                .selectable(true),
                        );
                    });
                });
            if !open {
                self.details = None;
            }
        }
    }
}

impl Desk {
    fn system_view(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            ui.label(RichText::new("System").strong().size(21.));
            ui.colored_label(DIM, "CPU • RAM • Disk • GPU • Processes");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui
                    .selectable_label(self.scope_filter.is_none(), "All")
                    .on_hover_text("Show user, system and kernel processes")
                    .clicked()
                {
                    self.scope_filter = None;
                }
                for scope in procclass::Scope::ALL.iter().rev() {
                    let active = self.scope_filter == Some(*scope);
                    if ui
                        .selectable_label(active, scope.as_str())
                        .on_hover_text(match scope {
                            procclass::Scope::User => "Your session apps and processes",
                            procclass::Scope::System => "Root daemons and system services",
                            procclass::Scope::Kernel => "Kernel threads (kworkers etc.)",
                        })
                        .clicked()
                    {
                        self.scope_filter = if active { None } else { Some(*scope) };
                    }
                }
            });
        });
        ui.add_space(6.);

        let elapsed = self.procs_at.saturating_duration_since(self.sys_at).as_secs_f64();
        let _ = elapsed;

        // --- Cards row: CPU | RAM | Disk | GPU ---
        let (cpu_pct, cores_pct, load, mem_line, swap_line, disk_lines, io_line) =
            self.system_cards_data();
        ui.columns(4, |cols| {
            // CPU card
            cols[0].vertical(|ui| {
                ui.label(RichText::new("CPU").strong().size(16.));
                let pct = cpu_pct.unwrap_or(0.0);
                bar(ui, pct / 100.0, CYAN);
                ui.label(format!("{:.1}%  •  load {}", pct, load));
                for (i, c) in cores_pct.iter().enumerate() {
                    let v = c.unwrap_or(0.0);
                    ui.horizontal(|ui| {
                        ui.add_sized(
                            [34., 14.],
                            Label::new(RichText::new(format!("C{i}")).color(DIM).size(11.)),
                        );
                        bar(ui, v / 100.0, GREEN);
                        ui.label(RichText::new(format!("{:.0}%", v)).size(11.).color(DIM));
                    });
                }
            });
            // RAM card
            cols[1].vertical(|ui| {
                ui.label(RichText::new("RAM").strong().size(16.));
                if let Some((frac, line)) = &mem_line {
                    bar(ui, *frac, CYAN);
                    ui.label(line.clone());
                } else {
                    ui.label("unavailable");
                }
                if let Some((frac, line)) = &swap_line {
                    ui.add_space(4.);
                    bar(ui, *frac, RED);
                    ui.label(line.clone());
                }
            });
            // Disk card
            cols[2].vertical(|ui| {
                ui.label(RichText::new("Disk").strong().size(16.));
                if disk_lines.is_empty() {
                    ui.label("unavailable");
                }
                for (frac, line) in &disk_lines {
                    bar(ui, *frac, CYAN);
                    ui.label(line.clone());
                    ui.add_space(2.);
                }
                if let Some(io) = &io_line {
                    ui.colored_label(DIM, io.clone());
                }
            });
            // GPU card (mirrors the Activity-tab GPU panel, compact)
            cols[3].vertical(|ui| {
                ui.label(RichText::new("GPU").strong().size(16.));
                match &self.gpu {
                    Some(g) if g.present() => {
                        ui.label(RichText::new(&g.name).color(WHITE).size(12.));
                        bar(ui, (g.util_gpu / 100.0).clamp(0.0, 1.0), CYAN);
                        ui.label(format!("{:.0}% util", g.util_gpu));
                        let frac = if g.vram_total_mib > 0.0 {
                            g.vram_used_mib / g.vram_total_mib
                        } else {
                            0.0
                        };
                        ui.add_space(2.);
                        bar(ui, frac, GREEN);
                        ui.label(format!(
                            "{:.0} / {:.0} MiB VRAM",
                            g.vram_used_mib, g.vram_total_mib
                        ));
                        ui.label(format!("{:.0}°C", g.temp_c));
                    }
                    _ => {
                        ui.colored_label(DIM, "no GPU detected");
                    }
                }
            });
        });
        ui.separator();

        // --- Processes grouped by scope ---
        ui.horizontal(|ui| {
            ui.label(RichText::new("Processes").size(19.).strong());
            let (nu, ns, nk) = self.scope_counts();
            ui.colored_label(DIM, format!("User {nu} • System {ns} • Kernel {nk}"));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label("click a row to follow it in Activity");
            });
        });
        ui.add_space(4.);
        self.process_table(ui);
    }

    fn system_cards_data(
        &self,
    ) -> (
        Option<f32>,
        Vec<Option<f32>>,
        String,
        Option<(f32, String)>,
        Option<(f32, String)>,
        Vec<(f32, String)>,
        Option<String>,
    ) {
        let (mut cpu_pct, mut cores_pct, mut load) = (None, Vec::new(), String::new());
        if let (Some(cur), Some(prev)) = (&self.sys, &self.sys_prev) {
            if let Some(cpu) = &cur.cpu {
                if let Some(pcpu) = &prev.cpu {
                    cpu_pct = cpu.usage_since(pcpu).map(|f| f * 100.0);
                    cores_pct = cpu
                        .per_core_usage_since(pcpu)
                        .into_iter()
                        .map(|o| o.map(|f| f * 100.0))
                        .collect();
                }
            }
            let (l1, l5, l15) = cur.loadavg;
            load = format!("{:.2} {:.2} {:.2}", l1, l5, l15);
        }
        let (mut mem_line, mut swap_line) = (None, None);
        if let Some(cur) = &self.sys {
            if let Some(m) = &cur.mem {
                mem_line = Some((
                    m.used_frac(),
                    format!(
                        "{} / {}",
                        fmt_bytes(m.used_bytes()),
                        fmt_bytes(m.total_bytes)
                    ),
                ));
                if m.swap_present() {
                    swap_line = Some((
                        m.swap_used_frac(),
                        format!(
                            "swap {} / {}",
                            fmt_bytes(m.swap_used_bytes()),
                            fmt_bytes(m.swap_total_bytes)
                        ),
                    ));
                }
            }
        }
        let mut disk_lines = Vec::new();
        let mut io_line = None;
        if let Some(cur) = &self.sys {
            for d in &cur.disks {
                disk_lines.push((
                    d.used_frac,
                    format!(
                        "{}  {} / {}",
                        d.path.display(),
                        fmt_bytes(d.used_bytes()),
                        fmt_bytes(d.total_bytes)
                    ),
                ));
            }
            if let (Some(prev_io), Some(cur_io)) = (&self.sys_prev, &cur.disk_io) {
                if let Some(pio) = &prev_io.disk_io {
                    let dt = self
                        .sys_at
                        .saturating_duration_since(self.procs_at)
                        .as_secs_f64();
                    let _ = dt;
                    let (r, w) = sysmetrics::disk_rate(*pio, *cur_io, 1.0);
                    io_line = Some(format!("IO read {} • write {}", fmt_rate(r), fmt_rate(w)));
                }
            }
        }
        (
            cpu_pct,
            cores_pct,
            load,
            mem_line,
            swap_line,
            disk_lines,
            io_line,
        )
    }

    fn scope_counts(&self) -> (usize, usize, usize) {
        let (mut u, mut s, mut k) = (0, 0, 0);
        for info in self.procs.values() {
            match info.scope {
                procclass::Scope::User => u += 1,
                procclass::Scope::System => s += 1,
                procclass::Scope::Kernel => k += 1,
            }
        }
        (u, s, k)
    }

    fn process_table(&mut self, ui: &mut Ui) {
        // Header
        let (head, _) = ui.allocate_exact_size(vec2(ui.available_width(), 26.), Sense::hover());
        ui.painter().rect_filled(head, 3., PANEL);
        let w = head.width();
        let cols = [8., 62., w * 0.36, w * 0.36 + 70., w - 130., w - 30., w];
        for (i, title) in ["PID", "Process", "CPU%", "RSS", "Scope", "State"]
            .iter()
            .enumerate()
        {
            text(
                ui.painter(),
                head.left_center() + vec2(cols[i], 0.),
                title,
                12.5,
                DIM,
                cols[i + 1] - cols[i],
            );
        }
        ui.spacing_mut().item_spacing.y = 0.;

        let q = self.search.to_lowercase();
        let elapsed = 1.0f64; // poller cadence; cpu_percent guards bad intervals
        let mut rows: Vec<(u32, String, f64, u64, procclass::Scope, char)> = Vec::new();
        for info in self.procs.values() {
            if let Some(f) = self.scope_filter {
                if info.scope != f {
                    continue;
                }
            }
            if !q.is_empty()
                && !info.comm.to_lowercase().contains(&q)
                && !info.pid.to_string().contains(&q)
            {
                continue;
            }
            let pct = self
                .procs_prev
                .get(&info.pid)
                .filter(|p| p.start_time_ticks == info.start_time_ticks)
                .map(|p| info.cpu_percent_since(p, elapsed))
                .unwrap_or(0.0);
            rows.push((
                info.pid,
                info.comm.clone(),
                pct,
                info.rss_bytes,
                info.scope,
                info.state,
            ));
        }
        rows.sort_by(|a, b| b.2.partial_cmp(&a.2).unwrap_or(std::cmp::Ordering::Equal));

        let mut clicked: Option<(u32, String)> = None;
        ScrollArea::vertical()
            .id_salt("sys-procs")
            .auto_shrink([false, false])
            .show_rows(ui, 24., rows.len(), |ui, range| {
                for i in range {
                    let (pid, comm, pct, rss, scope, state) = &rows[i];
                    let (r, hit) =
                        ui.allocate_exact_size(vec2(ui.available_width(), 24.), Sense::click());
                    let p = ui.painter();
                    let at = r.left_center();
                    if hit.hovered() {
                        p.rect_filled(r, 2., BLUE);
                    } else if i % 2 == 0 {
                        p.rect_filled(r, 0., Color32::from_rgb(17, 22, 28));
                    }
                    if self.pid == *pid {
                        p.rect_filled(
                            Rect::from_min_size(r.min, vec2(3., 24.)),
                            2.,
                            CYAN,
                        );
                    }
                    p.text(
                        at + vec2(8., 0.),
                        egui::Align2::LEFT_CENTER,
                        pid.to_string(),
                        FontId::monospace(12.),
                        DIM,
                    );
                    text(p, at + vec2(cols[1], 0.), comm, 13., WHITE, cols[2] - cols[1] - 6.);
                    text(
                        p,
                        at + vec2(cols[2], 0.),
                        &format!("{:.1}", pct),
                        12.5,
                        if *pct > 5.0 { CYAN } else { DIM },
                        60.,
                    );
                    text(
                        p,
                        at + vec2(cols[3], 0.),
                        &fmt_bytes(*rss),
                        12.5,
                        WHITE,
                        cols[4] - cols[3] - 6.,
                    );
                    let (label, c) = match scope {
                        procclass::Scope::User => ("User", GREEN),
                        procclass::Scope::System => ("System", RED),
                        procclass::Scope::Kernel => ("Kernel", DIM),
                    };
                    text(p, at + vec2(cols[4], 0.), label, 12.5, c, cols[5] - cols[4] - 4.);
                    text(p, at + vec2(cols[5], 0.), &state.to_string(), 12.5, DIM, 30.);
                    if hit.clicked() {
                        clicked = Some((*pid, comm.clone()));
                    }
                }
            });
        if let Some((pid, comm)) = clicked {
            self.select(pid, comm);
            self.tab = Tab::Activity;
        }
    }
}

fn bar(ui: &mut Ui, frac: f32, c: Color32) {
    let frac = frac.clamp(0.0, 1.0);
    let (rect, _) = ui.allocate_exact_size(
        vec2(ui.available_width().max(60.), 8.),
        Sense::hover(),
    );
    let p = ui.painter_at(rect);
    p.rect_filled(rect, 2., PANEL);
    if frac > 0.0 {
        let fill = Rect::from_min_size(rect.min, vec2(rect.width() * frac, rect.height()));
        p.rect_filled(fill, 2., c);
    }
    p.rect_stroke(rect, 2., Stroke::new(1.0_f32, BORDER), StrokeKind::Inside);
}

fn fmt_bytes(n: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{} B", n)
    } else {
        format!("{:.1} {}", v, UNITS[i])
    }
}

fn fmt_rate(bytes_per_sec: f64) -> String {
    format!("{}/s", fmt_bytes(bytes_per_sec.round().max(0.0) as u64))
}

#[test]
fn roundtrip() {
    let e = Entry::new(
        "Firewall",
        "socketfilterfw",
        0,
        "Rule added",
        "Test".into(),
        "Recorded",
    );
    let f = std::env::temp_dir().join(format!("trace-test-{}.jsonl", std::process::id()));
    std::fs::File::create_new(&f)
        .unwrap()
        .write_all(&serde_json::to_vec(&e).unwrap())
        .unwrap();
    let data = load_log(&f).unwrap();
    std::fs::remove_file(&f).unwrap();
    assert_eq!(data[0].time, e.time);
    assert_eq!(data[0].target, "Test");
    assert!(!data[0].alert);
}
