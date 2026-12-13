mod data;

use crate::*;
use data::{Exchange, Feed, Format, Message};
use std::{io, path::PathBuf, time::Instant};

const TEAL: Color32 = Color32::from_rgb(68, 221, 248);
const GREEN: Color32 = Color32::from_rgb(99, 228, 170);
const DIM: Color32 = Color32::from_rgb(165, 183, 203);
const WARN: Color32 = Color32::from_rgb(255, 180, 106);
const LIMIT: usize = 40 * 1024 * 1024;

#[derive(Default)]
pub struct Inspector {
    pub open: bool,
    entries: VecDeque<Exchange>,
    weight: usize,
    selected: usize,
    views: [Pane; 2],
    query: String,
    name: String,
    error: String,
    feed: Option<Feed>,
    last: Option<Instant>,
    follow: bool,
    loading: Option<Receiver<io::Result<Vec<Exchange>>>>,
}

#[derive(Default)]
struct Pane {
    format: Format,
    text: String,
    warning: String,
    page: usize,
}

impl Pane {
    fn render(&mut self, msg: &Message, f: Format) {
        self.format = f;
        self.page = 0;
        self.text.clear();
        self.warning.clear();
        match msg.render(f) {
            Ok(t) => self.text = t,
            Err(s) => self.warning = s,
        }
    }
    fn show(&mut self, ui: &mut Ui, msg: &Message, sent: bool) {
        let (title, color) = if sent {
            ("Sent / Request", TEAL)
        } else {
            ("Received / Response", GREEN)
        };
        ui.label(RichText::new(title).strong().size(17.).color(color));
        let size = msg
            .size
            .map(|n| format!("{n} B"))
            .unwrap_or_else(|| "size unknown".into());
        ui.add(
            Label::new(RichText::new(format!("{} {} {}", msg.version, msg.mime, size)).color(DIM))
                .truncate(),
        )
        .on_hover_text(&msg.mime);
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().button_padding = vec2(6., 4.);
            for f in Format::ALL {
                if ui.selectable_label(self.format == f, f.label()).clicked() {
                    self.render(msg, f)
                }
            }
            if ui
                .add_enabled(!self.text.is_empty(), Button::new("Copy"))
                .on_hover_text("Copy this entire view")
                .clicked()
            {
                ui.ctx().copy_text(self.text.clone())
            }
        });
        ui.separator();
        if !msg.note.is_empty() {
            ui.colored_label(WARN, &msg.note);
        }
        if !self.warning.is_empty() && self.warning != msg.note {
            ui.colored_label(WARN, &self.warning);
        }
        if self.text.is_empty() {
            return;
        }
        // Limit layout work even for long single-line or binary responses.
        let chunk = 16 * 1024;
        let pages = self.text.len().div_ceil(chunk);
        if pages > 1 {
            ui.horizontal(|ui| {
                if ui.add_enabled(self.page > 0, Button::new("Previous")).clicked() {
                    self.page -= 1
                }
                ui.label(format!("{} / {pages}", self.page + 1));
                if ui
                    .add_enabled(self.page + 1 < pages, Button::new("Next"))
                    .clicked()
                {
                    self.page += 1
                }
            });
        }
        let start = self.text.floor_char_boundary(self.page * chunk);
        let end = self
            .text
            .floor_char_boundary(((self.page + 1) * chunk).min(self.text.len()));
        let txt = &self.text[start..end];
        let height = ui.available_height().max(120.);
        ScrollArea::both()
            .id_salt((sent, self.page, self.format.label()))
            .auto_shrink([false, false])
            .max_height(height)
            .show(ui, |ui| {
                ui.add(
                    Label::new(RichText::new(txt).monospace().size(13.5))
                        .selectable(true)
                        .extend(),
                );
            });
    }
}

impl Inspector {
    fn select(&mut self, n: usize) {
        self.selected = n;
        if let Some(e) = self.entries.get(n) {
            for (pane, msg) in self.views.iter_mut().zip(&e.sides) {
                pane.render(msg, msg.preferred());
            }
        }
    }

    fn append(&mut self, entries: Vec<Exchange>) {
        if entries.is_empty() {
            return;
        }
        let mut refresh = self.entries.is_empty();
        for e in entries {
            self.weight += e.weight();
            self.entries.push_back(e);
            while self.entries.len() > data::MAX_ENTRIES || self.weight > LIMIT {
                if let Some(old) = self.entries.pop_front() {
                    self.weight -= old.weight();
                    if self.selected == 0 {
                        refresh = true
                    } else {
                        self.selected -= 1
                    }
                }
            }
        }
        if self.follow {
            self.select(self.entries.len().saturating_sub(1))
        } else if refresh {
            self.select(0)
        }
    }

    fn open_file(&mut self, path: PathBuf, live: bool) {
        *self = Self {
            open: true,
            follow: live,
            name: path
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned(),
            ..Default::default()
        };
        if live {
            match Feed::open(&path) {
                Ok(f) => self.feed = Some(f),
                Err(err) => self.error = err.to_string(),
            }
        } else {
            let (tx, rx) = mpsc::channel();
            self.loading = Some(rx);
            thread::spawn(move || {
                let _ = tx.send(data::load(&path));
            });
        }
    }

    fn refresh(&mut self) {
        if let Some(rx) = &self.loading {
            match rx.try_recv() {
                Ok(result) => {
                    self.loading = None;
                    match result {
                        Ok(items) => self.append(items),
                        Err(err) => self.error = err.to_string(),
                    }
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.loading = None;
                    self.error = "Could not read archive".into()
                }
                Err(_) => {}
            }
        }
        if let Some(feed) = &mut self.feed
            && self
                .last
                .is_none_or(|i| i.elapsed() >= Duration::from_millis(250))
        {
            self.last = Some(Instant::now());
            match feed.poll() {
                Ok(batch) => self.append(batch),
                Err(err) => {
                    self.feed = None;
                    self.error = err.to_string();
                }
            }
        }
    }

    pub fn show(&mut self, ctx: &Context) {
        if !self.open {
            return;
        }
        self.refresh();
        let mut open = true;
        Window::new("HTTP requests")
            .open(&mut open)
            .default_size(vec2(1060., 680.))
            .min_size(vec2(775., 450.))
            .resizable(true)
            .show(ctx, |ui| self.contents(ui, ctx));
        if !open {
            *self = Self::default();
        }
    }

    fn home_dir() -> PathBuf {
        std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_default()
            .join("Downloads")
    }

    fn contents(&mut self, ui: &mut Ui, ctx: &Context) {
        ui.horizontal_wrapped(|ui| {
            let home = Self::home_dir();
            if ui.button(RichText::new("Open HAR").color(TEAL)).clicked()
                && let Some(path) = platform::choose_file(
                    &home,
                    &["HTTP archive (*.har, *.json) | *.har *.json"],
                )
            {
                self.open_file(path, false)
            }
            if ui
                .button("Follow HTTP log")
                .on_hover_text("One HAR entry per JSON line from an app you control")
                .clicked()
                && let Some(path) = platform::choose_file(
                    &home,
                    &["HTTP entries (*.jsonl, *.ndjson) | *.jsonl *.ndjson"],
                )
            {
                self.open_file(path, true)
            }
            if self.feed.is_some() {
                if ui.button("Stop").clicked() {
                    self.feed = None;
                    self.follow = false;
                }
                if ui.checkbox(&mut self.follow, "Latest").changed() && self.follow {
                    self.select(self.entries.len().saturating_sub(1));
                }
            }
            if ui.button("Clear").clicked() {
                *self = Self {
                    open: true,
                    ..Default::default()
                };
            }
            ui.add(
                TextEdit::singleline(&mut self.query)
                    .desired_width(222.)
                    .hint_text("Filter URL, method, status"),
            );
            ui.colored_label(DIM, format!("{} requests", self.entries.len()));
        });
        if self.loading.is_some() {
            ui.spinner();
            ui.label("Reading archive…");
            return;
        }
        if !self.error.is_empty() {
            ui.colored_label(WARN, &self.error);
        }
        if let Some(feed) = &self.feed {
            ui.colored_label(
                GREEN,
                format!(
                    "Following {} • {} invalid lines skipped",
                    self.name, feed.skipped
                ),
            );
        } else if !self.name.is_empty() {
            ui.colored_label(DIM, &self.name);
        }
        if self.entries.is_empty() {
            ui.add_space(30.);
            ui.heading("Inspect both sides of an HTTP exchange");
            ui.add_space(10.);
            ui.label("Open HAR • In your browser’s developer tools, open Network, reproduce the request and export a sanitized HAR file.");
            ui.label("Follow HTTP log • Choose a JSONL file written by your own app, with one HAR entry per line.");
            ui.add_space(15.);
            ui.colored_label(DIM, "macOS network events show endpoints and approximate transfer sizes. HTTP bodies come from the file you choose, including any HTTPS content supplied by the app.");
            ui.colored_label(WARN, "Only open trusted captures. Free text, URLs and body fields can contain private data.");
            ui.allocate_space(vec2(760., 100.));
            return;
        }
        let q = self.query.to_lowercase();
        let list: Vec<usize> = self
            .entries
            .iter()
            .enumerate()
            .rev()
            .filter(|(_, e)| {
                q.is_empty()
                    || [&e.method, &e.url, &e.status]
                        .iter()
                        .any(|v| v.to_lowercase().contains(&q))
            })
            .map(|(i, _)| i)
            .collect();
        if list.is_empty() {
            ui.label("No matching requests");
            return;
        }
        if !list.contains(&self.selected) {
            self.select(list[0]);
        }
        ui.separator();
        let height = (ui.available_height() * 0.26).clamp(78., 195.);
        let mut pick = None;
        ScrollArea::vertical()
            .id_salt("requests")
            .max_height(height)
            .auto_shrink([false, true])
            .show_rows(ui, 25., list.len(), |ui, range| {
                for row in range {
                    let i = list[row];
                    let e = &self.entries[i];
                    let code = e.status.split_whitespace().next().unwrap_or("");
                    let col = if code.starts_with('2') { GREEN } else { WARN };
                    ui.horizontal(|ui| {
                        ui.spacing_mut().interact_size.y = 23.;
                        ui.add_sized(
                            [63., 23.],
                            Label::new(RichText::new(&e.method).color(TEAL).strong()).truncate(),
                        );
                        ui.add_sized(
                            [42., 23.],
                            Label::new(RichText::new(code).color(col)).truncate(),
                        );
                        let width = (ui.available_width() - 95.).max(50.);
                        if ui
                            .add_sized(
                                [width, 23.],
                                Button::new(&e.url).selected(i == self.selected).truncate(),
                            )
                            .on_hover_text(&e.url)
                            .clicked()
                        {
                            pick = Some(i);
                        }
                        ui.colored_label(DIM, &e.duration);
                    });
                }
            });
        if let Some(i) = pick {
            self.follow = false;
            self.select(i);
        }
        ui.separator();
        let e = &self.entries[self.selected];
        ui.horizontal_wrapped(|ui| {
            ui.colored_label(TEAL, &e.method);
            ui.colored_label(
                if e.status.starts_with("2") {
                    GREEN
                } else {
                    WARN
                },
                &e.status,
            );
            ui.colored_label(DIM, &e.time);
            if ui.small_button("Copy URL").clicked() {
                ctx.copy_text(e.url.clone())
            }
        });
        ui.add(
            Label::new(RichText::new(&e.url).monospace())
                .truncate()
                .selectable(true),
        )
        .on_hover_text(&e.url);
        ui.colored_label(
            DIM,
            "Common secret fields are masked. Check other content before copying.",
        );
        ui.separator();
        ui.columns(2, |cols| {
            for (i, col) in cols.iter_mut().enumerate() {
                col.push_id((self.selected, i), |ui| {
                    self.views[i].show(ui, &e.sides[i], i == 0);
                });
            }
        });
    }
}
