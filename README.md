# Trace for macOS

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Platform: macOS](https://img.shields.io/badge/platform-macOS-lightgrey.svg)](#requirements)
[![Language: Rust](https://img.shields.io/badge/language-Rust-orange.svg)](https://www.rust-lang.org/)
[![Project site](https://img.shields.io/badge/site-4rsh14.github.io%2Ftrace--mac-42ddf4.svg)](https://4rsh14.github.io/trace-mac/)

A live macOS activity monitor for processes, firewall (socketfilterfw)
changes, network connections, DNS queries and file activity — built
with Rust. Ported from [sajjadmrx/Trace](https://github.com/sajjadmrx/Trace)
(Windows).

Select a process to follow its activity, inspect individual events and
replay a saved session. The event log format (JSON Lines) is identical
to the Windows version, so exports replay across platforms.

![Trace activity map view (upstream Windows Trace UI, which the macOS build inherits unchanged)](docs/assets/upstream/activity.webp)

Project page: https://4rsh14.github.io/trace-mac/ · Repo: https://github.com/4rsh14/trace-mac · Linux edition: https://4rsh14.github.io/trace-linux/

> **Permissions:** everything works unprivileged in "basic mode"
> (processes, own sockets, own files, transfer counters).
> Run with `scripts/run.sh --root` for full coverage:
> DNS sniffing (tcpdump UDP/53), socketfilterfw diffing, and other
> users' processes' sockets/files — the macOS equivalent of the
> original's administrator elevation.

## How the original works

The Windows app (`trace-desk`, Rust + egui) runs three background threads
feeding one UI over `mpsc` channels:

1. **Polling thread (750 ms)** — snapshots processes via ToolHelp and
   established TCP sockets via `GetExtendedTcpTable`, then diffs
   successive snapshots to emit `Started` / `Exited` / `Child started`
   and `TCP active/opened/ended` events.
2. **ETW trace session (`ferrisetw`)** — enables DNS Client, Network,
   Registry and FileIO providers. Streams DNS results, TCP/UDP
   connect/accept and byte-transfer totals for all processes, plus
   file/registry operations filtered to the *selected* PID (tracked in
   an atomic). Transfers are accumulated per-flow and drained by the UI
   once per second.
3. **Firewall thread** — subscribes to the Windows Firewall operational
   event channel, preloads the last 120 records, then streams live
   rule/profile changes with tray-balloon alerts (2,000 firewall events
   retained; 20,000 other events for the process/network/file views).

The egui desk shows a process sidebar with 24-second sparklines (events
per second), an animated activity graph (process → destinations), an
event table, JSONL export to `~/Library/Application Support/TraceDesk`,
replay with a scrub slider, drag-and-drop log loading, and a **Requests**
inspector that reads HAR archives or a followed JSONL HTTP log (with
secret masking) — the only fully portable module.

## macOS equivalents

| Windows | macOS (this port) |
|---|---|
| ToolHelp process snapshot | `ps -axo …` snapshot |
| `GetExtendedTcpTable` (established TCP, owner PID) | `lsof -nP -iTCP -sTCP:ESTABLISHED` (also the TCP sampler for transfers) |
| ETW DNS provider (event 3008) | `tcpdump` sniffing of UDP/53, correlated query↔response; `netstat`/`lsof` for transfers |
| ETW Network provider byte totals | `netstat -anv -p tcp` queue deltas + `lsof` endpoint→PID mapping, for the selected PID |
| ETW FileIO/Registry (selected PID) | mtime polling — periodic `lsof -p <pid>` rescan + `stat` on the selected process's open files (Registry has no macOS analogue; config files surface as file writes) |
| Windows Firewall event channel | `socketfilterfw --getglobalstate` + `--listapps` snapshot diffing (key appeared → Rule added, vanished → deleted, changed → modified) |
| Tray balloon (`Shell_NotifyIcon`) | `osascript` desktop notifications (`display notification`) |
| `GetOpenFileNameW` dialog | `osascript` `choose file` dialog |
| `explorer.exe` | `open` |
| `%LOCALAPPDATA%\TraceDesk` | `~/Library/Application Support/TraceDesk` |
| Segoe UI font | Helvetica Neue / Arial when present |
| SHGetFileInfo process icons | first-letter avatar (no per-app icon lookup) |
| UAC administrator manifest | run with `sudo` for privileged features |
| MSI/EXE packaging | single binary (see Status) |

The System tab samples from Mach and standard tools instead of `/proc`:
CPU ticks from `host_processor_info` (`PROCESSOR_CPU_LOAD_INFO`), memory
from `vm_stat`, load average from `getloadavg`, filesystem usage from
`statvfs`, and GPU identity from `system_profiler` / `ioreg`.

## Get started

```sh
cargo build --release
./target/release/trace-mac          # basic mode
scripts/run.sh --root               # full mode (DNS + firewall)
```

It starts in the Firewall view. Leave it open or minimized for
monitoring; closing it ends capture. It installs no service and changes
no firewall rules.

## Requirements

Build: a Rust toolchain (edition 2024), Cargo, and the **Xcode Command
Line Tools** (`xcode-select --install`) on a Mac — the SDK is needed to
link the macOS frameworks. Runtime tools all ship with macOS itself:
`ps`, `lsof`, `tcpdump`, `netstat`, `vm_stat`, `system_profiler`,
`ioreg`, `osascript` (notifications and the file picker) and `open`
(the "Open exports" folder button).

Optional tools — a missing one only disables its feature; basic mode
still runs (`run.sh` warns about missing ones at launch):

| Tool | Provides |
|---|---|
| `tcpdump` | DNS view (sniffing UDP/53; needs root) |
| `socketfilterfw` | firewall view (snapshot diffing; at `/usr/libexec/ApplicationFirewall/socketfilterfw`, shipped with macOS) |
| `lsof` / `netstat` | process + TCP sampler; transfer counters (selected process) |
| `osascript` | desktop alerts (notifications) and file pickers (Replay, Open HAR, Follow HTTP log) |
| `vm_stat` / `system_profiler` / `ioreg` | System tab metrics (RAM, GPU) |
| `nvidia-smi` | NVIDIA GPU panel (util/VRAM/temp/processes) — rare on modern Macs, kept for eGPU/legacy installs |

Plus a usable font: Helvetica Neue or Arial is used when found at a
known system path, otherwise egui's bundled default fonts (basic text
renders; some scripts/emoji may not).

Full mode runs as root, so exports land under root's data dir
(`/root/Library/Application Support/TraceDesk` is not used on macOS —
root's home is `/var/root`, so look under
`/var/root/Library/Application Support/TraceDesk`); basic mode uses
your own `~/Library/Application Support/TraceDesk`.

## System tab (Activity Monitor / btop style)

Click **System** in the top bar for a live resource overview, sampled
every second from Mach + `vm_stat` + `statvfs` (no root needed):

* **CPU** — overall usage bar, per-core bars, 1/5/15-minute load average.
* **RAM** — used/total, swap when present.
* **Disk** — per-filesystem used/total bars for `/` and `$HOME`.
* **GPU** — vendor card (NVIDIA via `nvidia-smi`, Apple/AMD/Intel via
  `system_profiler` + `ioreg`): util %, VRAM used/total, temp where
  available.
* **Processes** — table (PID, name, %CPU single-core scale, RSS, state)
  split into scopes, with filter chips: **User** (your session apps),
  **System** (root daemons/services), **Kernel** (kernel threads).
  Classification is by uid (from `ps`): same uid → User, other uid →
  System; Kernel is effectively empty on macOS (see Known limitations).
  Sorting is by %CPU; type in the sidebar search to filter by
  name/PID. Clicking a row selects that process and jumps to the
  Activity tab to follow its events.

## Investigate a change

* Click **Firewall live** for the global socketfilterfw feed. Select
  **Rules only** to focus on rule operations.
* Click a row for the synthesized rule, state and source command. Note:
  macOS has no "modifying application" field — the entry shows
  `socketfilterfw` as the actor. A recorded change does not establish
  malicious intent.
* Firewall alerts are enabled at launch; **Test alert** sends a sample
  through `osascript`. Startup listings are logged without desktop alerts.

## Explore activity

* Click **All processes** or choose a process on the left. The lines
  show up to five recent distinct destinations; sparklines count
  observed events per second for 24 seconds.
* Sampling runs every 750 ms; short-lived activity can be missed.
  A TCP endpoint alone does not identify a domain or direction.
* DNS answers are independent observations. Apps using DoH/DoT bypass
  UDP/53 sniffing. No HTTPS decryption or request body capture from
  kernel events. Selecting a process enables its file watching and
  transfer counters. Use **Pause view** to inspect a snapshot —
  monitoring and alerts continue.

## Inspect requests

* **Open HAR** loads a browser/application HTTP archive (≤ 32 MiB,
  5,000 entries). Try `examples/sample.har`.
* **Follow HTTP log** reads a growing UTF-8 JSONL file — one HAR entry
  per line (`examples/requests.jsonl`). Live logs keep a rolling
  history (40 MiB / 5,000 entries); reopen after rotation.
* Click a request to compare sent/received data: formatted JSON, UTF-8
  text, headers, form fields, hex. Common secret fields are masked.
  Imported bodies are excluded from Trace event exports.

## Save history

The app retains 2,000 firewall events plus 20,000 other events in
memory. **Export** saves the filtered view as JSON Lines under
`~/Library/Application Support/TraceDesk`. **Replay** (or drag-and-drop
a `.jsonl` file) scrubs through saved events; **Resume** returns to
live data. Export files may contain sensitive paths, domains,
addresses and usernames — they stay local until you move or share them.

## Build & test

```sh
cargo build --release     # binary: target/release/trace-mac
cargo test                # unit tests (parsers, counters, DNS, roundtrip)
```

The tests run on any platform — the Mach code is `cfg`-gated, so
`cargo test` works on Linux too; a full run needs a Mac. Runtime tools
(`ps`, `lsof`, `tcpdump`, `netstat`, `vm_stat`, `system_profiler`,
`ioreg`, `osascript`): see Requirements above.

## Known macOS limitations

* Kernel scope in procclass is effectively empty (kernel threads not in `ps`).
* `disk_io()` always None (no IOKit in std+libc scope) → disk IO rate line hides.
* Transfers: netstat queues, not byte counters → Sent/Received approximate.
* Files: mtime polling only (writes/new/delete), no reads/renames, 2s granularity.
* Firewall: socketfilterfw has no event channel; rule diffing at poll time only.
* GPU per-process/process VRAM/util_mem/power: NVIDIA-only; Apple/AMD/Intel via ioreg best-effort.

## Status

~Complete. The crate cross-compiles for `aarch64-apple-darwin` and
`x86_64-apple-darwin` from Linux (`cargo check`); linking a macOS
binary needs the macOS SDK, so a distributable binary (or `.app`
bundle) must be built on a real Mac or a CI macOS runner.

## Related projects & sites

- **This project's site:** [4rsh14.github.io/trace-mac](https://4rsh14.github.io/trace-mac/)
- **Linux GUI sibling** — the original port this one follows, same UI and JSONL format:
  [repo](https://github.com/4rsh14/trace-linux) ·
  [site](https://4rsh14.github.io/trace-linux/)
- **Linux server edition (headless)** — web dashboard + TUI for servers/SSH/systemd:
  [repo](https://github.com/4rsh14/trace-linux-server) ·
  [site](https://4rsh14.github.io/trace-linux-server/)
- **Main page:** [4rsh14.github.io](https://4rsh14.github.io/)

## Upstream

Original project: <https://github.com/sajjadmrx/Trace>
Released under the MIT License (see LICENSE and UPSTREAM.md). Based on sajjadmrx/Trace by sajjadmrx — upstream code remains © its authors; see LICENSE for details.

## License

MIT. See [LICENSE](LICENSE) and [UPSTREAM.md](UPSTREAM.md) for details.
