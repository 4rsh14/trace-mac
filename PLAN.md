# trace-mac — resume plan

Saved late night 2026-12-13. Pick up tomorrow by saying "continue trace-mac".

## Status: ~85% done, 7 compile errors left (all in one file)

### Done
- Scaffold copied from trace-linux: `Cargo.toml` (no wayland/x11 features), `lib.rs`, `main.rs`,
  `assets/Trace.png`, `examples/` (sample.har, requests.jsonl), `scripts/` dir.
- `src/platform.rs` (new, macOS): `ps` + `lsof` watcher, `osascript` notifications/picker, `open` folder.
- `src/ui.rs` adapted from Linux: exports to `~/Library/Application Support/TraceDesk`,
  macOS font paths (HelveticaNeue/Arial), "macOS" labels, socketfilterfw fixture name.
- `src/requests/mod.rs` label adapted (Downloads default is same on macOS).
- Subagent ported `sysmetrics.rs` (Mach `host_processor_info`, `vm_stat`, `getloadavg`, statvfs kept)
  and `procclass.rs` (`ps -axo ...`, User/System/Kernel, Kernel effectively empty on macOS). 34 tests written.
- Subagent ported `firewall.rs` (`socketfilterfw --listapps/--getglobalstate` diffing),
  `tracing.rs` (`tcpdump` UDP/53 + netstat/lsof counters + lsof mtime polling, hardened DNS parser kept),
  `gpu.rs` (`system_profiler` + `ioreg`, nvidia-smi path kept). 28 tests written.
- All Linux public APIs preserved exactly in all modules.

### Step 1 — fix the 7 cross-compile errors (all in src/sysmetrics.rs)
`cargo check --target aarch64-apple-darwin` currently fails with:
1. Lines ~515-520: Darwin statvfs fields (`f_blocks`, `f_bfree`, `f_bavail`) are `u32` in the libc
   binding (Linux: u64). Cast: `mul(st.f_blocks as u64)` etc.
2. Line ~692: `host_processor_info` takes 5 args in libc 0.2.191
   `(host, flavor: i32, out_info: *mut *mut i32, out_count: *mut u32, out_info_count: *mut u32)`.
   Agent passed 4 with `*mut u32` out_ptr. Fix signature arg order/types; `vm_deallocate` size = `out_info_count * 4`.
   Real signature: ~/.cargo/registry/.../libc-0.2.191/src/unix/bsd/apple/mod.rs:5317.
3. Lines ~697/716/736: `libc::mach_port_deallocate` does not exist in this libc version.
   Fix: declare it yourself (`extern "C" { fn mach_port_deallocate(task: u32, name: u32) -> i32; }` —
   it exists in libSystem) or check for `mach_port_destroy`. Do NOT just leak silently.
4. Deprecation warnings for `mach_host_self` are harmless; ignore or allow.

### Step 2 — verify both Apple targets
```sh
cd /home/arshia/Projects/trace-mac
cargo check --target aarch64-apple-darwin
cargo check --target x86_64-apple-darwin
```
Fix any remaining errors (expect ui.rs/requests to be mostly clean already).

### Step 3 — make parser tests runnable on this Linux box (optional but nice)
The Mach code in sysmetrics.rs is unconditional, so `cargo test` on Linux host won't compile.
Either (a) cfg-guard: `#[cfg(not(target_os = "macos"))] return None` stub in `sample_cpu()`, or
(b) accept cross-check-only verification and run the full test suite on a real Mac / GH Actions macos runner.
Recommendation: do (a) — 5 minute change, tests then run anywhere.

### Step 4 — scripts/run.sh (macOS version, not yet written)
- `cargo build --release`, then run `./target/release/trace-mac` directly.
- `--root` mode: `sudo ./target/release/trace-mac` (no Wayland env problem on macOS;
  note GUI-as-root behaviour must be tested on a real Mac).
- Warn if tools missing: `ps lsof tcpdump(top?) netstat vm_stat system_profiler ioreg osascript` — all ship with macOS.

### Step 5 — README.md for trace-mac
Adapt trace-linux/README.md: macOS equivalents table (ps/lsof/socketfilterfw/tcpdump/FSEvents-polling/vm_stat),
requirements (Xcode CLT for building on a Mac), run instructions, credit sajjadmrx/Trace upstream.

### Step 6 — docs site + GitHub (mirror trace-linux)
- Copy trace-linux/docs/, swap Linux→macOS text, clone URL `4rsh14/trace-mac`,
  keep upstream banners + credit to https://github.com/sajjadmrx/Trace.
  (Screenshots: UI is identical to Linux build — either reuse labelled as such or capture on a real Mac later.)
- `gh repo create 4rsh14/trace-mac --public --source=. --push`
- Enable Pages: `gh api -X POST repos/4rsh14/trace-mac/pages -f 'source[branch]=main' -f 'source[path]=/docs'`
- Verify https://4rsh14.github.io/trace-mac/ returns 200.

### Step 7 — real distributable builds (needs a Mac or CI)
`cargo check` works from Linux, but linking a macOS binary needs the macOS SDK (osxcross) or a real Mac.
Options: build on a Mac, or GitHub Actions `macos-latest` runner to produce release binaries/.app bundle.

## Known macOS limitations (documented in code)
- Kernel scope in procclass is effectively empty (kernel threads not in `ps`).
- `disk_io()` always None (no IOKit in std+libc scope) → disk IO rate line hides.
- Transfers: netstat queues, not byte counters → Sent/Received approximate.
- Files: mtime polling only (writes/new/delete), no reads/renames, 2s granularity.
- Firewall: socketfilterfw has no event channel; rule diffing at poll time only.
- GPU per-process/process VRAM/util_mem/power: NVIDIA-only; Apple/AMD/Intel via ioreg best-effort.
