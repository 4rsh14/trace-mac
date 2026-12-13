#!/bin/sh
# Launch Trace for macOS. Pass --root for full mode (DNS sniffing via
# tcpdump, which needs root, and other users' processes' data).
#
# Full mode also prompts for sudo *inside the app* (see src/ui.rs
# `sudo_prompt`). There is no Wayland/X11 display-environment problem
# on macOS, so a bare `sudo` needs no env preservation — though
# GUI-as-root behaviour (window opening, osascript dialogs/
# notifications) must be tested on a real Mac.
#
# HOME is deliberately NOT preserved (bare `sudo` scrubs it to
# root's): under sudo it stays root's, so exports land in root's
# data dir instead of scattering root-owned files through your home.
cd "$(dirname "$0")/.." || exit 1
if [ ! -x target/release/trace-mac ]; then
  cargo build --release || exit 1
fi

# Optional runtime tools (see README.md "Requirements"). All of these
# ship with macOS, so a missing one most likely means a broken or
# minimal install; the affected feature degrades and basic mode
# still runs. tcpdump needs root/CAP-style privileges to sniff DNS —
# use --root (or the in-app sudo prompt) for that feature.
missing=""
for tool in ps lsof tcpdump netstat vm_stat system_profiler ioreg osascript; do
  command -v "$tool" >/dev/null 2>&1 || missing="$missing $tool"
done
if [ -n "$missing" ]; then
  printf '%s\n' \
    "trace-mac: optional tools not found:$missing" \
    'Basic mode still runs; features needing them degrade. See README.md Requirements.' >&2
fi

if [ "${1:-}" = "--root" ]; then
  exec sudo ./target/release/trace-mac "$@"
else
  exec ./target/release/trace-mac "$@"
fi
