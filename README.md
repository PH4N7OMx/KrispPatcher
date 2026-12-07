# KrispPatcher

Standalone patcher for **Windows (x64)** and **macOS (Apple Silicon & Intel)** that restores Krisp noise suppression in patched **Discord Phoenix** builds whose host signature was invalidated.

> **Linux:** Not needed — Linux Discord Phoenix builds do not perform a host signature check for Krisp.

## Usage

### Windows

1. Fully close Discord Phoenix (including the tray icon).
2. Download `KrispPatcher.exe` from [Releases](https://github.com/PH4N7OMx/KrispPatcher/releases).
3. Run `KrispPatcher.exe` (or drag-and-drop `discord_media_core.dll` onto it).
   - Auto-detects `%LOCALAPPDATA%\DiscordPhoenix\discord_media_core.dll` (or `DiscordDevelopment.exe` on older builds) and asks to confirm (`[Y/n]`).
   - Decline (`n`) to paste or drag-and-drop another path.
4. Launch Discord Phoenix.

### macOS (Apple Silicon & Intel)

1. Fully quit Discord Phoenix (and Sunbird, if used).
2. Download `KrispPatcher-macos` (universal `arm64` + `x86_64` binary) from [Releases](https://github.com/PH4N7OMx/KrispPatcher/releases).
3. Run it in Terminal:
   ```sh
   chmod +x ~/Downloads/KrispPatcher-macos
   xattr -dr com.apple.quarantine ~/Downloads/KrispPatcher-macos
   ~/Downloads/KrispPatcher-macos
   ```
   - Auto-detects `libdiscord_media_core.dylib` inside `Discord Development.app`, `Discord Phoenix.app`, or `Sunbird.app` and asks to confirm (`[Y/n]`).
   - Decline (`n`) to paste or drag-and-drop a `.dylib` or `.app` bundle.
   - Automatically re-signs the patched `.dylib` ad-hoc via `codesign --force --sign -`.
4. Launch Discord Phoenix.

### CLI flags

- `--check` — dry-run: resolve and report patch targets without modifying the file.
- `--no-pause` — exit immediately without waiting for `Enter`.

## How it works

No hardcoded file offsets are used. The patcher parses PE64 (Windows) and Mach-O 64-bit / Universal (macOS) metadata to dynamically locate:

1. `krisp::host_check::start` — switches the atomic host-status transition from `Pending (1)` to `Signed (2)` and skips spawning the verification thread (register-independent on both x86_64 and arm64; optional with fallback to patch #2).
2. `krisp::host_check::verify` — bypasses `WinVerifyTrust` (Windows) or `SecStaticCodeCheckValidity` (macOS) and immediately returns `CheckOutcome::Signed`.

## Building

Windows:
```bash
RUSTFLAGS="-C target-feature=+crt-static" cargo build --release
```

macOS:
```bash
cargo build --release
```
