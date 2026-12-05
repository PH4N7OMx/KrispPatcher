# KrispPatcher

Standalone Windows x64 patcher that restores Krisp noise suppression in patched **Discord Phoenix** (`DiscordDevelopment.exe`) builds whose Authenticode signature was invalidated.

## Usage

1. Fully close Discord Phoenix (including the tray icon).
2. Download `KrispPatcher.exe` from [Releases](https://github.com/PH4N7OMx/KrispPatcher/releases).
3. Run `KrispPatcher.exe` (or drag-and-drop `DiscordDevelopment.exe` onto it) and enter the path to `DiscordDevelopment.exe` (press `Enter` for the default `%LOCALAPPDATA%\DiscordPhoenix\DiscordDevelopment.exe`).
4. Launch Discord Phoenix.

### CLI flags

- `--check` — dry-run: resolve and report patch targets without modifying the binary.
- `--no-pause` — exit immediately without waiting for `Enter`.

## How it works

No hardcoded file offsets are used. The patcher parses PE64 headers (`.text`, `.rdata`, `.pdata`, `.reloc`, and the Import Directory) to dynamically locate:

1. `krisp::host_check::start` — switches the atomic host-status transition from `Pending (1)` to `Signed (2)` and skips spawning the verification thread (eliminating startup `HostCheckPending` errors).
2. `krisp::host_check::verify` — bypasses `wintrust.dll!WinVerifyTrust` and immediately returns `CheckOutcome::Signed`.

## Building

```bash
RUSTFLAGS="-C target-feature=+crt-static" cargo build --release
```
