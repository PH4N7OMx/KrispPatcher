# KrispPatcher

Standalone Windows x64 patcher that restores Krisp noise suppression in patched **Discord Phoenix** builds whose host Authenticode signature was invalidated.

## Usage

1. Fully close Discord Phoenix (including the tray icon).
2. Download `KrispPatcher.exe` from [Releases](https://github.com/PH4N7OMx/KrispPatcher/releases).
3. Run `KrispPatcher.exe` (or drag-and-drop `discord_media_core.dll` onto it).
   - It automatically detects `%LOCALAPPDATA%\DiscordPhoenix\discord_media_core.dll` (or `DiscordDevelopment.exe` on older builds) and asks to confirm (`[Y/n]`).
   - If you decline (`n`), paste or drag-and-drop the path to `discord_media_core.dll` (or the Discord Phoenix folder).
4. Launch Discord Phoenix.

### CLI flags

- `--check` — dry-run: resolve and report patch targets without modifying the file.
- `--no-pause` — exit immediately without waiting for `Enter`.

## How it works

No hardcoded file offsets are used. The patcher parses PE64 headers (`.text`, `.rdata`, `.pdata`, `.reloc`, and the Import Directory) to dynamically locate:

1. `krisp::host_check::start` — switches the atomic host-status transition from `Pending (1)` to `Signed (2)` and skips spawning the verification thread (register-independent, optional with fallback to patch #2).
2. `krisp::host_check::verify` — bypasses `wintrust.dll!WinVerifyTrust` and immediately returns `CheckOutcome::Signed`.

## Building

```bash
RUSTFLAGS="-C target-feature=+crt-static" cargo build --release
```
