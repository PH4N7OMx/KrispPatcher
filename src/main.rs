mod macho;
mod patch;
mod pe;

use std::env;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::patch::{PatchState, ResolvedPatch};

#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn SetConsoleOutputCP(wCodePageID: u32) -> i32;
    fn SetConsoleCP(wCodePageID: u32) -> i32;
}

const WIN_MEDIA_CORE_DLL: &str = "discord_media_core.dll";
const WIN_LEGACY_HOST_EXE: &str = "DiscordDevelopment.exe";

const MAC_MEDIA_CORE_REL: &str = "Contents/Frameworks/libdiscord_media_core.dylib";
const MAC_MEDIA_CORE_NAME: &str = "libdiscord_media_core.dylib";
const MAC_LEGACY_EXES: [&str; 2] = [
    "Contents/MacOS/Discord Development",
    "Contents/MacOS/Discord",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BinaryKind {
    Pe64,
    MachO,
}

fn detect_binary_kind(buf: &[u8]) -> Result<BinaryKind, String> {
    if buf.len() >= 2 && &buf[0..2] == b"MZ" {
        Ok(BinaryKind::Pe64)
    } else if macho::is_macho(buf) {
        Ok(BinaryKind::MachO)
    } else {
        Err("Unsupported file format: expected a Windows PE64 (.dll/.exe) or macOS Mach-O (.dylib) binary.".into())
    }
}

#[cfg(windows)]
fn discover_default_target() -> Option<PathBuf> {
    let local = env::var_os("LOCALAPPDATA")?;
    let base = PathBuf::from(local).join("DiscordPhoenix");
    let dll = base.join(WIN_MEDIA_CORE_DLL);
    if dll.is_file() {
        return Some(dll);
    }
    let exe = base.join(WIN_LEGACY_HOST_EXE);
    if exe.is_file() {
        return Some(exe);
    }
    None
}

#[cfg(target_os = "macos")]
fn discover_default_target() -> Option<PathBuf> {
    let home = env::var_os("HOME").map(PathBuf::from);
    let mut app_candidates = vec![
        PathBuf::from("/Applications/Discord Development.app"),
        PathBuf::from("/Applications/Discord Phoenix.app"),
        PathBuf::from("/Applications/Sunbird.app"),
    ];
    if let Some(ref h) = home {
        app_candidates.push(h.join("Applications/Discord Development.app"));
        app_candidates.push(h.join("Applications/Discord Phoenix.app"));
        app_candidates.push(h.join("Applications/Discord Phoenix/Discord Development.app"));
        app_candidates.push(h.join("Library/Application Support/Sunbird/Sunbird.app"));
    }

    // Prefer libdiscord_media_core.dylib across all candidates first
    for app in &app_candidates {
        let dylib = app.join(MAC_MEDIA_CORE_REL);
        if dylib.is_file() {
            return Some(dylib);
        }
    }
    // Fall back to older builds where Krisp lived inside the main executable
    for app in &app_candidates {
        for rel in MAC_LEGACY_EXES {
            let exe = app.join(rel);
            if exe.is_file() {
                return Some(exe);
            }
        }
    }
    None
}

#[cfg(not(any(windows, target_os = "macos")))]
fn discover_default_target() -> Option<PathBuf> {
    None
}

fn resolve_app_bundle(app: &Path) -> Option<(PathBuf, String)> {
    let dylib = app.join(MAC_MEDIA_CORE_REL);
    if dylib.is_file() {
        return Some((
            dylib,
            format!("Selected {MAC_MEDIA_CORE_NAME} inside app bundle."),
        ));
    }
    for rel in MAC_LEGACY_EXES {
        let exe = app.join(rel);
        if exe.is_file() {
            return Some((exe, "Selected main executable inside app bundle.".into()));
        }
    }
    None
}

fn resolve_target_path(input: PathBuf) -> Result<(PathBuf, Option<String>), String> {
    if input.is_dir() {
        // Direct macOS .app bundle
        if let Some(found) = resolve_app_bundle(&input) {
            return Ok((found.0, Some(found.1)));
        }
        // Windows folder
        let win_dll = input.join(WIN_MEDIA_CORE_DLL);
        if win_dll.is_file() {
            return Ok((
                win_dll,
                Some(format!("Selected {WIN_MEDIA_CORE_DLL} from folder.")),
            ));
        }
        let win_exe = input.join(WIN_LEGACY_HOST_EXE);
        if win_exe.is_file() {
            return Ok((
                win_exe,
                Some(format!("Selected {WIN_LEGACY_HOST_EXE} from folder.")),
            ));
        }
        // Folder containing a macOS .app bundle (e.g. ~/Applications/Discord Phoenix)
        for app_name in ["Discord Development.app", "Discord Phoenix.app", "Sunbird.app"] {
            let app = input.join(app_name);
            if app.is_dir() {
                if let Some(found) = resolve_app_bundle(&app) {
                    return Ok((found.0, Some(found.1)));
                }
            }
        }
        let mac_dylib = input.join(MAC_MEDIA_CORE_NAME);
        if mac_dylib.is_file() {
            return Ok((
                mac_dylib,
                Some(format!("Selected {MAC_MEDIA_CORE_NAME} from folder.")),
            ));
        }
        return Err(format!(
            "No supported Discord Phoenix binary found in: {}",
            input.display()
        ));
    }

    if !input.is_file() {
        return Err(format!("File not found: {}", input.display()));
    }

    // Windows: redirect .exe to sibling discord_media_core.dll on new builds
    let is_exe = input
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("exe"));
    if is_exe {
        if let Some(parent) = input.parent() {
            let sibling_dll = parent.join(WIN_MEDIA_CORE_DLL);
            if sibling_dll.is_file() {
                return Ok((
                    sibling_dll,
                    Some(format!(
                        "Found {WIN_MEDIA_CORE_DLL} next to the executable; targeting the DLL instead."
                    )),
                ));
            }
        }
    }

    // macOS: redirect Contents/MacOS/<exe> to ../Frameworks/libdiscord_media_core.dylib on new builds
    if let Some(macos_dir) = input.parent() {
        if macos_dir.file_name().and_then(|n| n.to_str()) == Some("MacOS") {
            if let Some(contents_dir) = macos_dir.parent() {
                let dylib = contents_dir.join("Frameworks").join(MAC_MEDIA_CORE_NAME);
                if dylib.is_file() {
                    return Ok((
                        dylib,
                        Some(format!(
                            "Found {MAC_MEDIA_CORE_NAME} in Contents/Frameworks; targeting the dylib instead."
                        )),
                    ));
                }
            }
        }
    }

    Ok((input, None))
}

fn read_line_trimmed() -> Result<String, String> {
    let mut line = String::new();
    io::stdin()
        .read_line(&mut line)
        .map_err(|e| format!("Failed to read input: {e}"))?;
    Ok(line.trim().to_string())
}

fn unescape_user_path(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('"').trim_matches('\'').trim();
    // macOS Terminal drag-and-drop escapes spaces with backslashes (`\ `)
    #[cfg(not(windows))]
    {
        let mut out = String::with_capacity(trimmed.len());
        let mut chars = trimmed.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '\\' {
                if let Some(&next) = chars.peek() {
                    if matches!(next, ' ' | '(' | ')' | '&' | '\'' | '"' | '\\') {
                        out.push(chars.next().unwrap());
                        continue;
                    }
                }
            }
            out.push(c);
        }
        return out;
    }
    #[cfg(windows)]
    {
        trimmed.to_string()
    }
}

fn prompt_manual_path() -> Result<PathBuf, String> {
    #[cfg(target_os = "macos")]
    println!(
        "Enter path to {MAC_MEDIA_CORE_NAME} or Discord Development.app (or drag-and-drop):"
    );
    #[cfg(not(target_os = "macos"))]
    println!(
        "Enter path to {WIN_MEDIA_CORE_DLL} (or Discord Phoenix folder, or drag-and-drop):"
    );
    print!("> ");
    let _ = io::stdout().flush();

    let raw = read_line_trimmed()?;
    let clean = unescape_user_path(&raw);
    if clean.is_empty() {
        return Err("No path provided.".into());
    }
    Ok(PathBuf::from(clean))
}

fn prompt_target_interactive() -> Result<PathBuf, String> {
    if let Some(detected) = discover_default_target() {
        println!("Found Discord Phoenix binary:");
        println!("  {}\n", detected.display());
        loop {
            print!("Use this path? [Y/n]: ");
            let _ = io::stdout().flush();
            let ans = read_line_trimmed()?.to_ascii_lowercase();
            match ans.as_str() {
                "" | "y" | "yes" => return Ok(detected),
                "n" | "no" => {
                    println!();
                    return prompt_manual_path();
                }
                _ => println!("Please enter Y or n."),
            }
        }
    }

    println!("Could not auto-detect Discord Phoenix in default install locations.\n");
    prompt_manual_path()
}

fn apply_patches(path: &Path, patches: &[ResolvedPatch]) -> Result<(), String> {
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(|e| {
            if e.raw_os_error() == Some(32) || e.kind() == io::ErrorKind::PermissionDenied {
                "File is locked or not writable. Fully close Discord Phoenix and check file permissions.".to_string()
            } else {
                format!("Failed to open file for writing: {e}")
            }
        })?;

    for p in patches {
        if matches!(p.state, PatchState::AlreadyPatched) {
            continue;
        }
        for edit in &p.edits {
            file.seek(SeekFrom::Start(edit.file_off as u64))
                .map_err(|e| format!("Seek failed: {e}"))?;
            file.write_all(&edit.bytes)
                .map_err(|e| format!("Failed to write patch {}: {e}", p.name))?;
        }
    }
    file.sync_all()
        .map_err(|e| format!("Failed to flush file to disk: {e}"))?;

    let mut verify_file =
        File::open(path).map_err(|e| format!("Failed to reopen file for verification: {e}"))?;
    for p in patches {
        for edit in &p.edits {
            verify_file
                .seek(SeekFrom::Start(edit.file_off as u64))
                .map_err(|e| format!("Seek failed during verification: {e}"))?;
            let mut check = vec![0u8; edit.bytes.len()];
            verify_file
                .read_exact(&mut check)
                .map_err(|e| format!("Read failed during verification: {e}"))?;
            if check != edit.bytes {
                return Err(format!(
                    "Verification mismatch for {} @ 0x{:x}.",
                    p.name, edit.va
                ));
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn resign_macos_binary(path: &Path) -> Result<(), String> {
    use std::process::Command;

    println!("Re-signing patched Mach-O binary ad-hoc with codesign...");
    let output = Command::new("/usr/bin/codesign")
        .args(["--force", "--sign", "-"])
        .arg(path)
        .output()
        .map_err(|e| format!("Failed to run /usr/bin/codesign: {e}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "codesign failed ({}): {}\nRun manually: codesign --force --sign - \"{}\"",
            output.status,
            stderr.trim(),
            path.display()
        ));
    }
    println!("  [OK] Ad-hoc code signature applied.");
    Ok(())
}

fn pause_if_needed(no_pause: bool) {
    if no_pause {
        return;
    }
    print!("\nPress Enter to exit...");
    let _ = io::stdout().flush();
    let mut buf = String::new();
    let _ = io::stdin().read_line(&mut buf);
}

fn run() -> Result<bool, String> {
    let mut check_only = false;
    let mut no_pause = false;
    let mut cli_path: Option<PathBuf> = None;

    for arg in env::args().skip(1) {
        match arg.as_str() {
            "--check" => check_only = true,
            "--no-pause" => no_pause = true,
            _ => {
                if cli_path.is_none() {
                    cli_path = Some(PathBuf::from(unescape_user_path(&arg)));
                }
            }
        }
    }

    println!(
        "=== Discord Phoenix Krisp Patcher v{} ===\n",
        env!("CARGO_PKG_VERSION")
    );

    let raw_target = match cli_path {
        Some(p) => p,
        None => prompt_target_interactive()?,
    };

    let (target, note) = resolve_target_path(raw_target)?;
    if let Some(msg) = note {
        println!("[INFO] {msg}");
    }

    println!("Analyzing: {} ...", target.display());
    let data = std::fs::read(&target).map_err(|e| format!("Failed to read file: {e}"))?;
    let kind = detect_binary_kind(&data)?;

    let (patches, warnings) = match kind {
        BinaryKind::Pe64 => pe::resolve_pe_patches(&data)?,
        BinaryKind::MachO => macho::resolve_macho_patches(&data)?,
    };

    for w in warnings {
        println!("  [WARN] {w}");
    }

    for p in &patches {
        let status = match p.state {
            PatchState::AlreadyPatched => "already patched",
            PatchState::NeedsPatch => "ready to patch",
        };
        let total_bytes: usize = p.edits.iter().map(|e| e.bytes.len()).sum();
        println!(
            "  [OK] {} @ 0x{:x} (offset 0x{:x}, {} bytes) - {}",
            p.name, p.va, p.file_off, total_bytes, status
        );
    }

    if check_only {
        println!("\nCheck mode (--check): file was not modified.");
        return Ok(no_pause);
    }

    if patches
        .iter()
        .all(|p| matches!(p.state, PatchState::AlreadyPatched))
    {
        println!("\nAlready patched - no changes needed.");
        return Ok(no_pause);
    }

    drop(data);
    apply_patches(&target, &patches)?;

    if kind == BinaryKind::MachO {
        #[cfg(target_os = "macos")]
        resign_macos_binary(&target)?;
        #[cfg(not(target_os = "macos"))]
        println!(
            "  [NOTE] Mach-O patched on a non-macOS host. On macOS, re-sign with:\n         codesign --force --sign - \"{}\"",
            target.display()
        );
    }

    println!("\nDone! Krisp patch applied and verified.");
    println!("Launch Discord Phoenix now - Krisp will work immediately on startup.");
    Ok(no_pause)
}

fn main() {
    #[cfg(windows)]
    unsafe {
        SetConsoleOutputCP(65001);
        SetConsoleCP(65001);
    }

    let no_pause_arg = env::args().any(|a| a == "--no-pause");
    match run() {
        Ok(no_pause) => {
            pause_if_needed(no_pause);
        }
        Err(err) => {
            eprintln!("\n[ERROR] {err}");
            pause_if_needed(no_pause_arg);
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_target_windows_and_macos_layouts() {
        let tmp = env::temp_dir().join(format!("krisp_patcher_v13_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);

        // Windows layout
        let win_dir = tmp.join("win");
        std::fs::create_dir_all(&win_dir).unwrap();
        let exe = win_dir.join(WIN_LEGACY_HOST_EXE);
        let dll = win_dir.join(WIN_MEDIA_CORE_DLL);
        std::fs::write(&exe, b"exe").unwrap();
        assert_eq!(resolve_target_path(exe.clone()).unwrap().0, exe);
        std::fs::write(&dll, b"dll").unwrap();
        assert_eq!(resolve_target_path(exe).unwrap().0, dll);
        assert_eq!(resolve_target_path(win_dir).unwrap().0, dll);

        // macOS .app bundle layout
        let app = tmp.join("Discord Development.app");
        let macos_exe = app.join("Contents/MacOS/Discord Development");
        let dylib = app.join(MAC_MEDIA_CORE_REL);
        std::fs::create_dir_all(macos_exe.parent().unwrap()).unwrap();
        std::fs::create_dir_all(dylib.parent().unwrap()).unwrap();
        std::fs::write(&macos_exe, b"macho").unwrap();
        assert_eq!(resolve_target_path(app.clone()).unwrap().0, macos_exe);
        std::fs::write(&dylib, b"dylib").unwrap();
        assert_eq!(resolve_target_path(app).unwrap().0, dylib);
        assert_eq!(resolve_target_path(macos_exe).unwrap().0, dylib);

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
