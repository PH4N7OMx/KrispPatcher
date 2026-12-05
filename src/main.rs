use std::collections::BTreeSet;
use std::env;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn SetConsoleOutputCP(wCodePageID: u32) -> i32;
    fn SetConsoleCP(wCodePageID: u32) -> i32;
}

const UNPATCHED_START: [u8; 10] = [0xb1, 0x01, 0x31, 0xc0, 0xf0, 0x0f, 0xb0, 0x0b, 0x0f, 0x85];
const PATCHED_START: [u8; 10] = [0xb1, 0x02, 0x31, 0xc0, 0xf0, 0x0f, 0xb0, 0x0b, 0x90, 0xe9];

// mov qword ptr [rcx], 2
// xor eax, eax
// mov qword ptr [rcx+0x08], rax
// mov qword ptr [rcx+0x10], rax
// mov qword ptr [rcx+0x18], rax
// mov rax, rcx
// ret
const PATCH_VERIFY: [u8; 25] = [
    0x48, 0xc7, 0x01, 0x02, 0x00, 0x00, 0x00,
    0x31, 0xc0,
    0x48, 0x89, 0x41, 0x08,
    0x48, 0x89, 0x41, 0x10,
    0x48, 0x89, 0x41, 0x18,
    0x48, 0x89, 0xc8,
    0xc3,
];

#[derive(Clone, Debug)]
struct Section {
    name: String,
    vsize: u32,
    vaddr: u32,
    raw_size: u32,
    raw_ptr: u32,
}

struct Pe64<'a> {
    buf: &'a [u8],
    sections: Vec<Section>,
    import_rva: u32,
    reloc_rva: u32,
    reloc_size: u32,
}

fn read_u16(buf: &[u8], off: usize) -> Option<u16> {
    let b: [u8; 2] = buf.get(off..off + 2)?.try_into().ok()?;
    Some(u16::from_le_bytes(b))
}

fn read_u32(buf: &[u8], off: usize) -> Option<u32> {
    let b: [u8; 4] = buf.get(off..off + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(b))
}

fn read_i32(buf: &[u8], off: usize) -> Option<i32> {
    let b: [u8; 4] = buf.get(off..off + 4)?.try_into().ok()?;
    Some(i32::from_le_bytes(b))
}

fn read_u64(buf: &[u8], off: usize) -> Option<u64> {
    let b: [u8; 8] = buf.get(off..off + 8)?.try_into().ok()?;
    Some(u64::from_le_bytes(b))
}

fn read_cstr(buf: &[u8], off: usize) -> Option<&str> {
    let tail = buf.get(off..)?;
    let end = tail.iter().position(|&b| b == 0)?;
    std::str::from_utf8(&tail[..end]).ok()
}

fn find_all_subslice(haystack: &[u8], needle: &[u8]) -> Vec<usize> {
    let mut out = Vec::new();
    if needle.is_empty() || haystack.len() < needle.len() {
        return out;
    }
    let first = needle[0];
    let mut i = 0;
    let limit = haystack.len() - needle.len();
    while i <= limit {
        if let Some(pos) = haystack[i..=limit].iter().position(|&b| b == first) {
            let idx = i + pos;
            if &haystack[idx..idx + needle.len()] == needle {
                out.push(idx);
                i = idx + 1;
            } else {
                i = idx + 1;
            }
        } else {
            break;
        }
    }
    out
}

impl<'a> Pe64<'a> {
    fn parse(buf: &'a [u8]) -> Result<Self, String> {
        if buf.len() < 0x100 || &buf[0..2] != b"MZ" {
            return Err("Файл не является валидным PE-исполняемым файлом (нет MZ).".into());
        }
        let pe_off = read_u32(buf, 0x3c).ok_or("Некорректный DOS-заголовок.")? as usize;
        if buf.get(pe_off..pe_off + 4) != Some(b"PE\0\0") {
            return Err("Не найдена сигнатура PE.".into());
        }
        let machine = read_u16(buf, pe_off + 4).ok_or("Не удалось прочитать Machine.")?;
        if machine != 0x8664 {
            return Err(format!("Ожидается x64 бинарник (0x8664), получено 0x{machine:04x}."));
        }
        let num_sec = read_u16(buf, pe_off + 6).ok_or("Не удалось прочитать число секций.")? as usize;
        let opt_size = read_u16(buf, pe_off + 20).ok_or("Не удалось прочитать OptionalHeaderSize.")? as usize;
        let opt_off = pe_off + 24;
        let magic = read_u16(buf, opt_off).ok_or("Не удалось прочитать OptionalHeader Magic.")?;
        if magic != 0x20b {
            return Err(format!("Ожидается PE32+ (0x20b), получено 0x{magic:04x}."));
        }
        let num_rvas = read_u32(buf, opt_off + 108).unwrap_or(0) as usize;
        let dd_off = opt_off + 112;
        let import_rva = if num_rvas > 1 {
            read_u32(buf, dd_off + 8).unwrap_or(0)
        } else {
            0
        };
        let (reloc_rva, reloc_size) = if num_rvas > 5 {
            (
                read_u32(buf, dd_off + 5 * 8).unwrap_or(0),
                read_u32(buf, dd_off + 5 * 8 + 4).unwrap_or(0),
            )
        } else {
            (0, 0)
        };

        let sec_off = opt_off + opt_size;
        let mut sections = Vec::with_capacity(num_sec);
        for i in 0..num_sec {
            let o = sec_off + i * 40;
            let raw_name = buf.get(o..o + 8).ok_or("Обрезана таблица секций.")?;
            let end = raw_name.iter().position(|&b| b == 0).unwrap_or(8);
            let name = String::from_utf8_lossy(&raw_name[..end]).into_owned();
            sections.push(Section {
                name,
                vsize: read_u32(buf, o + 8).ok_or("Ошибка чтения секции.")?,
                vaddr: read_u32(buf, o + 12).ok_or("Ошибка чтения секции.")?,
                raw_size: read_u32(buf, o + 16).ok_or("Ошибка чтения секции.")?,
                raw_ptr: read_u32(buf, o + 20).ok_or("Ошибка чтения секции.")?,
            });
        }

        Ok(Self {
            buf,
            sections,
            import_rva,
            reloc_rva,
            reloc_size,
        })
    }

    fn section(&self, name: &str) -> Result<&Section, String> {
        self.sections
            .iter()
            .find(|s| s.name == name)
            .ok_or_else(|| format!("Не найдена секция {name}."))
    }

    fn rva_to_off(&self, rva: u32) -> Option<usize> {
        for s in &self.sections {
            let span = s.vsize.max(s.raw_size);
            if rva >= s.vaddr && rva < s.vaddr.saturating_add(span) {
                let delta = rva - s.vaddr;
                if delta < s.raw_size {
                    return Some((s.raw_ptr + delta) as usize);
                }
            }
        }
        None
    }

    fn find_import_iat_rva(&self, dll_wanted: &str, fn_wanted: &str) -> Option<u32> {
        if self.import_rva == 0 {
            return None;
        }
        let mut d_off = self.rva_to_off(self.import_rva)?;
        loop {
            let oft = read_u32(self.buf, d_off)?;
            let name_rva = read_u32(self.buf, d_off + 12)?;
            let ft = read_u32(self.buf, d_off + 16)?;
            if oft == 0 && name_rva == 0 && ft == 0 {
                break;
            }
            if let Some(dll_off) = self.rva_to_off(name_rva) {
                if let Some(dll_name) = read_cstr(self.buf, dll_off) {
                    if dll_name.eq_ignore_ascii_case(dll_wanted) {
                        let thunk_rva = if oft != 0 { oft } else { ft };
                        let mut t_off = self.rva_to_off(thunk_rva)?;
                        let mut iat_rva = ft;
                        loop {
                            let val = read_u64(self.buf, t_off)?;
                            if val == 0 {
                                break;
                            }
                            if (val & (1u64 << 63)) == 0 {
                                if let Some(hint_off) = self.rva_to_off(val as u32) {
                                    if read_cstr(self.buf, hint_off + 2) == Some(fn_wanted) {
                                        return Some(iat_rva);
                                    }
                                }
                            }
                            t_off += 8;
                            iat_rva += 8;
                        }
                    }
                }
            }
            d_off += 20;
        }
        None
    }

    fn find_pdata_fn(&self, rva: u32) -> Result<Option<(u32, u32)>, String> {
        let pdata = self.section(".pdata")?;
        let count = (pdata.vsize.min(pdata.raw_size) / 12) as usize;
        let base = pdata.raw_ptr as usize;
        let mut lo = 0usize;
        let mut hi = count;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let o = base + mid * 12;
            let begin = read_u32(self.buf, o).ok_or("Ошибка чтения .pdata.")?;
            let end = read_u32(self.buf, o + 4).ok_or("Ошибка чтения .pdata.")?;
            if rva < begin {
                hi = mid;
            } else if rva >= end {
                lo = mid + 1;
            } else {
                return Ok(Some((begin, end)));
            }
        }
        Ok(None)
    }

    fn has_reloc_in_range(&self, start_rva: u32, end_rva: u32) -> bool {
        if self.reloc_rva == 0 || self.reloc_size == 0 {
            return false;
        }
        let Some(mut off) = self.rva_to_off(self.reloc_rva) else {
            return false;
        };
        let end = off.saturating_add(self.reloc_size as usize).min(self.buf.len());
        while off + 8 <= end {
            let Some(page_rva) = read_u32(self.buf, off) else { break };
            let Some(block_size) = read_u32(self.buf, off + 4) else { break };
            if block_size < 8 {
                break;
            }
            let n = ((block_size as usize) - 8) / 2;
            for i in 0..n {
                let Some(entry) = read_u16(self.buf, off + 8 + i * 2) else { break };
                let rtype = entry >> 12;
                let rva = page_rva.wrapping_add((entry & 0x0fff) as u32);
                if rtype != 0 && rva >= start_rva && rva < end_rva {
                    return true;
                }
            }
            off = off.saturating_add(block_size as usize);
        }
        false
    }
}

#[derive(Debug)]
enum PatchState {
    NeedsPatch,
    AlreadyPatched,
}

#[derive(Debug)]
struct ResolvedPatch {
    name: &'static str,
    file_off: usize,
    rva: u32,
    bytes: Vec<u8>,
    state: PatchState,
}

fn resolve_start_host_check(pe: &Pe64) -> Result<ResolvedPatch, String> {
    let text = pe.section(".text")?;
    let rdata = pe.section(".rdata")?;

    let rdata_start = rdata.raw_ptr as usize;
    let rdata_end = rdata_start + rdata.raw_size as usize;
    let rdata_slice = pe.buf.get(rdata_start..rdata_end).ok_or("Обрезана секция .rdata.")?;

    let mut target_rvas = BTreeSet::new();
    for rel in find_all_subslice(rdata_slice, b"krisp-host-check") {
        target_rvas.insert(rdata.vaddr + rel as u32);
    }
    if target_rvas.is_empty() {
        return Err("Строка 'krisp-host-check' не найдена — это точно Discord Phoenix?".into());
    }

    let text_start = text.raw_ptr as usize;
    let text_end = text_start + text.raw_size as usize;
    let delta = text.vaddr as i64 - text.raw_ptr as i64;

    let mut fn_candidates = BTreeSet::new();
    let buf = pe.buf;
    let mut off = text_start;
    while off + 7 <= text_end {
        let b0 = buf[off];
        if (b0 == 0x48 || b0 == 0x4c) && buf[off + 1] == 0x8d && (buf[off + 2] & 0xc7) == 0x05 {
            let disp = read_i32(buf, off + 3).unwrap() as i64;
            let next_rva = (off + 7) as i64 + delta;
            let dst_rva = (next_rva + disp) as u32;
            if target_rvas.contains(&dst_rva) {
                let ins_rva = (off as i64 + delta) as u32;
                if let Some(f) = pe.find_pdata_fn(ins_rva)? {
                    fn_candidates.insert(f);
                }
            }
        }
        off += 1;
    }

    if fn_candidates.len() != 1 {
        return Err(format!(
            "Ожидалась ровно 1 функция для 'krisp-host-check', найдено: {}.",
            fn_candidates.len()
        ));
    }
    let (fn_begin, fn_end) = *fn_candidates.iter().next().unwrap();
    let fn_off = pe.rva_to_off(fn_begin).ok_or("Ошибка конвертации RVA start_host_check.")?;
    let scan_len = ((fn_end - fn_begin) as usize).min(0x90);
    let slice = buf
        .get(fn_off..fn_off + scan_len)
        .ok_or("Обрезана функция start_host_check.")?;

    let unpatched = find_all_subslice(slice, &UNPATCHED_START);
    let patched = find_all_subslice(slice, &PATCHED_START);

    if unpatched.len() == 1 && patched.is_empty() {
        let rel = unpatched[0];
        let patch_rva = fn_begin + rel as u32;
        if pe.has_reloc_in_range(patch_rva, patch_rva + UNPATCHED_START.len() as u32) {
            return Err("Найдена релокация в области патча start_host_check.".into());
        }
        Ok(ResolvedPatch {
            name: "krisp::host_check::start (мгновенный статус Signed)",
            file_off: fn_off + rel,
            rva: patch_rva,
            bytes: PATCHED_START.to_vec(),
            state: PatchState::NeedsPatch,
        })
    } else if patched.len() == 1 && unpatched.is_empty() {
        let rel = patched[0];
        Ok(ResolvedPatch {
            name: "krisp::host_check::start (мгновенный статус Signed)",
            file_off: fn_off + rel,
            rva: fn_begin + rel as u32,
            bytes: PATCHED_START.to_vec(),
            state: PatchState::AlreadyPatched,
        })
    } else {
        Err(format!(
            "Не удалось сопоставить сигнатуру CAS/JNZ в start_host_check (RVA 0x{fn_begin:x})."
        ))
    }
}

fn resolve_verify_host_signature(pe: &Pe64) -> Result<ResolvedPatch, String> {
    let text = pe.section(".text")?;
    let wvt_iat_rva = pe
        .find_import_iat_rva("wintrust.dll", "WinVerifyTrust")
        .ok_or("Импорт wintrust.dll!WinVerifyTrust не найден.")?;

    let text_start = text.raw_ptr as usize;
    let text_end = text_start + text.raw_size as usize;
    let delta = text.vaddr as i64 - text.raw_ptr as i64;
    let buf = pe.buf;

    let mut wvt_fns = BTreeSet::new();
    let mut off = text_start;
    while off + 7 <= text_end {
        let b0 = buf[off];
        if (b0 == 0x48 || b0 == 0x4c) && buf[off + 1] == 0x8b && (buf[off + 2] & 0xc7) == 0x05 {
            let disp = read_i32(buf, off + 3).unwrap() as i64;
            let dst = ((off + 7) as i64 + delta + disp) as u32;
            if dst == wvt_iat_rva {
                let ins_rva = (off as i64 + delta) as u32;
                if let Some(f) = pe.find_pdata_fn(ins_rva)? {
                    wvt_fns.insert(f);
                }
            }
        } else if b0 == 0xff && (buf[off + 1] == 0x15 || buf[off + 1] == 0x25) {
            let disp = read_i32(buf, off + 2).unwrap() as i64;
            let dst = ((off + 6) as i64 + delta + disp) as u32;
            if dst == wvt_iat_rva {
                let ins_rva = (off as i64 + delta) as u32;
                if let Some(f) = pe.find_pdata_fn(ins_rva)? {
                    wvt_fns.insert(f);
                }
            }
        }
        off += 1;
    }

    let mut matched = Vec::new();
    for (fn_begin, fn_end) in wvt_fns {
        let Some(f_start) = pe.rva_to_off(fn_begin) else { continue };
        let f_len = (fn_end - fn_begin) as usize;
        let f_end = f_start + f_len;
        if f_end > buf.len() {
            continue;
        }
        let mut has_krisp_err_str = false;
        let mut p = f_start;
        while p + 7 <= f_end {
            let b0 = buf[p];
            if (b0 == 0x48 || b0 == 0x4c) && buf[p + 1] == 0x8d && (buf[p + 2] & 0xc7) == 0x05 {
                let disp = read_i32(buf, p + 3).unwrap() as i64;
                let dst = ((p + 7) as i64 + delta + disp) as u32;
                if let Some(str_off) = pe.rva_to_off(dst) {
                    let window_end = (str_off + 96).min(buf.len());
                    let window = &buf[str_off..window_end];
                    if !find_all_subslice(window, b"no valid Authenticode signature (WinVerifyTrust ").is_empty()
                        && !find_all_subslice(window, b", last error ").is_empty()
                        && find_all_subslice(window, b" has no valid Authenticode").is_empty()
                    {
                        has_krisp_err_str = true;
                        break;
                    }
                }
            }
            p += 1;
        }
        if has_krisp_err_str {
            matched.push((fn_begin, fn_end, f_start));
        }
    }

    if matched.len() != 1 {
        return Err(format!(
            "Ожидалась ровно 1 функция verify_host_signature, найдено: {}.",
            matched.len()
        ));
    }

    let (fn_begin, fn_end, f_start) = matched[0];
    if (fn_end - fn_begin) < PATCH_VERIFY.len() as u32 {
        return Err("Функция verify_host_signature слишком короткая для патча.".into());
    }
    if pe.has_reloc_in_range(fn_begin, fn_begin + PATCH_VERIFY.len() as u32) {
        return Err("Найдена релокация в начале verify_host_signature.".into());
    }

    let current = &buf[f_start..f_start + PATCH_VERIFY.len()];
    let state = if current == PATCH_VERIFY {
        PatchState::AlreadyPatched
    } else {
        PatchState::NeedsPatch
    };

    Ok(ResolvedPatch {
        name: "krisp::host_check::verify (обход WinVerifyTrust)",
        file_off: f_start,
        rva: fn_begin,
        bytes: PATCH_VERIFY.to_vec(),
        state,
    })
}

fn default_phoenix_path() -> Option<PathBuf> {
    let local = env::var_os("LOCALAPPDATA")?;
    let p = PathBuf::from(local)
        .join("DiscordPhoenix")
        .join("DiscordDevelopment.exe");
    if p.is_file() { Some(p) } else { None }
}

fn prompt_path() -> Result<PathBuf, String> {
    let def = default_phoenix_path();
    println!("Введи путь до DiscordDevelopment.exe (или перетащи файл в окно):");
    if let Some(ref d) = def {
        println!("Enter = путь по умолчанию: {}", d.display());
    }
    print!("> ");
    let _ = io::stdout().flush();

    let mut line = String::new();
    io::stdin()
        .read_line(&mut line)
        .map_err(|e| format!("Ошибка чтения ввода: {e}"))?;
    let trimmed = line.trim().trim_matches('"').trim_matches('\'').trim();

    if trimmed.is_empty() {
        if let Some(d) = def {
            return Ok(d);
        }
        return Err("Путь не указан.".into());
    }
    Ok(PathBuf::from(trimmed))
}

fn apply_patches(path: &Path, patches: &[ResolvedPatch]) -> Result<(), String> {
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(|e| {
            if e.raw_os_error() == Some(32) || e.kind() == io::ErrorKind::PermissionDenied {
                "Файл заблокирован! Полностью закрой Discord Phoenix (в том числе в трее) и запусти патчер снова.".to_string()
            } else {
                format!("Не удалось открыть файл для записи: {e}")
            }
        })?;

    for p in patches {
        if matches!(p.state, PatchState::AlreadyPatched) {
            continue;
        }
        file.seek(SeekFrom::Start(p.file_off as u64))
            .map_err(|e| format!("Ошибка seek: {e}"))?;
        file.write_all(&p.bytes)
            .map_err(|e| format!("Ошибка записи патча {}: {e}", p.name))?;
    }
    file.sync_all()
        .map_err(|e| format!("Ошибка сброса буфера на диск: {e}"))?;

    // Перечитываем записанные байты для проверки
    let mut verify_file = File::open(path).map_err(|e| format!("Ошибка проверки записи: {e}"))?;
    for p in patches {
        verify_file
            .seek(SeekFrom::Start(p.file_off as u64))
            .map_err(|e| format!("Ошибка seek при проверке: {e}"))?;
        let mut check = vec![0u8; p.bytes.len()];
        verify_file
            .read_exact(&mut check)
            .map_err(|e| format!("Ошибка чтения при проверке: {e}"))?;
        if check != p.bytes {
            return Err(format!("Проверка записанных байтов не прошла для {}.", p.name));
        }
    }
    Ok(())
}

fn pause_if_needed(no_pause: bool) {
    if no_pause {
        return;
    }
    print!("\nНажми Enter для выхода...");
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
                    let clean = arg.trim().trim_matches('"').trim_matches('\'');
                    cli_path = Some(PathBuf::from(clean));
                }
            }
        }
    }

    println!("=== Discord Phoenix Krisp Patcher ===\n");

    let target = match cli_path {
        Some(p) => p,
        None => prompt_path()?,
    };

    if !target.is_file() {
        return Err(format!("Файл не найден: {}", target.display()));
    }

    println!("Анализ: {} ...", target.display());
    let data = std::fs::read(&target).map_err(|e| format!("Не удалось прочитать файл: {e}"))?;
    let pe = Pe64::parse(&data)?;

    let p1 = resolve_start_host_check(&pe)?;
    let p2 = resolve_verify_host_signature(&pe)?;
    let patches = [p1, p2];

    for p in &patches {
        let status = match p.state {
            PatchState::AlreadyPatched => "уже пропатчено",
            PatchState::NeedsPatch => "готово к патчу",
        };
        println!(
            "  [OK] {} @ RVA 0x{:x} (offset 0x{:x}, {} байт) — {}",
            p.name,
            p.rva,
            p.file_off,
            p.bytes.len(),
            status
        );
    }

    if check_only {
        println!("\nРежим --check: файл не изменялся.");
        return Ok(no_pause);
    }

    if patches
        .iter()
        .all(|p| matches!(p.state, PatchState::AlreadyPatched))
    {
        println!("\nФайл уже полностью пропатчен — изменений не требуется.");
        return Ok(no_pause);
    }

    drop(data);
    apply_patches(&target, &patches)?;

    println!("\nГотово! Krisp-патч успешно применён и проверен.");
    println!("Теперь запусти Discord Phoenix — Krisp заработает сразу при старте.");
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
            eprintln!("\n[ОШИБКА] {err}");
            pause_if_needed(no_pause_arg);
            std::process::exit(1);
        }
    }
}
