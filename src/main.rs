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
            }
            i = idx + 1;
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

#[derive(Debug, PartialEq, Eq)]
enum PatchState {
    NeedsPatch,
    AlreadyPatched,
}

#[derive(Debug, PartialEq, Eq)]
struct PatchEdit {
    file_off: usize,
    rva: u32,
    bytes: Vec<u8>,
}

#[derive(Debug)]
struct ResolvedPatch {
    name: &'static str,
    rva: u32,
    file_off: usize,
    edits: Vec<PatchEdit>,
    state: PatchState,
}

#[derive(Debug, PartialEq, Eq)]
struct StartCasMatch {
    mov_imm_rel: usize,
    jnz_rel: usize,
    jnz_patch: Vec<u8>,
    state: PatchState,
}

/// Decodes `lock cmpxchg byte ptr [mem], r8` followed by `jnz rel32`/`jnz rel8`
/// (or already patched `nop; jmp rel32` / `jmp rel8`) and locates the preceding
/// `mov <r8>, 1` / `mov <r32>, 1` (or `2` if already patched) for any register.
fn find_start_cas_match(slice: &[u8]) -> Result<StartCasMatch, String> {
    let mut matches = Vec::new();
    let mut i = 0usize;

    while i + 4 <= slice.len() {
        if slice[i] != 0xf0 {
            i += 1;
            continue;
        }
        let mut p = i + 1;
        let (has_rex, rex) = if p < slice.len() && (0x40..=0x4f).contains(&slice[p]) {
            let r = slice[p];
            p += 1;
            (true, r)
        } else {
            (false, 0u8)
        };

        if p + 3 > slice.len() || slice[p] != 0x0f || slice[p + 1] != 0xb0 {
            i += 1;
            continue;
        }
        let modrm = slice[p + 2];
        let mod_bits = modrm >> 6;
        let reg = (modrm >> 3) & 7;
        let rm = modrm & 7;
        if mod_bits == 3 {
            i += 1;
            continue;
        }

        let mut ins_end = p + 3;
        let mut sib_base = 0u8;
        if rm == 4 {
            if ins_end >= slice.len() {
                break;
            }
            sib_base = slice[ins_end] & 7;
            ins_end += 1;
        }
        match mod_bits {
            0 => {
                if rm == 5 || (rm == 4 && sib_base == 5) {
                    ins_end += 4;
                }
            }
            1 => ins_end += 1,
            2 => ins_end += 4,
            _ => unreachable!(),
        }
        if ins_end + 2 > slice.len() {
            i += 1;
            continue;
        }

        // Check branch immediately after `lock cmpxchg`
        let jnz_info = if ins_end + 6 <= slice.len() && slice[ins_end] == 0x0f && slice[ins_end + 1] == 0x85 {
            Some((PatchState::NeedsPatch, vec![0x90, 0xe9]))
        } else if ins_end + 6 <= slice.len() && slice[ins_end] == 0x90 && slice[ins_end + 1] == 0xe9 {
            Some((PatchState::AlreadyPatched, vec![0x90, 0xe9]))
        } else if slice[ins_end] == 0x75 {
            Some((PatchState::NeedsPatch, vec![0xeb]))
        } else if slice[ins_end] == 0xeb {
            Some((PatchState::AlreadyPatched, vec![0xeb]))
        } else {
            None
        };

        let Some((jnz_state, jnz_patch)) = jnz_info else {
            i += 1;
            continue;
        };

        let src_reg = reg | if (rex & 0x04) != 0 { 8 } else { 0 };
        let win_start = i.saturating_sub(24);

        // Find the closest preceding `mov <src_reg>, 1|2` (8-bit or zero-extended 32-bit)
        let mut mov_found: Option<(usize, PatchState)> = None;
        let mut j = win_start;
        while j < i {
            let mut candidate: Option<(usize, u8, usize)> = None; // (imm_pos, imm_val, ins_len)

            if src_reg < 4 {
                if j + 2 <= i && slice[j] == 0xb0 + src_reg {
                    candidate = Some((j + 1, slice[j + 1], 2));
                } else if j + 3 <= i && slice[j] == 0x40 && slice[j + 1] == 0xb0 + src_reg {
                    candidate = Some((j + 2, slice[j + 2], 3));
                } else if j + 5 <= i
                    && slice[j] == 0xb8 + src_reg
                    && slice[j + 2] == 0
                    && slice[j + 3] == 0
                    && slice[j + 4] == 0
                {
                    candidate = Some((j + 1, slice[j + 1], 5));
                }
            } else if src_reg < 8 {
                if has_rex {
                    if j + 3 <= i && slice[j] == 0x40 && slice[j + 1] == 0xb0 + src_reg {
                        candidate = Some((j + 2, slice[j + 2], 3));
                    } else if j + 5 <= i
                        && slice[j] == 0xb8 + src_reg
                        && slice[j + 2] == 0
                        && slice[j + 3] == 0
                        && slice[j + 4] == 0
                    {
                        candidate = Some((j + 1, slice[j + 1], 5));
                    }
                } else if j + 2 <= i && slice[j] == 0xb0 + src_reg {
                    candidate = Some((j + 1, slice[j + 1], 2));
                }
            } else {
                let low = src_reg - 8;
                if j + 3 <= i && slice[j] == 0x41 && slice[j + 1] == 0xb0 + low {
                    candidate = Some((j + 2, slice[j + 2], 3));
                } else if j + 6 <= i
                    && slice[j] == 0x41
                    && slice[j + 1] == 0xb8 + low
                    && slice[j + 3] == 0
                    && slice[j + 4] == 0
                    && slice[j + 5] == 0
                {
                    candidate = Some((j + 2, slice[j + 2], 6));
                }
            }

            if let Some((imm_pos, imm_val, ins_len)) = candidate {
                if imm_val == 1 {
                    mov_found = Some((imm_pos, PatchState::NeedsPatch));
                    j += ins_len;
                    continue;
                } else if imm_val == 2 {
                    mov_found = Some((imm_pos, PatchState::AlreadyPatched));
                    j += ins_len;
                    continue;
                }
            }
            j += 1;
        }

        if let Some((mov_imm_rel, mov_state)) = mov_found {
            if mov_state == jnz_state {
                matches.push(StartCasMatch {
                    mov_imm_rel,
                    jnz_rel: ins_end,
                    jnz_patch,
                    state: mov_state,
                });
            }
        }

        i = ins_end;
    }

    if matches.len() != 1 {
        return Err(format!(
            "Ожидался ровно 1 паттерн lock cmpxchg + jnz в start_host_check, найдено: {}.",
            matches.len()
        ));
    }
    Ok(matches.pop().unwrap())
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
        return Err("Строка 'krisp-host-check' не найдена.".into());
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

    let m = find_start_cas_match(slice)?;
    let mov_rva = fn_begin + m.mov_imm_rel as u32;
    let jnz_rva = fn_begin + m.jnz_rel as u32;
    if pe.has_reloc_in_range(mov_rva, mov_rva + 1)
        || pe.has_reloc_in_range(jnz_rva, jnz_rva + m.jnz_patch.len() as u32)
    {
        return Err("Найдена релокация в области патча start_host_check.".into());
    }

    let edits = vec![
        PatchEdit {
            file_off: fn_off + m.mov_imm_rel,
            rva: mov_rva,
            bytes: vec![0x02],
        },
        PatchEdit {
            file_off: fn_off + m.jnz_rel,
            rva: jnz_rva,
            bytes: m.jnz_patch,
        },
    ];

    Ok(ResolvedPatch {
        name: "krisp::host_check::start (мгновенный статус Signed)",
        rva: fn_begin + m.mov_imm_rel as u32,
        file_off: fn_off + m.mov_imm_rel,
        edits,
        state: m.state,
    })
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
        rva: fn_begin,
        file_off: f_start,
        edits: vec![PatchEdit {
            file_off: f_start,
            rva: fn_begin,
            bytes: PATCH_VERIFY.to_vec(),
        }],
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
        for edit in &p.edits {
            file.seek(SeekFrom::Start(edit.file_off as u64))
                .map_err(|e| format!("Ошибка seek: {e}"))?;
            file.write_all(&edit.bytes)
                .map_err(|e| format!("Ошибка записи патча {}: {e}", p.name))?;
        }
    }
    file.sync_all()
        .map_err(|e| format!("Ошибка сброса буфера на диск: {e}"))?;

    let mut verify_file = File::open(path).map_err(|e| format!("Ошибка проверки записи: {e}"))?;
    for p in patches {
        for edit in &p.edits {
            verify_file
                .seek(SeekFrom::Start(edit.file_off as u64))
                .map_err(|e| format!("Ошибка seek при проверке: {e}"))?;
            let mut check = vec![0u8; edit.bytes.len()];
            verify_file
                .read_exact(&mut check)
                .map_err(|e| format!("Ошибка чтения при проверке: {e}"))?;
            if check != edit.bytes {
                return Err(format!(
                    "Проверка записанных байтов не прошла для {} @ 0x{:x}.",
                    p.name, edit.rva
                ));
            }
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

    println!("=== Discord Phoenix Krisp Patcher v{} ===\n", env!("CARGO_PKG_VERSION"));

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

    let mut patches = Vec::new();
    match resolve_start_host_check(&pe) {
        Ok(p1) => patches.push(p1),
        Err(warn) => {
            println!("  [WARN] Патч #1 (start_host_check) пропущен: {warn}");
            println!("         Фоллбэк на патч #2 (verify_host_signature) — Krisp всё равно заработает.");
        }
    }

    let p2 = resolve_verify_host_signature(&pe)?;
    patches.push(p2);

    for p in &patches {
        let status = match p.state {
            PatchState::AlreadyPatched => "уже пропатчено",
            PatchState::NeedsPatch => "готово к патчу",
        };
        let total_bytes: usize = p.edits.iter().map(|e| e.bytes.len()).sum();
        println!(
            "  [OK] {} @ RVA 0x{:x} (offset 0x{:x}, {} байт) — {}",
            p.name, p.rva, p.file_off, total_bytes, status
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cas_real_cl_rbx_jnz32() {
        // mov cl, 1; xor eax, eax; lock cmpxchg [rbx], cl; jnz +0x10a
        let code = [
            0x31, 0xf6, 0xb1, 0x01, 0x31, 0xc0, 0xf0, 0x0f, 0xb0, 0x0b, 0x0f, 0x85, 0x0a, 0x01,
            0x00, 0x00,
        ];
        let m = find_start_cas_match(&code).unwrap();
        assert_eq!(m.state, PatchState::NeedsPatch);
        assert_eq!(m.mov_imm_rel, 3);
        assert_eq!(m.jnz_rel, 10);
        assert_eq!(m.jnz_patch, vec![0x90, 0xe9]);

        let mut patched = code;
        patched[m.mov_imm_rel] = 0x02;
        patched[m.jnz_rel..m.jnz_rel + 2].copy_from_slice(&m.jnz_patch);
        let m2 = find_start_cas_match(&patched).unwrap();
        assert_eq!(m2.state, PatchState::AlreadyPatched);
    }

    #[test]
    fn cas_rex_sil_r14_disp8_jnz8() {
        // xor eax, eax; mov sil, 1; lock cmpxchg [r14+0x10], sil; jnz +0x20
        let code = [
            0x31, 0xc0, 0x40, 0xb6, 0x01, 0xf0, 0x41, 0x0f, 0xb0, 0x76, 0x10, 0x75, 0x20,
        ];
        let m = find_start_cas_match(&code).unwrap();
        assert_eq!(m.state, PatchState::NeedsPatch);
        assert_eq!(m.mov_imm_rel, 4);
        assert_eq!(m.jnz_rel, 11);
        assert_eq!(m.jnz_patch, vec![0xeb]);

        let mut patched = code;
        patched[m.mov_imm_rel] = 0x02;
        patched[m.jnz_rel] = 0xeb;
        assert_eq!(find_start_cas_match(&patched).unwrap().state, PatchState::AlreadyPatched);
    }

    #[test]
    fn cas_r8b_sib_rsp_disp8_mov32() {
        // mov r8d, 1; xor eax, eax; lock cmpxchg [rsp+0x28], r8b; jnz +0x44
        let code = [
            0x41, 0xb8, 0x01, 0x00, 0x00, 0x00, 0x31, 0xc0, 0xf0, 0x44, 0x0f, 0xb0, 0x44, 0x24,
            0x28, 0x0f, 0x85, 0x44, 0x00, 0x00, 0x00,
        ];
        let m = find_start_cas_match(&code).unwrap();
        assert_eq!(m.state, PatchState::NeedsPatch);
        assert_eq!(m.mov_imm_rel, 2);
        assert_eq!(m.jnz_rel, 15);
        assert_eq!(m.jnz_patch, vec![0x90, 0xe9]);
    }
}
