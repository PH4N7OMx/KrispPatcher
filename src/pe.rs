use std::collections::BTreeSet;

use crate::patch::{
    PATCH_VERIFY_WIN_X64, PatchEdit, PatchState, ResolvedPatch, find_all_subslice,
    find_start_cas_match_x64, read_cstr, read_i32_le, read_u16_le, read_u32_le, read_u64_le,
};

#[derive(Clone, Debug)]
struct Section {
    name: String,
    vsize: u32,
    vaddr: u32,
    raw_size: u32,
    raw_ptr: u32,
}

pub struct Pe64<'a> {
    buf: &'a [u8],
    sections: Vec<Section>,
    import_rva: u32,
    reloc_rva: u32,
    reloc_size: u32,
}

impl<'a> Pe64<'a> {
    pub fn parse(buf: &'a [u8]) -> Result<Self, String> {
        if buf.len() < 0x100 || &buf[0..2] != b"MZ" {
            return Err("File is not a valid PE image (missing MZ header).".into());
        }
        let pe_off = read_u32_le(buf, 0x3c).ok_or("Invalid DOS header.")? as usize;
        if buf.get(pe_off..pe_off + 4) != Some(b"PE\0\0") {
            return Err("PE signature not found.".into());
        }
        let machine = read_u16_le(buf, pe_off + 4).ok_or("Failed to read PE Machine field.")?;
        if machine != 0x8664 {
            return Err(format!("Expected x64 PE binary (0x8664), found 0x{machine:04x}."));
        }
        let num_sec = read_u16_le(buf, pe_off + 6).ok_or("Failed to read section count.")? as usize;
        let opt_size =
            read_u16_le(buf, pe_off + 20).ok_or("Failed to read OptionalHeaderSize.")? as usize;
        let opt_off = pe_off + 24;
        let magic = read_u16_le(buf, opt_off).ok_or("Failed to read OptionalHeader Magic.")?;
        if magic != 0x20b {
            return Err(format!("Expected PE32+ (0x20b), found 0x{magic:04x}."));
        }
        let num_rvas = read_u32_le(buf, opt_off + 108).unwrap_or(0) as usize;
        let dd_off = opt_off + 112;
        let import_rva = if num_rvas > 1 {
            read_u32_le(buf, dd_off + 8).unwrap_or(0)
        } else {
            0
        };
        let (reloc_rva, reloc_size) = if num_rvas > 5 {
            (
                read_u32_le(buf, dd_off + 5 * 8).unwrap_or(0),
                read_u32_le(buf, dd_off + 5 * 8 + 4).unwrap_or(0),
            )
        } else {
            (0, 0)
        };

        let sec_off = opt_off + opt_size;
        let mut sections = Vec::with_capacity(num_sec);
        for i in 0..num_sec {
            let o = sec_off + i * 40;
            let raw_name = buf.get(o..o + 8).ok_or("Truncated section table.")?;
            let end = raw_name.iter().position(|&b| b == 0).unwrap_or(8);
            let name = String::from_utf8_lossy(&raw_name[..end]).into_owned();
            sections.push(Section {
                name,
                vsize: read_u32_le(buf, o + 8).ok_or("Failed to read section header.")?,
                vaddr: read_u32_le(buf, o + 12).ok_or("Failed to read section header.")?,
                raw_size: read_u32_le(buf, o + 16).ok_or("Failed to read section header.")?,
                raw_ptr: read_u32_le(buf, o + 20).ok_or("Failed to read section header.")?,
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
            .ok_or_else(|| format!("Section {name} not found."))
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
            let oft = read_u32_le(self.buf, d_off)?;
            let name_rva = read_u32_le(self.buf, d_off + 12)?;
            let ft = read_u32_le(self.buf, d_off + 16)?;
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
                            let val = read_u64_le(self.buf, t_off)?;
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
            let begin = read_u32_le(self.buf, o).ok_or("Failed to read .pdata.")?;
            let end = read_u32_le(self.buf, o + 4).ok_or("Failed to read .pdata.")?;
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
        let end = off
            .saturating_add(self.reloc_size as usize)
            .min(self.buf.len());
        while off + 8 <= end {
            let Some(page_rva) = read_u32_le(self.buf, off) else {
                break;
            };
            let Some(block_size) = read_u32_le(self.buf, off + 4) else {
                break;
            };
            if block_size < 8 {
                break;
            }
            let n = ((block_size as usize) - 8) / 2;
            for i in 0..n {
                let Some(entry) = read_u16_le(self.buf, off + 8 + i * 2) else {
                    break;
                };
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

fn resolve_start_host_check(pe: &Pe64) -> Result<ResolvedPatch, String> {
    let text = pe.section(".text")?;
    let rdata = pe.section(".rdata")?;

    let rdata_start = rdata.raw_ptr as usize;
    let rdata_end = rdata_start + rdata.raw_size as usize;
    let rdata_slice = pe
        .buf
        .get(rdata_start..rdata_end)
        .ok_or("Truncated .rdata section.")?;

    let mut target_rvas = BTreeSet::new();
    for rel in find_all_subslice(rdata_slice, b"krisp-host-check") {
        target_rvas.insert(rdata.vaddr + rel as u32);
    }
    if target_rvas.is_empty() {
        return Err("String 'krisp-host-check' not found.".into());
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
            let disp = read_i32_le(buf, off + 3).unwrap() as i64;
            let dst_rva = ((off + 7) as i64 + delta + disp) as u32;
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
            "Expected 1 function referencing 'krisp-host-check', found {}.",
            fn_candidates.len()
        ));
    }
    let (fn_begin, fn_end) = *fn_candidates.iter().next().unwrap();
    let fn_off = pe
        .rva_to_off(fn_begin)
        .ok_or("Failed to convert start_host_check RVA.")?;
    let scan_len = ((fn_end - fn_begin) as usize).min(0x90);
    let slice = buf
        .get(fn_off..fn_off + scan_len)
        .ok_or("Truncated start_host_check function.")?;

    let m = find_start_cas_match_x64(slice)?;
    let mov_rva = fn_begin + m.mov_rel as u32;
    let branch_rva = fn_begin + m.branch_rel as u32;
    if pe.has_reloc_in_range(mov_rva, mov_rva + m.mov_patch.len() as u32)
        || pe.has_reloc_in_range(branch_rva, branch_rva + m.branch_patch.len() as u32)
    {
        return Err("Relocation overlaps start_host_check patch bytes.".into());
    }

    Ok(ResolvedPatch {
        name: "krisp::host_check::start (immediate Signed status)".into(),
        va: mov_rva as u64,
        file_off: fn_off + m.mov_rel,
        edits: vec![
            PatchEdit {
                file_off: fn_off + m.mov_rel,
                va: mov_rva as u64,
                bytes: m.mov_patch,
            },
            PatchEdit {
                file_off: fn_off + m.branch_rel,
                va: branch_rva as u64,
                bytes: m.branch_patch,
            },
        ],
        state: m.state,
    })
}

fn resolve_verify_host_signature(pe: &Pe64) -> Result<ResolvedPatch, String> {
    let text = pe.section(".text")?;
    let wvt_iat_rva = pe
        .find_import_iat_rva("wintrust.dll", "WinVerifyTrust")
        .ok_or("Import wintrust.dll!WinVerifyTrust not found.")?;

    let text_start = text.raw_ptr as usize;
    let text_end = text_start + text.raw_size as usize;
    let delta = text.vaddr as i64 - text.raw_ptr as i64;
    let buf = pe.buf;

    let mut wvt_fns = BTreeSet::new();
    let mut off = text_start;
    while off + 7 <= text_end {
        let b0 = buf[off];
        if (b0 == 0x48 || b0 == 0x4c) && buf[off + 1] == 0x8b && (buf[off + 2] & 0xc7) == 0x05 {
            let disp = read_i32_le(buf, off + 3).unwrap() as i64;
            let dst = ((off + 7) as i64 + delta + disp) as u32;
            if dst == wvt_iat_rva {
                let ins_rva = (off as i64 + delta) as u32;
                if let Some(f) = pe.find_pdata_fn(ins_rva)? {
                    wvt_fns.insert(f);
                }
            }
        } else if b0 == 0xff && (buf[off + 1] == 0x15 || buf[off + 1] == 0x25) {
            let disp = read_i32_le(buf, off + 2).unwrap() as i64;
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
        let Some(f_start) = pe.rva_to_off(fn_begin) else {
            continue;
        };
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
                let disp = read_i32_le(buf, p + 3).unwrap() as i64;
                let dst = ((p + 7) as i64 + delta + disp) as u32;
                if let Some(str_off) = pe.rva_to_off(dst) {
                    let window_end = (str_off + 96).min(buf.len());
                    let window = &buf[str_off..window_end];
                    if !find_all_subslice(window, b"no valid Authenticode signature (WinVerifyTrust ")
                        .is_empty()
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
            "Expected 1 verify_host_signature function, found {}. Make sure you selected discord_media_core.dll (new builds) or DiscordDevelopment.exe (older builds).",
            matched.len()
        ));
    }

    let (fn_begin, fn_end, f_start) = matched[0];
    if (fn_end - fn_begin) < PATCH_VERIFY_WIN_X64.len() as u32 {
        return Err("verify_host_signature function is too small to patch.".into());
    }
    if pe.has_reloc_in_range(fn_begin, fn_begin + PATCH_VERIFY_WIN_X64.len() as u32) {
        return Err("Relocation overlaps verify_host_signature prologue.".into());
    }

    let current = &buf[f_start..f_start + PATCH_VERIFY_WIN_X64.len()];
    let state = if current == PATCH_VERIFY_WIN_X64 {
        PatchState::AlreadyPatched
    } else {
        PatchState::NeedsPatch
    };

    Ok(ResolvedPatch {
        name: "krisp::host_check::verify (WinVerifyTrust bypass)".into(),
        va: fn_begin as u64,
        file_off: f_start,
        edits: vec![PatchEdit {
            file_off: f_start,
            va: fn_begin as u64,
            bytes: PATCH_VERIFY_WIN_X64.to_vec(),
        }],
        state,
    })
}

pub fn resolve_pe_patches(buf: &[u8]) -> Result<(Vec<ResolvedPatch>, Vec<String>), String> {
    let pe = Pe64::parse(buf)?;
    let mut patches = Vec::new();
    let mut warnings = Vec::new();

    match resolve_start_host_check(&pe) {
        Ok(p1) => patches.push(p1),
        Err(warn) => warnings.push(format!(
            "Patch #1 (start_host_check) skipped: {warn} Falling back to patch #2 (verify_host_signature)."
        )),
    }
    patches.push(resolve_verify_host_signature(&pe)?);
    Ok((patches, warnings))
}
