use std::collections::BTreeSet;

use crate::patch::{
    PATCH_VERIFY_ARM64, PATCH_VERIFY_SYSV_X64, PatchEdit, PatchState, ResolvedPatch,
    find_all_subslice, find_start_cas_match_arm64, find_start_cas_match_x64, read_i32_le,
    read_u32_be, read_u32_le, read_u64_le,
};

const MH_MAGIC_64: u32 = 0xfeed_facf;
const FAT_MAGIC: u32 = 0xcafe_babe;
const FAT_CIGAM: u32 = 0xbeba_feca;

const CPU_TYPE_X86_64: u32 = 0x0100_0007;
const CPU_TYPE_ARM64: u32 = 0x0100_000c;

const LC_SEGMENT_64: u32 = 0x19;
const LC_FUNCTION_STARTS: u32 = 0x26;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MachArch {
    Arm64,
    X86_64,
}

impl MachArch {
    fn label(self) -> &'static str {
        match self {
            MachArch::Arm64 => "arm64",
            MachArch::X86_64 => "x86_64",
        }
    }
}

#[derive(Clone, Debug)]
struct MachSection {
    seg: String,
    name: String,
    addr: u64,
    size: u64,
    foff: usize,
}

struct MachO64<'a> {
    buf: &'a [u8],
    slice_offset: usize,
    arch: MachArch,
    sections: Vec<MachSection>,
    fn_starts: Vec<u64>,
}

impl<'a> MachO64<'a> {
    fn parse(buf: &'a [u8], slice_offset: usize) -> Result<Self, String> {
        if buf.len() < 32 {
            return Err("Mach-O slice is too small.".into());
        }
        let magic = read_u32_le(buf, 0).ok_or("Failed to read Mach-O magic.")?;
        if magic != MH_MAGIC_64 {
            return Err(format!("Unsupported Mach-O magic: 0x{magic:08x}."));
        }
        let cputype = read_u32_le(buf, 4).ok_or("Failed to read Mach-O cputype.")?;
        let arch = match cputype {
            CPU_TYPE_ARM64 => MachArch::Arm64,
            CPU_TYPE_X86_64 => MachArch::X86_64,
            _ => return Err(format!("Unsupported Mach-O CPU type: 0x{cputype:08x}.")),
        };
        let ncmds = read_u32_le(buf, 16).ok_or("Failed to read Mach-O ncmds.")? as usize;

        let mut off = 32usize;
        let mut sections = Vec::new();
        let mut fn_starts_off = 0usize;
        let mut fn_starts_size = 0usize;
        let mut text_vmaddr = 0u64;

        for _ in 0..ncmds {
            let cmd = read_u32_le(buf, off).ok_or("Truncated Mach-O load commands.")?;
            let cmdsize = read_u32_le(buf, off + 4).ok_or("Truncated Mach-O load commands.")? as usize;
            if cmdsize < 8 || off + cmdsize > buf.len() {
                return Err("Invalid Mach-O load command size.".into());
            }
            if cmd == LC_SEGMENT_64 {
                let raw_seg = buf.get(off + 8..off + 24).ok_or("Truncated LC_SEGMENT_64.")?;
                let seg_end = raw_seg.iter().position(|&b| b == 0).unwrap_or(16);
                let seg_name = String::from_utf8_lossy(&raw_seg[..seg_end]).into_owned();
                let vmaddr = read_u64_le(buf, off + 24).ok_or("Truncated LC_SEGMENT_64.")?;
                if seg_name == "__TEXT" {
                    text_vmaddr = vmaddr;
                }
                let nsects = read_u32_le(buf, off + 64).ok_or("Truncated LC_SEGMENT_64.")? as usize;
                let mut soff = off + 72;
                for _ in 0..nsects {
                    if soff + 80 > off + cmdsize {
                        return Err("Truncated Mach-O section header.".into());
                    }
                    let raw_sect = &buf[soff..soff + 16];
                    let raw_sseg = &buf[soff + 16..soff + 32];
                    let sect_name = String::from_utf8_lossy(
                        &raw_sect[..raw_sect.iter().position(|&b| b == 0).unwrap_or(16)],
                    )
                    .into_owned();
                    let sseg_name = String::from_utf8_lossy(
                        &raw_sseg[..raw_sseg.iter().position(|&b| b == 0).unwrap_or(16)],
                    )
                    .into_owned();
                    let addr = read_u64_le(buf, soff + 32).unwrap();
                    let size = read_u64_le(buf, soff + 40).unwrap();
                    let foff = read_u32_le(buf, soff + 48).unwrap() as usize;
                    sections.push(MachSection {
                        seg: sseg_name,
                        name: sect_name,
                        addr,
                        size,
                        foff,
                    });
                    soff += 80;
                }
            } else if cmd == LC_FUNCTION_STARTS {
                fn_starts_off = read_u32_le(buf, off + 8).ok_or("Truncated LC_FUNCTION_STARTS.")? as usize;
                fn_starts_size = read_u32_le(buf, off + 12).ok_or("Truncated LC_FUNCTION_STARTS.")? as usize;
            }
            off += cmdsize;
        }

        if fn_starts_off == 0 || fn_starts_size == 0 || fn_starts_off + fn_starts_size > buf.len() {
            return Err("Mach-O is missing LC_FUNCTION_STARTS.".into());
        }

        let mut fn_starts = Vec::new();
        let mut p = fn_starts_off;
        let end = fn_starts_off + fn_starts_size;
        let mut cur = text_vmaddr;
        while p < end {
            let mut val = 0u64;
            let mut shift = 0u32;
            while p < end {
                let b = buf[p];
                p += 1;
                val |= ((b & 0x7f) as u64) << shift;
                if (b & 0x80) == 0 {
                    break;
                }
                shift += 7;
                if shift >= 64 {
                    return Err("Malformed ULEB128 in LC_FUNCTION_STARTS.".into());
                }
            }
            if val == 0 {
                break;
            }
            cur = cur.wrapping_add(val);
            fn_starts.push(cur);
        }

        Ok(Self {
            buf,
            slice_offset,
            arch,
            sections,
            fn_starts,
        })
    }

    fn section(&self, seg: &str, name: &str) -> Result<&MachSection, String> {
        self.sections
            .iter()
            .find(|s| s.seg == seg && s.name == name)
            .ok_or_else(|| format!("Mach-O section {seg},{name} not found."))
    }

    fn va_to_off(&self, va: u64) -> Option<usize> {
        for s in &self.sections {
            if va >= s.addr && va < s.addr.saturating_add(s.size) {
                let off = s.foff + (va - s.addr) as usize;
                if off < self.buf.len() {
                    return Some(off);
                }
            }
        }
        None
    }

    fn find_fn(&self, va: u64) -> Option<(u64, u64)> {
        if self.fn_starts.is_empty() {
            return None;
        }
        let idx = self.fn_starts.partition_point(|&start| start <= va);
        if idx == 0 {
            return None;
        }
        let start = self.fn_starts[idx - 1];
        let text = self.section("__TEXT", "__text").ok()?;
        let text_end = text.addr + text.size;
        let end = if idx < self.fn_starts.len() {
            self.fn_starts[idx].min(text_end)
        } else {
            text_end
        };
        Some((start, end))
    }

    fn find_string_vas(&self, needle: &[u8], include_prev_byte: bool) -> BTreeSet<u64> {
        let mut vas = BTreeSet::new();
        for s in &self.sections {
            if s.seg != "__TEXT" || s.name == "__text" || s.size == 0 {
                continue;
            }
            let Some(slice) = self.buf.get(s.foff..s.foff + s.size as usize) else {
                continue;
            };
            for rel in find_all_subslice(slice, needle) {
                let va = s.addr + rel as u64;
                vas.insert(va);
                if include_prev_byte && va > 0 {
                    vas.insert(va - 1);
                }
            }
        }
        vas
    }

    fn find_referencing_fns(&self, target_vas: &BTreeSet<u64>) -> Result<BTreeSet<(u64, u64)>, String> {
        let text = self.section("__TEXT", "__text")?;
        let t_start = text.foff;
        let t_end = (text.foff + text.size as usize).min(self.buf.len());
        let va_base = text.addr as i64 - text.foff as i64;
        let mut fns = BTreeSet::new();

        match self.arch {
            MachArch::Arm64 => {
                let target_pages: BTreeSet<u64> =
                    target_vas.iter().map(|&v| v & !0xfffu64).collect();
                let mut q = t_start;
                while q + 4 <= t_end {
                    let ins = read_u32_le(self.buf, q).unwrap();
                    // ADRP Xd, page
                    if (ins & 0x9f00_0000) == 0x9000_0000 {
                        let rd = ins & 31;
                        let immlo = (ins >> 29) & 3;
                        let immhi = (ins >> 5) & 0x7ffff;
                        let raw = ((immhi << 2) | immlo) as i32;
                        let imm = ((raw << 11) >> 11) as i64;
                        let pc = (q as i64 + va_base) as u64;
                        let page = ((pc & !0xfffu64) as i64 + imm * 4096) as u64;
                        if target_pages.contains(&page) {
                            let mut k = 1usize;
                            while k <= 12 && q + k * 4 + 4 <= t_end {
                                let ins2 = read_u32_le(self.buf, q + k * 4).unwrap();
                                // ADD Xn, Xd, #imm12 (sh=0)
                                if (ins2 & 0xffc0_0000) == 0x9100_0000 && ((ins2 >> 5) & 31) == rd {
                                    let imm12 = ((ins2 >> 10) & 0xfff) as u64;
                                    let dst = page.wrapping_add(imm12);
                                    if target_vas.contains(&dst) {
                                        if let Some(f) = self.find_fn(pc) {
                                            fns.insert(f);
                                        }
                                        break;
                                    }
                                }
                                k += 1;
                            }
                        }
                    }
                    q += 4;
                }
            }
            MachArch::X86_64 => {
                let mut q = t_start;
                while q + 7 <= t_end {
                    let b0 = self.buf[q];
                    if (b0 == 0x48 || b0 == 0x4c)
                        && self.buf[q + 1] == 0x8d
                        && (self.buf[q + 2] & 0xc7) == 0x05
                    {
                        let disp = read_i32_le(self.buf, q + 3).unwrap() as i64;
                        let dst = ((q + 7) as i64 + va_base + disp) as u64;
                        if target_vas.contains(&dst) {
                            let pc = (q as i64 + va_base) as u64;
                            if let Some(f) = self.find_fn(pc) {
                                fns.insert(f);
                            }
                        }
                    }
                    q += 1;
                }
            }
        }

        Ok(fns)
    }

    fn resolve_start_host_check(&self) -> Result<ResolvedPatch, String> {
        let target_vas = self.find_string_vas(b"krisp-host-check", false);
        if target_vas.is_empty() {
            return Err("String 'krisp-host-check' not found.".into());
        }
        let fns = self.find_referencing_fns(&target_vas)?;
        if fns.len() != 1 {
            return Err(format!(
                "Expected 1 function referencing 'krisp-host-check' ({}), found {}.",
                self.arch.label(),
                fns.len()
            ));
        }
        let (fn_begin, fn_end) = *fns.iter().next().unwrap();
        let fn_off = self
            .va_to_off(fn_begin)
            .ok_or("Failed to map start_host_check VA.")?;
        let scan_len = ((fn_end - fn_begin) as usize).min(0x90);
        let slice = self
            .buf
            .get(fn_off..fn_off + scan_len)
            .ok_or("Truncated start_host_check function.")?;

        let m = match self.arch {
            MachArch::Arm64 => find_start_cas_match_arm64(slice)?,
            MachArch::X86_64 => find_start_cas_match_x64(slice)?,
        };

        let mov_va = fn_begin + m.mov_rel as u64;
        let branch_va = fn_begin + m.branch_rel as u64;
        let mov_file_off = self.slice_offset + fn_off + m.mov_rel;
        let branch_file_off = self.slice_offset + fn_off + m.branch_rel;

        Ok(ResolvedPatch {
            name: format!(
                "krisp::host_check::start [{}] (immediate Signed status)",
                self.arch.label()
            ),
            va: mov_va,
            file_off: mov_file_off,
            edits: vec![
                PatchEdit {
                    file_off: mov_file_off,
                    va: mov_va,
                    bytes: m.mov_patch,
                },
                PatchEdit {
                    file_off: branch_file_off,
                    va: branch_va,
                    bytes: m.branch_patch,
                },
            ],
            state: m.state,
        })
    }

    fn resolve_verify_host_signature(&self) -> Result<ResolvedPatch, String> {
        let target_vas = self.find_string_vas(b"the app's code signature is invalid", true);
        if target_vas.is_empty() {
            return Err("String \"the app's code signature is invalid\" not found. Make sure you selected libdiscord_media_core.dylib (new builds) or Discord Development (older builds).".into());
        }
        let fns = self.find_referencing_fns(&target_vas)?;
        if fns.len() != 1 {
            return Err(format!(
                "Expected 1 verify_host_signature function ({}), found {}.",
                self.arch.label(),
                fns.len()
            ));
        }

        let (fn_begin, fn_end) = *fns.iter().next().unwrap();
        let fn_off = self
            .va_to_off(fn_begin)
            .ok_or("Failed to map verify_host_signature VA.")?;
        let patch_bytes: &[u8] = match self.arch {
            MachArch::Arm64 => &PATCH_VERIFY_ARM64,
            MachArch::X86_64 => &PATCH_VERIFY_SYSV_X64,
        };
        if (fn_end - fn_begin) < patch_bytes.len() as u64 {
            return Err("verify_host_signature function is too small to patch.".into());
        }

        let current = self
            .buf
            .get(fn_off..fn_off + patch_bytes.len())
            .ok_or("Truncated verify_host_signature function.")?;
        let state = if current == patch_bytes {
            PatchState::AlreadyPatched
        } else {
            PatchState::NeedsPatch
        };

        let abs_off = self.slice_offset + fn_off;
        Ok(ResolvedPatch {
            name: format!(
                "krisp::host_check::verify [{}] (SecStaticCodeCheckValidity bypass)",
                self.arch.label()
            ),
            va: fn_begin,
            file_off: abs_off,
            edits: vec![PatchEdit {
                file_off: abs_off,
                va: fn_begin,
                bytes: patch_bytes.to_vec(),
            }],
            state,
        })
    }
}

pub fn is_macho(buf: &[u8]) -> bool {
    let Some(magic) = read_u32_le(buf, 0) else {
        return false;
    };
    magic == MH_MAGIC_64 || magic == FAT_MAGIC || magic == FAT_CIGAM
}

pub fn resolve_macho_patches(buf: &[u8]) -> Result<(Vec<ResolvedPatch>, Vec<String>), String> {
    let magic_le = read_u32_le(buf, 0).ok_or("File is too small.")?;
    let mut slices: Vec<(usize, &[u8])> = Vec::new();

    if magic_le == MH_MAGIC_64 {
        slices.push((0, buf));
    } else if magic_le == FAT_CIGAM || magic_le == FAT_MAGIC {
        let nfat = read_u32_be(buf, 4).ok_or("Truncated fat Mach-O header.")? as usize;
        if nfat == 0 || 8 + nfat * 20 > buf.len() {
            return Err("Invalid fat Mach-O archive.".into());
        }
        for i in 0..nfat {
            let o = 8 + i * 20;
            let slice_off = read_u32_be(buf, o + 8).unwrap() as usize;
            let slice_size = read_u32_be(buf, o + 12).unwrap() as usize;
            let slice = buf
                .get(slice_off..slice_off + slice_size)
                .ok_or("Fat Mach-O slice out of bounds.")?;
            slices.push((slice_off, slice));
        }
    } else {
        return Err(format!("Unsupported Mach-O magic: 0x{magic_le:08x}."));
    }

    let mut all_patches = Vec::new();
    let mut all_warnings = Vec::new();

    for (slice_off, slice_buf) in slices {
        let macho = MachO64::parse(slice_buf, slice_off)?;
        match macho.resolve_start_host_check() {
            Ok(p1) => all_patches.push(p1),
            Err(warn) => all_warnings.push(format!(
                "Patch #1 (start_host_check [{}]) skipped: {warn} Falling back to patch #2.",
                macho.arch.label()
            )),
        }
        all_patches.push(macho.resolve_verify_host_signature()?);
    }

    Ok((all_patches, all_warnings))
}
