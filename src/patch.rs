// Windows x64 ABI (sret in rcx, return in rax):
// mov qword ptr [rcx], 2
// xor eax, eax
// mov qword ptr [rcx+0x08], rax
// mov qword ptr [rcx+0x10], rax
// mov qword ptr [rcx+0x18], rax
// mov rax, rcx
// ret
pub const PATCH_VERIFY_WIN_X64: [u8; 25] = [
    0x48, 0xc7, 0x01, 0x02, 0x00, 0x00, 0x00,
    0x31, 0xc0,
    0x48, 0x89, 0x41, 0x08,
    0x48, 0x89, 0x41, 0x10,
    0x48, 0x89, 0x41, 0x18,
    0x48, 0x89, 0xc8,
    0xc3,
];

// SysV x86_64 ABI (sret in rdi, return in rax):
// mov qword ptr [rdi], 2
// xor eax, eax
// mov qword ptr [rdi+0x08], rax
// mov qword ptr [rdi+0x10], rax
// mov qword ptr [rdi+0x18], rax
// mov rax, rdi
// ret
pub const PATCH_VERIFY_SYSV_X64: [u8; 25] = [
    0x48, 0xc7, 0x07, 0x02, 0x00, 0x00, 0x00,
    0x31, 0xc0,
    0x48, 0x89, 0x47, 0x08,
    0x48, 0x89, 0x47, 0x10,
    0x48, 0x89, 0x47, 0x18,
    0x48, 0x89, 0xf8,
    0xc3,
];

// AAPCS64 / Apple arm64 ABI (sret in x8):
// mov x9, #2
// stp x9, xzr, [x8]
// stp xzr, xzr, [x8, #0x10]
// ret
pub const PATCH_VERIFY_ARM64: [u8; 16] = [
    0x49, 0x00, 0x80, 0xd2,
    0x09, 0x7d, 0x00, 0xa9,
    0x1f, 0x7d, 0x01, 0xa9,
    0xc0, 0x03, 0x5f, 0xd6,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PatchState {
    NeedsPatch,
    AlreadyPatched,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchEdit {
    pub file_off: usize,
    pub va: u64,
    pub bytes: Vec<u8>,
}

#[derive(Debug)]
pub struct ResolvedPatch {
    pub name: String,
    pub va: u64,
    pub file_off: usize,
    pub edits: Vec<PatchEdit>,
    pub state: PatchState,
}

#[derive(Debug, PartialEq, Eq)]
pub struct StartCasMatch {
    pub mov_rel: usize,
    pub mov_patch: Vec<u8>,
    pub branch_rel: usize,
    pub branch_patch: Vec<u8>,
    pub state: PatchState,
}

pub fn read_u16_le(buf: &[u8], off: usize) -> Option<u16> {
    let b: [u8; 2] = buf.get(off..off + 2)?.try_into().ok()?;
    Some(u16::from_le_bytes(b))
}

pub fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let b: [u8; 4] = buf.get(off..off + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(b))
}

pub fn read_u32_be(buf: &[u8], off: usize) -> Option<u32> {
    let b: [u8; 4] = buf.get(off..off + 4)?.try_into().ok()?;
    Some(u32::from_be_bytes(b))
}

pub fn read_i32_le(buf: &[u8], off: usize) -> Option<i32> {
    let b: [u8; 4] = buf.get(off..off + 4)?.try_into().ok()?;
    Some(i32::from_le_bytes(b))
}

pub fn read_u64_le(buf: &[u8], off: usize) -> Option<u64> {
    let b: [u8; 8] = buf.get(off..off + 8)?.try_into().ok()?;
    Some(u64::from_le_bytes(b))
}

pub fn read_cstr(buf: &[u8], off: usize) -> Option<&str> {
    let tail = buf.get(off..)?;
    let end = tail.iter().position(|&b| b == 0)?;
    std::str::from_utf8(&tail[..end]).ok()
}

pub fn find_all_subslice(haystack: &[u8], needle: &[u8]) -> Vec<usize> {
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

/// Decodes x86_64 `lock cmpxchg byte ptr [mem], r8` followed by `jnz rel32`/`jnz rel8`
/// (or already patched `nop; jmp rel32` / `jmp rel8`) and locates the preceding
/// `mov <r8>, 1` / `mov <r32>, 1` (or `2` if already patched) for any register.
pub fn find_start_cas_match_x64(slice: &[u8]) -> Result<StartCasMatch, String> {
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

        let jnz_info = if ins_end + 6 <= slice.len()
            && slice[ins_end] == 0x0f
            && slice[ins_end + 1] == 0x85
        {
            Some((PatchState::NeedsPatch, vec![0x90, 0xe9]))
        } else if ins_end + 6 <= slice.len()
            && slice[ins_end] == 0x90
            && slice[ins_end + 1] == 0xe9
        {
            Some((PatchState::AlreadyPatched, vec![0x90, 0xe9]))
        } else if slice[ins_end] == 0x75 {
            Some((PatchState::NeedsPatch, vec![0xeb]))
        } else if slice[ins_end] == 0xeb {
            Some((PatchState::AlreadyPatched, vec![0xeb]))
        } else {
            None
        };

        let Some((jnz_state, branch_patch)) = jnz_info else {
            i += 1;
            continue;
        };

        let src_reg = reg | if (rex & 0x04) != 0 { 8 } else { 0 };
        let win_start = i.saturating_sub(24);

        let mut mov_found: Option<(usize, PatchState)> = None;
        let mut j = win_start;
        while j < i {
            let mut candidate: Option<(usize, u8, usize)> = None;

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

        if let Some((mov_rel, mov_state)) = mov_found {
            if mov_state == jnz_state {
                matches.push(StartCasMatch {
                    mov_rel,
                    mov_patch: vec![0x02],
                    branch_rel: ins_end,
                    branch_patch,
                    state: mov_state,
                });
            }
        }

        i = ins_end;
    }

    if matches.len() != 1 {
        return Err(format!(
            "Expected 1 x86_64 lock cmpxchg + jnz pattern in start_host_check, found {}.",
            matches.len()
        ));
    }
    Ok(matches.pop().unwrap())
}

/// Decodes ARM64 `cas*b w<rs>, w<rt>, [x<rn>]` followed by `cbnz w<rs>, tgt` (or `b tgt`)
/// and locates the preceding `mov w<rt>, #1` (or `#2` if already patched) for any register.
pub fn find_start_cas_match_arm64(slice: &[u8]) -> Result<StartCasMatch, String> {
    let mut matches = Vec::new();
    let mut i = 0usize;

    while i + 8 <= slice.len() {
        let ins = read_u32_le(slice, i).unwrap();
        // CASB / CASAB / CASLB / CASALB: 00 001000 1 L 1 Rs o0 11111 Rn Rt
        if (ins & 0xffa0_7c00) != 0x08a0_7c00 {
            i += 4;
            continue;
        }
        let rs = (ins >> 16) & 31;
        let rt = ins & 31;
        let next = read_u32_le(slice, i + 4).unwrap();

        let branch_info = if (next & 0xff00_001f) == (0x3500_0000 | rs) {
            let raw19 = ((next >> 5) & 0x7ffff) as i32;
            let imm19 = (raw19 << 13) >> 13;
            let b_ins = 0x1400_0000 | ((imm19 as u32) & 0x03ff_ffff);
            Some((PatchState::NeedsPatch, b_ins.to_le_bytes().to_vec()))
        } else if (next & 0xfc00_0000) == 0x1400_0000 {
            Some((PatchState::AlreadyPatched, next.to_le_bytes().to_vec()))
        } else {
            None
        };

        let Some((branch_state, branch_patch)) = branch_info else {
            i += 4;
            continue;
        };

        let win_start = i.saturating_sub(32);
        let mut mov_found: Option<(usize, Vec<u8>, PatchState)> = None;
        let mut j = win_start;
        while j < i {
            let prev = read_u32_le(slice, j).unwrap();
            if prev == (0x5280_0020 | rt) {
                mov_found = Some((
                    j,
                    (0x5280_0040 | rt).to_le_bytes().to_vec(),
                    PatchState::NeedsPatch,
                ));
            } else if prev == (0x5280_0040 | rt) {
                mov_found = Some((
                    j,
                    (0x5280_0040 | rt).to_le_bytes().to_vec(),
                    PatchState::AlreadyPatched,
                ));
            } else if prev == (0xd280_0020 | rt) {
                mov_found = Some((
                    j,
                    (0xd280_0040 | rt).to_le_bytes().to_vec(),
                    PatchState::NeedsPatch,
                ));
            } else if prev == (0xd280_0040 | rt) {
                mov_found = Some((
                    j,
                    (0xd280_0040 | rt).to_le_bytes().to_vec(),
                    PatchState::AlreadyPatched,
                ));
            }
            j += 4;
        }

        if let Some((mov_rel, mov_patch, mov_state)) = mov_found {
            if mov_state == branch_state {
                matches.push(StartCasMatch {
                    mov_rel,
                    mov_patch,
                    branch_rel: i + 4,
                    branch_patch,
                    state: mov_state,
                });
            }
        }

        i += 4;
    }

    if matches.len() != 1 {
        return Err(format!(
            "Expected 1 ARM64 cas*b + cbnz pattern in start_host_check, found {}.",
            matches.len()
        ));
    }
    Ok(matches.pop().unwrap())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cas_x64_cl_rbx_jnz32() {
        let code = [
            0x31, 0xf6, 0xb1, 0x01, 0x31, 0xc0, 0xf0, 0x0f, 0xb0, 0x0b, 0x0f, 0x85, 0x0a, 0x01,
            0x00, 0x00,
        ];
        let m = find_start_cas_match_x64(&code).unwrap();
        assert_eq!(m.state, PatchState::NeedsPatch);
        assert_eq!(m.mov_rel, 3);
        assert_eq!(m.branch_rel, 10);
        assert_eq!(m.branch_patch, vec![0x90, 0xe9]);

        let mut patched = code;
        patched[m.mov_rel] = 0x02;
        patched[m.branch_rel..m.branch_rel + 2].copy_from_slice(&m.branch_patch);
        assert_eq!(
            find_start_cas_match_x64(&patched).unwrap().state,
            PatchState::AlreadyPatched
        );
    }

    #[test]
    fn cas_x64_rex_sil_r14_disp8_jnz8() {
        let code = [
            0x31, 0xc0, 0x40, 0xb6, 0x01, 0xf0, 0x41, 0x0f, 0xb0, 0x76, 0x10, 0x75, 0x20,
        ];
        let m = find_start_cas_match_x64(&code).unwrap();
        assert_eq!(m.state, PatchState::NeedsPatch);
        assert_eq!(m.mov_rel, 4);
        assert_eq!(m.branch_rel, 11);
        assert_eq!(m.branch_patch, vec![0xeb]);

        let mut patched = code;
        patched[m.mov_rel] = 0x02;
        patched[m.branch_rel] = 0xeb;
        assert_eq!(
            find_start_cas_match_x64(&patched).unwrap().state,
            PatchState::AlreadyPatched
        );
    }

    #[test]
    fn cas_x64_r8b_sib_rsp_disp8_mov32() {
        let code = [
            0x41, 0xb8, 0x01, 0x00, 0x00, 0x00, 0x31, 0xc0, 0xf0, 0x44, 0x0f, 0xb0, 0x44, 0x24,
            0x28, 0x0f, 0x85, 0x44, 0x00, 0x00, 0x00,
        ];
        let m = find_start_cas_match_x64(&code).unwrap();
        assert_eq!(m.state, PatchState::NeedsPatch);
        assert_eq!(m.mov_rel, 2);
        assert_eq!(m.branch_rel, 15);
        assert_eq!(m.branch_patch, vec![0x90, 0xe9]);
    }

    #[test]
    fn cas_arm64_real_casalb_cbnz() {
        // mov w8, #0; mov w9, #1; casalb w8, w9, [x0]; cbnz w8, +0xec (0x3b insns)
        let code = [
            0x08, 0x00, 0x80, 0x52,
            0x29, 0x00, 0x80, 0x52,
            0x09, 0xfc, 0xe8, 0x08,
            0x68, 0x07, 0x00, 0x35,
        ];
        let m = find_start_cas_match_arm64(&code).unwrap();
        assert_eq!(m.state, PatchState::NeedsPatch);
        assert_eq!(m.mov_rel, 4);
        assert_eq!(m.mov_patch, vec![0x49, 0x00, 0x80, 0x52]);
        assert_eq!(m.branch_rel, 12);
        assert_eq!(m.branch_patch, vec![0x3b, 0x00, 0x00, 0x14]);

        let mut patched = code;
        patched[m.mov_rel..m.mov_rel + 4].copy_from_slice(&m.mov_patch);
        patched[m.branch_rel..m.branch_rel + 4].copy_from_slice(&m.branch_patch);
        assert_eq!(
            find_start_cas_match_arm64(&patched).unwrap().state,
            PatchState::AlreadyPatched
        );
    }
}
