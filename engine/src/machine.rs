//! A compact x86 / x86-64 disassembler and assembler for the common
//! instructions found when patching and reading code. Intel syntax,
//! lower case. Bytes the disassembler does not know come out as `db 0xNN`;
//! the assembler rejects anything outside its subset with a clear message.

const R64: [&str; 16] = [
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13",
    "r14", "r15",
];
const R32: [&str; 16] = [
    "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi", "r8d", "r9d", "r10d", "r11d", "r12d",
    "r13d", "r14d", "r15d",
];
const R16: [&str; 16] = [
    "ax", "cx", "dx", "bx", "sp", "bp", "si", "di", "r8w", "r9w", "r10w", "r11w", "r12w", "r13w",
    "r14w", "r15w",
];
const R8_REX: [&str; 16] = [
    "al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil", "r8b", "r9b", "r10b", "r11b", "r12b",
    "r13b", "r14b", "r15b",
];
const R8_LEGACY: [&str; 8] = ["al", "cl", "dl", "bl", "ah", "ch", "dh", "bh"];
const ALU: [&str; 8] = ["add", "or", "adc", "sbb", "and", "sub", "xor", "cmp"];
const SHIFT: [&str; 8] = ["rol", "ror", "rcl", "rcr", "shl", "shr", "shl", "sar"];
const CC: [&str; 16] = [
    "o", "no", "b", "ae", "e", "ne", "be", "a", "s", "ns", "p", "np", "l", "ge", "le", "g",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Insn {
    pub len: usize,
    pub text: String,
}

enum Rm {
    Reg(u8),
    Mem(String),
}

struct Dec<'a> {
    code: &'a [u8],
    pos: usize,
    addr: u64,
    is64: bool,
    rex: u8,
    opsize16: bool,
    rep: bool,
}

fn hex_signed(v: i64) -> String {
    if v < 0 {
        format!("-0x{:x}", v.unsigned_abs())
    } else {
        format!("0x{v:x}")
    }
}

impl<'a> Dec<'a> {
    fn byte(&mut self) -> Option<u8> {
        let b = *self.code.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }

    fn peek(&self) -> Option<u8> {
        self.code.get(self.pos).copied()
    }

    fn imm(&mut self, size: usize) -> Option<i64> {
        let bytes = self.code.get(self.pos..self.pos + size)?;
        self.pos += size;
        let mut v = 0u64;
        for &b in bytes.iter().rev() {
            v = (v << 8) | u64::from(b);
        }
        let shift = 64 - 8 * size as u32;
        Some(((v << shift) as i64) >> shift)
    }

    fn w(&self) -> bool {
        self.rex & 8 != 0
    }

    fn osize(&self) -> u32 {
        if self.w() {
            64
        } else if self.opsize16 {
            16
        } else {
            32
        }
    }

    fn reg(&self, n: u8, size: u32) -> String {
        let n = usize::from(n & 15);
        match size {
            64 => R64[n].to_string(),
            32 => R32[n].to_string(),
            16 => R16[n].to_string(),
            _ => {
                if self.rex != 0 || n >= 8 {
                    R8_REX[n].to_string()
                } else {
                    R8_LEGACY[n].to_string()
                }
            }
        }
    }

    fn addr_reg(&self, n: u8) -> &'static str {
        let n = usize::from(n & 15);
        if self.is64 {
            R64[n]
        } else {
            R32[n]
        }
    }

    fn modrm(&mut self) -> Option<(u8, Rm)> {
        let m = self.byte()?;
        let md = m >> 6;
        let reg = ((m >> 3) & 7) | if self.rex & 4 != 0 { 8 } else { 0 };
        let rm = m & 7;
        if md == 3 {
            return Some((reg, Rm::Reg(rm | if self.rex & 1 != 0 { 8 } else { 0 })));
        }
        let mut base: Option<String> = None;
        let mut index: Option<(String, u8)> = None;
        let mut disp: i64 = 0;
        let mut show_disp = false;
        if rm == 4 {
            let sib = self.byte()?;
            let scale = 1u8 << (sib >> 6);
            let idx = ((sib >> 3) & 7) | if self.rex & 2 != 0 { 8 } else { 0 };
            let b = (sib & 7) | if self.rex & 1 != 0 { 8 } else { 0 };
            if idx != 4 {
                index = Some((self.addr_reg(idx).to_string(), scale));
            }
            if (sib & 7) == 5 && md == 0 {
                disp = self.imm(4)?;
                show_disp = true;
            } else {
                base = Some(self.addr_reg(b).to_string());
            }
        } else if rm == 5 && md == 0 {
            disp = self.imm(4)?;
            show_disp = true;
            if self.is64 {
                base = Some("rip".to_string());
            }
        } else {
            base = Some(
                self.addr_reg(rm | if self.rex & 1 != 0 { 8 } else { 0 })
                    .to_string(),
            );
        }
        match md {
            1 => {
                disp = self.imm(1)?;
                show_disp = true;
            }
            2 => {
                disp = self.imm(4)?;
                show_disp = true;
            }
            _ => {}
        }
        let mut text = String::from("[");
        if let Some(b) = &base {
            text.push_str(b);
        }
        if let Some((i, s)) = &index {
            if base.is_some() {
                text.push('+');
            }
            text.push_str(i);
            if *s > 1 {
                text.push_str(&format!("*{s}"));
            }
        }
        if show_disp {
            if base.is_none() && index.is_none() {
                text.push_str(&format!(
                    "0x{:x}",
                    disp as u64 & if self.is64 { u64::MAX } else { 0xFFFF_FFFF }
                ));
            } else if disp < 0 {
                text.push_str(&format!("-0x{:x}", disp.unsigned_abs()));
            } else if disp > 0 || base.as_deref() == Some("rip") {
                text.push_str(&format!("+0x{disp:x}"));
            }
        }
        text.push(']');
        Some((reg, Rm::Mem(text)))
    }

    fn rm_text(&self, rm: &Rm, size: u32) -> String {
        match rm {
            Rm::Reg(n) => self.reg(*n, size),
            Rm::Mem(m) => match size {
                0 => m.clone(),
                8 => format!("byte ptr {m}"),
                16 => format!("word ptr {m}"),
                32 => format!("dword ptr {m}"),
                _ => format!("qword ptr {m}"),
            },
        }
    }

    fn imm_text(&self, v: i64, size: u32) -> String {
        match size {
            8 => format!("0x{:x}", v as u8),
            16 => format!("0x{:x}", v as u16),
            32 => format!("0x{:x}", v as u32),
            _ => hex_signed(v),
        }
    }

    fn target(&self, rel: i64) -> String {
        let next = self.addr.wrapping_add(self.pos as u64);
        let t = next.wrapping_add(rel as u64);
        if self.is64 {
            format!("0x{t:x}")
        } else {
            format!("0x{:x}", t as u32)
        }
    }

    fn iz(&mut self) -> Option<i64> {
        self.imm(if self.opsize16 { 2 } else { 4 })
    }

    fn decode(&mut self) -> Option<String> {
        loop {
            match self.peek()? {
                0x66 => self.opsize16 = true,
                0xF3 | 0xF2 => self.rep = true,
                0x2E | 0x3E | 0x26 | 0x36 | 0x64 | 0x65 | 0x67 | 0xF0 => {}
                _ => break,
            }
            self.pos += 1;
        }
        if self.is64 && (0x40..=0x4F).contains(&self.peek()?) {
            self.rex = self.byte()?;
        }
        let op = self.byte()?;
        let osz = self.osize();
        let text = match op {
            0x00..=0x3F if (op & 7) < 6 => {
                let name = ALU[usize::from(op >> 3)];
                match op & 7 {
                    0..=3 => {
                        let size = if op & 1 == 0 { 8 } else { osz };
                        let (reg, rm) = self.modrm()?;
                        let (r, m) = (self.reg(reg, size), self.rm_text(&rm, size));
                        if op & 2 == 0 {
                            format!("{name} {m}, {r}")
                        } else {
                            format!("{name} {r}, {m}")
                        }
                    }
                    4 => {
                        let v = self.imm(1)?;
                        format!("{name} al, {}", self.imm_text(v, 8))
                    }
                    _ => {
                        let v = self.iz()?;
                        format!("{name} {}, {}", self.reg(0, osz), self.imm_text(v, osz))
                    }
                }
            }
            0x40..=0x47 if !self.is64 => format!("inc {}", self.reg(op - 0x40, osz)),
            0x48..=0x4F if !self.is64 => format!("dec {}", self.reg(op - 0x48, osz)),
            0x50..=0x57 => {
                let n = (op - 0x50) | if self.rex & 1 != 0 { 8 } else { 0 };
                format!("push {}", self.reg(n, if self.is64 { 64 } else { 32 }))
            }
            0x58..=0x5F => {
                let n = (op - 0x58) | if self.rex & 1 != 0 { 8 } else { 0 };
                format!("pop {}", self.reg(n, if self.is64 { 64 } else { 32 }))
            }
            0x63 if self.is64 => {
                let (reg, rm) = self.modrm()?;
                format!("movsxd {}, {}", self.reg(reg, osz), self.rm_text(&rm, 32))
            }
            0x68 => {
                let v = self.imm(4)?;
                format!("push {}", hex_signed(v))
            }
            0x6A => {
                let v = self.imm(1)?;
                format!("push {}", hex_signed(v))
            }
            0x69 | 0x6B => {
                let (reg, rm) = self.modrm()?;
                let v = if op == 0x69 { self.iz()? } else { self.imm(1)? };
                format!(
                    "imul {}, {}, {}",
                    self.reg(reg, osz),
                    self.rm_text(&rm, osz),
                    hex_signed(v)
                )
            }
            0x70..=0x7F => {
                let rel = self.imm(1)?;
                format!("j{} {}", CC[usize::from(op & 15)], self.target(rel))
            }
            0x80 | 0x81 | 0x83 => {
                let size = if op == 0x80 { 8 } else { osz };
                let (reg, rm) = self.modrm()?;
                let v = match op {
                    0x81 => self.iz()?,
                    _ => self.imm(1)?,
                };
                format!(
                    "{} {}, {}",
                    ALU[usize::from(reg & 7)],
                    self.rm_text(&rm, size),
                    if op == 0x83 {
                        hex_signed(v)
                    } else {
                        self.imm_text(v, size)
                    }
                )
            }
            0x84..=0x8B => {
                let size = if op & 1 == 0 { 8 } else { osz };
                let name = match op {
                    0x84 | 0x85 => "test",
                    0x86 | 0x87 => "xchg",
                    _ => "mov",
                };
                let (reg, rm) = self.modrm()?;
                let (r, m) = (self.reg(reg, size), self.rm_text(&rm, size));
                if op >= 0x8A {
                    format!("{name} {r}, {m}")
                } else {
                    format!("{name} {m}, {r}")
                }
            }
            0x8D => {
                let (reg, rm) = self.modrm()?;
                format!("lea {}, {}", self.reg(reg, osz), self.rm_text(&rm, 0))
            }
            0x90 => {
                if self.rep {
                    "pause".to_string()
                } else {
                    "nop".to_string()
                }
            }
            0x98 => match osz {
                64 => "cdqe".to_string(),
                16 => "cbw".to_string(),
                _ => "cwde".to_string(),
            },
            0x99 => match osz {
                64 => "cqo".to_string(),
                16 => "cwd".to_string(),
                _ => "cdq".to_string(),
            },
            0xA8 => {
                let v = self.imm(1)?;
                format!("test al, {}", self.imm_text(v, 8))
            }
            0xA9 => {
                let v = self.iz()?;
                format!("test {}, {}", self.reg(0, osz), self.imm_text(v, osz))
            }
            0xB0..=0xB7 => {
                let n = (op - 0xB0) | if self.rex & 1 != 0 { 8 } else { 0 };
                let v = self.imm(1)?;
                format!("mov {}, {}", self.reg(n, 8), self.imm_text(v, 8))
            }
            0xB8..=0xBF => {
                let n = (op - 0xB8) | if self.rex & 1 != 0 { 8 } else { 0 };
                let v = match osz {
                    64 => self.imm(8)?,
                    16 => self.imm(2)?,
                    _ => self.imm(4)?,
                };
                format!("mov {}, {}", self.reg(n, osz), self.imm_text(v, osz))
            }
            0xC0 | 0xC1 | 0xD0 | 0xD1 | 0xD2 | 0xD3 => {
                let size = if op & 1 == 0 { 8 } else { osz };
                let (reg, rm) = self.modrm()?;
                let count = match op {
                    0xC0 | 0xC1 => {
                        let v = self.imm(1)?;
                        format!("0x{:x}", v as u8)
                    }
                    0xD0 | 0xD1 => "1".to_string(),
                    _ => "cl".to_string(),
                };
                format!(
                    "{} {}, {}",
                    SHIFT[usize::from(reg & 7)],
                    self.rm_text(&rm, size),
                    count
                )
            }
            0xC2 => {
                let v = self.imm(2)?;
                format!("ret 0x{:x}", v as u16)
            }
            0xC3 => "ret".to_string(),
            0xC6 | 0xC7 => {
                let size = if op == 0xC6 { 8 } else { osz };
                let (reg, rm) = self.modrm()?;
                if reg & 7 != 0 {
                    return None;
                }
                let v = match op {
                    0xC6 => self.imm(1)?,
                    _ => self.iz()?,
                };
                format!(
                    "mov {}, {}",
                    self.rm_text(&rm, size),
                    self.imm_text(v, size)
                )
            }
            0xC9 => "leave".to_string(),
            0xCC => "int3".to_string(),
            0xCD => {
                let v = self.imm(1)?;
                format!("int 0x{:x}", v as u8)
            }
            0xE8 => {
                let rel = self.imm(4)?;
                format!("call {}", self.target(rel))
            }
            0xE9 => {
                let rel = self.imm(4)?;
                format!("jmp {}", self.target(rel))
            }
            0xEB => {
                let rel = self.imm(1)?;
                format!("jmp {}", self.target(rel))
            }
            0xF4 => "hlt".to_string(),
            0xF6 | 0xF7 => {
                let size = if op == 0xF6 { 8 } else { osz };
                let (reg, rm) = self.modrm()?;
                let r = reg & 7;
                let target = self.rm_text(&rm, size);
                match r {
                    0 | 1 => {
                        let v = if op == 0xF6 { self.imm(1)? } else { self.iz()? };
                        format!("test {target}, {}", self.imm_text(v, size))
                    }
                    2 => format!("not {target}"),
                    3 => format!("neg {target}"),
                    4 => format!("mul {target}"),
                    5 => format!("imul {target}"),
                    6 => format!("div {target}"),
                    _ => format!("idiv {target}"),
                }
            }
            0xFE | 0xFF => {
                let size = if op == 0xFE { 8 } else { osz };
                let (reg, rm) = self.modrm()?;
                match (op, reg & 7) {
                    (_, 0) => format!("inc {}", self.rm_text(&rm, size)),
                    (_, 1) => format!("dec {}", self.rm_text(&rm, size)),
                    (0xFF, 2) => format!(
                        "call {}",
                        self.rm_text(&rm, if self.is64 { 64 } else { 32 })
                    ),
                    (0xFF, 4) => {
                        format!("jmp {}", self.rm_text(&rm, if self.is64 { 64 } else { 32 }))
                    }
                    (0xFF, 6) => format!(
                        "push {}",
                        self.rm_text(&rm, if self.is64 { 64 } else { 32 })
                    ),
                    _ => return None,
                }
            }
            0x0F => self.decode_0f(osz)?,
            _ => return None,
        };
        Some(text)
    }

    fn decode_0f(&mut self, osz: u32) -> Option<String> {
        let op = self.byte()?;
        Some(match op {
            0x05 => "syscall".to_string(),
            0x0B => "ud2".to_string(),
            0xA2 => "cpuid".to_string(),
            0x1E if self.rep && self.peek() == Some(0xFA) => {
                self.pos += 1;
                (if self.is64 { "endbr64" } else { "endbr32" }).to_string()
            }
            0x1F => {
                let (_, rm) = self.modrm()?;
                format!("nop {}", self.rm_text(&rm, osz))
            }
            0x40..=0x4F => {
                let (reg, rm) = self.modrm()?;
                format!(
                    "cmov{} {}, {}",
                    CC[usize::from(op & 15)],
                    self.reg(reg, osz),
                    self.rm_text(&rm, osz)
                )
            }
            0x80..=0x8F => {
                let rel = self.imm(4)?;
                format!("j{} {}", CC[usize::from(op & 15)], self.target(rel))
            }
            0x90..=0x9F => {
                let (_, rm) = self.modrm()?;
                format!("set{} {}", CC[usize::from(op & 15)], self.rm_text(&rm, 8))
            }
            0xAF => {
                let (reg, rm) = self.modrm()?;
                format!("imul {}, {}", self.reg(reg, osz), self.rm_text(&rm, osz))
            }
            0xB6 | 0xB7 | 0xBE | 0xBF => {
                let src = if op & 1 == 0 { 8 } else { 16 };
                let name = if op < 0xB8 { "movzx" } else { "movsx" };
                let (reg, rm) = self.modrm()?;
                format!("{name} {}, {}", self.reg(reg, osz), self.rm_text(&rm, src))
            }
            _ => return None,
        })
    }
}

/// Decode one instruction at the start of `code`, assumed to live at `addr`.
pub fn disassemble_one(code: &[u8], addr: u64, is64: bool) -> Insn {
    let mut dec = Dec {
        code,
        pos: 0,
        addr,
        is64,
        rex: 0,
        opsize16: false,
        rep: false,
    };
    match dec.decode() {
        Some(text) if dec.pos > 0 => Insn { len: dec.pos, text },
        _ => Insn {
            len: 1,
            text: match code.first() {
                Some(b) => format!("db {b:#04x}"),
                None => "db".to_string(),
            },
        },
    }
}

/// Disassemble `code` (located at `addr`) into `(offset, instruction)` pairs.
pub fn disassemble(code: &[u8], addr: u64, is64: bool, max: usize) -> Vec<(usize, Insn)> {
    let mut out = Vec::new();
    let mut off = 0;
    while off < code.len() && out.len() < max {
        let insn = disassemble_one(&code[off..], addr.wrapping_add(off as u64), is64);
        let len = insn.len;
        out.push((off, insn));
        off += len;
    }
    out
}

// ---------------------------------------------------------------- assembler

#[derive(Debug, Clone)]
enum Operand {
    Reg { n: u8, size: u32 },
    Imm(i64),
    Mem { base: u8, disp: i64 },
}

fn parse_int(s: &str) -> Option<i64> {
    let t = s.trim();
    let (neg, t) = match t.strip_prefix('-') {
        Some(rest) => (true, rest.trim()),
        None => (false, t),
    };
    let v = match t.strip_prefix("0x") {
        Some(h) => u64::from_str_radix(h, 16).ok()? as i64,
        None => t.parse::<i64>().ok()?,
    };
    Some(if neg { v.wrapping_neg() } else { v })
}

fn parse_reg(name: &str, is64: bool) -> Option<(u8, u32)> {
    let find = |table: &[&str]| table.iter().position(|r| *r == name).map(|p| p as u8);
    if is64 {
        if let Some(n) = find(&R64) {
            return Some((n, 64));
        }
    }
    if let Some(n) = find(&R32) {
        if is64 || n < 8 {
            return Some((n, 32));
        }
    }
    if let Some(n) = find(&R8_LEGACY) {
        return Some((n, 8));
    }
    None
}

fn parse_operand(text: &str, is64: bool) -> Result<Operand, String> {
    let t = text.trim().to_ascii_lowercase();
    if let Some((n, size)) = parse_reg(&t, is64) {
        return Ok(Operand::Reg { n, size });
    }
    let mem = t
        .strip_prefix("byte ptr")
        .or_else(|| t.strip_prefix("word ptr"))
        .or_else(|| t.strip_prefix("dword ptr"))
        .or_else(|| t.strip_prefix("qword ptr"))
        .unwrap_or(&t)
        .trim();
    if let Some(inner) = mem.strip_prefix('[').and_then(|m| m.strip_suffix(']')) {
        let inner = inner.replace(' ', "");
        let split = inner.find(['+', '-']).unwrap_or(inner.len());
        let (base_name, rest) = inner.split_at(split);
        let (base, size) = parse_reg(base_name, is64).ok_or_else(|| {
            format!("unsupported memory operand '{text}' (use [reg], [reg+disp] or [reg-disp])")
        })?;
        if size == 8 {
            return Err(format!("bad base register in '{text}'"));
        }
        let disp = if rest.is_empty() {
            0
        } else {
            let (sign, num) = rest.split_at(1);
            let v = parse_int(num).ok_or_else(|| format!("bad displacement in '{text}'"))?;
            if sign == "-" {
                -v
            } else {
                v
            }
        };
        return Ok(Operand::Mem { base, disp });
    }
    parse_int(&t)
        .map(Operand::Imm)
        .ok_or_else(|| format!("cannot understand operand '{text}'"))
}

fn rex_byte(w: bool, r: u8, b: u8) -> Option<u8> {
    let v = 0x40 | (u8::from(w) << 3) | (u8::from(r > 7) << 2) | u8::from(b > 7);
    (v != 0x40).then_some(v)
}

fn modrm_reg(reg: u8, rm: u8) -> u8 {
    0xC0 | ((reg & 7) << 3) | (rm & 7)
}

fn encode_mem(out: &mut Vec<u8>, reg: u8, base: u8, disp: i64) {
    let b = base & 7;
    let md = if disp == 0 && b != 5 {
        0
    } else if i8::try_from(disp).is_ok() {
        1
    } else {
        2
    };
    out.push((md << 6) | ((reg & 7) << 3) | if b == 4 { 4 } else { b });
    if b == 4 {
        out.push(0x24);
    }
    match md {
        1 => out.push(disp as i8 as u8),
        2 => out.extend_from_slice(&(disp as i32).to_le_bytes()),
        _ => {}
    }
}

fn fits_i8(v: i64) -> bool {
    i8::try_from(v).is_ok()
}

fn fits_i32(v: i64) -> bool {
    i32::try_from(v).is_ok()
}

/// Encode one `op reg/mem, reg/imm` ALU style instruction.
fn encode_binary(name: &str, a: &Operand, b: &Operand, is64: bool) -> Result<Vec<u8>, String> {
    let alu = ALU.iter().position(|n| *n == name);
    let mut out = Vec::new();
    match (a, b) {
        (Operand::Reg { n: dst, size }, Operand::Reg { n: src, size: s2 }) => {
            if size != s2 {
                return Err("register sizes differ".to_string());
            }
            let op: u8 = match name {
                "mov" => 0x89,
                "test" => 0x85,
                _ => alu
                    .map(|i| (i as u8) * 8 + 1)
                    .ok_or("unsupported instruction")?,
            };
            if let Some(r) = rex_byte(*size == 64, *src, *dst) {
                out.push(r);
            }
            out.push(op);
            out.push(modrm_reg(*src, *dst));
        }
        (Operand::Reg { n, size }, Operand::Imm(v)) => {
            let w = *size == 64;
            if name == "mov" {
                if *size == 8 {
                    out.push(0xB0 + (n & 7));
                    out.push(*v as u8);
                } else if w && !fits_i32(*v) {
                    out.extend([rex_byte(true, 0, *n).unwrap_or(0x48), 0xB8 + (n & 7)]);
                    out.extend_from_slice(&v.to_le_bytes());
                } else if w {
                    out.extend([
                        rex_byte(true, 0, *n).unwrap_or(0x48),
                        0xC7,
                        modrm_reg(0, *n),
                    ]);
                    out.extend_from_slice(&(*v as i32).to_le_bytes());
                } else {
                    if let Some(r) = rex_byte(false, 0, *n) {
                        out.push(r);
                    }
                    out.push(0xB8 + (n & 7));
                    out.extend_from_slice(&(*v as u32).to_le_bytes());
                }
            } else if let Some(i) = alu {
                if *size == 8 {
                    out.extend([0x80, modrm_reg(i as u8, *n), *v as u8]);
                } else {
                    if let Some(r) = rex_byte(w, 0, *n) {
                        out.push(r);
                    }
                    if fits_i8(*v) {
                        out.extend([0x83, modrm_reg(i as u8, *n), *v as i8 as u8]);
                    } else {
                        out.extend([0x81, modrm_reg(i as u8, *n)]);
                        out.extend_from_slice(&(*v as i32).to_le_bytes());
                    }
                }
            } else {
                return Err(format!("'{name}' with an immediate is not supported"));
            }
        }
        (Operand::Reg { n, size }, Operand::Mem { base, disp })
            if matches!(name, "mov" | "lea") || alu.is_some() =>
        {
            if *size == 8 {
                return Err("8-bit memory moves are not supported".to_string());
            }
            let op: u8 = match name {
                "mov" => 0x8B,
                "lea" => 0x8D,
                _ => alu.map(|i| (i as u8) * 8 + 3).unwrap_or(0x8B),
            };
            if let Some(r) = rex_byte(*size == 64, *n, *base) {
                out.push(r);
            }
            out.push(op);
            encode_mem(&mut out, *n, *base, *disp);
        }
        (Operand::Mem { base, disp }, Operand::Reg { n, size })
            if name == "mov" || alu.is_some() =>
        {
            if *size == 8 {
                return Err("8-bit memory moves are not supported".to_string());
            }
            let op: u8 = if name == "mov" {
                0x89
            } else {
                alu.map(|i| (i as u8) * 8 + 1).unwrap_or(0x89)
            };
            if let Some(r) = rex_byte(*size == 64, *n, *base) {
                out.push(r);
            }
            out.push(op);
            encode_mem(&mut out, *n, *base, *disp);
        }
        _ => return Err(format!("unsupported operands for '{name}'")),
    }
    let _ = is64;
    Ok(out)
}

fn rel_branch(opcode_short: Option<u8>, opcode_near: &[u8], target: i64, addr: u64) -> Vec<u8> {
    if let Some(short) = opcode_short {
        let rel = target.wrapping_sub(addr as i64 + 2);
        if fits_i8(rel) {
            return vec![short, rel as i8 as u8];
        }
    }
    let rel = target.wrapping_sub(addr as i64 + opcode_near.len() as i64 + 4);
    let mut out = opcode_near.to_vec();
    out.extend_from_slice(&(rel as i32).to_le_bytes());
    out
}

fn assemble_one(line: &str, addr: u64, is64: bool) -> Result<Vec<u8>, String> {
    let line = line.trim();
    let (mnemonic, rest) = match line.split_once(char::is_whitespace) {
        Some((m, r)) => (m.to_ascii_lowercase(), r.trim()),
        None => (line.to_ascii_lowercase(), ""),
    };
    let simple: Option<&[u8]> = match mnemonic.as_str() {
        "nop" => Some(&[0x90]),
        "ret" | "retn" if rest.is_empty() => Some(&[0xC3]),
        "int3" => Some(&[0xCC]),
        "leave" => Some(&[0xC9]),
        "hlt" => Some(&[0xF4]),
        "syscall" if is64 => Some(&[0x0F, 0x05]),
        "ud2" => Some(&[0x0F, 0x0B]),
        "cpuid" => Some(&[0x0F, 0xA2]),
        "cdq" => Some(&[0x99]),
        "cqo" if is64 => Some(&[0x48, 0x99]),
        "cdqe" if is64 => Some(&[0x48, 0x98]),
        "endbr64" => Some(&[0xF3, 0x0F, 0x1E, 0xFA]),
        "pause" => Some(&[0xF3, 0x90]),
        _ => None,
    };
    if let Some(bytes) = simple {
        return Ok(bytes.to_vec());
    }
    if mnemonic == "db" {
        return rest
            .split(',')
            .map(|p| {
                parse_int(p)
                    .filter(|v| (-128..=255).contains(v))
                    .map(|v| v as u8)
                    .ok_or_else(|| format!("bad byte '{}'", p.trim()))
            })
            .collect();
    }
    let ops: Vec<&str> = if rest.is_empty() {
        Vec::new()
    } else {
        rest.split(',').collect()
    };
    let parse = |i: usize| -> Result<Operand, String> {
        parse_operand(ops.get(i).ok_or("missing operand")?, is64)
    };
    match (mnemonic.as_str(), ops.len()) {
        ("int", 1) => match parse(0)? {
            Operand::Imm(v) if (0..=255).contains(&v) => Ok(vec![0xCD, v as u8]),
            _ => Err("int needs a number from 0 to 255".to_string()),
        },
        ("ret" | "retn", 1) => match parse(0)? {
            Operand::Imm(v) if (0..=0xFFFF).contains(&v) => Ok(vec![0xC2, v as u8, (v >> 8) as u8]),
            _ => Err("ret needs a 16-bit number".to_string()),
        },
        ("push" | "pop", 1) => match parse(0)? {
            Operand::Reg { n, size } if size == if is64 { 64 } else { 32 } => {
                let mut out = Vec::new();
                if n > 7 {
                    out.push(0x41);
                }
                out.push((if mnemonic == "push" { 0x50 } else { 0x58 }) + (n & 7));
                Ok(out)
            }
            Operand::Imm(v) if mnemonic == "push" => Ok(if fits_i8(v) {
                vec![0x6A, v as i8 as u8]
            } else {
                let mut o = vec![0x68];
                o.extend_from_slice(&(v as i32).to_le_bytes());
                o
            }),
            _ => Err(format!("unsupported operand for '{mnemonic}'")),
        },
        ("inc" | "dec", 1) => match parse(0)? {
            Operand::Reg { n, size } if size >= 32 => {
                let mut out = Vec::new();
                if let Some(r) = rex_byte(size == 64, 0, n) {
                    out.push(r);
                }
                out.extend([0xFF, modrm_reg(u8::from(mnemonic == "dec"), n)]);
                Ok(out)
            }
            _ => Err(format!("unsupported operand for '{mnemonic}'")),
        },
        ("jmp" | "call", 1) => match parse(0)? {
            Operand::Imm(t) => Ok(if mnemonic == "jmp" {
                rel_branch(Some(0xEB), &[0xE9], t, addr)
            } else {
                rel_branch(None, &[0xE8], t, addr)
            }),
            Operand::Reg { n, size } if size == if is64 { 64 } else { 32 } => {
                let mut out = Vec::new();
                if n > 7 {
                    out.push(0x41);
                }
                out.extend([0xFF, modrm_reg(if mnemonic == "jmp" { 4 } else { 2 }, n)]);
                Ok(out)
            }
            _ => Err(format!("unsupported operand for '{mnemonic}'")),
        },
        (m, 1)
            if m.starts_with('j')
                && CC
                    .iter()
                    .any(|c| format!("j{c}") == m || alias(m) == Some(*c)) =>
        {
            let idx = CC
                .iter()
                .position(|c| format!("j{c}") == m || alias(m) == Some(*c))
                .unwrap_or(0) as u8;
            match parse(0)? {
                Operand::Imm(t) => Ok(rel_branch(Some(0x70 + idx), &[0x0F, 0x80 + idx], t, addr)),
                _ => Err("conditional jumps need an address".to_string()),
            }
        }
        (
            name @ ("mov" | "lea" | "add" | "or" | "adc" | "sbb" | "and" | "sub" | "xor" | "cmp"
            | "test"),
            2,
        ) => {
            let (a, b) = (parse(0)?, parse(1)?);
            if !is64 {
                if let Operand::Mem { base, .. } = &a {
                    if *base > 7 {
                        return Err("64-bit registers need 64-bit mode".to_string());
                    }
                }
            }
            encode_binary(name, &a, &b, is64)
        }
        _ => Err(format!("unsupported instruction '{}'", line)),
    }
}

fn alias(m: &str) -> Option<&'static str> {
    Some(match m {
        "jz" => "e",
        "jnz" => "ne",
        "jc" | "jnae" => "b",
        "jnc" | "jnb" => "ae",
        "jnbe" => "a",
        "jna" => "be",
        "jnge" => "l",
        "jnl" => "ge",
        "jng" => "le",
        "jnle" => "g",
        "jpe" => "p",
        "jpo" => "np",
        _ => return None,
    })
}

/// Assemble `text` (one instruction per line or separated by `;`; `#` starts a
/// comment). `address` is where the first byte will live, used for relative
/// jumps and calls, whose targets are written as absolute addresses.
pub fn assemble(text: &str, address: u64, is64: bool) -> Result<Vec<u8>, String> {
    let mut out: Vec<u8> = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let line = raw.split('#').next().unwrap_or("");
        for stmt in line.split(';') {
            if stmt.trim().is_empty() {
                continue;
            }
            let at = address.wrapping_add(out.len() as u64);
            let bytes = assemble_one(stmt, at, is64).map_err(|e| format!("line {}: {e}", i + 1))?;
            out.extend(bytes);
        }
    }
    if out.is_empty() {
        return Err("nothing to assemble".to_string());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dis(bytes: &[u8], addr: u64, is64: bool) -> String {
        disassemble_one(bytes, addr, is64).text
    }

    #[test]
    fn common_prologue_and_arithmetic() {
        assert_eq!(dis(&[0x55], 0, true), "push rbp");
        assert_eq!(dis(&[0x48, 0x89, 0xE5], 0, true), "mov rbp, rsp");
        assert_eq!(dis(&[0x48, 0x83, 0xEC, 0x20], 0, true), "sub rsp, 0x20");
        assert_eq!(dis(&[0x31, 0xC0], 0, true), "xor eax, eax");
        assert_eq!(dis(&[0xB8, 1, 0, 0, 0], 0, true), "mov eax, 0x1");
        assert_eq!(dis(&[0x41, 0x54], 0, true), "push r12");
        assert_eq!(
            dis(
                &[0x48, 0xB8, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11],
                0,
                true
            ),
            "mov rax, 0x1122334455667788"
        );
        assert_eq!(dis(&[0x0F, 0xB6, 0xC0], 0, true), "movzx eax, al");
    }

    #[test]
    fn simple_and_misc_instructions() {
        assert_eq!(dis(&[0xC3], 0, true), "ret");
        assert_eq!(dis(&[0x90], 0, true), "nop");
        assert_eq!(dis(&[0xCC], 0, true), "int3");
        assert_eq!(dis(&[0x0F, 0x05], 0, true), "syscall");
        assert_eq!(dis(&[0xF3, 0x0F, 0x1E, 0xFA], 0, true), "endbr64");
        assert_eq!(dis(&[0xCD, 0x80], 0, false), "int 0x80");
        assert_eq!(dis(&[0xFF, 0xE0], 0, true), "jmp rax");
        assert_eq!(dis(&[0x40], 0, false), "inc eax");
    }

    #[test]
    fn memory_operands() {
        assert_eq!(
            dis(&[0x48, 0x8B, 0x45, 0xF8], 0, true),
            "mov rax, qword ptr [rbp-0x8]"
        );
        assert_eq!(
            dis(&[0x48, 0x8D, 0x04, 0x8B], 0, true),
            "lea rax, [rbx+rcx*4]"
        );
        assert_eq!(dis(&[0x0F, 0x1F, 0x00], 0, true), "nop dword ptr [rax]");
        assert_eq!(
            dis(&[0x89, 0x45, 0xFC], 0, true),
            "mov dword ptr [rbp-0x4], eax"
        );
        assert_eq!(
            dis(&[0x48, 0x8B, 0x05, 0x10, 0, 0, 0], 0, true),
            "mov rax, qword ptr [rip+0x10]"
        );
        assert_eq!(
            dis(&[0x8B, 0x04, 0x24], 0, true),
            "mov eax, dword ptr [rsp]"
        );
    }

    #[test]
    fn branches_use_absolute_targets() {
        assert_eq!(
            dis(&[0xE8, 0xFB, 0xFF, 0xFF, 0xFF], 0x1000, true),
            "call 0x1000"
        );
        assert_eq!(dis(&[0xEB, 0xFE], 0x10, true), "jmp 0x10");
        assert_eq!(dis(&[0x74, 0x05], 0, true), "je 0x7");
        assert_eq!(dis(&[0x0F, 0x85, 0x10, 0, 0, 0], 0x100, true), "jne 0x116");
    }

    #[test]
    fn unknown_and_truncated_bytes_become_db() {
        assert_eq!(dis(&[0x06], 0, true), "db 0x06");
        assert_eq!(disassemble_one(&[0xE8, 1], 0, true).len, 1);
        assert_eq!(disassemble_one(&[], 0, true).text, "db");
    }

    #[test]
    fn disassemble_walks_a_function() {
        let code = [0x55, 0x48, 0x89, 0xE5, 0x31, 0xC0, 0x5D, 0xC3];
        let list = disassemble(&code, 0x400000, true, 100);
        let texts: Vec<_> = list.iter().map(|(_, i)| i.text.as_str()).collect();
        assert_eq!(
            texts,
            ["push rbp", "mov rbp, rsp", "xor eax, eax", "pop rbp", "ret"]
        );
        assert_eq!(list[1].0, 1);
        assert_eq!(disassemble(&code, 0, true, 2).len(), 2);
    }

    #[test]
    fn assembler_basic_encodings() {
        assert_eq!(assemble("push rbp", 0, true).unwrap(), [0x55]);
        assert_eq!(
            assemble("mov rbp, rsp", 0, true).unwrap(),
            [0x48, 0x89, 0xE5]
        );
        assert_eq!(
            assemble("sub rsp, 0x20", 0, true).unwrap(),
            [0x48, 0x83, 0xEC, 0x20]
        );
        assert_eq!(assemble("xor eax, eax", 0, true).unwrap(), [0x31, 0xC0]);
        assert_eq!(assemble("mov eax, 1", 0, true).unwrap(), [0xB8, 1, 0, 0, 0]);
        assert_eq!(
            assemble("nop; nop; ret", 0, true).unwrap(),
            [0x90, 0x90, 0xC3]
        );
        assert_eq!(assemble("int 0x80", 0, false).unwrap(), [0xCD, 0x80]);
        assert_eq!(assemble("db 0x90, 0xCC", 0, true).unwrap(), [0x90, 0xCC]);
        assert_eq!(assemble("pop r12", 0, true).unwrap(), [0x41, 0x5C]);
        assert_eq!(
            assemble("mov rax, [rbp-8]", 0, true).unwrap(),
            [0x48, 0x8B, 0x45, 0xF8]
        );
        assert_eq!(
            assemble("mov [rbp-4], eax", 0, true).unwrap(),
            [0x89, 0x45, 0xFC]
        );
        assert_eq!(assemble("cmp eax, 5", 0, true).unwrap(), [0x83, 0xF8, 0x05]);
    }

    #[test]
    fn assembler_relative_branches() {
        assert_eq!(assemble("jmp 0x1010", 0x1000, true).unwrap(), [0xEB, 0x0E]);
        assert_eq!(
            assemble("call 0x2000", 0x1000, true).unwrap(),
            [0xE8, 0xFB, 0x0F, 0, 0]
        );
        assert_eq!(assemble("je 0x1005", 0x1000, true).unwrap(), [0x74, 0x03]);
        assert_eq!(assemble("jnz 0x1000", 0x1000, true).unwrap(), [0x75, 0xFE]);
        assert_eq!(
            assemble("jmp 0x5000", 0x1000, true).unwrap(),
            [0xE9, 0xFB, 0x3F, 0, 0]
        );
    }

    #[test]
    fn assembler_errors() {
        assert!(assemble("frobnicate eax", 0, true)
            .unwrap_err()
            .contains("line 1"));
        assert!(assemble("mov rax, rbx, rcx", 0, true).is_err());
        assert!(assemble("", 0, true).is_err());
        assert!(assemble("nop\nmov eax, @", 0, true)
            .unwrap_err()
            .contains("line 2"));
        assert!(assemble("push rax", 0, false).is_err());
    }

    #[test]
    fn assembled_code_disassembles_back() {
        let src =
            "push rbp\nmov rbp, rsp\nsub rsp, 0x10\nmov rax, [rbp-8]\nxor eax, eax\nleave\nret";
        let bytes = assemble(src, 0, true).unwrap();
        let texts: Vec<String> = disassemble(&bytes, 0, true, 100)
            .into_iter()
            .map(|(_, i)| i.text)
            .collect();
        assert_eq!(
            texts,
            [
                "push rbp",
                "mov rbp, rsp",
                "sub rsp, 0x10",
                "mov rax, qword ptr [rbp-0x8]",
                "xor eax, eax",
                "leave",
                "ret"
            ]
        );
    }
}
