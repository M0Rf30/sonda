//! The libc model behind the import stubs: arguments are read from the SysV registers/stack at the
//! stub's `ret`, the result goes to `rax`, and the stub's own `ret` returns to the guest.

use unicorn_engine::RegisterX86;

use crate::{Stop, Uc};

/// Imports the model implements; everything else stops the run with [`Stop::UnknownImport`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Imp {
    Strlen,
    Strnlen,
    Memcpy,
    Memmove,
    Memset,
    Memcmp,
    Strcmp,
    Strncmp,
    Strcpy,
    Strncpy,
    Strchr,
    Strrchr,
    Strcat,
    Puts,
    Putchar,
    Fputs,
    /// `printf` family; `fmt` is the index of the format argument, `out` where the text goes.
    Format { fmt: usize, out: Out },
    Malloc,
    Calloc,
    Realloc,
    Free,
    Atoi,
    Strto,
    Exit,
    Abort,
    StackChkFail,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Out {
    Stdout,
    Stream,
    /// `sprintf`: buffer is argument 0, no size limit.
    Buffer,
    /// `snprintf`: buffer is argument 0, limit is argument 1.
    BufferN,
}

impl Imp {
    pub(crate) fn from_name(name: &str) -> Option<Self> {
        let base = name.split('@').next().unwrap_or(name);
        let fmt = |fmt, out| Some(Imp::Format { fmt, out });
        Some(match base {
            "strlen" => Imp::Strlen,
            "strnlen" => Imp::Strnlen,
            "memcpy" | "__memcpy_chk" | "mempcpy" => Imp::Memcpy,
            "memmove" | "__memmove_chk" => Imp::Memmove,
            "memset" | "__memset_chk" => Imp::Memset,
            "memcmp" | "bcmp" => Imp::Memcmp,
            "strcmp" => Imp::Strcmp,
            "strncmp" => Imp::Strncmp,
            "strcpy" | "__strcpy_chk" => Imp::Strcpy,
            "strncpy" | "__strncpy_chk" => Imp::Strncpy,
            "strchr" => Imp::Strchr,
            "strrchr" => Imp::Strrchr,
            "strcat" | "__strcat_chk" => Imp::Strcat,
            "puts" => Imp::Puts,
            "putchar" => Imp::Putchar,
            "fputs" => Imp::Fputs,
            "printf" => return fmt(0, Out::Stdout),
            "__printf_chk" => return fmt(1, Out::Stdout),
            "fprintf" => return fmt(1, Out::Stream),
            "__fprintf_chk" => return fmt(2, Out::Stream),
            "sprintf" => return fmt(1, Out::Buffer),
            "__sprintf_chk" => return fmt(3, Out::Buffer),
            "snprintf" => return fmt(2, Out::BufferN),
            "__snprintf_chk" => return fmt(4, Out::BufferN),
            "malloc" => Imp::Malloc,
            "calloc" => Imp::Calloc,
            "realloc" => Imp::Realloc,
            "free" => Imp::Free,
            "atoi" | "atol" | "atoll" => Imp::Atoi,
            "strtol" | "strtoul" | "strtoll" | "strtoull" | "__isoc23_strtol" | "__isoc23_strtoul" | "__isoc23_strtoll"
            | "__isoc23_strtoull" => Imp::Strto,
            "exit" | "_exit" | "_Exit" => Imp::Exit,
            "abort" => Imp::Abort,
            "__stack_chk_fail" => Imp::StackChkFail,
            _ => return None,
        })
    }
}

const ARG_REGS: [RegisterX86; 6] =
    [RegisterX86::RDI, RegisterX86::RSI, RegisterX86::RDX, RegisterX86::RCX, RegisterX86::R8, RegisterX86::R9];

fn fault(what: &str, addr: u64) -> Stop {
    Stop::Fault(format!("{what} at {addr:#x}"))
}

/// Integer argument `i` of the call being stubbed (`rsp` points at the return address).
fn arg(uc: &Uc, i: usize) -> Result<u64, Stop> {
    if let Some(&reg) = ARG_REGS.get(i) {
        return Ok(uc.reg_read(reg).unwrap_or(0));
    }
    let rsp = uc.reg_read(RegisterX86::RSP).unwrap_or(0);
    let addr = rsp + 8 + 8 * (i - ARG_REGS.len()) as u64;
    let mut b = [0u8; 8];
    uc.mem_read(addr, &mut b).map_err(|_| fault("stack argument read", addr))?;
    Ok(u64::from_le_bytes(b))
}

fn read(uc: &Uc, addr: u64, len: usize) -> Result<Vec<u8>, Stop> {
    uc.mem_read_as_vec(addr, len).map_err(|_| fault("read of unmapped memory", addr))
}

fn put(uc: &mut Uc, addr: u64, bytes: &[u8]) -> Result<(), Stop> {
    uc.mem_write(addr, bytes).map_err(|_| fault("write to unmapped memory", addr))?;
    uc.get_data_mut().note_write(addr, bytes.len() as u64);
    Ok(())
}

/// The bytes of the C string at `addr`, without the terminator, scanning at most `max` bytes.
pub(crate) fn read_cstr(uc: &Uc, addr: u64, max: usize) -> Result<Vec<u8>, Stop> {
    let mut out = Vec::new();
    let mut at = addr;
    while out.len() < max {
        // Chunks never cross a page boundary, so a string ending before an unmapped page reads fine.
        let chunk = (0x1000 - (at & 0xfff)).min((max - out.len()) as u64) as usize;
        let bytes = read(uc, at, chunk)?;
        if let Some(n) = bytes.iter().position(|&b| b == 0) {
            out.extend_from_slice(&bytes[..n]);
            return Ok(out);
        }
        out.extend_from_slice(&bytes);
        at += chunk as u64;
    }
    Ok(out)
}

const STR_MAX: usize = 1 << 20;

fn cstr(uc: &Uc, addr: u64) -> Result<Vec<u8>, Stop> {
    read_cstr(uc, addr, STR_MAX)
}

/// Called before the stub's `ret` executes.
pub(crate) fn dispatch(uc: &mut Uc, addr: u64) {
    let idx = ((addr - crate::STUB_BASE) / crate::STUB_STRIDE) as usize - 1;
    let (name, imp) = uc.get_data().stubs[idx].clone();
    let result = match imp {
        Some(imp) => run(uc, imp),
        None => Err(Stop::UnknownImport(name)),
    };
    match result {
        Ok(v) => {
            let _ = uc.reg_write(RegisterX86::RAX, v);
        }
        Err(stop) => {
            if let Stop::Exit(code) = stop {
                let _ = uc.reg_write(RegisterX86::RAX, code as u64);
            }
            uc.get_data_mut().stop.get_or_insert(stop);
            let _ = uc.emu_stop();
        }
    }
}

fn run(uc: &mut Uc, imp: Imp) -> Result<u64, Stop> {
    match imp {
        Imp::Strlen => Ok(cstr(uc, arg(uc, 0)?)?.len() as u64),
        Imp::Strnlen => Ok(read_cstr(uc, arg(uc, 0)?, arg(uc, 1)? as usize)?.len() as u64),
        Imp::Memcpy | Imp::Memmove => {
            let (dst, src, n) = (arg(uc, 0)?, arg(uc, 1)?, arg(uc, 2)? as usize);
            let data = read(uc, src, n)?;
            put(uc, dst, &data)?;
            Ok(dst)
        }
        Imp::Memset => {
            let (dst, byte, n) = (arg(uc, 0)?, arg(uc, 1)? as u8, arg(uc, 2)? as usize);
            put(uc, dst, &vec![byte; n])?;
            Ok(dst)
        }
        Imp::Memcmp => {
            let (a, b, n) = (arg(uc, 0)?, arg(uc, 1)?, arg(uc, 2)? as usize);
            Ok(ordering(&read(uc, a, n)?, &read(uc, b, n)?))
        }
        Imp::Strcmp => Ok(ordering(&cstr(uc, arg(uc, 0)?)?, &cstr(uc, arg(uc, 1)?)?)),
        Imp::Strncmp => {
            let n = arg(uc, 2)? as usize;
            let (a, b) = (read_cstr(uc, arg(uc, 0)?, n)?, read_cstr(uc, arg(uc, 1)?, n)?);
            Ok(ordering(&a, &b))
        }
        Imp::Strcpy => {
            let (dst, src) = (arg(uc, 0)?, arg(uc, 1)?);
            let mut s = cstr(uc, src)?;
            s.push(0);
            put(uc, dst, &s)?;
            Ok(dst)
        }
        Imp::Strncpy => {
            let (dst, src, n) = (arg(uc, 0)?, arg(uc, 1)?, arg(uc, 2)? as usize);
            let mut s = read_cstr(uc, src, n)?;
            s.resize(n, 0);
            put(uc, dst, &s)?;
            Ok(dst)
        }
        Imp::Strcat => {
            let (dst, src) = (arg(uc, 0)?, arg(uc, 1)?);
            let at = dst + cstr(uc, dst)?.len() as u64;
            let mut s = cstr(uc, src)?;
            s.push(0);
            put(uc, at, &s)?;
            Ok(dst)
        }
        Imp::Strchr | Imp::Strrchr => {
            let (s, c) = (arg(uc, 0)?, arg(uc, 1)? as u8);
            let mut bytes = cstr(uc, s)?;
            bytes.push(0);
            let pos = if imp == Imp::Strchr { bytes.iter().position(|&b| b == c) } else { bytes.iter().rposition(|&b| b == c) };
            Ok(pos.map_or(0, |p| s + p as u64))
        }
        Imp::Puts => {
            let mut s = cstr(uc, arg(uc, 0)?)?;
            s.push(b'\n');
            uc.get_data_mut().stdout.extend_from_slice(&s);
            Ok(1)
        }
        Imp::Putchar => {
            let c = arg(uc, 0)? as u8;
            uc.get_data_mut().stdout.push(c);
            Ok(u64::from(c))
        }
        Imp::Fputs => {
            let s = cstr(uc, arg(uc, 0)?)?;
            let to_stdout = arg(uc, 1)? == crate::STDOUT_FILE;
            let st = uc.get_data_mut();
            if to_stdout { st.stdout.extend_from_slice(&s) } else { st.stderr.extend_from_slice(&s) }
            Ok(1)
        }
        Imp::Format { fmt, out } => {
            let f = cstr(uc, arg(uc, fmt)?)?;
            let text = format(uc, &f, fmt + 1)?;
            let len = text.len() as u64;
            match out {
                Out::Stdout => uc.get_data_mut().stdout.extend_from_slice(&text),
                Out::Stream => {
                    let to_stdout = arg(uc, 0)? == crate::STDOUT_FILE;
                    let st = uc.get_data_mut();
                    if to_stdout { st.stdout.extend_from_slice(&text) } else { st.stderr.extend_from_slice(&text) }
                }
                Out::Buffer => {
                    let mut t = text;
                    t.push(0);
                    put(uc, arg(uc, 0)?, &t)?;
                }
                Out::BufferN => {
                    let n = arg(uc, 1)? as usize;
                    if n > 0 {
                        let mut t = text;
                        t.truncate(n - 1);
                        t.push(0);
                        put(uc, arg(uc, 0)?, &t)?;
                    }
                }
            }
            Ok(len)
        }
        Imp::Malloc => {
            let n = arg(uc, 0)?;
            Ok(uc.get_data_mut().alloc(n).unwrap_or(0))
        }
        Imp::Calloc => {
            let n = arg(uc, 0)?.saturating_mul(arg(uc, 1)?);
            Ok(uc.get_data_mut().alloc(n).unwrap_or(0))
        }
        Imp::Realloc => {
            let (old, n) = (arg(uc, 0)?, arg(uc, 1)?);
            let Some(new) = uc.get_data_mut().alloc(n) else { return Ok(0) };
            if let Some(&old_len) = uc.get_data().allocs.get(&old) {
                let data = read(uc, old, old_len.min(n) as usize)?;
                put(uc, new, &data)?;
            }
            Ok(new)
        }
        Imp::Free => Ok(0),
        Imp::Atoi => {
            let s = cstr(uc, arg(uc, 0)?)?;
            Ok(parse_int(&s, 10).0)
        }
        Imp::Strto => {
            let (nptr, endptr, base) = (arg(uc, 0)?, arg(uc, 1)?, arg(uc, 2)? as u32);
            let s = read_cstr(uc, nptr, 4096)?;
            let (value, used) = parse_int(&s, base);
            if endptr != 0 {
                put(uc, endptr, &(nptr + used as u64).to_le_bytes())?;
            }
            Ok(value)
        }
        Imp::Exit => Err(Stop::Exit(arg(uc, 0)? as i32)),
        Imp::Abort => Err(Stop::Abort),
        Imp::StackChkFail => Err(Stop::StackCheckFail),
    }
}

/// `strcmp`-style result as a 64-bit register value (negative sign-extended); the shorter
/// operand is padded with NULs.
fn ordering(a: &[u8], b: &[u8]) -> u64 {
    for i in 0..a.len().max(b.len()) {
        let (x, y) = (a.get(i).copied().unwrap_or(0), b.get(i).copied().unwrap_or(0));
        if x != y {
            return (i64::from(x) - i64::from(y)) as u64;
        }
    }
    0
}

/// `strtol` semantics on a byte string: (value, bytes consumed). Overflow saturates.
fn parse_int(s: &[u8], mut base: u32) -> (u64, usize) {
    let mut i = 0;
    while s.get(i).is_some_and(u8::is_ascii_whitespace) {
        i += 1;
    }
    let neg = match s.get(i) {
        Some(b'-') => {
            i += 1;
            true
        }
        Some(b'+') => {
            i += 1;
            false
        }
        _ => false,
    };
    let has_hex_prefix = s.get(i) == Some(&b'0')
        && matches!(s.get(i + 1), Some(b'x' | b'X'))
        && s.get(i + 2).is_some_and(u8::is_ascii_hexdigit);
    if (base == 0 || base == 16) && has_hex_prefix {
        i += 2;
        base = 16;
    } else if base == 0 {
        base = if s.get(i) == Some(&b'0') { 8 } else { 10 };
    }
    let digits_start = i;
    let mut value: u64 = 0;
    while let Some(d) = s.get(i).and_then(|&c| (c as char).to_digit(36)).filter(|&d| d < base) {
        value = value.saturating_mul(u64::from(base)).saturating_add(u64::from(d));
        i += 1;
    }
    if i == digits_start {
        return (0, 0);
    }
    (if neg { value.wrapping_neg() } else { value }, i)
}

/// A small `printf`: flags `-0+ `, width, precision, `hh/h/l/ll/z/j/t` and `d i u x X o c s p %`.
/// Integer arguments continue from argument index `first`; floating point is not supported.
fn format(uc: &Uc, fmt: &[u8], first: usize) -> Result<Vec<u8>, Stop> {
    let mut out = Vec::new();
    let mut next = first;
    let mut take = |uc: &Uc| -> Result<u64, Stop> {
        let v = arg(uc, next)?;
        next += 1;
        Ok(v)
    };
    let mut i = 0;
    while i < fmt.len() {
        if fmt[i] != b'%' {
            out.push(fmt[i]);
            i += 1;
            continue;
        }
        i += 1;
        let (mut left, mut zero, mut plus, mut space) = (false, false, false, false);
        while let Some(&c) = fmt.get(i) {
            match c {
                b'-' => left = true,
                b'0' => zero = true,
                b'+' => plus = true,
                b' ' => space = true,
                b'#' => {}
                _ => break,
            }
            i += 1;
        }
        let mut number = |uc: &Uc, i: &mut usize| -> Result<Option<usize>, Stop> {
            if fmt.get(*i) == Some(&b'*') {
                *i += 1;
                return Ok(Some(take(uc)? as i32 as usize));
            }
            let start = *i;
            let mut n = 0usize;
            while let Some(d) = fmt.get(*i).filter(|c| c.is_ascii_digit()) {
                n = n.saturating_mul(10).saturating_add((d - b'0') as usize);
                *i += 1;
            }
            Ok((*i > start).then_some(n))
        };
        let width = number(uc, &mut i)?.unwrap_or(0);
        let precision = if fmt.get(i) == Some(&b'.') {
            i += 1;
            Some(number(uc, &mut i)?.unwrap_or(0))
        } else {
            None
        };
        let mut bits = 32;
        loop {
            match fmt.get(i) {
                Some(b'h') => bits = if bits == 16 { 8 } else { 16 },
                Some(b'l' | b'z' | b'j' | b't' | b'q') => bits = 64,
                _ => break,
            }
            i += 1;
        }
        let Some(&conv) = fmt.get(i) else { break };
        i += 1;
        let (body, signed_neg): (Vec<u8>, bool) = match conv {
            b'%' => (b"%".to_vec(), false),
            b'c' => (vec![take(uc)? as u8], false),
            b's' => {
                let p = take(uc)?;
                let mut s = if p == 0 { b"(null)".to_vec() } else { read_cstr(uc, p, precision.unwrap_or(STR_MAX))? };
                if let Some(p) = precision {
                    s.truncate(p);
                }
                (s, false)
            }
            b'd' | b'i' => {
                let v = take(uc)?;
                let v: i64 = match bits {
                    8 => i64::from(v as i8),
                    16 => i64::from(v as i16),
                    32 => i64::from(v as i32),
                    _ => v as i64,
                };
                (v.unsigned_abs().to_string().into_bytes(), v < 0)
            }
            b'u' | b'x' | b'X' | b'o' | b'p' => {
                let mut v = take(uc)?;
                v &= match bits {
                    8 => 0xff,
                    16 => 0xffff,
                    32 => 0xffff_ffff,
                    _ => u64::MAX,
                };
                let s = match conv {
                    b'u' => v.to_string(),
                    b'x' => format!("{v:x}"),
                    b'X' => format!("{v:X}"),
                    b'o' => format!("{v:o}"),
                    _ => format!("0x{v:x}"),
                };
                (s.into_bytes(), false)
            }
            other => {
                // Unknown conversion: keep it literally rather than guessing.
                let mut raw = vec![b'%'];
                raw.push(other);
                (raw, false)
            }
        };
        let numeric = matches!(conv, b'd' | b'i');
        let mut sign = Vec::new();
        if numeric {
            if signed_neg {
                sign.push(b'-');
            } else if plus {
                sign.push(b'+');
            } else if space {
                sign.push(b' ');
            }
        }
        let mut digits = body;
        if let (Some(p), true) = (precision, matches!(conv, b'd' | b'i' | b'u' | b'x' | b'X' | b'o')) {
            while digits.len() < p {
                digits.insert(0, b'0');
            }
        }
        let len = sign.len() + digits.len();
        let pad = width.saturating_sub(len);
        let zero_pad = zero && !left && precision.is_none() && !matches!(conv, b's' | b'c' | b'%');
        if left {
            out.extend(sign);
            out.extend(digits);
            out.extend(std::iter::repeat_n(b' ', pad));
        } else if zero_pad {
            out.extend(sign);
            out.extend(std::iter::repeat_n(b'0', pad));
            out.extend(digits);
        } else {
            out.extend(std::iter::repeat_n(b' ', pad));
            out.extend(sign);
            out.extend(digits);
        }
    }
    Ok(out)
}
