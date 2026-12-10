//! Behaviour on small hand-assembled ELF files: malformed headers, section layout quirks and
//! code shapes that the real-binary fixtures don't contain.

use sonda_core::cfg::{self, Metrics};
use sonda_core::{Analysis, Binary, Error, FunctionKind};

const ALLOC: u64 = 0x2;
const WRITE: u64 = 0x1;
const EXEC: u64 = 0x4;
const TLS: u64 = 0x400;
const PROGBITS: u32 = 1;
const NOBITS: u32 = 8;

struct Sec {
    name: &'static str,
    ty: u32,
    flags: u64,
    addr: u64,
    data: Vec<u8>,
    /// Replaces the real `sh_size` (and for NOBITS sections is the size).
    size: Option<u64>,
    /// Replaces the real `sh_offset`.
    offset: Option<u64>,
}

fn sec(name: &'static str, ty: u32, flags: u64, addr: u64, data: &[u8]) -> Sec {
    Sec {
        name,
        ty,
        flags,
        addr,
        data: data.to_vec(),
        size: None,
        offset: None,
    }
}

fn text(data: &[u8]) -> Sec {
    sec(".text", PROGBITS, ALLOC | EXEC, 0x1000, data)
}

/// An ELF64 x86-64 executable with these sections and entry point.
fn elf(entry: u64, secs: &[Sec]) -> Vec<u8> {
    let mut shstr = vec![0u8];
    let mut name_at = Vec::new();
    for s in secs {
        name_at.push(shstr.len() as u32);
        shstr.extend_from_slice(s.name.as_bytes());
        shstr.push(0);
    }
    let shstr_name = shstr.len() as u32;
    shstr.extend_from_slice(b".shstrtab\0");

    let mut out = vec![0u8; 64];
    let mut offsets = Vec::new();
    for s in secs {
        offsets.push(out.len() as u64);
        if s.ty != NOBITS {
            out.extend_from_slice(&s.data);
        }
    }
    let shstr_off = out.len() as u64;
    out.extend_from_slice(&shstr);
    while !out.len().is_multiple_of(8) {
        out.push(0);
    }
    let shoff = out.len() as u64;

    let header = |name: u32, ty: u32, flags: u64, addr: u64, off: u64, size: u64| {
        let mut h = Vec::new();
        h.extend_from_slice(&name.to_le_bytes());
        h.extend_from_slice(&ty.to_le_bytes());
        h.extend_from_slice(&flags.to_le_bytes());
        h.extend_from_slice(&addr.to_le_bytes());
        h.extend_from_slice(&off.to_le_bytes());
        h.extend_from_slice(&size.to_le_bytes());
        h.extend_from_slice(&[0; 8]); // link, info
        h.extend_from_slice(&1u64.to_le_bytes()); // align
        h.extend_from_slice(&0u64.to_le_bytes()); // entsize
        h
    };
    out.extend(header(0, 0, 0, 0, 0, 0));
    for ((s, off), name) in secs.iter().zip(&offsets).zip(&name_at) {
        let size = s.size.unwrap_or(s.data.len() as u64);
        out.extend(header(
            *name,
            s.ty,
            s.flags,
            s.addr,
            s.offset.unwrap_or(*off),
            size,
        ));
    }
    out.extend(header(shstr_name, 3, 0, 0, shstr_off, shstr.len() as u64));

    let shnum = secs.len() as u16 + 2;
    let mut h = Vec::new();
    h.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    h.extend_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    h.extend_from_slice(&62u16.to_le_bytes()); // x86-64
    h.extend_from_slice(&1u32.to_le_bytes());
    h.extend_from_slice(&entry.to_le_bytes());
    h.extend_from_slice(&0u64.to_le_bytes()); // phoff
    h.extend_from_slice(&shoff.to_le_bytes());
    h.extend_from_slice(&0u32.to_le_bytes()); // flags
    h.extend_from_slice(&64u16.to_le_bytes()); // ehsize
    h.extend_from_slice(&56u16.to_le_bytes()); // phentsize
    h.extend_from_slice(&0u16.to_le_bytes()); // phnum
    h.extend_from_slice(&64u16.to_le_bytes()); // shentsize
    h.extend_from_slice(&shnum.to_le_bytes());
    h.extend_from_slice(&(shnum - 1).to_le_bytes()); // shstrndx
    out[..64].copy_from_slice(&h);
    out
}

fn parse(entry: u64, secs: &[Sec]) -> Binary {
    Binary::parse("crafted".into(), elf(entry, secs)).expect("crafted ELF parses")
}

#[test]
fn sections_outside_the_file_or_address_space_are_rejected() {
    let mut huge = sec(".plt", PROGBITS, ALLOC | EXEC, 0x1000, &[0xc3]);
    huge.size = Some(u64::MAX);
    let mut past_eof = sec(".plt", PROGBITS, ALLOC | EXEC, 0x1000, &[0xc3]);
    past_eof.offset = Some(u64::MAX - 1);
    let mut wraps = sec(".bss", NOBITS, ALLOC | WRITE, u64::MAX - 8, &[]);
    wraps.size = Some(0x100);
    for bad in [huge, past_eof, wraps] {
        let name = bad.name;
        let result = Binary::parse("bad".into(), elf(0x1000, &[bad]));
        assert!(
            matches!(result, Err(Error::Malformed(_))),
            "{name}: {:?}",
            result.err()
        );
    }
}

#[test]
fn tbss_does_not_shadow_the_sections_after_it() {
    let mut tbss = sec(".tbss", NOBITS, ALLOC | WRITE | TLS, 0x3000, &[]);
    tbss.size = Some(0x100);
    let mut array = 0x1000u64.to_le_bytes().to_vec();
    array.extend_from_slice(&[0; 8]);
    let init_array = sec(".init_array", PROGBITS, ALLOC | WRITE, 0x3000, &array);
    let mut bin = parse(0, &[text(&[0xc3]), tbss, init_array]);
    assert_eq!(
        bin.section_at(0x3000).map(|s| s.name.as_str()),
        Some(".init_array")
    );
    assert_eq!(bin.pointer_at(0x3000), Some(0x1000));
    bin.patch(0x3008, &[0x34])
        .expect("the init array is patchable");

    let a = Analysis::run(&bin);
    assert_eq!(
        a.function_at(0x1000).map(|f| f.name.as_str()),
        Some("_INIT_0")
    );
}

#[test]
fn roots_outside_code_are_ignored() {
    let mut bss = sec(".bss", NOBITS, ALLOC | WRITE, 0x4000, &[]);
    bss.size = Some(0x10);
    let rodata = sec(".rodata", PROGBITS, ALLOC, 0x2000, b"data");
    let mut ptrs = Vec::new();
    for p in [0x1000u64, 0x2000, 0x4000, 0x4008] {
        ptrs.extend_from_slice(&p.to_le_bytes());
    }
    let init_array = sec(".init_array", PROGBITS, ALLOC | WRITE, 0x3000, &ptrs);
    let bin = parse(0x4000, &[text(&[0xc3]), rodata, init_array, bss]);
    let a = Analysis::run(&bin);
    assert_eq!(
        a.functions.iter().map(|f| f.addr).collect::<Vec<_>>(),
        [0x1000]
    );
}

#[test]
fn dead_branch_before_trailing_padding_keeps_the_layout_valid() {
    // ret; je +0 (dead); nop; nop: the nops are alignment padding that the graph drops.
    let bin = parse(0x1000, &[text(&[0xc3, 0x74, 0x00, 0x90, 0x90])]);
    let a = Analysis::run(&bin);
    let f = a.function_at(0x1000).unwrap();
    for b in &f.blocks {
        for e in &b.succs {
            assert!(
                f.blocks.iter().any(|t| t.start == e.to),
                "edge to {:#x} has no block",
                e.to
            );
        }
    }
    let layout = cfg::layout(f, &Metrics::new(16.0, 8.0));
    assert_eq!(layout.nodes.len(), f.blocks.len());
}

#[test]
fn hlt_ends_the_block() {
    let bin = parse(0x1000, &[text(&[0xf4, 0x90, 0x90])]);
    let a = Analysis::run(&bin);
    let f = a.function_at(0x1000).unwrap();
    assert_eq!(f.blocks.len(), 1);
    assert_eq!(f.blocks[0].insns.len(), 1);
    assert!(f.blocks[0].succs.is_empty());
}

#[test]
fn data_inside_code_does_not_cut_the_listing_short() {
    // nop; (bad: push es is invalid in 64-bit mode); nop; ret
    let bin = parse(0x1000, &[text(&[0x90, 0x06, 0x90, 0xc3])]);
    let a = Analysis::run(&bin);
    let f = a.function_at(0x1000).unwrap();
    let listing: Vec<(u64, &str)> = f
        .insns
        .iter()
        .map(|i| (i.addr, i.mnemonic.as_str()))
        .collect();
    assert_eq!(
        listing,
        [
            (0x1000, "nop"),
            (0x1001, "DB"),
            (0x1002, "nop"),
            (0x1003, "ret")
        ]
    );
    assert_eq!(f.insns[1].bytes, [0x06]);
}

#[test]
fn plt_got_stubs_are_imports() {
    // Two 8-byte stubs `jmp [rip+slot]; xchg ax,ax`, then two 16-byte IBT stubs
    // `endbr64; bnd jmp [rip+slot]; nop`, all through GLOB_DAT slots.
    let slots = [0x3000u64, 0x3008, 0x3010, 0x3018];
    let rel =
        |ip: u64, len: u64, slot: u64| ((slot as i64 - (ip + len) as i64) as i32).to_le_bytes();
    let mut stubs = Vec::new();
    for (n, &slot) in slots.iter().enumerate() {
        let ip = 0x1010 + stubs.len() as u64;
        if n < 2 {
            stubs.extend_from_slice(&[0xff, 0x25]);
            stubs.extend_from_slice(&rel(ip, 6, slot));
            stubs.extend_from_slice(&[0x66, 0x90]);
        } else {
            stubs.extend_from_slice(&[0xf3, 0x0f, 0x1e, 0xfa, 0xf2, 0xff, 0x25]);
            stubs.extend_from_slice(&rel(ip + 4, 7, slot));
            stubs.extend_from_slice(&[0x0f, 0x1f, 0x44, 0x00, 0x00]);
        }
    }
    let plt_got = sec(".plt.got", PROGBITS, ALLOC | EXEC, 0x1010, &stubs);
    let got = sec(".got", PROGBITS, ALLOC | WRITE, 0x3000, &[0; 32]);
    let mut bin = parse(0x1000, &[text(&[0xc3]), plt_got, got]);
    for (slot, name) in slots.iter().zip(["puts", "free", "malloc", "exit"]) {
        bin.got_slots.insert(*slot, name.to_owned());
    }
    let a = Analysis::run(&bin);
    let imports: Vec<(u64, &str)> = a
        .functions
        .iter()
        .filter(|f| f.kind == FunctionKind::Import)
        .map(|f| (f.addr, f.name.as_str()))
        .collect();
    assert_eq!(
        imports,
        [
            (0x1010, "puts"),
            (0x1018, "free"),
            (0x1020, "malloc"),
            (0x1030, "exit")
        ]
    );
}

#[test]
fn equal_string_names_are_made_unique() {
    let rodata = sec(".rodata", PROGBITS, ALLOC, 0x2000, b"abcd\0abcd\0abcd\0");
    let bin = parse(0x1000, &[text(&[0xc3]), rodata]);
    let a = Analysis::run(&bin);
    let names: Vec<&str> = [0x2000, 0x2005, 0x200a]
        .iter()
        .map(|k| a.names[k].as_str())
        .collect();
    assert_eq!(names, ["aAbcd", "aAbcd_1", "aAbcd_2"]);
}

#[cfg(unix)]
#[test]
fn save_replaces_the_file_atomically_and_keeps_its_mode() {
    use std::os::unix::fs::PermissionsExt;

    let dir = std::env::temp_dir().join(format!("sonda-save-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut bin = parse(0x1000, &[text(&[0x90, 0xc3])]);
    bin.patch(0x1000, &[0xcc]).unwrap();

    let existing = dir.join("existing");
    std::fs::write(&existing, b"old").unwrap();
    std::fs::set_permissions(&existing, std::fs::Permissions::from_mode(0o640)).unwrap();
    bin.save(&existing).unwrap();
    assert_eq!(std::fs::read(&existing).unwrap(), bin.data);
    assert_eq!(
        std::fs::metadata(&existing).unwrap().permissions().mode() & 0o777,
        0o640
    );

    let fresh = dir.join("fresh");
    bin.save(&fresh).unwrap();
    assert_eq!(
        std::fs::metadata(&fresh).unwrap().permissions().mode() & 0o700,
        0o700
    );

    let mut left: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    left.sort();
    assert_eq!(left, ["existing", "fresh"]);
    std::fs::remove_dir_all(&dir).unwrap();
}
