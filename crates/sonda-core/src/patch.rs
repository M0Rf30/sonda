//! Byte patches: edits to the file-backed bytes of a [`Binary`], tracked so they can be listed,
//! reverted and written out as a patched file.

use std::io::Write;
use std::path::Path;

use crate::{Arch, Binary, Error, Insn, Result};

/// A modification of `new.len()` bytes at `addr`; `old` holds the original file bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Patch {
    pub addr: u64,
    pub old: Vec<u8>,
    pub new: Vec<u8>,
}

impl Patch {
    pub fn len(&self) -> usize {
        self.new.len()
    }

    pub fn is_empty(&self) -> bool {
        self.new.is_empty()
    }

    pub fn end(&self) -> u64 {
        self.addr + self.new.len() as u64
    }

    pub fn contains(&self, addr: u64) -> bool {
        (self.addr..self.end()).contains(&addr)
    }
}

impl Arch {
    /// The encoding of this instruction set's NOP: one byte on x86-64, a 4-byte word on AArch64
    /// (where every instruction is 4 bytes).
    pub fn nop(self) -> &'static [u8] {
        match self {
            Arch::X86_64 => &[0x90],
            Arch::Aarch64 => &[0x1f, 0x20, 0x03, 0xd5],
        }
    }
}

/// Fits `new` over `replaced` bytes of whole instructions: shorter code is padded with NOPs of
/// `arch` to exactly `replaced` bytes, longer code is an [`Error::PatchOverflow`] naming the
/// excess. Padding that is not a whole number of NOPs (AArch64 code that isn't a multiple of 4
/// bytes) is an [`Error::Patch`].
pub fn fit_patch(arch: Arch, replaced: usize, new: &[u8]) -> Result<Vec<u8>> {
    if new.len() > replaced {
        return Err(Error::PatchOverflow {
            overflow: new.len() - replaced,
        });
    }
    let nop = arch.nop();
    let padding = replaced - new.len();
    if !padding.is_multiple_of(nop.len()) {
        return Err(Error::Patch(format!(
            "{padding} byte(s) of padding is not a whole number of {}-byte NOPs",
            nop.len()
        )));
    }
    let mut out = Vec::with_capacity(replaced);
    out.extend_from_slice(new);
    for _ in 0..padding / nop.len() {
        out.extend_from_slice(nop);
    }
    Ok(out)
}

impl Binary {
    /// Writes `bytes` at the file location of `addr`. The range must lie inside one section that
    /// has file data. Patches that overlap earlier ones are merged with them into a single patch
    /// (whose `old` is still the original file content); the resulting patch is returned.
    pub fn patch(&mut self, addr: u64, bytes: &[u8]) -> Result<Patch> {
        if bytes.is_empty() {
            return Err(Error::Patch("no bytes".into()));
        }
        let end = addr
            .checked_add(bytes.len() as u64)
            .ok_or_else(|| Error::Patch(format!("{addr:#x} out of range")))?;
        let section = self
            .section_at(addr)
            .ok_or_else(|| Error::Patch(format!("{addr:#x} is not in a section")))?;
        let Some((file_off, file_len)) = section.file_range else {
            return Err(Error::Patch(format!(
                "{addr:#x} is in {}, which has no file data",
                section.name
            )));
        };
        if end > section.addr + file_len {
            return Err(Error::Patch(format!(
                "{addr:#x}..{end:#x} runs past the end of {} ({:#x})",
                section.name,
                section.addr + file_len
            )));
        }
        let off = (file_off + (addr - section.addr)) as usize;

        // Merge with every patch the new range overlaps (touching ones stay separate).
        let first = self.patches.partition_point(|p| p.end() <= addr);
        let last = first
            + self.patches[first..]
                .iter()
                .take_while(|p| p.addr < end)
                .count();
        let start = self.patches.get(first).map_or(addr, |p| p.addr.min(addr));
        let stop = self.patches[first..last]
            .last()
            .map_or(end, |p| p.end().max(end));
        let base = off - (addr - start) as usize;
        let span = base..base + (stop - start) as usize;

        let mut old = self.data[span.clone()].to_vec();
        for p in &self.patches[first..last] {
            let at = (p.addr - start) as usize;
            old[at..at + p.old.len()].copy_from_slice(&p.old);
        }
        self.data[off..off + bytes.len()].copy_from_slice(bytes);
        let patch = Patch {
            addr: start,
            old,
            new: self.data[span].to_vec(),
        };
        self.patches.splice(first..last, [patch.clone()]);
        Ok(patch)
    }

    /// Replaces the whole instructions `insns` (consecutive, the first at the patch address) with
    /// `bytes`, padding with NOPs when the new code is shorter. Longer code is an
    /// [`Error::PatchOverflow`]; pass more following instructions to make room.
    pub fn patch_insns(&mut self, insns: &[Insn], bytes: &[u8]) -> Result<Patch> {
        let first = insns
            .first()
            .ok_or_else(|| Error::Patch("no instructions to replace".into()))?;
        let mut next = first.addr;
        for i in insns {
            if i.addr != next {
                return Err(Error::Patch(format!(
                    "instructions are not consecutive at {:#x}",
                    i.addr
                )));
            }
            next = i.end();
        }
        let fitted = fit_patch(self.arch, (next - first.addr) as usize, bytes)?;
        self.patch(first.addr, &fitted)
    }

    /// The applied patches, by address.
    pub fn patches(&self) -> &[Patch] {
        &self.patches
    }

    /// Undoes the patch covering `addr`, restoring the original bytes; returns it if there was one.
    pub fn revert(&mut self, addr: u64) -> Option<Patch> {
        let ix = self.patches.iter().position(|p| p.contains(addr))?;
        let patch = self.patches.remove(ix);
        let off = self
            .file_offset(patch.addr)
            .expect("patched addresses stay file-backed");
        self.data[off..off + patch.old.len()].copy_from_slice(&patch.old);
        Some(patch)
    }

    /// Writes the (patched) file to `path`, replacing it atomically: the bytes go to a temporary
    /// file next to `path`, which then takes its place, so a failed write leaves the old file
    /// intact. The result keeps the permissions of the file it replaces; a new file is executable.
    pub fn save(&self, path: impl AsRef<Path>) -> Result<()> {
        let path = path.as_ref();
        let io = |source| Error::Io {
            path: path.display().to_string(),
            source,
        };
        let name = path
            .file_name()
            .ok_or_else(|| io(std::io::ErrorKind::InvalidInput.into()))?;
        let mut tmp_name = std::ffi::OsString::from(".");
        tmp_name.push(name);
        tmp_name.push(format!(".sonda-{}.tmp", std::process::id()));
        let tmp = path.with_file_name(tmp_name);

        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o755);
        let write = || -> std::io::Result<()> {
            let mut file = opts.open(&tmp)?;
            file.write_all(&self.data)?;
            if let Ok(old) = std::fs::metadata(path) {
                file.set_permissions(old.permissions())?;
            }
            file.sync_all()?;
            std::fs::rename(&tmp, path)
        };
        write().map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            io(e)
        })
    }

    fn file_offset(&self, addr: u64) -> Option<usize> {
        let s = self.section_at(addr)?;
        let (off, _) = s.file_range?;
        Some((off + (addr - s.addr)) as usize)
    }
}
