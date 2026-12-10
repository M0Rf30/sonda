//! [`EmuSession`]: an [`Emulator`] on its own thread, usable from any thread.
//!
//! Unicorn's handle is not `Send`, so the emulator is built and driven on a dedicated thread;
//! every method sends a job and blocks for the reply.

use std::path::Path;
use std::sync::Mutex;
use std::sync::mpsc::{Sender, channel};
use std::thread::JoinHandle;

use sonda_core::Binary;

use crate::{Arg, EmuEvent, Emulator, Error, Result};

type Job = Box<dyn FnOnce(&mut Emulator) + Send>;

/// A started emulator session; `Send + Sync`. Dropping it ends the thread.
pub struct EmuSession {
    tx: Mutex<Option<Sender<Job>>>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl EmuSession {
    /// Opens `bin_path`, builds an emulator, adds `breakpoints` and [`start`](Emulator::start)s `func(args)`.
    pub fn spawn(
        bin_path: &Path,
        func: u64,
        args: Vec<Arg>,
        breakpoints: Vec<u64>,
    ) -> Result<Self> {
        let path = bin_path.to_owned();
        let (tx, rx) = channel::<Job>();
        let (ready_tx, ready_rx) = channel::<Result<()>>();
        let thread = std::thread::Builder::new()
            .name("sonda-emu".into())
            .spawn(move || {
                let setup = Binary::open(&path)
                    .map_err(|e| Error::Layout(e.to_string()))
                    .and_then(|bin| {
                        let mut emu = Emulator::new(&bin)?;
                        for b in breakpoints {
                            emu.add_breakpoint(b);
                        }
                        emu.start(func, &args)?;
                        Ok(emu)
                    });
                let mut emu = match setup {
                    Ok(emu) => {
                        let _ = ready_tx.send(Ok(()));
                        emu
                    }
                    Err(e) => {
                        let _ = ready_tx.send(Err(e));
                        return;
                    }
                };
                while let Ok(job) = rx.recv() {
                    job(&mut emu);
                }
            })
            .map_err(|e| Error::Layout(format!("cannot start the emulator thread: {e}")))?;
        ready_rx.recv().map_err(|_| Error::SessionEnded)??;
        Ok(Self {
            tx: Mutex::new(Some(tx)),
            thread: Mutex::new(Some(thread)),
        })
    }

    /// Runs `f` on the emulator thread and returns its result.
    pub fn with<R: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Emulator) -> R + Send + 'static,
    ) -> Result<R> {
        let (rtx, rrx) = channel();
        let tx = self
            .tx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .ok_or(Error::SessionEnded)?;
        tx.send(Box::new(move |emu| {
            let _ = rtx.send(f(emu));
        }))
        .map_err(|_| Error::SessionEnded)?;
        rrx.recv().map_err(|_| Error::SessionEnded)
    }

    pub fn step(&self) -> Result<EmuEvent> {
        self.with(Emulator::step)?
    }

    pub fn step_over(&self) -> Result<EmuEvent> {
        self.with(Emulator::step_over)?
    }

    pub fn finish(&self) -> Result<EmuEvent> {
        self.with(Emulator::finish)?
    }

    pub fn cont(&self) -> Result<EmuEvent> {
        self.with(Emulator::cont)?
    }

    pub fn add_breakpoint(&self, addr: u64) -> Result<()> {
        self.with(move |e| e.add_breakpoint(addr))
    }

    pub fn remove_breakpoint(&self, addr: u64) -> Result<()> {
        self.with(move |e| e.remove_breakpoint(addr))
    }

    pub fn breakpoints(&self) -> Result<Vec<u64>> {
        self.with(|e| e.breakpoints())
    }

    pub fn is_running(&self) -> Result<bool> {
        self.with(|e| e.is_running())
    }

    pub fn pc(&self) -> Result<u64> {
        self.with(|e| e.pc())
    }

    pub fn regs(&self) -> Result<Vec<(&'static str, u64)>> {
        self.with(|e| e.regs())
    }

    pub fn set_reg(&self, name: &str, value: u64) -> Result<()> {
        let name = name.to_owned();
        self.with(move |e| e.set_reg(&name, value))?
    }

    pub fn read(&self, addr: u64, len: usize) -> Result<Vec<u8>> {
        self.with(move |e| e.read(addr, len))?
    }

    pub fn write(&self, addr: u64, data: Vec<u8>) -> Result<()> {
        self.with(move |e| e.write(addr, &data))?
    }

    pub fn read_cstr(&self, addr: u64) -> Result<String> {
        self.with(move |e| e.read_cstr(addr))?
    }

    pub fn stack(&self, n: usize) -> Result<Vec<(u64, u64)>> {
        self.with(move |e| e.stack(n))
    }

    pub fn output(&self) -> Result<(String, String)> {
        self.with(|e| e.output())
    }

    pub fn backtrace(&self) -> Result<Vec<u64>> {
        self.with(|e| e.backtrace())
    }
}

impl Drop for EmuSession {
    fn drop(&mut self) {
        self.tx.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(t) = self.thread.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = t.join();
        }
    }
}
