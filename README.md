# sonda

A workbench for native binaries, written in Rust on [gpui](https://crates.io/crates/gpui):
disassembly, decompiled pseudocode, control-flow graph, emulator, patcher and a ptrace debugger in
one window. Listing and pseudocode are linked line by line.

![Listing and pseudocode](design/shots/release-pseudocode.png)

- x86-64 and AArch64 ELF files; functions found from entry points, init arrays, `main`, call targets
  and PLT imports.
- Pseudocode from the [Kuna](https://github.com/Noelo-Lab/kuna) decompiler, mapped to the
  instructions it came from.
- Names from symbols, debug info (a local debug file by build-id, else debuginfod; also for
  stripped libraries that still export symbols) and [WARP](https://github.com/Vector35/warp)
  signatures; export your own names as a WARP file.
- Graph view, hex view and a command palette (`Ctrl P`) for commands, functions and addresses.
- Run a function in the emulator without running the program; patch instructions with the
  assembler and save the patched file.
- A debugger: breakpoints, stepping, registers and memory. Native debugging needs an x86-64
  machine for now; on aarch64 machines, and for binaries of the other architecture, the emulator
  debugs one function at a time (Ctrl+Shift+E).
- Matching decompilation: compile a C candidate and diff it against the original function
  (needs a C compiler on the machine).

![Debugger](design/shots/release-debugger.png)

Press `F1` for the guided tour and `Ctrl O` to open a file.

## Install

Flatpak, which includes Kuna:

```sh
flatpak install --user https://m0rf30.github.io/flatpak/io.github.m0rf30.Sonda.flatpakref
```

or add the [M0Rf30 repository](https://github.com/M0Rf30/flatpak) once:

```sh
flatpak remote-add --user --if-not-exists m0rf30 https://m0rf30.github.io/flatpak/m0rf30.flatpakrepo
flatpak install --user m0rf30 io.github.m0rf30.Sonda
```

Each [release](https://github.com/M0Rf30/sonda/releases) also carries single-file `.flatpak`
bundles and plain Linux tarballs for x86_64 and aarch64. From a tarball, run `sudo just install`
in the extracted directory. The tarball does not include Kuna; install it separately (AUR
`kuna-bin`, or a release from [Noelo-Lab/kuna](https://github.com/Noelo-Lab/kuna/releases)) so
that `kuna` is on `PATH`, or set `KUNA=/path/to/kuna`. Without Kuna everything but pseudocode
works.

The Flatpak can read and write under your home folder (patched copies and match sources are
written next to the opened file, which the file chooser portal cannot grant for a single file),
use the network for debuginfod lookups, and trace the programs it starts (`--allow=devel`). Files
outside your home open through the file chooser portal, but saving a patch next to them does not
work. Local debug files are looked up in the runtime's `/usr/lib/debug`, not the host's, so
debug info for host libraries comes from debuginfod.
The Match tab needs a C compiler, which the Flatpak does not contain.

## Build

```sh
cargo run --release -p sonda-gpui -- path/to/binary     # no argument: start screen with Ctrl O
flatpak-builder --user --install --force-clean build packaging/io.github.m0rf30.Sonda.yml
```

Building needs cmake and a C++ compiler (unicorn and keystone) plus the gpui system libraries
(xkbcommon, Wayland/X11, fontconfig). `cargo test --workspace` also needs `gcc` and `readelf`.
The Flatpak manifest repackages the released Linux tarballs rather than building from source.

The design system is in [design/system/sonda/DESIGN.md](design/system/sonda/DESIGN.md).

## Licence

MIT OR Apache-2.0, see [LICENSE-MIT](LICENSE-MIT) and [LICENSE-APACHE](LICENSE-APACHE).

The Flatpak bundles the [Kuna](https://github.com/Noelo-Lab/kuna) decompiler and its processor
specifications, released under the Apache License 2.0 (copy and NOTICE installed in
`/app/share/licenses/kuna`). sonda's own code is not derived from Kuna; it runs it as a separate
program.
