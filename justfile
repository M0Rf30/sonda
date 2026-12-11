# Name of the application's binary.
name := 'sonda'
# The unique ID of the application.
appid := 'io.github.m0rf30.sonda'

# Path to root file system, which defaults to `/`.
rootdir := ''
# The prefix for the `/usr` directory.
prefix := '/usr'
# The location of the cargo target directory.
cargo-target-dir := env('CARGO_TARGET_DIR', 'target')
# Binary to install. Defaults to a `sonda` binary next to the justfile (as shipped
# in release tarballs), falling back to the cargo release build. Override with
# `just bin-src=/path/to/sonda install`.
bin-src := if path_exists(justfile_directory() / name) == 'true' { justfile_directory() / name } else { cargo-target-dir / 'release' / name }
# The sample binary of the tour: next to the justfile in release tarballs, else in the source tree.
sample-src := if path_exists(justfile_directory() / 'sample') == 'true' { justfile_directory() / 'sample' } else { justfile_directory() / 'design' / 'sample' }

# Install destinations
base-dir := absolute_path(clean(rootdir / prefix))
bin-dst := base-dir / 'bin' / name
share-dst := base-dir / 'share'
desktop-dst := share-dst / 'applications' / appid + '.desktop'
metainfo-dst := share-dst / 'metainfo' / appid + '.metainfo.xml'
icon-dst := share-dst / 'icons' / 'hicolor' / 'scalable' / 'apps' / appid + '.svg'
sample-dst := share-dst / 'sonda' / 'sample'

# Default recipe which runs `just build-release`
default: build-release

# Compiles with debug profile
build-debug *args:
    cargo build -p sonda-gpui {{args}}

# Compiles with release profile
build-release *args: (build-debug '--release' args)

# Runs a clippy check
check *args:
    cargo clippy --workspace --all-targets {{args}} -- -D warnings

# Run the application for testing purposes
run *args:
    env RUST_BACKTRACE=full cargo run --release -p sonda-gpui -- {{args}}

# Installs the binary, desktop entry, metainfo, icon and the tour's sample
install:
    install -Dm0755 {{bin-src}} {{bin-dst}}
    install -Dm0644 data/{{appid}}.desktop {{desktop-dst}}
    install -Dm0644 data/{{appid}}.metainfo.xml {{metainfo-dst}}
    install -Dm0644 data/icons/hicolor/scalable/apps/{{appid}}.svg {{icon-dst}}
    install -Dm0755 {{sample-src}}/licchk.stripped {{sample-dst}}/licchk.stripped
    install -Dm0755 {{sample-src}}/licchk {{sample-dst}}/licchk
    install -Dm0644 {{sample-src}}/licchk.c {{sample-dst}}/licchk.c

# Uninstalls installed files
uninstall:
    rm -f {{bin-dst}} {{desktop-dst}} {{metainfo-dst}} {{icon-dst}}
    rm -rf {{sample-dst}}
    -rmdir {{share-dst}}/sonda
