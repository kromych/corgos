# Rust dependencies

Cargo reads registry packages from `crates/`. Each directory contains the source, notices, and checksum manifest supplied by `cargo vendor`. The local `aynid` engine lives outside that directory. The `valuable` 0.1.1 archive omits its MIT notice, so [a copy](licenses/valuable-0.1.1-LICENSE) comes from the [upstream revision recorded in the package](https://github.com/tokio-rs/valuable/blob/9efc29b6e58cef28f6566a47aa7e142a55fead77/LICENSE).

## Refresh the sources

From the repository root, use a temporary working directory for the online update so Cargo reads the registry without the local source override. Review the lockfile before replacing the generated tree. For a single crate, add `-p NAME` to `cargo update`.

```sh
root="$PWD"
scratch="$(mktemp -d)"
(cd "$scratch" && cargo update --manifest-path "$root/Cargo.toml")
rmdir "$scratch"
git diff -- Cargo.lock
```

After reviewing the changes, run the following commands from the repository root. The refresh script removes an SSH private key shipped as test data in `pem-rfc7468` 1.0.0. Its line-width test uses inert text with the same wrapping. Only the test and its file checksums change. The library code and registry archive checksum stay intact.

```sh
python3 tools/vendor_crates.py
python3 tools/gate.py --mode commit
git add Cargo.lock vendor/crates
```

Commit manifest changes and any additional notices with the corresponding update. To confirm that a checkout needs no registry cache, run the gate with `CARGO_HOME` set to an empty directory and the Rust toolchain already installed.
