//! Topological source-build orchestrator for `git` (`/bin/buildgit`).
//!
//! Orders `GIT_SOURCE_DAG` (`expat -> zlib -> openssl -> curl -> pcre2 -> git`)
//! with `corgos_abi::toposort::topo_sort`, fetches and extracts source tarballs
//! via `/bin/pkgget`, and builds each package inside the `/linux` chroot jail.
//! Pass `--plan` to print the build order or `--verify` to check the installed git.
//!
//! Known limitations:
//! - Requires a Linux C/Rust toolchain already installed under `/linux` (e.g.,
//!   via `pkgget --deb-profile toolchain`).
//! - Tracks completed packages with stamp files under `/linux/var/lib/corgos-build/`
//!   and does not invalidate them when configure flags change.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::{format, vec::Vec};
use corgos_abi::boot::is_x86_64_arch;
use corgos_abi::posix::{EINTR, O_CREAT, O_TRUNC, O_WRONLY};
use corgos_abi::toposort::{topo_sort, BuildSystem, GIT_SOURCE_DAG, MAX_PACKAGES};
use libcorgo::sys;
use libposix::{self as posix, pprintln};

fn run_cmd(path: &str, args: &[&str]) -> i32 {
    let pid = posix::fork();
    if pid < 0 {
        return 1;
    }
    if pid == 0 {
        posix::execve(path, args);
        posix::exit(127);
    }
    loop {
        match posix::waitpid(pid, 0) {
            Err(e) if e == -EINTR => continue,
            Ok((child, status)) if child == pid as u32 && status & 0xff == 0 => {
                return (status >> 8) & 0xff;
            }
            _ => return 1,
        }
    }
}

fn run_in_jail(cmd: &str) -> i32 {
    run_cmd("/linux/bin/sh", &["/bin/sh", "-c", cmd])
}

fn verify_git() {
    if run_in_jail("/usr/local/bin/git --version") != 0 {
        pprintln!("[buildgit] ERROR: installed git failed verification");
        posix::exit(7);
    }
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let argv = posix::read_args(arg0);
    let args: Vec<_> = argv.iter().skip(1).map(|arg| arg.as_str()).collect();
    let plan_only = match args.as_slice() {
        [] => false,
        ["--plan"] => true,
        ["--verify"] => {
            verify_git();
            posix::exit(0);
        }
        [op @ "--fetch", src, flag @ "-o", dst] | [op @ "--untar", src, flag @ "-C", dst] => {
            posix::exit(run_cmd("/bin/pkgget", &["pkgget", op, src, flag, dst]));
        }
        _ => {
            pprintln!("usage: buildgit [--plan | --verify | --fetch URL -o OUT | --untar ARCHIVE -C DIR]");
            posix::exit(2);
        }
    };

    let mut order = [0usize; MAX_PACKAGES];
    let count = match topo_sort(GIT_SOURCE_DAG, &mut order) {
        Ok(n) => n,
        Err(e) => {
            pprintln!("[buildgit] ERROR: dependency DAG invalid: {:?}", e);
            posix::exit(1);
        }
    };

    pprintln!("=== CorgOS Self-Hosting Git Build Orchestrator (Topological Order) ===");
    for step in 0..count {
        let pkg = GIT_SOURCE_DAG[order[step]];
        pprintln!(
            "  [{}/{}] {}-{} (deps={:?}) <- {}",
            step + 1,
            count,
            pkg.name,
            pkg.version,
            pkg.deps,
            pkg.url
        );
    }

    if plan_only {
        let mut seq = alloc::string::String::new();
        for step in 0..count {
            if step > 0 {
                seq.push_str(" -> ");
            }
            seq.push_str(GIT_SOURCE_DAG[order[step]].name);
        }
        pprintln!("TOPO_ORDER: {seq}");
        posix::exit(0);
    }

    // Verify required jailed toolchain binaries exist under `/linux`.
    let required = [
        "/linux/bin/sh",
        "/linux/usr/bin/make",
        "/linux/usr/bin/gcc",
        "/linux/usr/bin/g++",
        "/linux/usr/bin/clang",
        "/linux/usr/bin/rustc",
    ];
    let mut missing = 0usize;
    for tool in required {
        if posix::stat(tool).is_err() {
            pprintln!("[buildgit] missing jailed toolchain binary: {tool}");
            missing += 1;
        }
    }
    if missing > 0 {
        pprintln!(
            "[buildgit] Toolchain not installed yet ({missing} tools missing).\n\
             Run inside CorgOS:\n  pkgget --deb-profile toolchain"
        );
        posix::exit(2);
    }

    let info = sys::sysinfo().unwrap_or_default();
    let openssl_target = if is_x86_64_arch(info.arch) {
        "linux-x86_64"
    } else {
        "linux-aarch64"
    };

    let _ = posix::mkdir("/linux/src", 0o755);
    let _ = posix::mkdir("/linux/var/lib/corgos-build", 0o755);

    for step in 0..count {
        let pkg = GIT_SOURCE_DAG[order[step]];
        let done_stamp = format!("/linux/var/lib/corgos-build/{}-{}.built", pkg.name, pkg.version);
        if posix::stat(&done_stamp).is_ok_and(|s| s.st_size == 3)
            && posix::read_file_bytes(&done_stamp).as_deref() == Ok(b"ok\n")
        {
            if pkg.name == "git" {
                verify_git();
            }
            pprintln!("[buildgit] [{}/{}] {}-{} already built (cached)", step + 1, count, pkg.name, pkg.version);
            continue;
        }

        let tarball_host = format!("/linux/src/{}-{}.tar.gz", pkg.name, pkg.version);
        let srcdir_virt = format!("/src/{}-{}", pkg.name, pkg.version);
        let srcdir_host = format!("/linux/src/{}-{}", pkg.name, pkg.version);

        if posix::stat(&tarball_host).is_err() {
            pprintln!("[buildgit] [{}/{}] Downloading {}...", step + 1, count, pkg.url);
            let dl_rc = run_cmd("/bin/pkgget", &["pkgget", "--fetch", pkg.url, "-o", &tarball_host]);
            if dl_rc != 0 {
                pprintln!("[buildgit] pkgget --fetch failed (rc={dl_rc}) for {}", pkg.name);
                posix::exit(3);
            }
        }
        if posix::stat(&srcdir_host).is_err() {
            pprintln!("[buildgit] [{}/{}] Unpacking {}...", step + 1, count, tarball_host);
            let ex_rc = run_cmd("/bin/pkgget", &["pkgget", "--untar", &tarball_host, "-C", "/linux/src"]);
            if ex_rc != 0 {
                pprintln!("[buildgit] pkgget --untar failed (rc={ex_rc}) for {}", pkg.name);
                posix::exit(4);
            }
        }

        let env_hdr = "export PATH=/usr/local/bin:/usr/bin:/bin \
            PKG_CONFIG_PATH=/usr/local/lib/pkgconfig \
            CPPFLAGS='-I/usr/local/include' \
            LDFLAGS='-L/usr/local/lib -Wl,-rpath,/usr/local/lib' \
            CC=gcc";
        let build_cmd = match pkg.build_system {
            BuildSystem::ConfigureMake => match pkg.name {
                "zlib" => format!(
                    "{env_hdr} && cd {srcdir_virt} && ./configure --prefix=/usr/local && make -j4 && make install"
                ),
                "curl" => format!(
                    "{env_hdr} && cd {srcdir_virt} && ./configure --prefix=/usr/local --with-openssl=/usr/local --with-zlib=/usr/local --without-libpsl --disable-ldap --disable-ldaps --disable-manual && make -j4 && make install"
                ),
                _ => format!(
                    "{env_hdr} && cd {srcdir_virt} && ./configure --prefix=/usr/local --disable-shared && make -j4 && make install"
                ),
            },
            BuildSystem::OpenSslPerl => format!(
                "{env_hdr} && cd {srcdir_virt} && perl ./Configure {openssl_target} --prefix=/usr/local --libdir=lib no-tests no-docs no-async && make -j4 && make install_sw"
            ),
            BuildSystem::GitMakefile => format!(
                "{env_hdr} && cd {srcdir_virt} && make -j4 prefix=/usr/local \
                 CURLDIR=/usr/local OPENSSLDIR=/usr/local EXPATDIR=/usr/local ZLIB_PATH=/usr/local \
                 USE_LIBPCRE2=YesPlease LIBPCREDIR=/usr/local \
                 NO_PERL=YesPlease NO_TCLTK=YesPlease NO_GETTEXT=YesPlease NO_PYTHON=YesPlease \
                 install"
            ),
        };
        pprintln!("[buildgit] [{}/{}] Building {}-{} inside /linux jail...", step + 1, count, pkg.name, pkg.version);
        let rc = run_in_jail(&build_cmd);
        if rc != 0 {
            pprintln!("[buildgit] ERROR: build failed (rc={rc}) for {}-{}", pkg.name, pkg.version);
            let _ = posix::sync();
            posix::exit(6);
        }
        if pkg.name == "git" {
            verify_git();
        }
        let fd = posix::open(&done_stamp, O_CREAT | O_WRONLY | O_TRUNC, 0o644);
        let written = fd >= 0 && posix::write(fd, b"ok\n") == 3;
        if fd < 0 || posix::close(fd) != 0 || !written || posix::sync() != 0 {
            pprintln!("[buildgit] cannot save {done_stamp}");
            posix::exit(5);
        }
        pprintln!("[buildgit] [{}/{}] SUCCESS: {}-{} installed to /usr/local!", step + 1, count, pkg.name, pkg.version);
    }

    pprintln!("[buildgit] ALL {count} PACKAGES BUILT FROM SOURCE!");
    posix::exit(0);
}
