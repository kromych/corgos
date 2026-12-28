//! `no_std + alloc` ELF64 loader planner, System V `auxv` stack builder,
//! jail path canonicalizer, ELF64/`nm` symbol table resolver, and Linux
//! x86-64 / AArch64 syscall ABI translation library for `posixd`.

#![cfg_attr(not(test), no_std)]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

pub mod auth;
pub mod btop;
pub mod cli_tools;
pub mod console_lock;
pub mod coredump;
pub mod editor;
pub mod elf_loader;
pub mod freebsd_abi;
pub mod exec_error;
pub mod exec_log;
pub mod limit_log;
pub mod games;
pub mod jail;
pub mod job_control;
pub mod line_edit;
pub mod linux_abi;
pub mod login_log;
pub mod pager;
pub mod pipe;
pub mod screensaver;
pub mod stack_symbols;
pub mod symtab;
pub mod terminal;
