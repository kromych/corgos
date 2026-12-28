//! Explicit-state protocol models and production-code verification suites.

pub mod asid_allocator;
pub mod capability_system;
#[cfg(test)]
mod console;
pub mod cow_refcount;
pub mod daemon_supervision;
pub mod elf_layout;
pub mod event_driver_ring;
#[cfg(test)]
mod filesystem;
pub mod fork;
pub mod jail_path;
#[cfg(test)]
mod matrix_call;
#[cfg(test)]
mod matrix_capture;
pub mod microkernel_ipc;
#[cfg(test)]
mod network;
#[cfg(test)]
mod nvme_completions;
pub mod pack_publication;
pub mod page_allocator;
pub mod percpu_scheduler;
#[cfg(test)]
mod stack_retirement;
#[cfg(test)]
mod syscall_roles;
pub mod thread_reclaim;
pub mod tmux;
pub mod topo_deps;

pub mod crash_archive;
pub mod ref_publication;
