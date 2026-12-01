#![feature(arbitrary_self_types, ptr_metadata)]
#![deny(unsafe_op_in_unsafe_fn)]

// Panic-safety wall: a panic in a C-ABI library aborts the host process, so
// production code must stay panic-free. Tests are exempt.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::unreachable
    )
)]

use fallible_collections2::Alloc;

/// Process-wide allocator for every byte the library owns. `ares_library_init_mem`
/// replaces it; `ares_library_cleanup` restores [`Alloc::SYSTEM`].
///
/// c-ares documents `ares_library_init_mem` as not thread-safe and requires it
/// to run before any other thread starts. `ares_library_cleanup` must run after
/// all c-ares work has stopped. Mutating this static is therefore only sound
/// under that contract.
pub static mut CARES_ALLOCATOR: Alloc = Alloc::SYSTEM;

/// A small, single-threaded async runtime driven by the application's event
/// loop. See `ASYNC_RUNTIME.md` for the model and `examples/tcp_hello.rs` for
/// a full socket client.
pub mod async_runtime;
mod core;
mod ffi;
mod plugins;
#[doc(hidden)]
pub mod mem;

pub use crate::ffi::*;
