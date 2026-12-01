//! Upstream c-ares refcounts `ares_library_init`/`ares_library_cleanup` and
//! reverts the memory callbacks only at the *final* cleanup. cares-rs used to
//! reset them on every cleanup, so a nested init/cleanup pair — an
//! upstream-supported pattern — left objects allocated with the caller's
//! callbacks being freed through the system allocator: a cross-allocator
//! free.
//!
//! One test/process: the allocation callbacks are library-wide.

use std::ffi::{c_int, c_void};
use std::ptr;
use std::sync::atomic::{AtomicUsize, Ordering};

use cares::*;

const ARES_SUCCESS: c_int = 0;

static LIVE: AtomicUsize = AtomicUsize::new(0);

unsafe extern "C" fn allocate(size: usize) -> *mut c_void {
    let p = unsafe { libc::malloc(size) };
    if !p.is_null() {
        LIVE.fetch_add(1, Ordering::SeqCst);
    }
    p
}

unsafe extern "C" fn release(p: *mut c_void) {
    if !p.is_null() {
        LIVE.fetch_sub(1, Ordering::SeqCst);
    }
    unsafe { libc::free(p) };
}

unsafe extern "C" fn resize(p: *mut c_void, size: usize) -> *mut c_void {
    let out = unsafe { libc::realloc(p, size) };
    if p.is_null() && !out.is_null() {
        LIVE.fetch_add(1, Ordering::SeqCst);
    }
    out
}

#[test]
fn nested_init_cleanup_keeps_custom_callbacks_until_the_final_cleanup() {
    assert_eq!(
        ares_library_init_mem(0, Some(allocate), Some(release), Some(resize)),
        ARES_SUCCESS
    );

    // A nested init: the library must stay initialized (upstream refcount).
    assert_eq!(ares_library_init(0), ARES_SUCCESS);
    // Upstream reports a status code, not a boolean, and only tracks the state
    // on Windows; everywhere else this is always ARES_SUCCESS.
    assert_eq!(ares_library_initialized(), ARES_SUCCESS);

    // Channel storage is allocated through the caller's callbacks.
    let mut channel: Channel = ptr::null_mut();
    assert_eq!(unsafe { ares_init(&mut channel) }, ARES_SUCCESS);
    assert!(LIVE.load(Ordering::SeqCst) > 0, "channel storage must use the callbacks");

    // A cleanup inside the nested pair is NOT the final one: the custom
    // callbacks must remain installed, so destroying the channel still frees
    // through them (before the fix the reset to the system allocator made
    // this counter drift — the cross-allocator free).
    ares_library_cleanup();
    assert_eq!(ares_library_initialized(), ARES_SUCCESS);
    unsafe { ares_destroy(channel) };
    assert_eq!(LIVE.load(Ordering::SeqCst), 0, "frees after a nested cleanup must stay on the custom callbacks");

    // The final cleanup reverts to the system callbacks: storage allocated
    // afterwards no longer reaches the counting callbacks.
    ares_library_cleanup();
    assert_eq!(ares_library_initialized(), ARES_SUCCESS);
    let mut channel: Channel = ptr::null_mut();
    assert_eq!(unsafe { ares_init(&mut channel) }, ARES_SUCCESS);
    assert_eq!(LIVE.load(Ordering::SeqCst), 0, "final cleanup must restore the system callbacks");
    unsafe { ares_destroy(channel) };

    // An unpaired extra cleanup is a no-op (also: no refcount underflow).
    ares_library_cleanup();
    assert_eq!(ares_library_initialized(), ARES_SUCCESS);
}
