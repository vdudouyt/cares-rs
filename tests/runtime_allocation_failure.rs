//! Isolated process: changing the library allocator must not race other tests.
use cares::async_runtime::{Runtime, SpawnError};
use cares::{ares_library_cleanup, ares_library_init_mem, ARES_SUCCESS};
use std::ffi::c_void;
use std::future::pending;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};

static LIVE: AtomicUsize = AtomicUsize::new(0);
static CALLS: AtomicUsize = AtomicUsize::new(0);
static FAIL: AtomicUsize = AtomicUsize::new(usize::MAX);
static PERSISTENT: AtomicBool = AtomicBool::new(false);

fn fails() -> bool {
    let n = CALLS.fetch_add(1, SeqCst);
    n == FAIL.load(SeqCst) || (PERSISTENT.load(SeqCst) && n > FAIL.load(SeqCst))
}
unsafe extern "C" fn allocate(n: usize) -> *mut c_void {
    if fails() { return ptr::null_mut(); }
    let p = unsafe { libc::malloc(n) };
    if !p.is_null() { LIVE.fetch_add(1, SeqCst); }
    p
}
unsafe extern "C" fn resize(p: *mut c_void, n: usize) -> *mut c_void {
    if fails() { return ptr::null_mut(); }
    let out = unsafe { libc::realloc(p, n) };
    if p.is_null() && !out.is_null() { LIVE.fetch_add(1, SeqCst); }
    out
}
unsafe extern "C" fn release(p: *mut c_void) {
    if !p.is_null() { LIVE.fetch_sub(1, SeqCst); }
    unsafe { libc::free(p) };
}
fn arm(n: usize, persistent: bool) {
    CALLS.store(0, SeqCst);
    FAIL.store(n, SeqCst);
    PERSISTENT.store(persistent, SeqCst);
}

#[test]
fn construction_and_task_admission_return_oom_without_leaking() {
    assert_eq!(ares_library_init_mem(0, Some(allocate), Some(release), Some(resize)), ARES_SUCCESS);
    for persistent in [false, true] {
        let mut succeeded = false;
        for fail in 0..16 {
            arm(fail, persistent);
            let runtime = Runtime::new();
            succeeded = runtime.is_ok();
            drop(runtime);
            assert_eq!(LIVE.load(SeqCst), 0, "runtime construction allocation {fail}");
            if succeeded { break; }
        }
        assert!(succeeded);

        succeeded = false;
        for fail in 0..32 {
            arm(usize::MAX, false);
            let runtime = Runtime::new().unwrap();
            arm(fail, persistent);
            let result = runtime.spawn(pending::<()>(), |_| panic!("unpolled task callback"));
            succeeded = result.is_ok();
            if !succeeded { assert_eq!(result, Err(SpawnError::NoMemory)); }
            // Destruction must still succeed if *all* subsequent allocations fail.
            arm(0, true);
            drop(runtime);
            assert_eq!(CALLS.load(SeqCst), 0, "task destruction allocated");
            assert_eq!(LIVE.load(SeqCst), 0, "task admission allocation {fail}");
            if succeeded { break; }
        }
        assert!(succeeded);
    }
    ares_library_cleanup();
}
