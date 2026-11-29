//! Library-local allocation built on `fallible_collections2`.
//!
//! Every container stores the [`Alloc`] it was created with, so a block is
//! always freed through the callbacks that allocated it. `ares_library_init_mem`
//! changes the default used by *new* containers; existing containers keep their
//! original allocator.
//!
//! Resolver code uses the fallible `Vec`/`String`/`Rc` collections directly;
//! allocation failures propagate to the C boundary as `ARES_ENOMEM`.
use std::ffi::c_void;
use std::ptr::{self, NonNull};
use std::sync::atomic::{AtomicUsize, Ordering};

use fallible_collections2 as fc;

mod containers;
mod task;
mod waker;
pub(crate) use containers::{hash_map, hash_set, HashMap, HashSet};
pub(crate) use task::Task;
pub(crate) use waker::ReadyFlag;

/// Outstanding `ares_library_init` calls (upstream's init refcount): the
/// allocator reverts to the system callbacks only when the *final*
/// `ares_library_cleanup` runs, so nested init/cleanup pairs cannot strand
/// allocations made with the caller's callbacks. The count is atomic so
/// `ares_library_initialized` can read it, but init/cleanup themselves remain
/// non-thread-safe (upstream contract).
static INIT_DEPTH: AtomicUsize = AtomicUsize::new(0);

pub(crate) type Malloc = unsafe extern "C" fn(usize) -> *mut c_void;
pub(crate) type Free = unsafe extern "C" fn(*mut c_void);
pub(crate) type Realloc = unsafe extern "C" fn(*mut c_void, usize) -> *mut c_void;

pub(crate) fn allocator() -> fc::Alloc {
    // SAFETY: c-ares requires init/cleanup to happen before/after all other
    // threads. Initialization is therefore ordered before every read, and the
    // static is not mutated while allocations are in flight.
    unsafe { crate::CARES_ALLOCATOR }
}

fn alloc() -> fc::Alloc { allocator() }

pub(crate) fn init(malloc: Option<Malloc>, free: Option<Free>, realloc: Option<Realloc>) {
    let prev = INIT_DEPTH.fetch_add(1, Ordering::AcqRel);
    if prev == usize::MAX {
        // Counter overflow (Arc semantics): not OOM, and cannot result from
        // paired calls. Abort rather than alias the depth.
        std::process::abort();
    }
    // SAFETY: see `CARES_ALLOCATOR`; c-ares documents this as not thread-safe
    // and requires it before any other thread starts.
    let state = unsafe { crate::CARES_ALLOCATOR };
    let m = malloc.unwrap_or_else(|| state.malloc_fn());
    let r = realloc.unwrap_or_else(|| state.realloc_fn());
    let f = free.unwrap_or_else(|| state.free_fn());
    // SAFETY: as above.
    unsafe { crate::CARES_ALLOCATOR = fc::Alloc::new(m, r, f) };
}

pub(crate) fn cleanup() {
    if INIT_DEPTH.load(Ordering::Acquire) == 0 {
        // An unpaired cleanup must not touch the allocator (the library is
        // not initialized); it also guards the counter against underflow.
        return;
    }
    let prev = INIT_DEPTH.fetch_sub(1, Ordering::AcqRel);
    if prev == 1 {
        // The final cleanup: all c-ares work has stopped, so the system
        // callbacks are restored.
        // SAFETY: see `CARES_ALLOCATOR`.
        unsafe { crate::CARES_ALLOCATOR = fc::Alloc::SYSTEM };
    }
}

/// Whether at least one `ares_library_init` is outstanding.
pub(crate) fn initialized() -> bool {
    INIT_DEPTH.load(Ordering::Acquire) > 0
}

pub(crate) fn malloc(size: usize) -> *mut c_void {
    if size == 0 || size > isize::MAX as usize { return ptr::null_mut(); }
    unsafe { alloc().alloc(size) }
}

pub(crate) unsafe fn free(ptr: *mut c_void) {
    if !ptr.is_null() {
        unsafe { alloc().dealloc(ptr) };
    }
}

pub(crate) type Owned<T> = fc::Box<T>;
pub type Rc<T> = fc::Rc<T>;
pub type Weak<T> = fc::Weak<T>;

pub fn rc<T>(value: T) -> Result<Rc<T>, NoMemory> {
    Rc::new_in(value, alloc()).map_err(|_| NoMemory)
}

/// Coerce a sized `Rc<T>` to an unsized `Rc<U>` while preserving its allocator.
pub(crate) unsafe fn rc_unsize<T, U: ?Sized>(
    rc: Rc<T>,
    coerce: impl FnOnce(*const T) -> *const U,
) -> Rc<U> {
    let (ptr, a) = Rc::into_raw_with_allocator(rc);
    unsafe { Rc::from_raw_in(coerce(ptr), a) }
}

pub(crate) fn rc_socket_rc<T>(value: Rc<T>) -> Rc<dyn crate::async_runtime::socket::Socket>
where T: crate::async_runtime::socket::Socket + 'static {
    unsafe { rc_unsize(value, |p| p as *const dyn crate::async_runtime::socket::Socket) }
}

pub(crate) fn rc_socket<T>(value: T) -> Result<Rc<dyn crate::async_runtime::socket::Socket>, NoMemory>
where T: crate::async_runtime::socket::Socket + 'static {
    Ok(rc_socket_rc(rc(value)?))
}

#[cfg(test)]
pub(crate) fn rc_factory<T>(value: T) -> Result<Rc<dyn crate::async_runtime::socket::SocketFactory>, NoMemory>
where T: crate::async_runtime::socket::SocketFactory + 'static {
    Ok(rc_factory_rc(rc(value)?))
}

pub(crate) fn rc_factory_rc<T>(value: Rc<T>) -> Rc<dyn crate::async_runtime::socket::SocketFactory>
where T: crate::async_runtime::socket::SocketFactory + 'static {
    unsafe { rc_unsize(value, |p| p as *const dyn crate::async_runtime::socket::SocketFactory) }
}

pub(crate) fn rc_plugin<T>(value: T) -> Result<Rc<dyn crate::plugins::Plugin>, NoMemory>
where T: crate::plugins::Plugin + 'static {
    Ok(unsafe { rc_unsize(rc(value)?, |p| p as *const dyn crate::plugins::Plugin) })
}

pub(crate) fn boxed<T>(value: T) -> Result<Owned<T>, NoMemory> {
    fc::Box::new_in(value, alloc()).map_err(|_| NoMemory)
}

/// Allocate a C-owned value; unlike a bare pointer conversion, report failure.
pub(crate) fn new_raw<T>(value: T) -> Result<*mut T, NoMemory> {
    into_raw(boxed(value)?)
}

/// Initialize already-admitted storage without moving a callback into a
/// fallible operation. Dropping uninitialized storage never drops a `T`.
pub(crate) fn initialize<T>(storage: Owned<std::mem::MaybeUninit<T>>, value: T) -> Owned<T> {
    let (ptr, a) = fc::Box::into_raw_with_allocator(storage);
    unsafe {
        ptr.cast::<T>().write(value);
        fc::Box::from_raw_in(ptr.cast::<T>(), a)
    }
}

/// Ownership header stored immediately before a C-owned value. It carries the
/// allocator that created the block, so freeing never depends on the current
/// global default.
#[repr(C)]
struct RawHeader {
    base: *mut u8,
    alloc: fc::Alloc,
}

/// Transfer a Box to an owning C handle. Pair with `drop_box`, never libc::free.
/// A failed transfer drops the still-owned value and reports OOM.
pub(crate) fn into_raw<T: ?Sized>(value: Owned<T>) -> Result<*mut T, NoMemory> {
    let (ptr, a) = fc::Box::into_raw_with_allocator(value);
    let layout = unsafe { std::alloc::Layout::for_value_raw(ptr as *const T) };
    let meta = ptr::metadata(ptr as *const T);
    let align = layout.align().max(std::mem::align_of::<RawHeader>());
    let header = std::mem::size_of::<RawHeader>();
    let Some(total) = header
        .checked_add(align - 1)
        .and_then(|n| n.checked_add(layout.size().max(1)))
    else {
        unsafe { drop(fc::Box::from_raw_in(ptr, a)) };
        return Err(NoMemory);
    };
    let base = unsafe { a.alloc(total) }.cast::<u8>();
    if base.is_null() {
        unsafe { drop(fc::Box::from_raw_in(ptr, a)) };
        return Err(NoMemory);
    }
    let data = unsafe { base.add(header).add((base.add(header) as usize).wrapping_neg() & (align - 1)) };
    unsafe {
        ptr::write_unaligned(
            data.sub(header).cast::<RawHeader>(),
            RawHeader { base, alloc: a },
        );
        ptr::copy_nonoverlapping(ptr as *const u8, data, layout.size());
        a.dealloc_layout(NonNull::new_unchecked(ptr as *mut u8), layout);
    }
    Ok(ptr::from_raw_parts_mut::<T>(data, meta))
}

pub(crate) unsafe fn drop_box<T: ?Sized>(ptr: *mut T) {
    if ptr.is_null() {
        return;
    }
    let header = unsafe {
        ptr::read_unaligned(
            (ptr as *mut u8)
                .sub(std::mem::size_of::<RawHeader>())
                .cast::<RawHeader>(),
        )
    };
    unsafe { ptr::drop_in_place(ptr) };
    unsafe { header.alloc.dealloc(header.base.cast()) };
}

#[derive(Clone, Copy, Debug)]
pub struct NoMemory;

impl From<NoMemory> for crate::core::AresError {
    fn from(_: NoMemory) -> Self { crate::ffi::error::ARES_ENOMEM.into() }
}
impl From<NoMemory> for i32 {
    fn from(_: NoMemory) -> Self { crate::ffi::error::ARES_ENOMEM }
}
impl From<NoMemory> for std::io::Error {
    fn from(_: NoMemory) -> Self { std::io::ErrorKind::OutOfMemory.into() }
}

impl From<fc::ReserveError> for NoMemory {
    fn from(_: fc::ReserveError) -> Self { NoMemory }
}
impl From<fc::VecError> for NoMemory {
    fn from(_: fc::VecError) -> Self { NoMemory }
}
impl From<fc::StringError> for NoMemory {
    fn from(_: fc::StringError) -> Self { NoMemory }
}

/// Fallible vector/string aliases. All allocation uses the library allocator;
/// callers use the `*_in` constructors and propagate allocation failures.
pub type Vec<T> = fc::Vec<T>;
pub(crate) type String = fc::String;

/// DNS wire buffers use the same callback-backed storage as every other
/// container.
pub(crate) type ByteBuf = Vec<u8>;

/// An empty vector using the current library allocator.
pub(crate) fn empty_vec<T>() -> Vec<T> { Vec::new_in(allocator()) }

/// Copy a slice into a vector using the current library allocator.
pub(crate) fn vec_from_slice<T: Clone>(data: &[T]) -> Result<Vec<T>, fc::ReserveError> {
    Vec::from_slice_in(data, allocator())
}

/// Collect an iterator into a vector using the current library allocator.
pub(crate) fn collect_vec<T, I>(iter: I) -> Result<Vec<T>, fc::ReserveError>
where
    I: IntoIterator<Item = T>,
{
    Vec::from_iter_in(iter, allocator())
}

/// Build a vector from an array using the current library allocator.
pub(crate) fn vec_from_array<T, const N: usize>(data: [T; N]) -> Result<Vec<T>, fc::ReserveError> {
    Vec::from_array_in(data, allocator())
}

/// An empty string using the current library allocator.
pub(crate) fn string() -> String { String::new_in(allocator()) }

/// An owned copy of `s` using the current library allocator.
pub(crate) fn string_from(s: &str) -> Result<String, fc::ReserveError> {
    String::from_str_in(s, allocator())
}

/// Lossy UTF-8 conversion to an owned string.
pub(crate) fn string_from_utf8_lossy(bytes: &[u8]) -> Result<String, fc::ReserveError> {
    match String::from_utf8_lossy(bytes, allocator())? {
        fc::Cow::Borrowed(s) => String::from_str_in(s, allocator()),
        fc::Cow::Owned(s) => Ok(s),
    }
}

/// Collect characters into a string using the current library allocator.
pub(crate) fn collect_string<I>(iter: I) -> Result<String, fc::ReserveError>
where
    I: IntoIterator<Item = char>,
{
    String::from_chars_in(iter, allocator())
}

/// Byte-buffer writes for DNS serialization. Every write can allocate.
#[allow(dead_code)]
pub(crate) trait BufMut {
    fn put_u8(&mut self, value: u8) -> Result<(), fc::ReserveError>;
    fn put_u16(&mut self, value: u16) -> Result<(), fc::ReserveError>;
    fn put_slice(&mut self, bytes: &[u8]) -> Result<(), fc::ReserveError>;
}
impl BufMut for Vec<u8> {
    fn put_u8(&mut self, value: u8) -> Result<(), fc::ReserveError> { self.push(value) }
    fn put_u16(&mut self, value: u16) -> Result<(), fc::ReserveError> {
        self.extend_from_slice(&value.to_be_bytes())
    }
    fn put_slice(&mut self, bytes: &[u8]) -> Result<(), fc::ReserveError> {
        self.extend_from_slice(bytes)
    }
}

#[cfg(test)]
macro_rules! vec {
    () => { $crate::mem::empty_vec() };
    ($value:expr; $count:expr) => {{
        let mut out = $crate::mem::empty_vec();
        out.resize($count, $value).expect("vec! resize");
        out
    }};
    ($($value:expr),+ $(,)?) => {
        $crate::mem::vec_from_array([$($value),+]).expect("vec! allocation")
    };
}
#[cfg(test)]
pub(crate) use vec;

pub(crate) fn join<S: AsRef<str>>(
    parts: &[S],
    separator: &str,
) -> Result<String, fc::ReserveError> {
    let mut out = string();
    for (i, part) in parts.iter().enumerate() {
        if i != 0 { out.push_str(separator)?; }
        out.push_str(part.as_ref())?;
    }
    Ok(out)
}

#[derive(Debug)]
pub(crate) struct CString { ptr: NonNull<u8>, len: usize, alloc: fc::Alloc }
impl CString {
    pub(crate) fn from_string(s: &str) -> Result<Self, crate::core::AresError> {
        Self::new(s.as_bytes())
    }
    pub(crate) fn try_clone(&self) -> Result<Self, crate::core::AresError> {
        Self::new(self.as_bytes())
    }
    pub(crate) fn new(bytes: impl AsRef<[u8]>) -> Result<Self, crate::core::AresError> {
        let bytes = bytes.as_ref();
        if bytes.contains(&0) { return Err(crate::ffi::error::ARES_EBADRESP.into()); }
        let len = bytes.len();
        let size = len.checked_add(1).filter(|&n| n <= isize::MAX as usize).ok_or(NoMemory)?;
        let a = alloc();
        let ptr = NonNull::new(unsafe { a.alloc(size).cast::<u8>() }).ok_or(NoMemory)?;
        unsafe {
            ptr::copy_nonoverlapping(bytes.as_ptr(), ptr.as_ptr(), len);
            ptr.as_ptr().add(len).write(0);
        }
        Ok(Self { ptr, len, alloc: a })
    }
    pub(crate) fn as_c_str(&self) -> &std::ffi::CStr { self }
    pub(crate) fn as_bytes(&self) -> &[u8] { self.to_bytes() }
    pub(crate) fn into_raw(self) -> *mut std::ffi::c_char {
        std::mem::ManuallyDrop::new(self).ptr.as_ptr().cast()
    }
    pub(crate) unsafe fn from_raw(ptr: *mut std::ffi::c_char) -> Self {
        let bytes = unsafe { std::ffi::CStr::from_ptr(ptr) }.to_bytes();
        Self { ptr: unsafe { NonNull::new_unchecked(ptr) }.cast(), len: bytes.len(), alloc: alloc() }
    }
}
impl std::ops::Deref for CString {
    type Target = std::ffi::CStr;
    fn deref(&self) -> &Self::Target {
        unsafe { std::ffi::CStr::from_bytes_with_nul_unchecked(std::slice::from_raw_parts(self.ptr.as_ptr(), self.len + 1)) }
    }
}
impl Drop for CString {
    fn drop(&mut self) { unsafe { self.alloc.dealloc(self.ptr.as_ptr().cast()) }; }
}
