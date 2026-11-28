//! Library-local allocation built on `fallible_collections2`.
//!
//! Every container stores the [`Alloc`] it was created with, so a block is
//! always freed through the callbacks that allocated it. `ares_library_init_mem`
//! changes the default used by *new* containers; existing containers keep their
//! original allocator.
//!
//! Resolver code uses the infallible `Vec`/`String`/`Rc` wrappers (an allocation
//! failure aborts, like std). The C boundary uses `FallibleVec`/`FallibleString`
//! and `boxed` so OOM becomes `ARES_ENOMEM`.
use std::ffi::c_void;
use std::ptr::{self, NonNull};
use std::sync::Mutex;

use fallible_collections2 as fc;

mod containers;
mod task;
mod waker;
pub(crate) use containers::{HashMap, HashSet};
pub(crate) use task::Task;
pub(crate) use waker::ReadyFlag;

pub(crate) type Malloc = unsafe extern "C" fn(usize) -> *mut c_void;
pub(crate) type Free = unsafe extern "C" fn(*mut c_void);
pub(crate) type Realloc = unsafe extern "C" fn(*mut c_void, usize) -> *mut c_void;

pub(crate) fn allocator() -> fc::Alloc {
    *crate::CARES_ALLOCATOR
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn alloc() -> fc::Alloc { allocator() }

#[cold]
#[track_caller]
fn oom() -> ! {
    std::process::abort()
}

#[track_caller]
fn reserve<T>(r: Result<T, fc::ReserveError>) -> T {
    r.unwrap_or_else(|_| oom())
}

pub(crate) fn init(malloc: Option<Malloc>, free: Option<Free>, realloc: Option<Realloc>) {
    let mut state = crate::CARES_ALLOCATOR
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let m = malloc.unwrap_or_else(|| state.malloc_fn());
    let r = realloc.unwrap_or_else(|| state.realloc_fn());
    let f = free.unwrap_or_else(|| state.free_fn());
    *state = fc::Alloc::new(m, r, f);
    drop(state);
    let mut inits = crate::CARES_ALLOCATOR_INITS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    *inits = inits.saturating_add(1);
}

pub(crate) fn cleanup() {
    let mut inits = crate::CARES_ALLOCATOR_INITS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if *inits == 0 {
        return;
    }
    *inits -= 1;
    if *inits == 0 {
        drop(inits);
        *crate::CARES_ALLOCATOR
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = fc::Alloc::SYSTEM;
    }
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

/// Coerce a sized box to an unsized box while preserving its allocator.
pub(crate) unsafe fn box_unsize<T, U: ?Sized>(
    value: Owned<T>,
    coerce: impl FnOnce(*mut T) -> *mut U,
) -> Owned<U> {
    let (ptr, a) = fc::Box::into_raw_with_allocator(value);
    unsafe { fc::Box::from_raw_in(coerce(ptr), a) }
}

pub(crate) fn rc_socket_rc<T>(value: Rc<T>) -> Rc<dyn crate::async_runtime::socket::Socket>
where T: crate::async_runtime::socket::Socket + 'static {
    unsafe { rc_unsize(value, |p| p as *const dyn crate::async_runtime::socket::Socket) }
}

pub(crate) fn rc_socket<T>(value: T) -> Result<Rc<dyn crate::async_runtime::socket::Socket>, NoMemory>
where T: crate::async_runtime::socket::Socket + 'static {
    Ok(rc_socket_rc(rc(value)?))
}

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

/// A vector for operations that must report allocation failure to C callers.
#[derive(Debug)]
pub(crate) struct FallibleVec<T>(fc::Vec<T>);
impl<T> Default for FallibleVec<T> { fn default() -> Self { Self::new() } }
impl<T> FallibleVec<T> {
    pub(crate) fn new() -> Self { Self(fc::Vec::new_in(alloc())) }
    pub(crate) fn reserve(&mut self, n: usize) -> Result<(), NoMemory> {
        self.0.reserve(n).map_err(|_| NoMemory)
    }
    pub(crate) fn push(&mut self, value: T) -> Result<(), NoMemory> {
        self.0.push(value).map_err(|_| NoMemory)
    }
    pub(crate) fn extend_from_slice(&mut self, data: &[T]) -> Result<(), NoMemory> where T: Copy {
        self.0.extend_from_slice(data).map_err(|_| NoMemory)
    }
    pub(crate) fn copy_from(data: &[T]) -> Result<Self, NoMemory> where T: Copy {
        fc::Vec::from_slice_in(data, alloc()).map(Self).map_err(|_| NoMemory)
    }
    pub(crate) fn swap_remove(&mut self, index: usize) -> T {
        self.0.swap_remove(index).unwrap_or_else(|_| oom())
    }
    pub(crate) fn remove(&mut self, index: usize) -> T {
        self.0.remove(index).unwrap_or_else(|_| oom())
    }
    pub(crate) fn retain(&mut self, f: impl FnMut(&T) -> bool) { self.0.retain(f); }
    pub(crate) fn as_slice(&self) -> &[T] { self.0.as_slice() }
}
impl<T> From<FallibleVec<T>> for Vec<T> {
    fn from(value: FallibleVec<T>) -> Self { Self(value.0) }
}
impl<T> std::ops::Deref for FallibleVec<T> {
    type Target = [T];
    fn deref(&self) -> &[T] { self.0.as_slice() }
}
impl<T> std::ops::DerefMut for FallibleVec<T> {
    fn deref_mut(&mut self) -> &mut [T] { self.0.as_mut_slice() }
}
impl<T> IntoIterator for FallibleVec<T> {
    type Item = T;
    type IntoIter = <fc::Vec<T> as IntoIterator>::IntoIter;
    fn into_iter(self) -> Self::IntoIter { <fc::Vec<T> as IntoIterator>::into_iter(self.0) }
}
impl<'a, T> IntoIterator for &'a FallibleVec<T> {
    type Item = &'a T;
    type IntoIter = std::slice::Iter<'a, T>;
    fn into_iter(self) -> Self::IntoIter { self.iter() }
}
impl<'a, T> IntoIterator for &'a mut FallibleVec<T> {
    type Item = &'a mut T;
    type IntoIter = std::slice::IterMut<'a, T>;
    fn into_iter(self) -> Self::IntoIter { self.iter_mut() }
}

/// Ordinary collections use the c-ares callbacks without fallible plumbing.
/// Like std's containers, an allocation failure aborts the process.
pub struct Vec<T>(fc::Vec<T>);
impl<T> Default for Vec<T> { fn default() -> Self { Self::new() } }
impl<T: Clone> Clone for Vec<T> {
    fn clone(&self) -> Self { reserve(self.0.clone_in(alloc())).into() }
}
impl<T> From<fc::Vec<T>> for Vec<T> { fn from(value: fc::Vec<T>) -> Self { Self(value) } }
impl<T> Vec<T> {
    pub(crate) fn new() -> Self { Self(fc::Vec::new_in(alloc())) }
    pub(crate) fn with_capacity(n: usize) -> Self {
        Self(reserve(fc::Vec::with_capacity_in(n, alloc())))
    }
    pub(crate) fn from_slice(data: &[T]) -> Self where T: Clone {
        Self(reserve(fc::Vec::from_slice_in(data, alloc())))
    }
    pub(crate) fn into_boxed_slice(self) -> Owned<[T]> {
        reserve(self.0.into_boxed_slice())
    }
    pub(crate) unsafe fn from_raw_parts(ptr: *mut T, len: usize, capacity: usize) -> Self {
        Self(unsafe { fc::Vec::from_raw_parts_in(ptr, len, capacity, alloc()) })
    }
    pub(crate) fn as_slice(&self) -> &[T] { self.0.as_slice() }
    pub(crate) fn as_mut_slice(&mut self) -> &mut [T] { self.0.as_mut_slice() }
    pub(crate) fn push(&mut self, value: T) { reserve(self.0.push(value)); }
    pub(crate) fn pop(&mut self) -> Option<T> { self.0.pop() }
    pub(crate) fn insert(&mut self, index: usize, value: T) {
        self.0.insert(index, value).unwrap_or_else(|_| oom());
    }
    pub(crate) fn remove(&mut self, index: usize) -> T {
        self.0.remove(index).unwrap_or_else(|_| oom())
    }
    pub(crate) fn swap_remove(&mut self, index: usize) -> T {
        self.0.swap_remove(index).unwrap_or_else(|_| oom())
    }
    pub(crate) fn extend_from_slice(&mut self, other: &[T]) where T: Clone {
        reserve(self.0.extend_from_slice(other));
    }
    pub(crate) fn extend<I: IntoIterator<Item = T>>(&mut self, iter: I) {
        reserve(self.0.extend(iter));
    }
    pub(crate) fn reserve(&mut self, n: usize) { reserve(self.0.reserve(n)); }
    pub(crate) fn truncate(&mut self, n: usize) { self.0.truncate(n); }
    pub(crate) fn clear(&mut self) { self.0.clear(); }
    pub(crate) fn retain(&mut self, f: impl FnMut(&T) -> bool) { self.0.retain(f); }
    pub(crate) fn resize(&mut self, n: usize, value: T) where T: Clone {
        reserve(self.0.resize(n, value));
    }
    pub(crate) fn split_off(&mut self, at: usize) -> Self {
        Self(self.0.split_off(at).unwrap_or_else(|_| oom()))
    }
    pub(crate) fn append(&mut self, other: &mut Self) {
        reserve(self.0.append(&mut other.0));
    }
    pub(crate) fn dedup(&mut self) where T: PartialEq { self.0.dedup(); }
    pub(crate) fn dedup_by_key<F, K>(&mut self, f: F) where F: FnMut(&mut T) -> K, K: PartialEq {
        self.0.dedup_by_key(f);
    }
    pub(crate) fn dedup_by<F>(&mut self, same_bucket: F) where F: FnMut(&mut T, &mut T) -> bool {
        self.0.dedup_by(same_bucket);
    }
    pub(crate) fn drain<R>(&mut self, range: R) -> fc::Drain<'_, T>
    where R: std::ops::RangeBounds<usize> {
        self.0.drain(range).unwrap_or_else(|_| oom())
    }
}
impl<T> std::ops::Deref for Vec<T> {
    type Target = [T];
    fn deref(&self) -> &[T] { self.0.as_slice() }
}
impl<T> std::ops::DerefMut for Vec<T> {
    fn deref_mut(&mut self) -> &mut [T] { self.0.as_mut_slice() }
}
impl<T> AsRef<[T]> for Vec<T> { fn as_ref(&self) -> &[T] { self } }
impl<T> AsMut<[T]> for Vec<T> { fn as_mut(&mut self) -> &mut [T] { self } }
impl<T> std::borrow::Borrow<[T]> for Vec<T> { fn borrow(&self) -> &[T] { self } }
impl<T> FromIterator<T> for Vec<T> {
    fn from_iter<I: IntoIterator<Item = T>>(iter: I) -> Self {
        Self(reserve(fc::Vec::from_iter_in(iter, alloc())))
    }
}
impl<T> Extend<T> for Vec<T> {
    fn extend<I: IntoIterator<Item = T>>(&mut self, iter: I) { self.extend(iter) }
}
impl<T> IntoIterator for Vec<T> {
    type Item = T;
    type IntoIter = <fc::Vec<T> as IntoIterator>::IntoIter;
    fn into_iter(self) -> Self::IntoIter { <fc::Vec<T> as IntoIterator>::into_iter(self.0) }
}
impl<'a, T> IntoIterator for &'a Vec<T> {
    type Item = &'a T;
    type IntoIter = std::slice::Iter<'a, T>;
    fn into_iter(self) -> Self::IntoIter { self.iter() }
}
impl<'a, T> IntoIterator for &'a mut Vec<T> {
    type Item = &'a mut T;
    type IntoIter = std::slice::IterMut<'a, T>;
    fn into_iter(self) -> Self::IntoIter { self.iter_mut() }
}
impl<T: Clone> From<&[T]> for Vec<T> { fn from(data: &[T]) -> Self { Self::from_slice(data) } }
impl<T, const N: usize> From<[T; N]> for Vec<T> { fn from(data: [T; N]) -> Self { data.into_iter().collect() } }
impl<T: PartialEq, const N: usize> PartialEq<[T; N]> for Vec<T> {
    fn eq(&self, other: &[T; N]) -> bool { self.as_slice() == other }
}
impl<T: PartialEq, const N: usize> PartialEq<&[T; N]> for Vec<T> {
    fn eq(&self, other: &&[T; N]) -> bool { self.as_slice() == **other }
}
impl<T: PartialEq> PartialEq<&[T]> for Vec<T> {
    fn eq(&self, other: &&[T]) -> bool { self.as_slice() == *other }
}
impl<T: PartialEq> PartialEq<std::vec::Vec<T>> for Vec<T> {
    fn eq(&self, other: &std::vec::Vec<T>) -> bool { self.as_slice() == other }
}
impl<T: PartialEq> PartialEq for Vec<T> {
    fn eq(&self, other: &Self) -> bool { self.as_slice() == other.as_slice() }
}
impl<T: Eq> Eq for Vec<T> {}
impl<T: PartialOrd> PartialOrd for Vec<T> {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> { self.as_slice().partial_cmp(other.as_slice()) }
}
impl<T: Ord> Ord for Vec<T> {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering { self.as_slice().cmp(other.as_slice()) }
}
impl<T: std::hash::Hash> std::hash::Hash for Vec<T> {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) { self.as_slice().hash(state) }
}
impl<T: std::fmt::Debug> std::fmt::Debug for Vec<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { self.as_slice().fmt(f) }
}

/// DNS wire buffers use the same callback-backed storage as every other
/// container.
pub(crate) type ByteBuf = Vec<u8>;

/// Byte-buffer writes for DNS serialization.
#[allow(dead_code)]
pub(crate) trait BufMut {
    fn put_u8(&mut self, value: u8);
    fn put_u16(&mut self, value: u16);
    fn put_slice(&mut self, bytes: &[u8]);
}
impl BufMut for Vec<u8> {
    fn put_u8(&mut self, value: u8) { self.push(value); }
    fn put_u16(&mut self, value: u16) { self.extend_from_slice(&value.to_be_bytes()); }
    fn put_slice(&mut self, bytes: &[u8]) { self.extend_from_slice(bytes); }
}

#[derive(Debug, Default)]
pub(crate) struct FallibleString(FallibleVec<u8>);
impl FallibleString {
    pub(crate) fn new() -> Self { Self(FallibleVec::new()) }
    pub(crate) fn push_str(&mut self, s: &str) -> Result<(), NoMemory> { self.0.extend_from_slice(s.as_bytes()) }
    pub(crate) fn push_lossy(&mut self, bytes: &[u8]) -> Result<(), NoMemory> {
        for chunk in bytes.utf8_chunks() {
            self.push_str(chunk.valid())?;
            if !chunk.invalid().is_empty() { self.push_str("\u{fffd}")?; }
        }
        Ok(())
    }
}
impl std::ops::Deref for FallibleString {
    type Target = str;
    fn deref(&self) -> &str {
        unsafe { std::str::from_utf8_unchecked(&self.0) }
    }
}
impl std::fmt::Write for FallibleString {
    fn write_str(&mut self, s: &str) -> std::fmt::Result { self.push_str(s).map_err(|_| std::fmt::Error) }
}

#[derive(Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct String(Vec<u8>);
impl String {
    pub(crate) fn new() -> Self { Self(Vec::new()) }
    pub(crate) fn with_capacity(n: usize) -> Self { Self(Vec::with_capacity(n)) }
    pub(crate) fn as_str(&self) -> &str { self }
    pub(crate) fn push_str(&mut self, s: &str) { self.0.extend_from_slice(s.as_bytes()); }
    pub(crate) fn push(&mut self, ch: char) { self.push_str(ch.encode_utf8(&mut [0; 4])); }
    pub(crate) fn from_utf8_lossy(bytes: &[u8]) -> Self {
        let mut out = Self::new();
        for chunk in bytes.utf8_chunks() {
            out.push_str(chunk.valid());
            if !chunk.invalid().is_empty() { out.push_str("\u{fffd}"); }
        }
        out
    }
}
impl std::ops::Deref for String {
    type Target = str;
    fn deref(&self) -> &str {
        unsafe { std::str::from_utf8_unchecked(&self.0) }
    }
}
impl std::fmt::Debug for String {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { std::fmt::Debug::fmt(&**self, f) }
}
impl std::fmt::Display for String {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str(self) }
}
impl std::fmt::Write for String {
    fn write_str(&mut self, s: &str) -> std::fmt::Result { self.push_str(s); Ok(()) }
}
impl AsRef<str> for String { fn as_ref(&self) -> &str { self } }
impl AsRef<[u8]> for String { fn as_ref(&self) -> &[u8] { self.as_bytes() } }
impl AsRef<std::path::Path> for String { fn as_ref(&self) -> &std::path::Path { std::path::Path::new(self.as_str()) } }
impl FromIterator<char> for String {
    fn from_iter<I: IntoIterator<Item = char>>(iter: I) -> Self {
        let mut out = Self::new();
        for ch in iter { out.push(ch); }
        out
    }
}
impl std::borrow::Borrow<str> for String { fn borrow(&self) -> &str { self } }
impl From<&str> for String { fn from(s: &str) -> Self { let mut out = Self::new(); out.push_str(s); out } }
impl PartialEq<str> for String { fn eq(&self, other: &str) -> bool { &**self == other } }
impl PartialEq<&str> for String { fn eq(&self, other: &&str) -> bool { &**self == *other } }

#[cfg(test)]
macro_rules! vec {
    () => { $crate::mem::Vec::new() };
    ($value:expr; $count:expr) => {{
        let mut out = $crate::mem::Vec::new();
        out.resize($count, $value);
        out
    }};
    ($($value:expr),+ $(,)?) => { $crate::mem::Vec::from([$($value),+]) };
}
#[cfg(test)]
pub(crate) use vec;

pub(crate) fn join<S: AsRef<str>>(parts: &[S], separator: &str) -> String {
    let mut out = String::new();
    for (i, part) in parts.iter().enumerate() {
        if i != 0 { out.push_str(separator); }
        out.push_str(part.as_ref());
    }
    out
}

#[derive(Debug)]
pub(crate) struct CString { ptr: NonNull<u8>, len: usize, alloc: fc::Alloc }
impl CString {
    pub(crate) fn from_string(s: FallibleString) -> Result<Self, crate::core::AresError> {
        Self::new(s.as_bytes())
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
impl Default for CString {
    fn default() -> Self {
        match Self::new([]) { Ok(empty) => empty, Err(_) => oom() }
    }
}
impl Clone for CString {
    fn clone(&self) -> Self {
        match Self::new(self.as_bytes()) { Ok(copy) => copy, Err(_) => oom() }
    }
}
impl Drop for CString {
    fn drop(&mut self) { unsafe { self.alloc.dealloc(self.ptr.as_ptr().cast()) }; }
}
