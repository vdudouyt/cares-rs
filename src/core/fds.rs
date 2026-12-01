//! The `ares_fds` / `ares_getsock` / `ares_timeout` tallies over the reactor's
//! interest snapshot: pure arithmetic the ffi shims marshal.

/// ares_timeout's clamp decision: nothing pending → `NoTasks`; otherwise
/// whichever of the task wait and maxtv is sooner.
pub(crate) enum TimeoutChoice {
    NoTasks,
    Wait { ms: u128, use_max: bool },
}

pub(crate) fn clamp_timeout(wait: Option<u128>, maxtv_ms: Option<u128>) -> TimeoutChoice {
    match wait {
        None => TimeoutChoice::NoTasks,
        Some(ms) => TimeoutChoice::Wait { ms, use_max: maxtv_ms.is_some_and(|m| m < ms) },
    }
}

/// ares_fds' nfds tally: highest fd + 1 (saturating, so an extreme custom
/// descriptor cannot wrap to a negative select() width).
#[cfg(test)]
pub(crate) fn nfds(fds: &[(i32, bool)]) -> i32 {
    fds.iter().map(|(fd, _)| fd.saturating_add(1)).max().unwrap_or(0)
}

/// `libc::FD_SET`/`FD_ISSET` index the fixed `FD_SETSIZE`-bit `fd_set` without
/// any bounds check: a descriptor numbered at or above `FD_SETSIZE` (possible
/// with a raised `RLIMIT_NOFILE` or a custom socket table) would read or write
/// out of bounds of the caller's set. The `fd_set`-based entry points
/// (`ares_fds`, `ares_process`) must skip such descriptors; `ares_process_fds`
/// takes explicit `(fd, events)` pairs and has no such limit.
pub(crate) fn fdset_index_valid(fd: i32) -> bool {
    fd >= 0 && (fd as usize) < libc::FD_SETSIZE
}

/// ares_getsock's bitmask: bit i = slot readable, bit i+16 = slot writable.
pub(crate) fn getsock_mask(fds: &[(i32, bool)], slots: usize) -> i32 {
    let mut mask: i32 = 0;
    for (i, (_, writing)) in fds.iter().take(slots).enumerate() {
        if *writing {
            mask |= 1 << (i + 16);
        }
        mask |= 1 << i;
    }
    mask
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fdset_indices_below_fd_setsize_only() {
        const FD_SETSIZE: i32 = libc::FD_SETSIZE as i32;
        assert!(fdset_index_valid(0));
        assert!(fdset_index_valid(1));
        assert!(fdset_index_valid(FD_SETSIZE - 1));
        // At or past the fixed fd_set width, FD_SET/FD_ISSET would index out
        // of bounds; such descriptors must be skipped, not written.
        assert!(!fdset_index_valid(FD_SETSIZE));
        assert!(!fdset_index_valid(FD_SETSIZE + 1));
        assert!(!fdset_index_valid(i32::MAX));
        assert!(!fdset_index_valid(-1));
    }

    #[test]
    fn nfds_saturates_on_extreme_fds() {
        assert_eq!(nfds(&[(i32::MAX, false)]), i32::MAX);
        assert_eq!(nfds(&[]), 0);
    }
}
