//! A newtype over the C status code, so an ares status is distinct from other
//! `i32`s (fds, families, masks). `repr(transparent)`: identical to `c_int`.

use std::ffi::c_int;

#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AresError(c_int);

impl AresError {
    /// The underlying C status code, used at the ffi boundary.
    pub(crate) fn code(self) -> c_int {
        self.0
    }
}

impl From<c_int> for AresError {
    fn from(code: c_int) -> Self {
        AresError(code)
    }
}

impl From<fallible_collections2::ReserveError> for AresError {
    fn from(_: fallible_collections2::ReserveError) -> Self {
        crate::ffi::error::ARES_ENOMEM.into()
    }
}

impl From<fallible_collections2::VecError> for AresError {
    fn from(error: fallible_collections2::VecError) -> Self {
        match error {
            fallible_collections2::VecError::Reserve(_) => {
                crate::ffi::error::ARES_ENOMEM.into()
            }
            _ => crate::ffi::error::ARES_EBADRESP.into(),
        }
    }
}

impl From<fallible_collections2::StringError> for AresError {
    fn from(error: fallible_collections2::StringError) -> Self {
        match error {
            fallible_collections2::StringError::Reserve(_) => {
                crate::ffi::error::ARES_ENOMEM.into()
            }
            _ => crate::ffi::error::ARES_EBADRESP.into(),
        }
    }
}

impl From<fallible_collections2::VecIndexError> for AresError {
    fn from(_: fallible_collections2::VecIndexError) -> Self {
        crate::ffi::error::ARES_EBADRESP.into()
    }
}

impl From<fallible_collections2::IndexError> for AresError {
    fn from(_: fallible_collections2::IndexError) -> Self {
        crate::ffi::error::ARES_EBADRESP.into()
    }
}
