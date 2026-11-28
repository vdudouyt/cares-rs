use crate::mem::{drop_box, CString};
use crate::ffi::cnullterminated;

pub unsafe fn free_hostent(hostent: *mut libc::hostent) {
    // Upstream treats a NULL host as a no-op.
    if hostent.is_null() { return; }
    unsafe {
        let hostent_ref = &*hostent;
        drop(CString::from_raw(hostent_ref.h_name));
        let vec = cnullterminated::into_vec(hostent_ref.h_aliases);
        for v in vec.into_iter() { drop(CString::from_raw(v)); }
        let vec = cnullterminated::into_vec(hostent_ref.h_addr_list);
        for v in vec.into_iter() { drop_box(std::ptr::slice_from_raw_parts_mut(v, hostent_ref.h_length as usize)); }
        drop_box(hostent);
    }
}
