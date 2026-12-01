use crate::mem::{drop_box, CString};

pub unsafe fn free_hostent(hostent: *mut libc::hostent) {
    // Upstream treats a NULL host as a no-op.
    if hostent.is_null() { return; }
    unsafe {
        let hostent_ref = &*hostent;
        if !hostent_ref.h_name.is_null() { drop(CString::from_raw(hostent_ref.h_name)); }
        for (array, addresses) in [(hostent_ref.h_aliases, false), (hostent_ref.h_addr_list, true)] {
            if array.is_null() { continue; }
            let mut len = 0;
            while !(*array.add(len)).is_null() {
                let value = *array.add(len);
                if addresses { drop_box(std::ptr::slice_from_raw_parts_mut(value, hostent_ref.h_length as usize)); }
                else { drop(CString::from_raw(value)); }
                len += 1;
            }
            drop_box(std::ptr::slice_from_raw_parts_mut(array, len + 1));
        }
        drop_box(hostent);
    }
}
