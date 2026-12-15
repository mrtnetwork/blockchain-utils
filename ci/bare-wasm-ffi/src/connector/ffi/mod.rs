mod curve;
mod rng;
#[cfg(feature = "reddsa")]
mod reddsa;
mod zkcodes;
/// Allocate `size` zeroed bytes for WASM/JS callers. Free with [`bu_free`].
///
/// Layout: `[usize: capacity][payload...]`. Callers only use the payload pointer.
#[no_mangle]
/// # Safety
/// Pointer arguments must be non-null and address readable/writable
/// memory of at least the documented lengths. Null pointers are
/// rejected with an error code; short or invalid buffers are the
/// caller’s responsibility.
pub unsafe extern "C" fn bu_malloc(size: usize) -> *mut u8 {
    if size == 0 {
        return core::ptr::null_mut();
    }
    let mut v = alloc::vec::Vec::<u8>::with_capacity(size + core::mem::size_of::<usize>());
    let cap = size;
    v.extend_from_slice(&cap.to_ne_bytes());
    v.resize(core::mem::size_of::<usize>() + size, 0);
    let ptr = v.as_mut_ptr();
    core::mem::forget(v);
    // return payload start
    ptr.add(core::mem::size_of::<usize>())
}
/// Free a buffer returned by [`bu_malloc`].
#[no_mangle]
/// # Safety
/// Pointer arguments must be non-null and address readable/writable
/// memory of at least the documented lengths. Null pointers are
/// rejected with an error code; short or invalid buffers are the
/// caller’s responsibility.
pub unsafe extern "C" fn bu_free(ptr: *mut u8, _size: usize) {
    if ptr.is_null() {
        return;
    }
    let header = ptr.sub(core::mem::size_of::<usize>());
    let mut len_bytes = [0u8; core::mem::size_of::<usize>()];
    core::ptr::copy_nonoverlapping(
        header,
        len_bytes.as_mut_ptr(),
        core::mem::size_of::<usize>(),
    );
    let payload_len = usize::from_ne_bytes(len_bytes);
    let total = core::mem::size_of::<usize>() + payload_len;
    let _ = alloc::vec::Vec::from_raw_parts(header, total, total);
}
