//! Heap-direct allocation helpers for large fixed-size buffers (`#![forbid(unsafe_code)]`).

/// Allocate a zeroed `Box<[u8; N]>` directly on the heap without staging `[u8; N]` on the stack.
pub(crate) fn zeroed<const N: usize>() -> Box<[u8; N]> {
    vec![0u8; N].into_boxed_slice().try_into().unwrap()
}

/// Allocate a `Box<[u8; N]>` from `src` directly on the heap without staging `[u8; N]` on the stack.
pub(crate) fn from_slice<const N: usize>(src: &[u8]) -> Box<[u8; N]> {
    let mut out = zeroed::<N>();
    out.copy_from_slice(src);
    out
}

/// Allocate a zeroed `Box<[[u8; M]; N]>` directly on the heap without staging it on the stack.
pub(crate) fn zeroed_chunks<const M: usize, const N: usize>() -> Box<[[u8; M]; N]> {
    vec![[0u8; M]; N].into_boxed_slice().try_into().unwrap()
}
