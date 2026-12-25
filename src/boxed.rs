//! Heap-direct allocation helpers for large fixed-size buffers (`#![forbid(unsafe_code)]`).
use std::ops::{Deref, DerefMut};

use zeroize::Zeroize;

/// Allocate a zeroed `Box<[u8; N]>` directly on the heap without staging `[u8; N]` on the stack.
pub(crate) fn zeroed<const N: usize>() -> Box<[u8; N]> {
    vec![0u8; N].into_boxed_slice().try_into().unwrap()
}

/// Allocate a zeroed `Box<[[u8; M]; N]>` directly on the heap without staging it on the stack.
pub(crate) fn zeroed_chunks<const M: usize, const N: usize>() -> Box<[[u8; M]; N]> {
    vec![[0u8; M]; N].into_boxed_slice().try_into().unwrap()
}

/// Heap-allocated fixed-size byte array that zeroizes its contents on drop.
pub(crate) struct ZeroizingBox<const N: usize>(Box<[u8; N]>);

impl<const N: usize> ZeroizingBox<N> {
    pub(crate) fn zeroed() -> Self {
        Self(zeroed())
    }

    pub(crate) fn from_slice(src: &[u8]) -> Self {
        let mut out = Self::zeroed();
        out.copy_from_slice(src);
        out
    }

    pub(crate) fn from_boxed(inner: Box<[u8; N]>) -> Self {
        Self(inner)
    }
}

impl<const N: usize> Deref for ZeroizingBox<N> {
    type Target = [u8; N];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<const N: usize> DerefMut for ZeroizingBox<N> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl<const N: usize> Drop for ZeroizingBox<N> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}
