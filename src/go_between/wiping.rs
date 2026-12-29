//! Memory that is wiped as it is freed. A secret goes through libraries that know nothing of secrets, such
//! as the one for D-Bus, and each may leave copies.

use std::alloc::{GlobalAlloc, Layout, System};

use zeroize::Zeroize;

/// For `#[global_allocator]`.
pub struct Wiping;

// SAFETY: all memory comes from the system's allocator and goes back to it with the same layout.
// `realloc` is the default one, which allocates, copies and calls `dealloc`.
unsafe impl GlobalAlloc for Wiping {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        System.alloc(layout)
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        System.alloc_zeroed(layout)
    }

    unsafe fn dealloc(&self, memory: *mut u8, layout: Layout) {
        // It is the caller's until it is freed, and may never have been written.
        let bytes = memory.cast::<std::mem::MaybeUninit<u8>>();
        std::slice::from_raw_parts_mut(bytes, layout.size()).zeroize();
        System.dealloc(memory, layout);
    }
}
