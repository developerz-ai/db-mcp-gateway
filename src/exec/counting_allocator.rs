//! The unit tests' allocator: the system's, counting what threads hold, so
//! that a claim about memory is a figure, the same in every build.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicIsize, Ordering::Relaxed};

#[global_allocator]
static ALLOCATOR: Counting = Counting;

static HELD: AtomicIsize = AtomicIsize::new(0);
static MOST_HELD: AtomicIsize = AtomicIsize::new(0);

thread_local! {
    static COUNTED: Cell<bool> = const { Cell::new(false) };
    /// What this thread holds, and the most it has.
    static OWN: Cell<(isize, isize)> = const { Cell::new((0, 0)) };
}

/// The system's allocator, adding up what is taken and given back.
#[derive(Debug)]
struct Counting;

impl Counting {
    fn took(bytes: usize) {
        let (held, most) = OWN.get();
        let now = held + as_taken(bytes);
        OWN.set((now, most.max(now)));
        if COUNTED.get() {
            let bytes = bytes.cast_signed();
            MOST_HELD.fetch_max(HELD.fetch_add(bytes, Relaxed) + bytes, Relaxed);
        }
    }

    fn gave_back(bytes: usize) {
        let (held, most) = OWN.get();
        OWN.set((held - as_taken(bytes), most));
        if COUNTED.get() {
            // A statement's text comes from a thread that is not counted, and
            // is given back here: it must not hide what the next ones take. Of
            // a tree of 100 MiB that is still held it hides 64 KiB.
            HELD.update(Relaxed, Relaxed, |held| (held - bytes.cast_signed()).max(0));
        }
    }
}

/// What glibc takes for `bytes`: 8 more, in steps of 16, at least 32.
fn as_taken(bytes: usize) -> isize {
    (bytes + 8).next_multiple_of(16).max(32).cast_signed()
}

// SAFETY: every call goes to the system's allocator unchanged.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        Self::took(layout.size());
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        Self::gave_back(layout.size());
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // Growing, both stand while the contents are copied; a shorter one is
        // cut in place.
        if new_size > layout.size() {
            Self::took(new_size);
            Self::gave_back(layout.size());
        } else {
            Self::gave_back(layout.size());
            Self::took(new_size);
        }
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

/// Count what this thread asks for from now on, together with the others.
pub(super) fn count_this_thread() {
    COUNTED.set(true);
}

/// The most the counted threads have asked for and not given back.
pub(super) fn most_held() -> isize {
    MOST_HELD.load(Relaxed)
}

/// What this thread has taken and not given back; meaningful as a difference.
pub(crate) fn held_here() -> isize {
    OWN.get().0
}

/// What `work` made, the bytes this thread holds more for it, and the most it
/// held on the way.
pub(crate) fn measure<T>(work: impl FnOnce() -> T) -> (T, usize, usize) {
    let (before, _) = OWN.get();
    OWN.set((before, before));
    let made = work();
    let (held, most) = OWN.get();
    let since = |bytes: isize| usize::try_from(bytes - before).unwrap_or(0);
    (made, since(held), since(most))
}
