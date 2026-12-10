//! The buffer a reply table's rows live in (spec TBL-12, ABI-21).
//!
//! A `Vec<u8>` everywhere except where it costs memory: on glibc, a buffer of
//! [`MAP_THRESHOLD`] bytes or more gets an anonymous mapping of its own, which
//! is unmapped when the buffer is dropped.
//!
//! Why: glibc serves a large `malloc` with `mmap`, and when such a block is
//! *freed* it raises its dynamic `M_MMAP_THRESHOLD` to that block's size (up to
//! 32 MiB, `mallopt(3)`). A reply image of 32,768 `TAB512` rows is 32 MiB and is
//! freed once per batch, so after the first batch every later image -- and
//! every other allocation of the host process up to that size -- comes from the
//! per-thread heap arenas instead, fragments them, and stays until the host
//! trims. Measured on erpl's `DD04T` read: 1490-1648 MB peak RSS against
//! 957-962 MB with the threshold held at its default (BENCHMARKS.md, "Why peak
//! memory was higher"). Mapping the image ourselves means glibc never sees the
//! free, so it never raises the threshold -- without touching the host's
//! allocator settings, which a library must not do.
//!
//! Elsewhere the allocator has no such dynamic threshold (musl maps and unmaps
//! large blocks itself, macOS and Windows have their own large-block paths), so
//! the buffer is a plain `Vec<u8>` there and behaves exactly as before.

use core::fmt;
use core::ops::{Deref, DerefMut, Range};
use core::sync::atomic::{AtomicU64, Ordering};

/// Times a mapping was wanted and the kernel refused one (`vm.max_map_count`,
/// address space), so the buffer fell back to the heap -- and, if large, to a
/// block whose free raises glibc's threshold again. Zero in normal operation;
/// a diagnostic for when peak memory regresses.
static MAP_FALLBACKS: AtomicU64 = AtomicU64::new(0);

/// See [`MAP_FALLBACKS`].
#[doc(hidden)]
pub fn map_fallbacks() -> u64 {
    MAP_FALLBACKS.load(Ordering::Relaxed)
}

/// From this many bytes up, a buffer gets its own mapping (glibc only).
///
/// glibc's own initial `M_MMAP_THRESHOLD` (128 KiB) less a page: glibc
/// compares the *chunk* size, which adds its header and rounding to the
/// request, so a 131,071-byte request is already mapped by glibc. A heap
/// buffer kept under this is a block glibc never maps, and so never raises
/// the threshold for when it is freed.
#[doc(hidden)]
pub const MAP_THRESHOLD: usize = 128 * 1024 - 4096;

/// A growable byte buffer, heap-backed below [`MAP_THRESHOLD`] and backed by
/// its own anonymous mapping from there on (glibc only).
///
/// A heap-backed buffer is kept *under* the threshold: a growth that would
/// cross it moves the bytes into a mapping instead, so the `Vec` freed then is
/// one glibc never mapped.
pub struct ImageBuf {
    repr: Repr,
}

enum Repr {
    Heap(Vec<u8>),
    Mapped(map::Mapping),
}

impl ImageBuf {
    /// An empty buffer that allocates nothing.
    pub const fn new() -> Self {
        ImageBuf { repr: Repr::Heap(Vec::new()) }
    }

    /// An empty buffer with room for `capacity` bytes.
    pub fn with_capacity(capacity: usize) -> Self {
        if capacity >= MAP_THRESHOLD {
            if let Some(mapping) = map::Mapping::with_capacity(capacity) {
                return ImageBuf { repr: Repr::Mapped(mapping) };
            }
            if map::AVAILABLE {
                MAP_FALLBACKS.fetch_add(1, Ordering::Relaxed);
            }
        }
        ImageBuf { repr: Repr::Heap(Vec::with_capacity(capacity)) }
    }

    /// Bytes held.
    #[inline]
    pub fn len(&self) -> usize {
        match &self.repr {
            Repr::Heap(v) => v.len(),
            Repr::Mapped(m) => m.len(),
        }
    }

    /// Whether no bytes are held.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Bytes the buffer can hold without growing.
    pub fn capacity(&self) -> usize {
        match &self.repr {
            Repr::Heap(v) => v.capacity(),
            Repr::Mapped(m) => m.capacity(),
        }
    }

    /// Whether this buffer is backed by a mapping of its own rather than the
    /// heap. For tests and diagnostics.
    #[doc(hidden)]
    pub fn is_mapped(&self) -> bool {
        matches!(self.repr, Repr::Mapped(_))
    }

    /// Makes room for at least `additional` more bytes.
    ///
    /// A buffer that could not be *created* as a mapping falls back to the
    /// heap (counted, see `map_fallbacks`); one that is mapped already and
    /// cannot *grow* aborts through `handle_alloc_error`, as a `Vec` that
    /// cannot grow does.
    ///
    /// # Panics
    ///
    /// With "capacity overflow" when the new length exceeds what a slice may
    /// span, as `Vec::reserve` does.
    pub fn reserve(&mut self, additional: usize) {
        let needed = self.len().checked_add(additional).expect("capacity overflow");
        if needed <= self.capacity() {
            return;
        }
        match &mut self.repr {
            Repr::Mapped(m) => m.grow_to(needed),
            Repr::Heap(v) => {
                // Grow as a Vec would, by doubling -- but never into a heap
                // block of MAP_THRESHOLD or more, which glibc would map and,
                // when it is freed, raise its threshold for.
                let target = needed.max(v.capacity().saturating_mul(2));
                if target >= MAP_THRESHOLD {
                    if let Some(mut mapping) = map::Mapping::with_capacity(target) {
                        mapping.extend_from_slice(v);
                        self.repr = Repr::Mapped(mapping);
                        return;
                    }
                    if map::AVAILABLE {
                        MAP_FALLBACKS.fetch_add(1, Ordering::Relaxed);
                    }
                }
                v.reserve_exact(target - v.len());
            }
        }
    }

    /// Appends one byte.
    #[inline]
    pub fn push(&mut self, byte: u8) {
        if let Repr::Heap(v) = &self.repr {
            if v.len() == v.capacity() {
                self.reserve(1);
            }
        }
        match &mut self.repr {
            Repr::Heap(v) => v.push(byte),
            Repr::Mapped(m) => m.push(byte),
        }
    }

    /// Appends `bytes`.
    pub fn extend_from_slice(&mut self, bytes: &[u8]) {
        self.reserve(bytes.len());
        match &mut self.repr {
            Repr::Heap(v) => v.extend_from_slice(bytes),
            Repr::Mapped(m) => m.extend_from_slice(bytes),
        }
    }

    /// Grows or shrinks to `new_len` bytes, filling new bytes with `value`.
    pub fn resize(&mut self, new_len: usize, value: u8) {
        if new_len > self.len() {
            self.reserve(new_len - self.len());
        }
        match &mut self.repr {
            Repr::Heap(v) => v.resize(new_len, value),
            Repr::Mapped(m) => m.resize(new_len, value),
        }
    }

    /// Shortens to `len` bytes; no effect when already shorter.
    pub fn truncate(&mut self, len: usize) {
        match &mut self.repr {
            Repr::Heap(v) => v.truncate(len),
            Repr::Mapped(m) => m.truncate(len),
        }
    }

    /// Removes `range`, moving the bytes after it down, as `Vec::drain` does.
    ///
    /// # Panics
    ///
    /// When the range is reversed or out of bounds, as `Vec::drain` does.
    pub fn remove_range(&mut self, range: Range<usize>) {
        // One check and one message for both backings.
        let len = self.len();
        assert!(
            range.start <= range.end && range.end <= len,
            "range {}..{} is out of bounds for length {len}",
            range.start,
            range.end
        );
        match &mut self.repr {
            Repr::Heap(v) => {
                v.drain(range);
            }
            Repr::Mapped(m) => m.remove_range(range),
        }
    }

    /// The bytes, owned as a `Vec`: free for a heap buffer, a copy for a
    /// mapped one.
    ///
    /// # Cost
    ///
    /// For a mapped buffer this copies the whole buffer -- up to the size of a
    /// reply image, 32 MiB for `RFC_READ_TABLE`'s default batch -- into a heap
    /// block that glibc will map and, when freed, raise its threshold for.
    /// Read through `Deref` instead wherever a slice will do.
    pub fn into_vec(self) -> Vec<u8> {
        match self.repr {
            Repr::Heap(v) => v,
            Repr::Mapped(m) => m.as_slice().to_vec(),
        }
    }
}

impl Default for ImageBuf {
    fn default() -> Self {
        ImageBuf::new()
    }
}

impl Deref for ImageBuf {
    type Target = [u8];
    #[inline]
    fn deref(&self) -> &[u8] {
        match &self.repr {
            Repr::Heap(v) => v,
            Repr::Mapped(m) => m.as_slice(),
        }
    }
}

impl DerefMut for ImageBuf {
    #[inline]
    fn deref_mut(&mut self) -> &mut [u8] {
        match &mut self.repr {
            Repr::Heap(v) => v,
            Repr::Mapped(m) => m.as_mut_slice(),
        }
    }
}

impl AsRef<[u8]> for ImageBuf {
    fn as_ref(&self) -> &[u8] {
        self
    }
}

impl Clone for ImageBuf {
    fn clone(&self) -> Self {
        let mut copy = ImageBuf::with_capacity(self.len());
        copy.extend_from_slice(self);
        copy
    }
}

impl PartialEq for ImageBuf {
    fn eq(&self, other: &Self) -> bool {
        **self == **other
    }
}

impl Eq for ImageBuf {}

impl fmt::Debug for ImageBuf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImageBuf")
            .field("len", &self.len())
            .field("mapped", &self.is_mapped())
            .finish()
    }
}

impl From<Vec<u8>> for ImageBuf {
    /// Adopts the vector as it is: no copy, and it stays on the heap.
    ///
    /// Whatever its size: glibc allocated it, so glibc frees it, and copying
    /// it into a mapping now would only move that free earlier. The reply
    /// paths that make large images -- inflating, reassembling a chunked
    /// stream, packing rows -- grow an `ImageBuf` from empty and never come
    /// through here; a caller that adopts a large `Vec` keeps the heap
    /// behaviour it already had.
    fn from(v: Vec<u8>) -> Self {
        ImageBuf { repr: Repr::Heap(v) }
    }
}

impl From<&[u8]> for ImageBuf {
    fn from(bytes: &[u8]) -> Self {
        let mut buf = ImageBuf::with_capacity(bytes.len());
        buf.extend_from_slice(bytes);
        buf
    }
}

impl erpl_proto_wire::cpic::ReassemblyBuffer for ImageBuf {
    fn append(&mut self, bytes: &[u8]) {
        self.extend_from_slice(bytes)
    }
}

impl erpl_proto_wire::compress::InflateSink for ImageBuf {
    #[inline]
    fn len(&self) -> usize {
        ImageBuf::len(self)
    }
    #[inline]
    fn byte_at(&self, index: usize) -> u8 {
        self[index]
    }
    #[inline]
    fn push(&mut self, byte: u8) {
        ImageBuf::push(self, byte)
    }
    fn extend_from_slice(&mut self, bytes: &[u8]) {
        ImageBuf::extend_from_slice(self, bytes)
    }
    fn copy_back(&mut self, distance: usize, length: usize) {
        // One reservation for the whole copy: after it neither arm grows, so
        // a heap buffer is not moved into a mapping half way through.
        self.reserve(length);
        let len = self.len();
        match &mut self.repr {
            Repr::Heap(v) => erpl_proto_wire::compress::copy_back_in_chunks(len, distance, length, |r| {
                v.extend_from_within(r)
            }),
            Repr::Mapped(m) => erpl_proto_wire::compress::copy_back_in_chunks(len, distance, length, |r| {
                m.extend_from_within(r)
            }),
        }
    }
}

/// Anonymous private mappings, on glibc.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
mod map {
    use core::ops::Range;
    use core::ptr::NonNull;
    use std::sync::OnceLock;

    /// Mappings are made on this platform.
    pub(super) const AVAILABLE: bool = true;

    /// `len` initialised bytes at the start of a `cap`-byte private anonymous
    /// mapping that this value alone owns.
    pub(super) struct Mapping {
        ptr: NonNull<u8>,
        len: usize,
        cap: usize,
    }

    // SAFETY: a Mapping owns its memory exclusively, as a Vec<u8> does, and
    // hands out references only through &self / &mut self.
    unsafe impl Send for Mapping {}
    // SAFETY: as above; shared access is read-only.
    unsafe impl Sync for Mapping {}

    fn page_size() -> usize {
        static PAGE: OnceLock<usize> = OnceLock::new();
        *PAGE.get_or_init(|| {
            // SAFETY: sysconf only reads a system constant.
            let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
            if page > 0 && (page as usize).is_power_of_two() { page as usize } else { 4096 }
        })
    }

    /// `n` rounded up to whole pages, or `None` when that is more than a
    /// slice may span (`isize::MAX`, the limit `from_raw_parts` relies on).
    fn whole_pages(n: usize) -> Option<usize> {
        let page = page_size();
        n.checked_add(page - 1)
            .map(|n| n & !(page - 1))
            .filter(|&n| n <= isize::MAX as usize)
    }

    /// Aborts as a failed `Vec` allocation does.
    #[cold]
    fn out_of_memory(bytes: usize) -> ! {
        std::alloc::handle_alloc_error(
            std::alloc::Layout::from_size_align(bytes.max(1), 1)
                .unwrap_or(std::alloc::Layout::new::<u8>()),
        )
    }

    impl Mapping {
        /// A new mapping with room for at least `capacity` bytes, or `None`
        /// when the kernel refuses one (the caller falls back to the heap).
        pub(super) fn with_capacity(capacity: usize) -> Option<Self> {
            let cap = whole_pages(capacity.max(1))?;
            // SAFETY: a private anonymous mapping at an address of the
            // kernel's choosing touches no existing memory.
            let ptr = unsafe {
                libc::mmap(
                    core::ptr::null_mut(),
                    cap,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };
            if ptr == libc::MAP_FAILED {
                return None;
            }
            Some(Mapping { ptr: NonNull::new(ptr.cast())?, len: 0, cap })
        }

        #[inline]
        pub(super) fn len(&self) -> usize {
            self.len
        }

        #[inline]
        pub(super) fn capacity(&self) -> usize {
            self.cap
        }

        #[inline]
        pub(super) fn as_slice(&self) -> &[u8] {
            // SAFETY: the first `len` bytes of the mapping are initialised
            // (the kernel zero-fills it, and every write below keeps
            // `len <= cap`), and the mapping lives as long as `self`.
            unsafe { core::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
        }

        #[inline]
        pub(super) fn as_mut_slice(&mut self) -> &mut [u8] {
            // SAFETY: as `as_slice`, and `&mut self` makes the access unique.
            unsafe { core::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
        }

        /// Grows the mapping so that `needed` bytes fit, doubling at least.
        pub(super) fn grow_to(&mut self, needed: usize) {
            if needed <= self.cap {
                return;
            }
            // Double, but not past what a slice may span: a size that fits
            // must not fail because its doubling would not.
            let doubled = self.cap.saturating_mul(2).min(isize::MAX as usize / 2);
            let target = needed.max(doubled);
            // Past what a slice may span is a caller's size error, reported
            // as Vec reports it -- a panic the shim's FFI boundary can catch
            // -- not an allocation failure.
            let Some(new_cap) = whole_pages(target) else { panic!("capacity overflow") };
            // SAFETY: `ptr`/`cap` describe exactly the mapping this value
            // owns; MREMAP_MAYMOVE lets the kernel move it, and the old
            // address is not used again.
            let moved = unsafe {
                libc::mremap(self.ptr.as_ptr().cast(), self.cap, new_cap, libc::MREMAP_MAYMOVE)
            };
            if moved == libc::MAP_FAILED {
                out_of_memory(new_cap);
            }
            match NonNull::new(moved.cast()) {
                Some(ptr) => self.ptr = ptr,
                None => out_of_memory(new_cap),
            }
            self.cap = new_cap;
        }

        #[inline]
        pub(super) fn push(&mut self, byte: u8) {
            if self.len == self.cap {
                self.grow_to(self.len + 1);
            }
            // SAFETY: `len < cap` now, so the byte is inside the mapping.
            unsafe { self.ptr.as_ptr().add(self.len).write(byte) };
            self.len += 1;
        }

        pub(super) fn extend_from_slice(&mut self, bytes: &[u8]) {
            let needed = self.len.checked_add(bytes.len()).expect("capacity overflow");
            self.grow_to(needed);
            // SAFETY: `needed <= cap`, and `bytes` cannot alias the mapping:
            // it is borrowed while `self` is borrowed mutably.
            unsafe {
                core::ptr::copy_nonoverlapping(bytes.as_ptr(), self.ptr.as_ptr().add(self.len), bytes.len())
            };
            self.len = needed;
        }

        /// Appends a copy of `range`, which lies within the bytes held.
        pub(super) fn extend_from_within(&mut self, range: Range<usize>) {
            let Range { start, end } = range;
            assert!(start <= end && end <= self.len, "range {start}..{end} is out of bounds for length {}", self.len);
            let n = end - start;
            let needed = self.len.checked_add(n).expect("capacity overflow");
            self.grow_to(needed);
            // SAFETY: the source `start..end` lies within the initialised
            // bytes and the destination `len..len + n` after them, inside the
            // mapping (`needed <= cap`); the two do not overlap. Taken after
            // `grow_to`, which may move the mapping.
            unsafe {
                let base = self.ptr.as_ptr();
                core::ptr::copy_nonoverlapping(base.add(start), base.add(self.len), n)
            };
            self.len = needed;
        }

        pub(super) fn resize(&mut self, new_len: usize, value: u8) {
            if new_len <= self.len {
                self.len = new_len;
                return;
            }
            self.grow_to(new_len);
            // SAFETY: `new_len <= cap`.
            unsafe { self.ptr.as_ptr().add(self.len).write_bytes(value, new_len - self.len) };
            self.len = new_len;
        }

        pub(super) fn truncate(&mut self, len: usize) {
            self.len = self.len.min(len);
        }

        pub(super) fn remove_range(&mut self, range: Range<usize>) {
            let Range { start, end } = range;
            assert!(start <= end, "range start {start} is after its end {end}");
            assert!(end <= self.len, "range end {end} is out of bounds for length {}", self.len);
            // SAFETY: both ranges lie within the initialised `len` bytes;
            // `copy` allows the overlap.
            unsafe {
                core::ptr::copy(self.ptr.as_ptr().add(end), self.ptr.as_ptr().add(start), self.len - end)
            };
            self.len -= end - start;
        }
    }

    impl Drop for Mapping {
        fn drop(&mut self) {
            // SAFETY: `ptr`/`cap` describe exactly the mapping this value
            // owns, and nothing refers to it after the drop.
            unsafe { libc::munmap(self.ptr.as_ptr().cast(), self.cap) };
        }
    }
}

/// No mappings off glibc: the allocator there has no dynamic threshold to
/// protect, so every buffer stays a `Vec`. Uninhabited, so the `Mapped` arms
/// above compile away.
#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
mod map {
    use core::ops::Range;

    /// No mappings here; a large buffer is a Vec by design, not a fallback.
    pub(super) const AVAILABLE: bool = false;

    pub(super) enum Mapping {}

    impl Mapping {
        pub(super) fn with_capacity(_capacity: usize) -> Option<Self> {
            None
        }
        pub(super) fn len(&self) -> usize {
            match *self {}
        }
        pub(super) fn capacity(&self) -> usize {
            match *self {}
        }
        pub(super) fn as_slice(&self) -> &[u8] {
            match *self {}
        }
        pub(super) fn as_mut_slice(&mut self) -> &mut [u8] {
            match *self {}
        }
        pub(super) fn grow_to(&mut self, _needed: usize) {
            match *self {}
        }
        pub(super) fn push(&mut self, _byte: u8) {
            match *self {}
        }
        pub(super) fn extend_from_slice(&mut self, _bytes: &[u8]) {
            match *self {}
        }
        pub(super) fn resize(&mut self, _new_len: usize, _value: u8) {
            match *self {}
        }
        pub(super) fn extend_from_within(&mut self, _range: Range<usize>) {
            match *self {}
        }
        pub(super) fn truncate(&mut self, _len: usize) {
            match *self {}
        }
        pub(super) fn remove_range(&mut self, _range: Range<usize>) {
            match *self {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ON_GLIBC: bool = cfg!(all(target_os = "linux", target_env = "gnu"));

    #[test]
    fn small_buffers_stay_on_the_heap() {
        let mut b = ImageBuf::with_capacity(1000);
        b.extend_from_slice(b"abc");
        assert!(!b.is_mapped());
        assert_eq!(&*b, b"abc");
        assert!(!ImageBuf::new().is_mapped());
        assert_eq!(ImageBuf::new().len(), 0);
    }

    #[test]
    fn a_large_buffer_is_mapped_on_glibc_only() {
        let b = ImageBuf::with_capacity(MAP_THRESHOLD);
        assert_eq!(b.is_mapped(), ON_GLIBC);
        assert!(b.capacity() >= MAP_THRESHOLD);
        assert!(b.is_empty());
    }

    #[test]
    fn growth_crosses_into_a_mapping_without_a_large_heap_block() {
        let mut b = ImageBuf::new();
        let mut expect = Vec::new();
        for i in 0..(3 * MAP_THRESHOLD) {
            let byte = (i % 251) as u8;
            b.push(byte);
            expect.push(byte);
            if ON_GLIBC && !b.is_mapped() {
                // Never a heap block glibc would map. Off glibc the buffer is
                // a plain Vec and doubles as one does.
                assert!(b.capacity() < MAP_THRESHOLD, "heap capacity {} at len {}", b.capacity(), b.len());
            }
        }
        assert_eq!(b.is_mapped(), ON_GLIBC);
        assert_eq!(&*b, &expect[..]);
    }

    #[test]
    fn a_mapping_grows_past_its_first_capacity_and_keeps_its_bytes() {
        let mut b = ImageBuf::with_capacity(MAP_THRESHOLD);
        let chunk: Vec<u8> = (0..=255u8).collect();
        for _ in 0..(4 * MAP_THRESHOLD / 256) {
            b.extend_from_slice(&chunk);
        }
        assert_eq!(b.len(), 4 * MAP_THRESHOLD);
        assert!(b.chunks_exact(256).all(|c| c == &chunk[..]));
    }

    #[test]
    fn resize_truncate_and_remove_range_match_a_vec() {
        for start in [0usize, MAP_THRESHOLD] {
            let mut b = ImageBuf::with_capacity(start);
            let mut v: Vec<u8> = Vec::new();
            b.resize(MAP_THRESHOLD + 10, 7);
            v.resize(MAP_THRESHOLD + 10, 7);
            b.resize(5, 0);
            v.resize(5, 0);
            b.resize(2 * MAP_THRESHOLD, 9);
            v.resize(2 * MAP_THRESHOLD, 9);
            for (i, x) in b.iter_mut().enumerate() {
                *x = (i % 13) as u8;
            }
            for (i, x) in v.iter_mut().enumerate() {
                *x = (i % 13) as u8;
            }
            b.remove_range(3..1000);
            v.drain(3..1000);
            b.remove_range(0..0);
            v.drain(0..0);
            let end = v.len();
            b.remove_range(end - 4..end);
            v.drain(end - 4..end);
            assert_eq!(&*b, &v[..]);
            b.truncate(10);
            v.truncate(10);
            b.truncate(100);
            assert_eq!(&*b, &v[..]);
            assert_eq!(b.clone(), b);
            assert_eq!(b.clone().into_vec(), v);
        }
    }

    #[test]
    #[should_panic(expected = "range 5..11 is out of bounds for length 10")]
    fn remove_range_refuses_a_range_past_the_end_when_mapped() {
        let mut b = ImageBuf::with_capacity(MAP_THRESHOLD);
        b.resize(10, 0);
        b.remove_range(5..11);
    }

    #[test]
    #[should_panic(expected = "range 5..11 is out of bounds for length 10")]
    fn remove_range_refuses_a_range_past_the_end_on_the_heap() {
        let mut b = ImageBuf::from(vec![0u8; 10]);
        b.remove_range(5..11);
    }

    #[test]
    #[should_panic(expected = "range 6..5 is out of bounds")]
    fn remove_range_refuses_a_reversed_range() {
        let mut b = ImageBuf::from(vec![0u8; 10]);
        #[allow(clippy::reversed_empty_ranges)]
        b.remove_range(6..5);
    }

    #[test]
    fn a_bulk_back_copy_matches_the_byte_loop_on_heap_and_mapping() {
        use erpl_proto_wire::compress::InflateSink;
        for prefix_len in [300usize, MAP_THRESHOLD - 100, MAP_THRESHOLD + 300] {
            let prefix: Vec<u8> = (0..prefix_len).map(|i| (i * 7 % 251) as u8).collect();
            for distance in [1usize, 2, 3, 7, 64, 255, 299] {
                // 258 is deflate's longest match; 500 also crosses the
                // threshold from just under it.
                for length in [0usize, 1, distance, distance + 1, 258, 500] {
                    let mut bulk = ImageBuf::from(&prefix[..]);
                    InflateSink::copy_back(&mut bulk, distance, length);
                    let mut slow = prefix.clone();
                    let start = slow.len() - distance;
                    for k in 0..length {
                        let b = slow[start + k];
                        slow.push(b);
                    }
                    assert_eq!(&*bulk, &slow[..], "prefix {prefix_len} distance {distance} length {length}");
                }
            }
        }
    }

    #[test]
    fn a_vec_is_adopted_without_a_copy() {
        let v = vec![1u8, 2, 3];
        let p = v.as_ptr();
        let b = ImageBuf::from(v);
        assert_eq!(b.as_ptr(), p);
        assert!(!b.is_mapped());
    }

    #[test]
    fn a_clone_of_a_large_buffer_is_mapped_too() {
        let mut b = ImageBuf::with_capacity(MAP_THRESHOLD);
        b.resize(MAP_THRESHOLD, 1);
        let c = b.clone();
        assert_eq!(c.is_mapped(), ON_GLIBC);
        assert_eq!(c, b);
    }
}
