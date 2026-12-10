//! A table's rows as views into one image (spec TBL-12).
//!
//! A reply table used to be a `Vec<Vec<u8>>`: one heap allocation per row,
//! made by cutting the inflated stream into pieces while the stream was still
//! alive. For `RFC_READ_TABLE`'s 32,768 rows that was 32,768 allocations and
//! two copies of the batch at peak, and every consumer that wanted the rows
//! copied them a third time. The reference library hands its consumer a
//! pointer into one packed buffer and never builds per-row objects.
//!
//! This is that buffer. Rows are `stride` bytes apart; a row is a slice; the
//! inflater's output *is* the image. The rules the builder keeps:
//!
//! - a row shorter than the stride is padded with zeros (spec TBL-1: the
//!   server sends the fields' extent under a wider declared width);
//! - a row longer than the stride is refused, never cut to fit;
//! - a stride of zero adopts the first row's width, for tables that arrive
//!   without a header.

use crate::error::{Error, Result};
use crate::image_buf::ImageBuf;
use core::fmt;

/// Rows of one fixed width, packed in one buffer.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct Rows {
    stride: usize,
    len: usize,
    image: ImageBuf,
}

impl Rows {
    /// No rows yet, `stride` bytes each once there are.
    pub fn new(stride: usize) -> Self {
        Rows { stride, len: 0, image: ImageBuf::new() }
    }

    /// Rows over an image the caller already holds: no copy.
    ///
    /// A `Vec` is adopted as it is and stays on the heap; a large image should
    /// be built as an [`ImageBuf`] from the start, so that dropping it does
    /// not raise glibc's mmap threshold (`crate::ImageBuf`).
    ///
    /// The image must be whole rows; a partial trailing row is corruption
    /// and is refused, as the classic decoder always refused it.
    pub fn from_image(stride: usize, image: impl Into<ImageBuf>) -> Result<Self> {
        let image = image.into();
        if image.is_empty() {
            return Ok(Rows { stride, len: 0, image });
        }
        if stride == 0 || image.len() % stride != 0 {
            return Err(Error::UnexpectedRecord {
                during: "table rows",
                got: format!("{} bytes do not divide into {stride}-byte rows", image.len()),
            });
        }
        let len = image.len() / stride;
        Ok(Rows { stride, len, image })
    }

    /// Packs separately held rows into one image, padding each to the
    /// stride and refusing any that is wider.
    pub fn from_rows(stride: usize, rows: Vec<Vec<u8>>) -> Result<Self> {
        let mut out = Rows::new(stride);
        out.image.reserve(stride.saturating_mul(rows.len()));
        for row in &rows {
            out.push(row)?;
        }
        Ok(out)
    }

    /// Bytes per row.
    pub fn stride(&self) -> usize {
        self.stride
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// One row, or `None` past the end.
    pub fn get(&self, index: usize) -> Option<&[u8]> {
        if index >= self.len {
            return None;
        }
        let start = index * self.stride;
        Some(&self.image[start..start + self.stride])
    }

    pub fn iter(&self) -> core::iter::Take<core::slice::ChunksExact<'_, u8>> {
        // `chunks_exact` on an empty image with stride 0 would panic; the
        // image is empty exactly when `len` is 0.
        self.image.chunks_exact(self.stride.max(1)).take(self.len)
    }

    /// The whole image, rows back to back.
    pub fn image(&self) -> &[u8] {
        &self.image
    }

    /// Gives the image away, for a consumer that wants to own it. No copy;
    /// turning it into a `Vec` afterwards copies a mapped image
    /// ([`ImageBuf::into_vec`]).
    pub fn into_image(self) -> ImageBuf {
        self.image
    }

    /// Appends a row, padding a short one to the stride (spec TBL-1).
    ///
    /// A stride of zero adopts this row's width: a table that arrived without
    /// a header is sized by its first row.
    pub fn push(&mut self, row: &[u8]) -> Result<()> {
        if self.stride == 0 {
            if row.is_empty() {
                return Ok(());
            }
            self.stride = row.len();
        }
        if row.len() > self.stride {
            return Err(Error::UnexpectedRecord {
                during: "table rows",
                got: format!("a {}-byte row in a table of {}-byte rows", row.len(), self.stride),
            });
        }
        self.image.extend_from_slice(row);
        self.image.resize(self.image.len() + (self.stride - row.len()), 0);
        self.len += 1;
        Ok(())
    }

    /// The rows back to back, as one owned buffer.
    pub fn concat(&self) -> Vec<u8> {
        self.image[..self.len * self.stride].to_vec()
    }

    /// Each row as its own allocation, for the consumers that still want one.
    pub fn to_vec(&self) -> Vec<Vec<u8>> {
        self.iter().map(|r| r.to_vec()).collect()
    }
}

/// Comparable with separately held rows, which is how tests spell expectations.
impl PartialEq<[Vec<u8>]> for Rows {
    fn eq(&self, other: &[Vec<u8>]) -> bool {
        self.len == other.len() && self.iter().zip(other).all(|(a, b)| a == b.as_slice())
    }
}
impl PartialEq<Vec<Vec<u8>>> for Rows {
    fn eq(&self, other: &Vec<Vec<u8>>) -> bool {
        self == other.as_slice()
    }
}
impl<const N: usize> PartialEq<[Vec<u8>; N]> for Rows {
    fn eq(&self, other: &[Vec<u8>; N]) -> bool {
        self == other.as_slice()
    }
}
impl<const N: usize> PartialEq<&[Vec<u8>; N]> for Rows {
    fn eq(&self, other: &&[Vec<u8>; N]) -> bool {
        self == other.as_slice()
    }
}

impl core::ops::Index<usize> for Rows {
    type Output = [u8];
    fn index(&self, index: usize) -> &[u8] {
        self.get(index)
            .unwrap_or_else(|| panic!("row {index} in a table of {} rows", self.len))
    }
}

impl<'a> IntoIterator for &'a Rows {
    type Item = &'a [u8];
    type IntoIter = core::iter::Take<core::slice::ChunksExact<'a, u8>>;
    fn into_iter(self) -> Self::IntoIter {
        self.image.chunks_exact(self.stride.max(1)).take(self.len)
    }
}

impl fmt::Debug for Rows {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Rows")
            .field("stride", &self.stride)
            .field("len", &self.len)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_rows_are_padded_and_long_rows_refused() {
        let mut rows = Rows::new(4);
        rows.push(&[1, 2]).unwrap();
        rows.push(&[3, 4, 5, 6]).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(&rows[0], &[1, 2, 0, 0]);
        assert_eq!(&rows[1], &[3, 4, 5, 6]);
        assert!(rows.push(&[7; 5]).is_err());
        assert_eq!(rows.len(), 2, "a refused row leaves the table as it was");
    }

    #[test]
    fn a_zero_stride_adopts_the_first_row() {
        let mut rows = Rows::new(0);
        rows.push(&[9, 9, 9]).unwrap();
        assert_eq!(rows.stride(), 3);
        assert!(rows.push(&[1, 2, 3, 4]).is_err());
    }

    #[test]
    fn an_image_is_taken_without_copying_and_must_be_whole_rows() {
        let image = vec![0u8; 12];
        let ptr = image.as_ptr();
        let rows = Rows::from_image(4, image).unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows.image().as_ptr(), ptr, "no copy");
        assert!(Rows::from_image(5, vec![0u8; 12]).is_err());
        assert!(Rows::from_image(0, vec![0u8; 12]).is_err());
        assert_eq!(Rows::from_image(0, Vec::new()).unwrap().len(), 0);
    }

    #[test]
    fn iteration_matches_indexing() {
        let rows = Rows::from_rows(3, vec![vec![1; 3], vec![2; 3]]).unwrap();
        let seen: Vec<&[u8]> = rows.iter().collect();
        assert_eq!(seen, vec![&rows[0], &rows[1]]);
        assert_eq!((&rows).into_iter().count(), 2);
        assert_eq!(Rows::new(0).iter().count(), 0);
    }
}
