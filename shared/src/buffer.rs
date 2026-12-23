use core::ops::Index;

// NOTE: This constant is only here for now because it is only ever used in instances of LakeBuffer.
// TODO: move to lib.rs, once LakeMessageBuffer is replaced by LakeBuffer.
pub const MAX_SUITES_LEN: usize = 9;

// Inlining because this gets optimized into register shuffling and then a call to memcpy, provided
// that the assert gets optimized out (that's usually clear from the context) and short is not
// 0-long (IIUC that's because empty slices may point to NULL in Rust, but memcpy'ing 0 bytes from
// or to NULL is UB in C where the memcpy comes from).
/// Copies a short slice into the start of a long slice.
#[inline(always)]
#[hax_lib::requires(short.len() <= long.len())]
#[hax_lib::ensures(|_| true)]
const fn copy_into_longer(long: &mut [u8], short: &[u8]) {
    let mut cursor = short.len();
    while cursor > 0 {
        cursor = cursor - 1;
        long[cursor] = short[cursor];
    }
}

#[derive(PartialEq, Debug)]
#[repr(C)]
pub enum LakeBufferError {
    BufferAlreadyFull,
    SliceTooLong,
    SliceTooShort,
}

/// A fixed-size (but parameterized) buffer for LAKE messages.
///
/// Trying to have an API as similar as possible to `heapless::Vec`,
/// so that in the future it can be hot-swappable by the application.
///
/// cbindgen:field-names=[content, len]
// NOTE: how would this const generic thing work across the C and Python bindings?
#[derive(PartialEq, Debug, Clone)]
#[repr(C)]
pub struct LakeBuffer<const N: usize> {
    #[deprecated]
    pub content: [u8; N],
    #[deprecated(note = "use .len()")]
    length: usize,
}

#[allow(deprecated)]
#[hax_lib::attributes]
impl<const N: usize> Default for LakeBuffer<N> {
    #[hax_lib::ensures(|buf| buf.invariant())]
    fn default() -> Self {
        LakeBuffer {
            content: [0; N],
            length: 0,
        }
    }
}

#[allow(deprecated)]
#[hax_lib::attributes]
impl<const N: usize> LakeBuffer<N> {
    #[hax_lib::ensures(|buf| buf.invariant())]
    pub const fn new() -> Self {
        LakeBuffer {
            content: [0u8; N],
            length: 0,
        }
    }

    #[hax_lib::ensures(|_| true)]
    pub const fn invariant(&self) -> bool {
        self.length <= N
    }

    #[hax_lib::ensures(|_| true)]
    pub const fn len(&self) -> usize {
        self.length
    }

    #[hax_lib::ensures(|_| true)]
    pub const fn capacity(&self) -> usize {
        N
    }

    #[hax_lib::ensures(|res| match res {
        Ok(buf) => buf.invariant(),
        Err(_) => true,
    })]
    pub const fn new_from_slice(slice: &[u8]) -> Result<Self, LakeBufferError> {
        let mut buffer = Self::new();
        if buffer.fill_with_slice(slice).is_ok() {
            Ok(buffer)
        } else {
            Err(LakeBufferError::SliceTooLong)
        }
    }

    /// Creates a new buffer from an array, with compile-time checking of the size.
    ///
    /// This is identical to [`.new_from_slice`][Self::new_from_slice], but handles overflow as a
    /// built-time error, thus removing the need for a fallible result.
    ///
    /// This is particularly useful in tests and other const contexts:
    ///
    /// ```
    /// # use lakers_shared::*;
    /// const MY_CONST: LakeMessageBuffer = LakeMessageBuffer::new_from_array(&[0, 1, 2]);
    /// ```
    ///
    /// While this fails to build:
    ///
    /// ```compile_fail
    /// # use lakers_shared::*;
    /// const MY_CONST: LakeMessageBuffer = LakeMessageBuffer::new_from_array(&[0; 10_000]);
    /// ```
    #[hax_lib::requires(AN <= N)]
    #[hax_lib::ensures(|buf| buf.invariant())]
    pub const fn new_from_array<const AN: usize>(input: &[u8; AN]) -> Self {
        const {
            if AN > N {
                panic!("Array exceeds buffer size")
            }
        };
        match Self::new_from_slice(input.as_slice()) {
            Ok(s) => s,
            _ => panic!("unreachable: Was checked above in a guaranteed-const fashion"),
        }
    }

    #[hax_lib::requires(self.invariant())]
    #[hax_lib::ensures(|_| true)]
    pub fn contains(&self, item: &u8) -> bool {
        self.as_slice().contains(item)
    }

    #[inline]
    #[hax_lib::requires(self.invariant())]
    #[hax_lib::ensures(|_| future(self).invariant())]
    pub fn push(&mut self, item: u8) -> Result<(), LakeBufferError> {
        if self.length < self.content.len() {
            self.content[self.length] = item;
            self.length += 1;
            Ok(())
        } else {
            Err(LakeBufferError::BufferAlreadyFull)
        }
    }

    #[hax_lib::requires(self.invariant())]
    #[hax_lib::ensures(|_| true)]
    pub fn get_slice(&self, start: usize, len: usize) -> Option<&[u8]> {
        if start >= usize::MAX / 2 || len >= usize::MAX / 2 {
            return None;
        }
        let end = start + len;
        if end > self.length {
            None
        } else {
            Some(&self.content[start..end])
        }
    }

    #[inline]
    #[hax_lib::requires(self.invariant())]
    #[hax_lib::ensures(|s| s.len() == self.length)]
    pub fn as_slice(&self) -> &[u8] {
        &self.content[0..self.length]
    }

    #[hax_lib::requires(self.invariant())]
    #[hax_lib::ensures(|_| future(self).invariant())]
    pub const fn fill_with_slice(&mut self, slice: &[u8]) -> Result<(), LakeBufferError> {
        if slice.len() <= self.content.len() {
            copy_into_longer(&mut self.content, slice);
            self.length = slice.len();
            Ok(())
        } else {
            Err(LakeBufferError::SliceTooLong)
        }
    }

    #[inline]
    #[hax_lib::requires(self.invariant())]
    #[hax_lib::ensures(|_| future(self).invariant())]
    pub fn extend_from_slice(&mut self, slice: &[u8]) -> Result<(), LakeBufferError> {
        if self.length >= usize::MAX / 2 || slice.len() >= usize::MAX / 2 {
            return Err(LakeBufferError::SliceTooLong);
        }
        let end = self.len() + slice.len();
        if end <= self.content.len() {
            self.content[self.length..end].copy_from_slice(slice);
            self.length += slice.len();
            Ok(())
        } else {
            Err(LakeBufferError::SliceTooLong)
        }
    }

    /// Like [`.extend_from_slice()`], but leaves the data in the buffer "uninitialized" --
    /// anticipating that the user will populate `self.content[result]`.
    ///
    /// ("Uninitialized" is in quotes because there are no guarentees on the content; from the
    /// compiler's perspective, that area is initialized because this type doesn't play with
    /// [`MaybeUninit`][core::mem::MaybeUninit], but don't rely on it).
    ///
    /// This is not a fully idiomatic Rust API: Preferably, this would return a `&mut [u8]` of the
    /// requested length.,
    #[hax_lib::requires(self.invariant())]
    #[hax_lib::ensures(|_| future(self).invariant())]
    pub fn extend_reserve(
        &mut self,
        length: usize,
    ) -> Result<core::ops::Range<usize>, LakeBufferError> {
        if self.length >= usize::MAX / 2 || length >= usize::MAX / 2 {
            return Err(LakeBufferError::SliceTooLong);
        }
        let start = self.length;
        let end = start + length;
        if end <= N {
            self.length = end;
            Ok(start..end)
        } else {
            Err(LakeBufferError::BufferAlreadyFull)
        }
    }
}

#[allow(deprecated)]
#[hax_lib::attributes]
impl<const N: usize> Index<usize> for LakeBuffer<N> {
    type Output = u8;
    #[track_caller]
    #[hax_lib::requires(self.invariant() && item < self.length)]
    #[hax_lib::ensures(|_| true)]
    fn index(&self, item: usize) -> &Self::Output {
        &self.as_slice()[item]
    }
}

#[allow(deprecated)]
#[hax_lib::attributes]
impl<const N: usize> TryFrom<&[u8]> for LakeBuffer<N> {
    type Error = ();

    #[hax_lib::ensures(|res| match res {
        Ok(buf) => buf.invariant(),
        Err(_) => true,
    })]
    fn try_from(input: &[u8]) -> Result<Self, Self::Error> {
        let mut buffer = [0u8; N];
        if input.len() <= buffer.len() {
            buffer[..input.len()].copy_from_slice(input);

            Ok(LakeBuffer {
                content: buffer,
                length: input.len(),
            })
        } else {
            Err(())
        }
    }
}

#[allow(deprecated)]
mod test {

    #[test]
    fn test_lake_buffer() {
        let mut buffer = crate::LakeBuffer::<5>::new();
        assert_eq!(buffer.length, 0);
        assert_eq!(buffer.content, [0; 5]);

        buffer.push(1).unwrap();
        assert_eq!(buffer.length, 1);
        assert_eq!(buffer.content, [1, 0, 0, 0, 0]);
    }

    #[test]
    fn test_new_from_slice() {
        let buffer = crate::LakeBuffer::<5>::new_from_slice(&[1, 2, 3]).unwrap();
        assert_eq!(buffer.length, 3);
        assert_eq!(buffer.content, [1, 2, 3, 0, 0]);
    }
}
