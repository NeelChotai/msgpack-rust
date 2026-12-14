use crate::Marker;
use std::num::NonZeroUsize;

/// Incremental MessagePack parser that can parse incomplete messages,
/// and report their estimated total length.
pub struct MessageLen {
    /// The last operation interrupted
    wip: Option<WIP>,
    /// Max size estimate
    max_position: NonZeroUsize,
    /// Bytes read so far
    position: usize,
    /// Only ancestors with more siblings need to be saved.
    sequences_wip: Vec<Seq>,
    current: Seq,
    /// Configured limit
    max_depth: u16,
    /// Configured limit
    max_len: u32,
}

/// [`MessageLen`] result
#[derive(Debug)]
pub enum LenError {
    /// The message is truncated, and needs at least this many bytes to parse
    Truncated(NonZeroUsize),
    /// The message is invalid or exceeded size limits
    ParseError,
}

impl LenError {
    /// Get expected min length or 0 on error
    #[must_use]
    pub fn len(&self) -> usize {
        match *self {
            Self::ParseError => 0,
            Self::Truncated(l) => l.get(),
        }
    }
}

impl MessageLen {
    /// New parser with default limits
    ///
    /// If you have all MessagePack data in memory already, you can use [`MessageLen::len_of`].
    /// If you're reading data in a streaming fashion, you can feed chunks of data
    /// to [`MessageLen::incremental_len`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits(1024, (u32::MAX as usize).min(isize::MAX as usize / 2))
    }

    /// * `max_depth` limits nesting of arrays and maps
    ///
    /// * `max_len` is an exclusive limit on string, binary and extension payload
    ///   bytes, or on array and map items. Map keys and values count separately.
    ///
    /// Messages can be both deep and wide, being `max_depth` * `max_len` in size.
    /// You should also limit the maximum byte size of the message (outside of this parser).
    #[must_use]
    pub fn with_limits(max_depth: usize, max_len: usize) -> Self {
        Self {
            max_position: NonZeroUsize::new(1).unwrap(),
            position: 0,
            current: Seq::default(),
            max_depth: max_depth.min(u16::MAX as _) as u16,
            max_len: max_len.min(u32::MAX as _) as u32,
            sequences_wip: Vec::new(),
            wip: Some(WIP::NextMarker),
        }
    }

    /// Parse the entire message to find if it's complete, and what is its serialized size in bytes.
    ///
    /// If it returns `Ok(len)`, then the first `len` bytes of the given slice
    /// parse as a single MessagePack object.
    /// The length may be shorter than the slice given (extra data is gracefully ignored).
    ///
    /// `Err(LenError::Truncated(len))` means that the the object is incomplete, the slice is truncated,
    /// and it would need *at least* this many bytes to parse.
    /// The `len` is always the lower bound, and never exceeds actual message length.
    ///
    /// `Err(LenError::ParseError)` — the end of the message is unknown.
    ///
    /// Don't call this function in a loop. Use [`MessageLen::incremental_len`] instead.
    pub fn len_of(complete_message: &[u8]) -> Result<usize, LenError> {
        Self::with_limits(1024, 1 << 30).incremental_len(complete_message.as_ref())
    }

    /// Parse more bytes, and re-evaluate required message length.
    ///
    /// This function is stateful and keeps "appending" the data to its evaluation.
    ///
    /// * `Ok(len)` — size of the whole MessagePack object, in bytes, starting at the beginning
    ///   of all data given to this function, including previous calls (not just this slice).
    ///   The object's data may end before the end of this slice. In such case the extra bytes
    ///   are gracefully ignored, and have not been parsed.
    ///
    /// * `Err(LenError::Truncated(len))` — all bytes of this slice have been consumed,
    ///   and that was still not enough. The object needs at least `len` bytes in total
    ///   (counting from the start of all data given to this function, not just this slice).
    ///   The `len` is always the lower bound, and never exceeds actual message length,
    ///   so it's safe to read the additional bytes without overshooting the end of the message.
    ///
    /// * `Err(LenError::ParseError)` — the end of the message cannot be determined, and this
    ///   is a non-recoverable error. Call [`Self::reset`] before parsing a new message.
    pub fn incremental_len(&mut self, mut next_message_fragment: &[u8]) -> Result<usize, LenError> {
        let data = &mut next_message_fragment;
        let Some(mut wip) = self.wip.take() else {
            return Ok(self.position);
        };
        // Only truncation installs a continuation. Any other error is terminal.
        self.wip = Some(WIP::Invalid);
        loop {
            match wip {
                WIP::Data(bytes_left) => self.skip_data(data, bytes_left),
                WIP::MarkerLen(header) => self.read_marker_with_len(data, header),
                WIP::NextMarker => self.read_one_item(data),
                WIP::Invalid => return Err(LenError::ParseError),
            }?;

            if self.current.items_left == 0 {
                let Some(parent) = self.sequences_wip.pop() else {
                    self.wip = None;
                    debug_assert!(self.max_position.get() <= self.position);
                    return Ok(self.position);
                };
                self.current = parent;
            }
            self.require(self.current.items_left)?;
            self.current.items_left -= 1;
            wip = WIP::NextMarker;
        }
    }

    /// Forget all the state. The next call to `incremental_len` will assume it's the start of a new message.
    pub fn reset(&mut self) {
        self.max_position = NonZeroUsize::new(1).unwrap();
        self.position = 0;
        self.current = Seq::default();
        self.sequences_wip.clear();
        self.wip = Some(WIP::NextMarker);
    }

    fn read_one_item(&mut self, data: &mut &[u8]) -> Result<(), LenError> {
        let Some((&byte, rest)) = data.split_first() else {
            return self.truncated(WIP::NextMarker, 1);
        };
        self.position = self.position.checked_add(1).ok_or(LenError::ParseError)?;
        *data = rest;
        let header = match Marker::from_u8(byte) {
            Marker::Reserved => return Err(LenError::ParseError),
            Marker::FixPos(_) |
            Marker::FixNeg(_) |
            Marker::Null |
            Marker::False |
            Marker::True => return Ok(()),
            Marker::U8 | Marker::I8 => return self.skip_data(data, 1),
            Marker::U16 | Marker::I16 => return self.skip_data(data, 2),
            Marker::U32 | Marker::I32 | Marker::F32 => return self.skip_data(data, 4),
            Marker::U64 | Marker::I64 | Marker::F64 => return self.skip_data(data, 8),
            Marker::FixMap(len) => MarkerLen::fixed(Kind::Map, len),
            Marker::FixArray(len) => MarkerLen::fixed(Kind::Array, len),
            Marker::FixStr(len) => MarkerLen::fixed(Kind::Bytes, len),
            Marker::FixExt1 => MarkerLen::fixed(Kind::Ext, 1),
            Marker::FixExt2 => MarkerLen::fixed(Kind::Ext, 2),
            Marker::FixExt4 => MarkerLen::fixed(Kind::Ext, 4),
            Marker::FixExt8 => MarkerLen::fixed(Kind::Ext, 8),
            Marker::FixExt16 => MarkerLen::fixed(Kind::Ext, 16),
            Marker::Str8 | Marker::Bin8 => MarkerLen::variable(Kind::Bytes, 1),
            Marker::Str16 | Marker::Bin16 => MarkerLen::variable(Kind::Bytes, 2),
            Marker::Str32 | Marker::Bin32 => MarkerLen::variable(Kind::Bytes, 4),
            Marker::Ext8 => MarkerLen::variable(Kind::Ext, 1),
            Marker::Ext16 => MarkerLen::variable(Kind::Ext, 2),
            Marker::Ext32 => MarkerLen::variable(Kind::Ext, 4),
            Marker::Array16 => MarkerLen::variable(Kind::Array, 2),
            Marker::Array32 => MarkerLen::variable(Kind::Array, 4),
            Marker::Map16 => MarkerLen::variable(Kind::Map, 2),
            Marker::Map32 => MarkerLen::variable(Kind::Map, 4),
        };
        if matches!(header.kind, Kind::Map | Kind::Array) && self.current.depth >= self.max_depth {
            return Err(LenError::ParseError);
        }
        self.read_marker_with_len(data, header)
    }

    fn read_marker_with_len(&mut self, data: &mut &[u8], mut header: MarkerLen) -> Result<(), LenError> {
        while header.remaining > 0 {
            let Some((&byte, rest)) = data.split_first() else {
                let needed = u32::from(header.remaining);
                return self.truncated(WIP::MarkerLen(header), needed);
            };
            self.position = self.position.checked_add(1).ok_or(LenError::ParseError)?;
            *data = rest;
            header.len = (header.len << 8) | u32::from(byte);
            header.remaining -= 1;
        }
        let len = match header.kind {
            Kind::Map => header.len.checked_mul(2).ok_or(LenError::ParseError)?,
            _ => header.len,
        };
        if len >= self.max_len {
            return Err(LenError::ParseError);
        }
        match header.kind {
            Kind::Bytes => self.skip_data(data, len),
            Kind::Ext => self.skip_data(data, len.checked_add(1).ok_or(LenError::ParseError)?),
            Kind::Array | Kind::Map => {
                if len != 0 {
                    if self.current.items_left != 0 {
                        self.sequences_wip.push(self.current);
                    }
                    self.current = Seq { items_left: len, depth: self.current.depth + 1 };
                }
                Ok(())
            },
        }
    }

    fn skip_data(&mut self, data: &mut &[u8], wanted: u32) -> Result<(), LenError> {
        let taken = data.len().min(wanted as usize);
        self.position = self.position.checked_add(taken).ok_or(LenError::ParseError)?;
        *data = &data[taken..];
        let left = wanted - taken as u32;
        if left != 0 {
            return self.truncated(WIP::Data(left), left);
        }
        Ok(())
    }

    fn require(&mut self, bytes: u32) -> Result<(), LenError> {
        let end = self.position.checked_add(bytes as usize)
            .and_then(NonZeroUsize::new).ok_or(LenError::ParseError)?;
        self.max_position = self.max_position.max(end);
        Ok(())
    }

    fn truncated(&mut self, wip: WIP, needed: u32) -> Result<(), LenError> {
        self.require(needed)?;
        self.wip = Some(wip);
        Err(LenError::Truncated(self.max_position))
    }
}

enum WIP {
    NextMarker,
    Data(u32),
    MarkerLen(MarkerLen),
    Invalid,
}

#[derive(Clone, Copy, Default)]
struct Seq { items_left: u32, depth: u16 }

enum Kind { Bytes, Ext, Array, Map }
struct MarkerLen { kind: Kind, len: u32, remaining: u8 }

impl MarkerLen {
    fn fixed(kind: Kind, len: u8) -> Self {
        Self { kind, len: len.into(), remaining: 0 }
    }

    fn variable(kind: Kind, remaining: u8) -> Self {
        Self { kind, len: 0, remaining }
    }
}
