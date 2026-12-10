//! Pure-Rust Protobuf v3 binary wire format encoder and decoder.
//!
//! Implements base-128 varints, ZigZag signed integer coding, length-delimited
//! framing, packed/unpacked repeated scalar decoding, unknown-field skipping,
//! and recursion-depth protection without external dependencies or `unsafe`.

use std::fmt;

/// Maximum nested message depth allowed during decoding.
pub const MAX_RECURSION_DEPTH: usize = 64;

/// Protobuf binary wire types.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum WireType {
    /// Variable-length integer (`int32`, `int64`, `uint32`, `uint64`, `sint32`, `sint64`, `bool`, `enum`).
    Varint = 0,
    /// Fixed 64-bit little-endian value (`fixed64`, `sfixed64`, `double`).
    Fixed64 = 1,
    /// Length-delimited payload (`string`, `bytes`, embedded messages, packed repeated fields).
    LengthDelimited = 2,
    /// Deprecated group start marker.
    StartGroup = 3,
    /// Deprecated group end marker.
    EndGroup = 4,
    /// Fixed 32-bit little-endian value (`fixed32`, `sfixed32`, `float`).
    Fixed32 = 5,
}

impl WireType {
    /// Parses a 3-bit wire type discriminator.
    #[inline]
    pub const fn from_u8(val: u8) -> Result<Self, ProtoError> {
        match val {
            0 => Ok(Self::Varint),
            1 => Ok(Self::Fixed64),
            2 => Ok(Self::LengthDelimited),
            3 => Ok(Self::StartGroup),
            4 => Ok(Self::EndGroup),
            5 => Ok(Self::Fixed32),
            other => Err(ProtoError::InvalidWireType(other)),
        }
    }
}

/// Errors produced when decoding Protobuf v3 binary frames.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProtoError {
    /// Input buffer ended unexpectedly while reading a varint, length, or payload.
    UnexpectedEof,
    /// Varint exceeded 10 bytes or overflowed 64 bits.
    InvalidVarint,
    /// Wire type tag bits were not in `0..=5`, or an unmatched group end tag appeared.
    InvalidWireType(u8),
    /// Field number was `0` or exceeded 29 bits.
    InvalidFieldNumber(u32),
    /// Encountered a wire type incompatible with the target field's schema type.
    WireTypeMismatch {
        /// Expected wire type.
        expected: WireType,
        /// Actual wire type encountered on the wire.
        actual: WireType,
    },
    /// String field did not contain valid UTF-8.
    InvalidUtf8,
    /// Declared length exceeded remaining frame bytes or platform address space.
    LengthOverflow,
    /// Nested embedded message or group exceeded [`MAX_RECURSION_DEPTH`].
    RecursionLimitExceeded,
    /// Enum discriminant was not valid for the target enum type.
    InvalidEnumValue {
        /// Name of the enum type.
        enum_name: &'static str,
        /// Raw decoded integer value.
        value: i32,
    },
    /// Required `oneof` payload was missing when strict presence is checked.
    MissingRequiredPayload(&'static str),
}

impl fmt::Display for ProtoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedEof => write!(f, "unexpected end of protobuf buffer"),
            Self::InvalidVarint => write!(f, "malformed protobuf varint (>10 bytes)"),
            Self::InvalidWireType(wt) => write!(f, "invalid protobuf wire type: {wt}"),
            Self::InvalidFieldNumber(num) => write!(f, "invalid protobuf field number: {num}"),
            Self::WireTypeMismatch { expected, actual } => {
                write!(f, "wire type mismatch: expected {expected:?}, got {actual:?}")
            }
            Self::InvalidUtf8 => write!(f, "invalid UTF-8 in protobuf string field"),
            Self::LengthOverflow => write!(f, "protobuf length-delimited field overflows buffer"),
            Self::RecursionLimitExceeded => {
                write!(f, "protobuf recursion depth limit ({MAX_RECURSION_DEPTH}) exceeded")
            }
            Self::InvalidEnumValue { enum_name, value } => {
                write!(f, "invalid value {value} for protobuf enum {enum_name}")
            }
            Self::MissingRequiredPayload(name) => {
                write!(f, "missing required payload in {name}")
            }
        }
    }
}

impl std::error::Error for ProtoError {}

/// Trait implemented by all Protobuf v3 messages in `poker-proto`.
pub trait ProtoMessage: Sized + Default {
    /// Appends this message's Protobuf v3 binary representation to `buf`.
    fn encode(&self, buf: &mut Vec<u8>);

    /// Encodes this message into a freshly allocated `Vec<u8>`.
    fn encode_to_vec(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        self.encode(&mut buf);
        buf
    }

    /// Returns the encoded byte length of this message.
    fn encoded_len(&self) -> usize {
        self.encode_to_vec().len()
    }

    /// Decodes a message from a complete binary frame.
    fn decode(bytes: &[u8]) -> Result<Self, ProtoError> {
        let mut msg = Self::default();
        let mut reader = Reader::new(bytes);
        msg.merge_from(&mut reader)?;
        Ok(msg)
    }

    /// Merges fields from `reader` into `self` according to Proto3 merge semantics.
    fn merge_from(&mut self, reader: &mut Reader<'_>) -> Result<(), ProtoError>;
}

/// Encodes an unsigned 64-bit integer as a base-128 varint.
#[inline]
pub fn encode_varint(buf: &mut Vec<u8>, mut val: u64) {
    while val >= 0x80 {
        buf.push(((val as u8) & 0x7F) | 0x80);
        val >>= 7;
    }
    buf.push(val as u8);
}

/// Encodes a signed 64-bit integer using Protobuf ZigZag mapping (`sint64`).
#[inline]
pub const fn encode_zigzag64(val: i64) -> u64 {
    ((val << 1) ^ (val >> 63)) as u64
}

/// Decodes a Protobuf ZigZag-mapped unsigned 64-bit integer into `i64`.
#[inline]
pub const fn decode_zigzag64(val: u64) -> i64 {
    ((val >> 1) as i64) ^ -((val & 1) as i64)
}

/// Encodes a signed 32-bit integer using Protobuf ZigZag mapping (`sint32`).
#[inline]
pub const fn encode_zigzag32(val: i32) -> u32 {
    ((val << 1) ^ (val >> 31)) as u32
}

/// Decodes a Protobuf ZigZag-mapped unsigned 32-bit integer into `i32`.
#[inline]
pub const fn decode_zigzag32(val: u32) -> i32 {
    ((val >> 1) as i32) ^ -((val & 1) as i32)
}

/// Encodes a Protobuf field tag (`(field_number << 3) | wire_type`).
#[inline]
pub fn encode_tag(buf: &mut Vec<u8>, field_number: u32, wire_type: WireType) {
    let tag = ((field_number as u64) << 3) | (wire_type as u64);
    encode_varint(buf, tag);
}

/// Encodes a `uint64` field, omitting default `0` per Proto3 implicit presence.
#[inline]
pub fn encode_u64_field(buf: &mut Vec<u8>, field_number: u32, val: u64) {
    if val != 0 {
        encode_u64_always(buf, field_number, val);
    }
}

/// Encodes a `uint64` field unconditionally (used for `oneof` / explicit `optional` fields).
#[inline]
pub fn encode_u64_always(buf: &mut Vec<u8>, field_number: u32, val: u64) {
    encode_tag(buf, field_number, WireType::Varint);
    encode_varint(buf, val);
}

/// Encodes a `uint32` field, omitting default `0` per Proto3 implicit presence.
#[inline]
pub fn encode_u32_field(buf: &mut Vec<u8>, field_number: u32, val: u32) {
    if val != 0 {
        encode_u32_always(buf, field_number, val);
    }
}

/// Encodes a `uint32` field unconditionally (used for `oneof` / explicit `optional` fields).
#[inline]
pub fn encode_u32_always(buf: &mut Vec<u8>, field_number: u32, val: u32) {
    encode_tag(buf, field_number, WireType::Varint);
    encode_varint(buf, u64::from(val));
}

/// Encodes an explicit-presence `optional uint32` field.
#[inline]
pub fn encode_opt_u32_field(buf: &mut Vec<u8>, field_number: u32, val: Option<u32>) {
    if let Some(v) = val {
        encode_u32_always(buf, field_number, v);
    }
}

/// Encodes a `sint64` field using ZigZag varint, omitting `0`.
#[inline]
pub fn encode_sint64_field(buf: &mut Vec<u8>, field_number: u32, val: i64) {
    if val != 0 {
        encode_tag(buf, field_number, WireType::Varint);
        encode_varint(buf, encode_zigzag64(val));
    }
}

/// Encodes a `bool` field, omitting default `false` per Proto3 implicit presence.
#[inline]
pub fn encode_bool_field(buf: &mut Vec<u8>, field_number: u32, val: bool) {
    if val {
        encode_bool_always(buf, field_number, true);
    }
}

/// Encodes a `bool` field unconditionally (used for `oneof` / explicit `optional` fields).
#[inline]
pub fn encode_bool_always(buf: &mut Vec<u8>, field_number: u32, val: bool) {
    encode_tag(buf, field_number, WireType::Varint);
    buf.push(u8::from(val));
}

/// Encodes an enum field (non-negative `i32` discriminant), omitting `0`.
#[inline]
pub fn encode_enum_field(buf: &mut Vec<u8>, field_number: u32, val: i32) {
    if val != 0 {
        encode_tag(buf, field_number, WireType::Varint);
        encode_varint(buf, val as i64 as u64);
    }
}

/// Encodes a `string` field, omitting empty strings per Proto3 implicit presence.
#[inline]
pub fn encode_string_field(buf: &mut Vec<u8>, field_number: u32, val: &str) {
    if !val.is_empty() {
        encode_string_always(buf, field_number, val);
    }
}

/// Encodes a `string` field unconditionally (used for `oneof` fields).
#[inline]
pub fn encode_string_always(buf: &mut Vec<u8>, field_number: u32, val: &str) {
    encode_tag(buf, field_number, WireType::LengthDelimited);
    encode_varint(buf, val.len() as u64);
    buf.extend_from_slice(val.as_bytes());
}

/// Encodes a `bytes` field, omitting empty byte slices per Proto3 implicit presence.
#[inline]
pub fn encode_bytes_field(buf: &mut Vec<u8>, field_number: u32, val: &[u8]) {
    if !val.is_empty() {
        encode_tag(buf, field_number, WireType::LengthDelimited);
        encode_varint(buf, val.len() as u64);
        buf.extend_from_slice(val);
    }
}

/// Encodes an embedded message field unconditionally (emitting length `0` if empty).
#[inline]
pub fn encode_message_field<M: ProtoMessage>(buf: &mut Vec<u8>, field_number: u32, msg: &M) {
    encode_tag(buf, field_number, WireType::LengthDelimited);
    let mut scratch = Vec::new();
    msg.encode(&mut scratch);
    encode_varint(buf, scratch.len() as u64);
    buf.extend_from_slice(&scratch);
}

/// Encodes a `repeated uint32` field as Proto3 packed length-delimited varints.
pub fn encode_packed_u32_field(buf: &mut Vec<u8>, field_number: u32, vals: &[u32]) {
    if vals.is_empty() {
        return;
    }
    let mut scratch = Vec::with_capacity(vals.len());
    for &v in vals {
        encode_varint(&mut scratch, u64::from(v));
    }
    encode_tag(buf, field_number, WireType::LengthDelimited);
    encode_varint(buf, scratch.len() as u64);
    buf.extend_from_slice(&scratch);
}

/// Encodes a `repeated uint64` field as Proto3 packed length-delimited varints.
pub fn encode_packed_u64_field(buf: &mut Vec<u8>, field_number: u32, vals: &[u64]) {
    if vals.is_empty() {
        return;
    }
    let mut scratch = Vec::with_capacity(vals.len() * 2);
    for &v in vals {
        encode_varint(&mut scratch, v);
    }
    encode_tag(buf, field_number, WireType::LengthDelimited);
    encode_varint(buf, scratch.len() as u64);
    buf.extend_from_slice(&scratch);
}

/// Zero-copy Protobuf v3 binary stream reader.
#[derive(Clone, Debug)]
pub struct Reader<'a> {
    buf: &'a [u8],
    depth: usize,
}

impl<'a> Reader<'a> {
    /// Creates a new reader over `buf` at recursion depth `0`.
    #[inline]
    pub const fn new(buf: &'a [u8]) -> Self {
        Self { buf, depth: 0 }
    }

    /// Returns `true` when all bytes have been consumed.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// Returns the number of unread bytes remaining.
    #[inline]
    pub const fn remaining(&self) -> usize {
        self.buf.len()
    }

    /// Reads one raw byte from the stream.
    #[inline]
    fn read_byte(&mut self) -> Result<u8, ProtoError> {
        let (&first, rest) = self.buf.split_first().ok_or(ProtoError::UnexpectedEof)?;
        self.buf = rest;
        Ok(first)
    }

    /// Reads a base-128 unsigned varint (up to 64 bits / 10 bytes).
    #[inline]
    pub fn read_varint(&mut self) -> Result<u64, ProtoError> {
        let mut result: u64 = 0;
        let mut shift: u32 = 0;
        for idx in 0..10 {
            let b = self.read_byte()?;
            if idx == 9 && (b & 0xFE) != 0 {
                // 10th byte can only hold bit 0 (64th bit) and must terminate (no 0x80 bit).
                return Err(ProtoError::InvalidVarint);
            }
            result |= u64::from(b & 0x7F) << shift;
            if (b & 0x80) == 0 {
                return Ok(result);
            }
            shift += 7;
        }
        Err(ProtoError::InvalidVarint)
    }

    /// Reads a `uint32` varint (truncating per Protobuf wire rules if sign-extended).
    #[inline]
    pub fn read_u32(&mut self) -> Result<u32, ProtoError> {
        self.read_varint().map(|v| v as u32)
    }

    /// Reads a `sint64` ZigZag-encoded varint.
    #[inline]
    pub fn read_sint64(&mut self) -> Result<i64, ProtoError> {
        self.read_varint().map(decode_zigzag64)
    }

    /// Reads an enum discriminant varint as `i32`.
    #[inline]
    pub fn read_enum_raw(&mut self) -> Result<i32, ProtoError> {
        self.read_varint().map(|v| v as i64 as i32)
    }

    /// Reads a `bool` varint (`0` => `false`, non-zero => `true`).
    #[inline]
    pub fn read_bool(&mut self) -> Result<bool, ProtoError> {
        self.read_varint().map(|v| v != 0)
    }

    /// Reads the next `(field_number, WireType)` tag pair.
    #[inline]
    pub fn read_tag(&mut self) -> Result<(u32, WireType), ProtoError> {
        let raw = self.read_varint()?;
        let field_u64 = raw >> 3;
        if field_u64 == 0 || field_u64 > 536_870_911 {
            return Err(ProtoError::InvalidFieldNumber(field_u64 as u32));
        }
        let wire_type = WireType::from_u8((raw & 0x07) as u8)?;
        Ok((field_u64 as u32, wire_type))
    }

    /// Reads a length-delimited byte slice.
    #[inline]
    pub fn read_bytes(&mut self) -> Result<&'a [u8], ProtoError> {
        let len_u64 = self.read_varint()?;
        let len = usize::try_from(len_u64).map_err(|_| ProtoError::LengthOverflow)?;
        if len > self.buf.len() {
            return Err(ProtoError::LengthOverflow);
        }
        let (head, tail) = self.buf.split_at(len);
        self.buf = tail;
        Ok(head)
    }

    /// Reads a length-delimited UTF-8 string.
    #[inline]
    pub fn read_string(&mut self) -> Result<String, ProtoError> {
        let bytes = self.read_bytes()?;
        std::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|_| ProtoError::InvalidUtf8)
    }

    /// Reads a length-delimited embedded submessage as a bounded child [`Reader`].
    #[inline]
    pub fn read_submessage_reader(&mut self) -> Result<Reader<'a>, ProtoError> {
        if self.depth >= MAX_RECURSION_DEPTH {
            return Err(ProtoError::RecursionLimitExceeded);
        }
        let bytes = self.read_bytes()?;
        Ok(Reader {
            buf: bytes,
            depth: self.depth + 1,
        })
    }

    /// Decodes and merges an embedded submessage into `target`.
    pub fn merge_submessage<M: ProtoMessage>(
        &mut self,
        wire_type: WireType,
        target: &mut M,
    ) -> Result<(), ProtoError> {
        expect_wire_type(wire_type, WireType::LengthDelimited)?;
        let mut sub = self.read_submessage_reader()?;
        target.merge_from(&mut sub)
    }

    /// Decodes a `repeated uint32` field supporting both packed and unpacked wire encodings.
    pub fn read_repeated_u32(
        &mut self,
        wire_type: WireType,
        out: &mut Vec<u32>,
    ) -> Result<(), ProtoError> {
        match wire_type {
            WireType::LengthDelimited => {
                let bytes = self.read_bytes()?;
                let mut sub = Reader::new(bytes);
                while !sub.is_empty() {
                    out.push(sub.read_u32()?);
                }
                Ok(())
            }
            WireType::Varint => {
                out.push(self.read_u32()?);
                Ok(())
            }
            actual => Err(ProtoError::WireTypeMismatch {
                expected: WireType::LengthDelimited,
                actual,
            }),
        }
    }

    /// Decodes a `repeated uint64` field supporting both packed and unpacked wire encodings.
    pub fn read_repeated_u64(
        &mut self,
        wire_type: WireType,
        out: &mut Vec<u64>,
    ) -> Result<(), ProtoError> {
        match wire_type {
            WireType::LengthDelimited => {
                let bytes = self.read_bytes()?;
                let mut sub = Reader::new(bytes);
                while !sub.is_empty() {
                    out.push(sub.read_varint()?);
                }
                Ok(())
            }
            WireType::Varint => {
                out.push(self.read_varint()?);
                Ok(())
            }
            actual => Err(ProtoError::WireTypeMismatch {
                expected: WireType::LengthDelimited,
                actual,
            }),
        }
    }

    /// Skips an unknown field cleanly according to its [`WireType`].
    pub fn skip_field(&mut self, wire_type: WireType) -> Result<(), ProtoError> {
        match wire_type {
            WireType::Varint => {
                self.read_varint()?;
                Ok(())
            }
            WireType::Fixed64 => self.skip_fixed(8),
            WireType::LengthDelimited => {
                self.read_bytes()?;
                Ok(())
            }
            WireType::Fixed32 => self.skip_fixed(4),
            WireType::StartGroup => {
                if self.depth >= MAX_RECURSION_DEPTH {
                    return Err(ProtoError::RecursionLimitExceeded);
                }
                self.depth += 1;
                let res = loop {
                    if self.is_empty() {
                        break Err(ProtoError::UnexpectedEof);
                    }
                    let (_, wt) = self.read_tag()?;
                    if wt == WireType::EndGroup {
                        break Ok(());
                    }
                    self.skip_field(wt)?;
                };
                self.depth -= 1;
                res
            }
            WireType::EndGroup => Err(ProtoError::InvalidWireType(WireType::EndGroup as u8)),
        }
    }

    fn skip_fixed(&mut self, count: usize) -> Result<(), ProtoError> {
        if self.buf.len() < count {
            return Err(ProtoError::UnexpectedEof);
        }
        self.buf = &self.buf[count..];
        Ok(())
    }
}

/// Validates that `actual` matches `expected`.
#[inline]
pub fn expect_wire_type(actual: WireType, expected: WireType) -> Result<(), ProtoError> {
    if actual == expected {
        Ok(())
    } else {
        Err(ProtoError::WireTypeMismatch { expected, actual })
    }
}
