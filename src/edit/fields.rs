//! Where a field of a record is, and how to put a new value there.
//!
//! A [`Layout`] is the wire order of a record type up to the last field an
//! edit needs (the per-record tables of 03 to 05). [`locate`] walks a record
//! body with the ordinary [`Reader`], so every rule of 02 §3 applies exactly
//! as when the record is decoded, and notes the byte span of each field.
//! [`patch`] replaces spans and corrects the size of the chunk each one is
//! in (02 §2.1); every other byte of the record stays as it was.

use rust_decimal::Decimal;

use crate::wire::{Reader, WireError};

/// A wire primitive (02 §4), or the step to the next chunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    U8,
    I32,
    Decimal,
    String,
    Code(usize),
    Date,
    /// "Go to next chunk" (02 §2.3); does nothing in the last chunk, as for
    /// legacy single-chunk records (04 §5.2).
    NextChunk,
}

/// A record type's fields in wire order, as far as edits reach.
pub type Layout = &'static [Kind];

/// The payment base up to `category` (04 §5.1), shared by bookings,
/// payments and standing orders.
const BASE: [Kind; 13] = [
    Kind::I32,     // 0 oid
    Kind::I32,     // 1 update_stamp
    Kind::U8,      // 2 class_and_direction
    Kind::Decimal, // 3 amount
    Kind::Code(3), // 4 currency
    Kind::String,  // 5 counterparty_name
    Kind::String,  // 6 counterparty_account
    Kind::String,  // 7 counterparty_bank_code
    Kind::Code(2), // 8 counterparty_country
    Kind::String,  // 9 purpose_text
    Kind::Date,    // 10 scheduled_date
    Kind::String,  // 11 order_id
    Kind::String,  // 12 category
];

/// Field numbers of [`BOOKING`] and [`PAYMENT`].
pub mod payment {
    pub const OID: usize = 0;
    pub const UPDATE_STAMP: usize = 1;
    pub const CLASS_AND_DIRECTION: usize = 2;
    pub const AMOUNT: usize = 3;
    pub const CATEGORY: usize = 12;
    pub const SPLIT: usize = 21;
    pub const BATCH_OID: usize = 22;
    pub const NOTES: usize = 24;
}

/// A booking (04 §6.1): the base, then from the second chunk on the booking
/// fields up to `notes`. In a legacy record the booking fields follow the
/// category in the only chunk.
pub const BOOKING: Layout = &[
    BASE[0],
    BASE[1],
    BASE[2],
    BASE[3],
    BASE[4],
    BASE[5],
    BASE[6],
    BASE[7],
    BASE[8],
    BASE[9],
    BASE[10],
    BASE[11],
    BASE[12],
    Kind::NextChunk, // 13
    Kind::Date,      // 14 booking_date
    Kind::Date,      // 15 value_date
    Kind::I32,       // 16 transaction_code
    Kind::String,    // 17 booking_text
    Kind::String,    // 18 primanota
    Kind::U8,        // 19 entry_bits
    Kind::I32,       // 20 flag
    Kind::U8,        // 21 split
    Kind::I32,       // 22 batch_oid
    Kind::String,    // 23 bank_reference
    Kind::String,    // 24 notes
];

/// A payment or standing order (04 §8.1, §9.1), up to its category.
pub const PAYMENT: Layout = &BASE;

/// Field numbers of [`CATEGORY`].
pub mod category {
    pub const OID: usize = 0;
    pub const UPDATE_STAMP: usize = 1;
    pub const FULL_NAME: usize = 2;
    pub const LAYOUT_VERSION: usize = 3;
    pub const DESCRIPTION: usize = 4;
    pub const RULES: usize = 5;
    pub const BUDGET_AMOUNT: usize = 9;
    pub const VAT_PERCENT: usize = 10;
    pub const ICON_NAME: usize = 11;
    pub const COLOR_NAME: usize = 12;
    pub const SPECIAL: usize = 13;
}

/// A category (05 §3.3), up to `special_category`.
pub const CATEGORY: Layout = &[
    Kind::I32,     // 0 oid
    Kind::I32,     // 1 update_stamp
    Kind::String,  // 2 full_name
    Kind::I32,     // 3 layout_version
    Kind::String,  // 4 description
    Kind::String,  // 5 rules
    Kind::String,  // 6 reserved_text
    Kind::U8,      // 7 totals_bucket
    Kind::U8,      // 8 budget_period
    Kind::Decimal, // 9 budget_amount
    Kind::Decimal, // 10 vat_percent
    Kind::String,  // 11 icon_name
    Kind::String,  // 12 color_name
    Kind::U8,      // 13 special_category
];

/// Where the category is in the other records that name one (05 §4.6).
pub const PAYEE_CATEGORY: usize = 6;
/// A payee (05 §3.1), up to its category.
pub const PAYEE: Layout = &[
    Kind::I32,
    Kind::I32,
    Kind::String, // name
    Kind::String, // account_number
    Kind::String, // bank_code
    Kind::String, // purpose
    Kind::String, // 6 category
];
pub const PAYER_CATEGORY: usize = 9;
/// A payer (05 §3.2), up to its category.
pub const PAYER: Layout = &[
    Kind::I32,
    Kind::I32,
    Kind::I32,    // party_oid
    Kind::String, // party_name
    Kind::String, // mandate_id
    Kind::Date,   // mandate_signature_date
    Kind::Date,   // mandate_revocation_date
    Kind::String, // local_instrument_code
    Kind::String, // notes
    Kind::String, // 9 category
];
pub const MANDATE_CATEGORY: usize = 4;
/// A mandate (05 §3.4), up to its category.
pub const MANDATE: Layout = &[
    Kind::I32,
    Kind::I32,
    Kind::String, // creditor_id
    Kind::String, // mandate_id
    Kind::String, // 4 category
];

/// The bytes of one field in a record body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    /// First byte of the field.
    pub start: usize,
    /// First byte after it.
    pub end: usize,
    /// Position of the header of the chunk the field is in.
    pub chunk: usize,
}

/// Why a field cannot be edited.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FieldError {
    /// The record's chunk structure is broken.
    #[error("the record's chunks are damaged")]
    Chunks,
    /// The record ends before the field: written by an older program
    /// version, which did not have it (02 §3). Editing it would mean
    /// writing the fields in between as well.
    #[error("the record ends before field {0}")]
    Missing(usize),
    /// A string before or at the field runs past its chunk (02 §3 step 4).
    #[error("a text in the record is longer than its chunk")]
    Overlong,
}

impl From<WireError> for FieldError {
    fn from(_: WireError) -> Self {
        FieldError::Chunks
    }
}

/// The spans of the fields of `layout` in `body`: `None` for the chunk steps
/// and for fields the record ends before.
pub fn locate(body: &[u8], layout: Layout) -> Result<Vec<Option<Span>>, FieldError> {
    let mut r = Reader::new(body)?;
    let mut spans = Vec::with_capacity(layout.len());
    for &kind in layout {
        if kind == Kind::NextChunk {
            r.next_chunk()?;
            spans.push(None);
            continue;
        }
        let start = r.cursor();
        let chunk = r.chunk_start();
        let chunk_end = r.chunk_end();
        match kind {
            Kind::U8 => drop(r.u8()),
            Kind::I32 => drop(r.i32()),
            Kind::Decimal => drop(r.decimal("field")),
            Kind::String => drop(r.string("field")),
            Kind::Code(width) => drop(r.code(width)),
            Kind::Date => drop(r.date_raw()),
            Kind::NextChunk => unreachable!(),
        }
        let end = r.cursor();
        if end > chunk_end {
            return Err(FieldError::Overlong);
        }
        spans.push((end > start).then_some(Span { start, end, chunk }));
    }
    Ok(spans)
}

/// The span of field `index`, which must be there.
pub fn span(spans: &[Option<Span>], index: usize) -> Result<Span, FieldError> {
    spans
        .get(index)
        .copied()
        .flatten()
        .ok_or(FieldError::Missing(index))
}

/// Replace the bytes of each span in `body` with its new value and correct
/// the size in the header of the chunk it is in. The spans must come from
/// [`locate`] on this body and must not overlap.
pub fn patch(body: &mut Vec<u8>, mut edits: Vec<(Span, Vec<u8>)>) -> Result<(), FieldError> {
    // From the back, so that an edit never moves a span or a chunk header
    // still to be used: a later chunk's header lies behind every span of an
    // earlier chunk.
    edits.sort_by_key(|(span, _)| std::cmp::Reverse(span.start));
    for (span, value) in edits {
        *body = patch_one(body, span, &value)?;
    }
    Ok(())
}

/// `body` with the bytes of `span` replaced by `value` and the size of the
/// chunk the span is in corrected (02 §2.1). The chunk's header lies before
/// the span, so it is where it was.
pub fn patch_one(body: &[u8], span: Span, value: &[u8]) -> Result<Vec<u8>, FieldError> {
    if span.chunk + 4 > span.start || span.start > span.end || span.end > body.len() {
        return Err(FieldError::Chunks);
    }
    let header = u32::from_le_bytes([
        body[span.chunk],
        body[span.chunk + 1],
        body[span.chunk + 2],
        body[span.chunk + 3],
    ]);
    let size = (header & SIZE_MASK) as usize;
    let new_size = (size + value.len())
        .checked_sub(span.end - span.start)
        .ok_or(FieldError::Chunks)?;
    if new_size > SIZE_MASK as usize {
        return Err(FieldError::Chunks);
    }
    let mut out = Vec::with_capacity(body.len() + value.len());
    out.extend_from_slice(&body[..span.start]);
    out.extend_from_slice(value);
    out.extend_from_slice(&body[span.end..]);
    let header = (header & !SIZE_MASK) | new_size as u32;
    out[span.chunk..span.chunk + 4].copy_from_slice(&header.to_le_bytes());
    Ok(out)
}

/// The low 30 bits of a chunk header: the chunk's size (02 §2.1).
const SIZE_MASK: u32 = 0x3FFF_FFFF;

/// The writer's encodings (02 §4), the inverse of the reader's.
pub mod encode {
    use super::Decimal;

    pub fn u8(value: u8) -> Vec<u8> {
        vec![value]
    }

    pub fn i32(value: i32) -> Vec<u8> {
        value.to_le_bytes().to_vec()
    }

    /// 02 §4.8: short form below 65535 bytes, long form above; null and the
    /// empty text are both `00 00`.
    pub fn string(value: Option<&str>) -> Vec<u8> {
        length_prefixed(value.unwrap_or_default().as_bytes())
    }

    /// The bytes of a `string` with their length prefix.
    pub fn length_prefixed(bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(bytes.len() + 6);
        match u16::try_from(bytes.len()) {
            Ok(len) if len < u16::MAX => out.extend_from_slice(&len.to_le_bytes()),
            _ => {
                out.extend_from_slice(&[0xFF, 0xFF]);
                out.extend_from_slice(&(bytes.len() as i32).to_le_bytes());
            }
        }
        out.extend_from_slice(bytes);
        out
    }

    /// 02 §4.7: the .NET layout `lo mid hi flags`, scale kept.
    pub fn decimal(value: Decimal) -> Vec<u8> {
        let parts = value.unpack();
        let flags = (parts.scale << 16) | if parts.negative { 1 << 31 } else { 0 };
        [parts.lo, parts.mid, parts.hi, flags]
            .iter()
            .flat_map(|word| word.to_le_bytes())
            .collect()
    }
}

/// Decode the string at `span` of `body`: for reading a category or a
/// note from a record without decoding all of it.
pub fn string_at(body: &[u8], span: Span) -> Option<String> {
    let bytes = &body[span.start..span.end];
    let text = if bytes.len() >= 6 && bytes[..2] == [0xFF, 0xFF] {
        &bytes[6..]
    } else {
        &bytes[2..]
    };
    (!text.is_empty()).then(|| String::from_utf8_lossy(text).into_owned())
}

/// The `i32` at `span` of `body`.
pub fn i32_at(body: &[u8], span: Span) -> i32 {
    i32::from_le_bytes(
        body[span.start..span.start + 4]
            .try_into()
            .unwrap_or_default(),
    )
}

/// The decimal at `span` of `body` (02 §4.7).
#[cfg(test)]
pub fn decode_decimal(body: &[u8], span: Span) -> Decimal {
    let word = |i: usize| {
        u32::from_le_bytes(
            body[span.start + 4 * i..span.start + 4 * i + 4]
                .try_into()
                .unwrap_or_default(),
        )
    };
    let flags = word(3);
    Decimal::from_parts(
        word(0),
        word(1),
        word(2),
        flags >> 31 == 1,
        (flags >> 16) & 0xFF,
    )
}

/// The `u8` at `span` of `body`.
pub fn u8_at(body: &[u8], span: Span) -> u8 {
    body[span.start]
}
