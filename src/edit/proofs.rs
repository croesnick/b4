//! Proofs, checked by the Kani model checker (`cargo kani`): each harness
//! holds for every value of its symbolic inputs within the stated bounds,
//! not for samples.
//!
//! They cover the primitives the whole write path rests on. That the plan
//! does what a change set asks, and nothing else, is not proved here but
//! checked anew for every write by [`verify`](super::verify).

use rust_decimal::Decimal;

use super::fields::{self, encode, Span};
use crate::wire::Reader;

/// A chunk around `payload`, as the last chunk of a record.
fn chunk(payload: &[u8]) -> Vec<u8> {
    let mut out = ((payload.len() + 4) as u32).to_le_bytes().to_vec();
    out.extend_from_slice(payload);
    out
}

/// Every byte string of up to 8 bytes gets the length prefix the reader
/// expects: the reader skips exactly the prefix and the bytes, and the bytes
/// follow the prefix unchanged. The proof is on bytes, not on `str`: the
/// standard library's UTF-8 check is too large for CBMC, and the text itself
/// is only copied. The long form for 65535 bytes and more, and umlauts, are
/// covered by the exhaustive tests in `tests.rs`.
#[kani::proof]
#[kani::unwind(12)]
#[kani::solver(cadical)]
fn a_text_reads_back() {
    let bytes: [u8; 8] = kani::any();
    let len: usize = kani::any_where(|&n| n <= 8);
    let encoded = encode::length_prefixed(&bytes[..len]);
    assert!(encoded.len() == len + 2);
    assert!(u16::from_le_bytes([encoded[0], encoded[1]]) as usize == len);
    let record = chunk(&encoded);
    let mut r = Reader::new(&record).unwrap();
    r.skip_string("t").unwrap();
    assert!(r.remaining() == 0);
    let i: usize = kani::any_where(|&i| i < len);
    assert!(encoded[2 + i] == bytes[i]);
}

/// Every decimal reads back bit for bit: value, sign and scale.
#[kani::proof]
#[kani::unwind(20)]
#[kani::solver(cadical)]
fn a_decimal_reads_back() {
    let (lo, mid, hi): (u32, u32, u32) = (kani::any(), kani::any(), kani::any());
    let negative: bool = kani::any();
    let scale: u32 = kani::any_where(|&s| s <= 28);
    let value = Decimal::from_parts(lo, mid, hi, negative, scale);
    let record = chunk(&encode::decimal(value));
    let read = Reader::new(&record).unwrap().decimal("d").unwrap();
    assert!(read.unpack().lo == lo);
    assert!(read.unpack().mid == mid);
    assert!(read.unpack().hi == hi);
    assert!(read.scale() == scale);
    assert!(read.is_sign_negative() == value.is_sign_negative());
}

/// Patching a span of a record of two chunks, with any payload bytes of up
/// to 3 per chunk and any replacement of up to 3 bytes: the chunk headers
/// still cover the body exactly and keep their continuation bits, the new
/// value is in place, and every byte outside the span and the size field is
/// where it was.
#[kani::proof]
#[kani::unwind(16)]
#[kani::solver(cadical)]
fn a_patch_keeps_the_chunks_intact() {
    let first: usize = kani::any_where(|&n| n <= 3);
    let second: usize = kani::any_where(|&n| n <= 3);
    let payload_a: [u8; 3] = kani::any();
    let payload_b: [u8; 3] = kani::any();
    let mut body = (((first + 4) as u32) | 0x8000_0000).to_le_bytes().to_vec();
    body.extend_from_slice(&payload_a[..first]);
    let second_at = body.len();
    body.extend_from_slice(&((second + 4) as u32).to_le_bytes());
    body.extend_from_slice(&payload_b[..second]);

    let in_second: bool = kani::any();
    let (chunk, from, to) = if in_second {
        (second_at, second_at + 4, second_at + 4 + second)
    } else {
        (0, 4, 4 + first)
    };
    let start: usize = kani::any_where(|&s| s >= from && s <= to);
    let end: usize = kani::any_where(|&e| e >= start && e <= to);
    let value: [u8; 3] = kani::any();
    let len: usize = kani::any_where(|&n| n <= 3);

    let patched = fields::patch_one(&body, Span { start, end, chunk }, &value[..len]).unwrap();

    let header = |at: usize| {
        u32::from_le_bytes([
            patched[at],
            patched[at + 1],
            patched[at + 2],
            patched[at + 3],
        ])
    };
    let one = header(0);
    assert!(one & 0x8000_0000 != 0);
    let two_at = (one & 0x3FFF_FFFF) as usize;
    let two = header(two_at);
    assert!(two & 0x8000_0000 == 0);
    assert!(two_at + (two & 0x3FFF_FFFF) as usize == patched.len());
    assert!(&patched[start..start + len] == &value[..len]);
    let i: usize = kani::any_where(|&i| i < body.len());
    if !(start..end).contains(&i) && !(chunk..chunk + 4).contains(&i) {
        let j = if i >= end { i + len - (end - start) } else { i };
        assert!(patched[j] == body[i]);
    }
}
