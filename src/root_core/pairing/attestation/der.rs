//! As much of DER as certificates and Android's key description need. It allocates nothing, never
//! calls itself, and every step makes the input shorter.

/// The first byte of a tag, for the types that are used here.
pub const BOOLEAN: u32 = 0x01;
pub const INTEGER: u32 = 0x02;
pub const BIT_STRING: u32 = 0x03;
pub const OCTET_STRING: u32 = 0x04;
pub const OBJECT_ID: u32 = 0x06;
pub const ENUMERATED: u32 = 0x0a;
pub const SEQUENCE: u32 = 0x30;
pub const SET: u32 = 0x31;
const CONTEXT: u32 = 0xa0;
/// Marks a tag whose number is in the bytes after the first.
const LONG: u32 = 0x1f;
/// Far above every tag of a key description.
const MAX_TAG: u32 = 0xffff;

/// `[number] EXPLICIT`. The number of a tag above 30 is kept above the first byte.
pub const fn context(number: u32) -> u32 {
    if number < LONG {
        CONTEXT | number
    } else {
        CONTEXT | LONG | (number << 8)
    }
}

#[derive(Clone, Copy)]
pub struct Element<'a> {
    pub tag: u32,
    pub content: &'a [u8],
    /// With its tag and length.
    pub whole: &'a [u8],
}

/// What is left to read. Everything returns `None` if it is not DER, or not what was asked for.
#[derive(Clone, Copy)]
pub struct Reader<'a>(pub &'a [u8]);

impl<'a> Reader<'a> {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn byte(&mut self) -> Option<u8> {
        let (first, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(*first)
    }

    fn tag(&mut self) -> Option<u32> {
        let first = u32::from(self.byte()?);
        if first & LONG != LONG {
            return Some(first);
        }
        let mut number = 0_u32;
        loop {
            let byte = self.byte()?;
            // No leading zeros.
            if number == 0 && byte == 0x80 {
                return None;
            }
            number = (number << 7) | u32::from(byte & 0x7f);
            if number > MAX_TAG {
                return None;
            }
            if byte & 0x80 == 0 {
                break;
            }
        }
        (number >= LONG).then_some(first | (number << 8))
    }

    fn length(&mut self) -> Option<usize> {
        let first = self.byte()?;
        if first < 0x80 {
            return Some(first.into());
        }
        let count = usize::from(first & 0x7f);
        if !(1..=3).contains(&count) {
            return None;
        }
        let mut length = 0;
        for _ in 0..count {
            length = (length << 8) | usize::from(self.byte()?);
        }
        // There is only one way to write each length.
        let shortest = match count {
            1 => 0x80,
            2 => 0x100,
            _ => 0x1_0000,
        };
        (length >= shortest).then_some(length)
    }

    pub fn any(&mut self) -> Option<Element<'a>> {
        let start = self.0;
        let tag = self.tag()?;
        let length = self.length()?;
        let (content, rest) = self.0.split_at_checked(length)?;
        self.0 = rest;
        Some(Element {
            tag,
            content,
            whole: &start[..start.len() - rest.len()],
        })
    }

    /// The next element, which must have this tag.
    pub fn take(&mut self, tag: u32) -> Option<Element<'a>> {
        self.any().filter(|element| element.tag == tag)
    }

    /// The same, for reading what is in it.
    pub fn enter(&mut self, tag: u32) -> Option<Reader<'a>> {
        self.take(tag).map(|element| Reader(element.content))
    }

    /// A number that fits. Every number that matters here is small and not negative.
    pub fn number(&mut self, tag: u32) -> Option<u32> {
        let content = self.take(tag)?.content;
        let is_short = matches!(content, [first, ..] if *first < 0x80) && content.len() <= 5;
        if !is_short {
            return None;
        }
        let number = content
            .iter()
            .fold(0_u64, |number, byte| (number << 8) | u64::from(*byte));
        number.try_into().ok()
    }

    /// A bit string of whole bytes.
    pub fn bits(&mut self) -> Option<&'a [u8]> {
        self.take(BIT_STRING)?.content.strip_prefix(&[0])
    }
}

/// The whole of `bytes` as one element with this tag, for reading what is in it.
pub fn only(bytes: &[u8], tag: u32) -> Option<Reader<'_>> {
    let mut reader = Reader(bytes);
    let inside = reader.enter(tag)?;
    reader.is_empty().then_some(inside)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_reads_long_tags_and_lengths() {
        let long = [&[0xbf, 0x85, 0x3d, 0x03][..], &[2, 1, 7]].concat();
        let mut inside = only(&long, context(701)).unwrap();
        assert_eq!(inside.number(INTEGER), Some(7));
        assert!(inside.is_empty());
        let bytes = [&[4, 0x81, 200][..], &[9; 200]].concat();
        assert_eq!(only(&bytes, OCTET_STRING).unwrap().0, [9; 200]);
    }

    #[test]
    fn it_refuses_what_is_not_der() {
        let refused: [(&str, &[u8]); 9] = [
            ("nothing", &[]),
            ("no length", &[4]),
            ("cut", &[4, 2, 1]),
            ("more after it", &[4, 0, 0]),
            ("no fixed length", &[4, 0x80, 0, 0]),
            ("a length written too long", &[4, 0x81, 1, 0]),
            ("a huge length", &[4, 0x84, 0xff, 0xff, 0xff, 0xff]),
            ("a short tag written long", &[0xbf, 5, 0]),
            (
                "a long tag with a leading zero",
                &[0xbf, 0x80, 0x85, 0x3d, 0],
            ),
        ];
        for (name, bytes) in refused {
            let read = [OCTET_STRING, context(5), context(701)].map(|tag| only(bytes, tag));
            assert!(read.iter().all(Option::is_none), "{name}");
        }
        for number in [&[2, 0][..], &[2, 1, 0x80], &[2, 6, 0, 1, 1, 1, 1, 1]] {
            assert_eq!(Reader(number).number(INTEGER), None);
        }
    }

    #[test]
    fn fuzz_der_reader_never_panics() {
        use rand::{rngs::StdRng, Rng, SeedableRng};

        let tags = [
            BOOLEAN,
            INTEGER,
            BIT_STRING,
            OCTET_STRING,
            OBJECT_ID,
            ENUMERATED,
            SEQUENCE,
            SET,
            context(0),
            context(3),
            context(701),
            context(709),
        ];

        // Oversized and pathological DER headers.
        let mut oversized = vec![0x30, 0x83, 0x02, 0x00, 0x00];
        oversized.resize(128 * 1024, 0xab);
        assert!(only(&oversized, SEQUENCE).is_none());
        let mut reader = Reader(&oversized);
        while reader.any().is_some() {}

        let mut rng = StdRng::seed_from_u64(0xde00_0004);
        for round in 0..2000 {
            let input = match round % 3 {
                // Arbitrary random bytes.
                0 => {
                    let len = rng.gen_range(0..=512);
                    (0..len).map(|_| rng.gen::<u8>()).collect::<Vec<_>>()
                }
                // Crafted DER-like prefixes with random tails (long tags, multi-byte lengths).
                1 => {
                    let mut buf = Vec::with_capacity(64);
                    match rng.gen_range(0..4) {
                        0 => buf.extend_from_slice(&[0x30, 0x82, rng.gen(), rng.gen()]),
                        1 => buf.extend_from_slice(&[0xbf, 0x80 | rng.gen::<u8>(), rng.gen()]),
                        2 => buf.extend_from_slice(&[0x02, rng.gen_range(0..=8)]),
                        _ => buf.extend_from_slice(&[0x03, rng.gen_range(0..=16), rng.gen()]),
                    }
                    let tail = rng.gen_range(0..=64);
                    buf.extend((0..tail).map(|_| rng.gen::<u8>()));
                    buf
                }
                // Deeply nested sequences.
                _ => {
                    let depth = rng.gen_range(1..=64);
                    let mut buf = vec![0x02, 0x01, rng.gen()];
                    for _ in 0..depth {
                        let len = buf.len();
                        let mut outer = vec![0x30];
                        if len < 0x80 {
                            outer.push(len as u8);
                        } else {
                            outer.push(0x82);
                            outer.extend_from_slice(&(len as u16).to_be_bytes());
                        }
                        outer.extend_from_slice(&buf);
                        buf = outer;
                    }
                    if rng.gen_bool(0.5) {
                        let cut = rng.gen_range(0..=buf.len());
                        buf.truncate(cut);
                    }
                    buf
                }
            };

            let tag = tags[round % tags.len()];
            let _ = only(&input, tag);
            let _ = Reader(&input).number(INTEGER);
            let _ = Reader(&input).bits();
            let mut reader = Reader(&input);
            while reader.any().is_some() {}
        }
    }
}
