//! Messages to and from a phone, padded so that their length says little (6.13).

use crate::boundary::{Payload, MAX_PAYLOAD_BYTES};

const LENGTH: usize = 4;
const BLOCK: usize = 1024;
pub const MAX_FRAME_BYTES: usize = (LENGTH + MAX_PAYLOAD_BYTES).next_multiple_of(BLOCK);

/// `4-byte big-endian length || message || zero bytes, up to the next multiple of 1024`.
pub fn pad(message: &Payload) -> Vec<u8> {
    let message = message.as_bytes();
    let length = u32::try_from(message.len()).expect("a payload has at most 256 KiB");
    let mut frame = [&length.to_be_bytes(), message].concat();
    frame.resize(frame.len().next_multiple_of(BLOCK), 0);
    frame
}

/// `None` unless it is exactly what [`pad`] makes of the message in it.
pub fn unpad(frame: &[u8]) -> Option<Payload> {
    let (length, rest) = frame.split_first_chunk()?;
    let length = u32::from_be_bytes(*length) as usize;
    let (message, filler) = rest.split_at_checked(length)?;
    let is_exact = frame.len() == (LENGTH + length).next_multiple_of(BLOCK)
        && filler.iter().all(|byte| *byte == 0);
    is_exact.then(|| message.to_vec().try_into().ok()).flatten()
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;

    use super::*;

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Vectors {
        accepted: Vec<Accepted>,
        refused: Vec<Refused>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Accepted {
        #[serde(with = "hex")]
        message: Vec<u8>,
        #[serde(with = "hex")]
        frame: Vec<u8>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Refused {
        name: String,
        #[serde(with = "hex")]
        frame: Vec<u8>,
    }

    #[test]
    fn frames_are_those_of_the_shared_vectors() {
        let vectors: Vectors =
            serde_json::from_str(include_str!("../../../protocol/vectors/frames.json")).unwrap();
        for Accepted { message, frame } in vectors.accepted {
            // Nothing sends an empty message, and the boundary does not carry one.
            let Ok(payload) = Payload::try_from(message) else {
                assert_eq!(unpad(&frame), None);
                continue;
            };
            assert_eq!(pad(&payload), frame);
            assert_eq!(unpad(&frame), Some(payload));
        }
        for Refused { name, frame } in vectors.refused {
            assert_eq!(unpad(&frame), None, "{name}");
        }
    }

    #[test]
    fn a_frame_has_no_block_more_than_it_needs() {
        for length in [1, 1019, 1020, 1021, 2044, MAX_PAYLOAD_BYTES] {
            let mut frame = pad(&vec![7; length].try_into().unwrap());
            assert!(unpad(&frame).is_some() && frame.len() <= MAX_FRAME_BYTES);
            frame.extend([0; BLOCK]);
            assert_eq!(unpad(&frame), None, "{length}");
        }
    }

    #[test]
    fn fuzz_unpad_never_panics_and_roundtrips() {
        use rand::{rngs::StdRng, Rng, SeedableRng};

        let corpus: Vec<Vec<u8>> = [1, 1019, 1020, 1021, 2044]
            .into_iter()
            .map(|len| pad(&vec![0x5a; len].try_into().unwrap()))
            .collect();

        // Oversized and adversarial length prefixes.
        let mut oversized = vec![0u8; MAX_FRAME_BYTES + BLOCK];
        oversized[..4]
            .copy_from_slice(&(u32::try_from(MAX_PAYLOAD_BYTES + 1).unwrap()).to_be_bytes());
        assert_eq!(unpad(&oversized), None);
        oversized[..4].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(unpad(&oversized), None);
        oversized[..4].copy_from_slice(&0u32.to_be_bytes());
        assert_eq!(unpad(&oversized), None);

        let mut rng = StdRng::seed_from_u64(0xfa4e_0002);
        for round in 0..2000 {
            let input = match round % 4 {
                // Arbitrary random bytes.
                0 => {
                    let len = rng.gen_range(0..=3072);
                    (0..len).map(|_| rng.gen::<u8>()).collect::<Vec<_>>()
                }
                // Mutated valid frame (including length header or zero-padding corruption).
                1 => {
                    let mut buf = corpus[round % corpus.len()].clone();
                    for _ in 0..rng.gen_range(1..=4) {
                        let len = buf.len();
                        let at = rng.gen_range(0..=len);
                        match rng.gen_range(0..4) {
                            0 => buf.truncate(at),
                            1 => buf.insert(at, rng.gen()),
                            2 if !buf.is_empty() => {
                                let idx = at.min(len - 1);
                                buf[idx] ^= 1 << rng.gen_range(0..8);
                            }
                            _ => {
                                buf.extend_from_slice(&[0; 16]);
                            }
                        }
                    }
                    buf
                }
                // Truncated valid frame.
                2 => {
                    let base = &corpus[round % corpus.len()];
                    let cut = rng.gen_range(0..=base.len());
                    base[..cut].to_vec()
                }
                // Block-aligned buffer with crafted length prefixes.
                _ => {
                    let blocks = rng.gen_range(1..=3);
                    let mut buf = vec![0u8; blocks * BLOCK];
                    let crafted_len: u32 = match rng.gen_range(0..5) {
                        0 => 0,
                        1 => u32::MAX,
                        2 => u32::try_from(MAX_PAYLOAD_BYTES + 1).unwrap(),
                        3 => u32::try_from(buf.len() - LENGTH).unwrap(),
                        _ => rng.gen_range(1..=(blocks * BLOCK) as u32),
                    };
                    buf[..4].copy_from_slice(&crafted_len.to_be_bytes());
                    if rng.gen_bool(0.5) {
                        let idx = rng.gen_range(4..buf.len());
                        buf[idx] = rng.gen_range(1..=255);
                    }
                    buf
                }
            };
            if let Some(payload) = unpad(&input) {
                assert_eq!(pad(&payload), input);
            }
        }
    }
}
