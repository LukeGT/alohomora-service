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
}
