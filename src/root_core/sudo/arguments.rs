//! sudo's arguments as a request has them (6.1). Most are sent whole. A list that is too long for a
//! request, such as `sudo rm *` in a large directory, loses its middle: the phone says how much is
//! missing, and gets a hash of all of it.

use alohomora_protocol::{OmittedArguments, Text};
use sha2::{Digest, Sha256};

use crate::root_core::requests::text;

/// For the first arguments, which say what is done, and for the last. The rest of the 200 KiB that a
/// request can have is for everything else in it.
const FIRST_BYTES: usize = 96 * 1024;
const LAST_BYTES: usize = 32 * 1024;
/// What an argument needs beyond its own bytes, and more.
const EACH: usize = 16;

pub fn shorten(arguments: &[Vec<u8>]) -> (Vec<Text>, Option<OmittedArguments>) {
    let texts: Vec<_> = arguments.iter().map(|argument| text(argument)).collect();
    let size = |text: &Text| text.start.len() + text.end.len() + EACH;
    if texts.iter().map(size).sum::<usize>() <= FIRST_BYTES + LAST_BYTES {
        return (texts, None);
    }
    let fitting = |texts: &mut dyn Iterator<Item = &Text>, mut room: usize| {
        let fits = |text: &&Text| {
            let left = room.checked_sub(size(text));
            room = left.unwrap_or(0);
            left.is_some()
        };
        texts.take_while(fits).count()
    };
    let first = fitting(&mut texts.iter(), FIRST_BYTES);
    let last = fitting(&mut texts[first..].iter().rev(), LAST_BYTES);
    let missing = first..arguments.len() - last;
    let omitted = OmittedArguments {
        after: number(first),
        count: number(missing.len()),
        bytes: arguments[missing.clone()]
            .iter()
            .map(|argument| argument.len() as u64)
            .sum(),
        list_hash: hash(arguments).to_vec(),
    };
    let sent = [&texts[..missing.start], &texts[missing.end..]].concat();
    (sent, Some(omitted))
}

fn number(count: usize) -> u32 {
    u32::try_from(count).unwrap_or(u32::MAX)
}

/// Of the complete list, as `/proc` has it: each argument with a zero after it.
fn hash(arguments: &[Vec<u8>]) -> [u8; 32] {
    let hasher = arguments.iter().fold(Sha256::new(), |hasher, argument| {
        hasher.chain_update(argument).chain_update([0])
    });
    hasher.finalize().into()
}

#[cfg(test)]
mod tests {
    use alohomora_protocol::{load, ApprovalRequest};

    use super::*;

    fn list(arguments: impl IntoIterator<Item = String>) -> Vec<Vec<u8>> {
        arguments.into_iter().map(String::into_bytes).collect()
    }

    #[test]
    fn a_list_that_fits_is_complete() {
        let arguments = list(["sudo", "", "rm"].map(String::from));
        let whole = arguments.iter().map(|argument| text(argument)).collect();
        assert_eq!(shorten(&arguments), (whole, None));
        // A few long ones are shortened by themselves, and none is missing.
        let long = list(["a", "b", "c"].map(|letter| letter.repeat(100_000)));
        assert_eq!(shorten(&long).1, None);
    }

    #[test]
    fn a_list_that_does_not_fit_loses_its_middle() {
        let names = (0..50_000).map(|number| format!("file-{number}.log"));
        let arguments = list(
            ["sudo".to_owned(), "rm".to_owned()]
                .into_iter()
                .chain(names),
        );
        let (sent, omitted) = shorten(&arguments);
        let omitted = omitted.unwrap();
        let (after, count) = (omitted.after as usize, omitted.count as usize);
        assert_eq!(sent.len() + count, arguments.len());
        let missing = &arguments[after..after + count];
        assert_eq!(
            omitted.bytes,
            missing.iter().map(|a| a.len() as u64).sum::<u64>()
        );
        let (first, last) = sent.split_at(after);
        assert!(first.len() > last.len() && last.len() > 500);
        let is_same = |sent: &[Text], own: &[Vec<u8>]| sent.iter().map(|t| &t.start).eq(own);
        assert!(is_same(first, &arguments[..after]));
        assert!(is_same(last, &arguments[after + count..]));

        // Any other list has another hash, also if only a missing one differs.
        let mut other = arguments.clone();
        other[25_000].push(b'x');
        let (other_sent, other_omitted) = shorten(&other);
        assert_eq!(other_sent, sent);
        assert_ne!(other_omitted.unwrap().list_hash, omitted.list_hash);
    }

    #[test]
    fn the_hash_is_the_one_of_the_vectors() {
        let bytes =
            include_bytes!("../../../protocol/fixtures/ApprovalRequest/sudo-more-arguments.binpb");
        let request: ApprovalRequest = load(bytes).unwrap();
        let Some(crate::root_core::requests::Action::Sudo(sudo)) = request.action else {
            panic!("not sudo");
        };
        let names = (0..5000).map(|number| format!("{number}.log"));
        let arguments = list(
            ["sudo".to_owned(), "rm".to_owned()]
                .into_iter()
                .chain(names),
        );
        assert_eq!(sudo.omitted_arguments.unwrap().list_hash, hash(&arguments));
    }
}
