//! The emergency passphrase: six words that nobody chose (5.6).
//!
//! The list is the EFF's "large wordlist" by Joseph Bonneau, without its dice numbers, from
//! <https://www.eff.org/dice>. It is licensed under CC BY 3.0 US.

use rand::{rngs::OsRng, seq::SliceRandom};
use zeroize::Zeroizing;

const LIST: &str = include_str!("eff_large_wordlist.txt");
const WORDS: usize = 6;

/// About 77 bits: 7776 words, each with the same chance every time.
pub fn generate() -> Zeroizing<String> {
    let list: Vec<_> = LIST.lines().collect();
    let words: Vec<&str> = (0..WORDS)
        .map(|_| *list.choose(&mut OsRng).expect("the list has words"))
        .collect();
    Zeroizing::new(words.join(" "))
}

/// As it was generated, whatever the case and the spaces between the words.
pub fn tidy(typed: &str) -> Zeroizing<String> {
    let words: Vec<_> = typed.split_whitespace().map(str::to_lowercase).collect();
    let words: Vec<_> = words.into_iter().map(Zeroizing::new).collect();
    let words: Vec<&str> = words.iter().map(|word| word.as_str()).collect();
    Zeroizing::new(words.join(" "))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn a_passphrase_is_six_words_of_the_list() {
        let list: BTreeSet<_> = LIST.lines().collect();
        assert_eq!(list.len(), 7776);
        assert!(list.iter().all(|word| tidy(word).as_str() == *word));
        let (one, other) = (generate(), generate());
        assert_ne!(one, other);
        assert_eq!(one.split(' ').count(), WORDS);
        assert!(one.split(' ').all(|word| list.contains(word)));
    }

    #[test]
    fn typing_it_untidily_does_not_matter() {
        assert_eq!(tidy("  One two\tTHREE \n").as_str(), "one two three");
    }
}
