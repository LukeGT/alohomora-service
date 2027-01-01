//! sudo's arguments as it got them. **The older sudo writes over its own**: in `--preserve-env=A,B` it puts a zero
//! in the place of each comma. `/proc` then shows two arguments, of which the second could pass for the command.
//! But where each argument starts stays in the memory of the process, as Linux put it there.

use std::{fs::File, os::unix::fs::FileExt};

use super::{guesses::is_list, reading::list};
use crate::process_tree::ProcTree;

const WORD: usize = size_of::<usize>();
/// In proc(5): where the process found its arguments when it started, and the first and last byte of them.
const STACK: usize = 28;
const FIRST: usize = 48;
const LAST: usize = 49;
/// More than Linux takes.
const MOST: usize = 4 * 1024 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub struct Typed {
    pub arguments: Vec<Vec<u8>>,
    /// Which of those in `/proc` belong to the one before them.
    pub pieces: Vec<usize>,
}

/// `None` if the memory cannot be read, or does not look like that.
pub fn typed(pid: u32) -> Option<Typed> {
    let tree = ProcTree::system();
    let field = |number| tree.stat_field(pid, number)?.parse::<usize>().ok();
    let (stack, first, last) = (field(STACK)?, field(FIRST)?, field(LAST)?);
    let memory = File::open(tree.pid_dir(pid).join("mem")).ok()?;
    let read = |at: usize, length: usize| {
        let mut bytes = vec![0; Some(length).filter(|length| *length <= MOST)?];
        memory.read_exact_at(&mut bytes, at.try_into().ok()?).ok()?;
        Some(bytes)
    };
    let words = |at: usize, count: usize| {
        let bytes = read(at, count.checked_mul(WORD)?)?;
        let words = bytes.as_chunks::<WORD>().0.iter();
        Some(
            words
                .map(|word| usize::from_ne_bytes(*word))
                .collect::<Vec<_>>(),
        )
    };
    // Their number, where each of them starts, and a zero.
    let count = *words(stack, 1)?.first()?;
    let mut starts = words(stack.checked_add(WORD)?, count.checked_add(1)?)?;
    if starts.pop()? != 0 {
        return None;
    }
    cut(&read(first, last.checked_sub(first)?)?, first, &starts)
}

/// `area` has all of them, and begins at `first`.
fn cut(area: &[u8], first: usize, starts: &[usize]) -> Option<Typed> {
    if starts.first() != Some(&first) {
        return None;
    }
    let ends = starts[1..].iter().copied().chain([first + area.len()]);
    let mut typed = Typed {
        arguments: Vec::new(),
        pieces: Vec::new(),
    };
    let mut shown = 0;
    for (start, end) in starts.iter().zip(ends) {
        let argument = area.get(start.checked_sub(first)?..end.checked_sub(first)?)?;
        let argument = argument.strip_suffix(b"\0")?;
        shown += 1;
        for _ in argument.iter().filter(|&&byte| byte == 0) {
            typed.pieces.push(shown);
            shown += 1;
        }
        let comma = |&byte: &u8| if byte == 0 { b',' } else { byte };
        typed.arguments.push(argument.iter().map(comma).collect());
    }
    Some(typed)
}

/// What `/proc` shows, with the pieces in their places. **Only a list of variables can have any**, so nobody can
/// make something else of the arguments with this. `None` if they do not fit.
pub fn joined(shown: Vec<Vec<u8>>, pieces: &[usize]) -> Option<Vec<Vec<u8>>> {
    let mut pieces = pieces.iter().copied().peekable();
    let mut arguments: Vec<Vec<u8>> = Vec::new();
    for (at, argument) in shown.into_iter().enumerate() {
        if pieces.next_if_eq(&at).is_none() {
            arguments.push(argument);
            continue;
        }
        let list = arguments.last_mut().filter(|list| is_list(list))?;
        list.push(b',');
        list.extend(argument);
    }
    pieces.next().is_none().then_some(arguments)
}

/// The same, or else what `/proc` shows.
pub fn typed_or_shown(pid: u32, shown: &[u8]) -> Vec<Vec<u8>> {
    typed(pid).map_or_else(|| list(shown), |typed| typed.arguments)
}

#[cfg(test)]
mod tests {
    use std::process::{Command, Stdio};

    use super::*;

    #[test]
    fn a_zero_in_an_argument_was_a_comma() {
        let area = b"sudo\0--preserve-env=A\0apt\0\0./evil\0\0";
        let expected = ["sudo", "--preserve-env=A,apt,", "./evil", ""];
        let starts = [100, 105, 127, 134].map(|at| at + 900);
        assert_eq!(
            cut(area, 1000, &starts).unwrap(),
            Typed {
                arguments: expected
                    .map(|argument| argument.as_bytes().to_vec())
                    .to_vec(),
                pieces: vec![2, 3],
            }
        );
        let typed = cut(area, 1000, &starts).unwrap();
        let shown = || list(area);
        assert_eq!(joined(shown(), &typed.pieces), Some(typed.arguments));
        // Nothing else can be joined, and nothing may be left.
        for pieces in [&[0][..], &[1], &[2, 4], &[2, 3, 9], &[3]] {
            assert_eq!(joined(shown(), pieces), None, "{pieces:?}");
        }
        // Anything that does not fit is not taken.
        for starts in [
            &[][..],
            &[1001],
            &[1000, 1003],
            &[1000, 1030, 1005],
            &[1000, 9000],
        ] {
            assert_eq!(cut(area, 1000, starts), None, "{starts:?}");
        }
    }

    #[test]
    fn a_real_process_has_what_proc_shows() {
        let mut process = Command::new("sh")
            .args(["-c", "read line", "", "a b", "", ""])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let shown = loop {
            let shown = list(&std::fs::read(format!("/proc/{}/cmdline", process.id())).unwrap());
            if shown.first().is_some_and(|name| name == b"sh") {
                break shown;
            }
            std::thread::yield_now();
        };
        let found = typed(process.id());
        drop(process.stdin.take());
        process.wait().unwrap();
        let found = found.unwrap();
        assert_eq!((&found.arguments, found.pieces.len()), (&shown, 0));
        assert_eq!(shown.len(), 7);
    }
}
