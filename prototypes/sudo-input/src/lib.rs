//! PROTOTYPE (AGT-362): what root can read about a running `sudo` while PAM waits.

pub mod cli;
pub mod inspect;

/// Bytes as text without loss: invalid UTF-8 and control bytes become `\xNN`, a backslash `\\`.
pub fn show(bytes: &[u8]) -> String {
    let mut out = String::new();
    for chunk in bytes.utf8_chunks() {
        for c in chunk.valid().chars() {
            match c {
                '\\' => out.push_str("\\\\"),
                c if c.is_control() => out.push_str(&format!("\\x{:02x}", c as u32)),
                c => out.push(c),
            }
        }
        for b in chunk.invalid() {
            out.push_str(&format!("\\x{b:02x}"));
        }
    }
    out
}
