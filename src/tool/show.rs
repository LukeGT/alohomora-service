//! Turning things into text for a terminal. Programs and phones chose much of it, so nothing is
//! printed as it is ([`escape`]).

use std::fmt::Write;

use alohomora_protocol::{
    approval_request::Action, load, ApprovalRequest, Attribute, Input, Operation, Sudo, Target,
    TargetKind, Text,
};
use qrcode::{types::Color, EcLevel, QrCode};

use crate::{
    control::PhoneInfo,
    root_core::store::{Attestation, SecurityLevel},
};

/// The escaping rule of 6.3. Letters outside ASCII are not marked here.
pub fn escape(bytes: &[u8]) -> String {
    let mut shown = String::new();
    for chunk in bytes.utf8_chunks() {
        for letter in chunk.valid().chars() {
            match letter {
                '\'' | '"' => shown.push(letter),
                _ if letter.is_ascii_control() => {
                    let _ = write!(shown, "\\u{{{:x}}}", u32::from(letter));
                }
                // This also covers whatever is invisible or changes the direction of the text.
                _ => shown.extend(letter.escape_debug()),
            }
        }
        for byte in chunk.invalid() {
            let _ = write!(shown, "\\x{byte:02x}");
        }
    }
    mark_spaces(&shown)
}

/// A long run of spaces could push something out of sight.
fn mark_spaces(text: &str) -> String {
    let mut shown = String::new();
    let mut rest = text;
    while let Some(start) = rest.find("   ") {
        let spaces = rest[start..].len() - rest[start..].trim_start_matches(' ').len();
        let _ = write!(shown, "{}[{spaces} spaces]", &rest[..start]);
        rest = &rest[start + spaces..];
    }
    shown + rest
}

/// What `setup` and `pair` print. `next` says what to do with the code.
pub fn invitation(link: &str, columns: Option<usize>, next: &str) -> String {
    let code = match qr_code(link, columns) {
        Some(code) => format!(
            "Scan this code with the camera of the new phone, or open the link on it:\n\n{code}"
        ),
        None => {
            "Open this link on the new phone. (This window is too narrow for a QR code.)".into()
        }
    };
    format!(
        "{code}\n\n{link}\n\n\
         Whoever opens the link first takes the place of your phone, so give it to nobody else.\n\
         {next}"
    )
}

/// With the margin that cameras need. In a terminal it is black on white, whatever its own colours are,
/// and `None` if it does not fit. Anywhere else (`columns` is `None`) there are no colours.
fn qr_code(text: &str, columns: Option<usize>) -> Option<String> {
    const MARGIN: usize = 4;
    let (start, end) = match columns {
        Some(_) => ("\x1b[38;5;16;48;5;231m", "\x1b[0m"),
        None => ("", ""),
    };
    let code = QrCode::with_error_correction_level(text, EcLevel::L).ok()?;
    let width = code.width();
    let full = width + 2 * MARGIN;
    if columns.is_some_and(|columns| full > columns) {
        return None;
    }
    let colors = code.to_colors();
    let is_dark = |x: usize, y: usize| {
        let inside = |at: usize| at.checked_sub(MARGIN).filter(|at| *at < width);
        matches!((inside(x), inside(y)), (Some(x), Some(y)) if colors[y * width + x] == Color::Dark)
    };
    let lines = (0..full).step_by(2).map(|y| {
        let blocks = (0..full).map(|x| match (is_dark(x, y), is_dark(x, y + 1)) {
            (true, true) => '█',
            (true, false) => '▀',
            (false, true) => '▄',
            (false, false) => ' ',
        });
        format!("{start}{}{end}", blocks.collect::<String>())
    });
    Some(lines.collect::<Vec<_>>().join("\n"))
}

pub fn phone_name(name: &str, model: &str) -> String {
    format!("{} ({})", escape(name.as_bytes()), escape(model.as_bytes()))
}

/// What is known about the phone's hardware, one line for each thing.
pub fn hardware(attestation: &Attestation) -> Vec<String> {
    match attestation {
        Attestation::Verified { level, patch_level } => {
            let level = match level {
                SecurityLevel::StrongBox => "a security chip (StrongBox)",
                SecurityLevel::TrustedEnvironment => "secure hardware (TEE)",
            };
            let (year, month) = (patch_level / 100, patch_level % 100);
            vec![format!(
                "Keys in {level}, checked. Security update of {year}-{month:02}."
            )]
        }
        Attestation::Failed { warnings } => warnings
            .iter()
            .map(|warning| format!("Warning: {}", escape(warning.as_bytes())))
            .collect(),
    }
}

pub fn phone(phone: &PhoneInfo) -> String {
    let id = phone.id.to_string();
    let first = format!(
        "  {}  id {}",
        phone_name(&phone.name, &phone.model),
        &id[..8]
    );
    let lines = hardware(&phone.attestation).into_iter();
    let lines = lines.map(|line| format!("      {line}"));
    [first]
        .into_iter()
        .chain(lines)
        .collect::<Vec<_>>()
        .join("\n")
}

fn text(text: &Text) -> String {
    let start = escape(&text.start);
    if text.omitted_bytes == 0 {
        return start;
    }
    let end = escape(&text.end);
    format!("{start} [{} bytes left out] {end}", text.omitted_bytes)
}

/// A request for the backup password: one line, and everything there is to know.
pub struct Shown {
    /// In hexadecimal.
    pub id: String,
    pub title: String,
    pub details: Vec<String>,
}

fn target(target: &Target) -> String {
    let collection = escape(target.collection.as_bytes());
    if target.kind() == TargetKind::Collection {
        return format!("the collection \"{collection}\"");
    }
    let label = target.label.as_ref();
    let label = label.map_or_else(
        || "an item without a label".to_owned(),
        |label| format!("\"{}\"", escape(label.as_bytes())),
    );
    let attributes = target.attributes.iter();
    let attributes = attributes.map(|Attribute { key, value }| {
        format!("{}={}", escape(key.as_bytes()), escape(value.as_bytes()))
    });
    let attributes: Vec<_> = attributes.collect();
    let attributes = if attributes.is_empty() {
        String::new()
    } else {
        format!(" [{}]", attributes.join(", "))
    };
    format!("{label} in \"{collection}\"{attributes}")
}

/// `None` if this command cannot read it.
pub fn request(bytes: &[u8]) -> Option<Shown> {
    let request: ApprovalRequest = load(bytes).ok()?;
    let requester = request.requester?;
    let id = request.request_id.iter();
    let id = id.map(|byte| format!("{byte:02x}")).collect();
    let targets = |targets: &[Target]| targets.iter().map(target).collect::<Vec<_>>();
    let quoted = |label: &str| format!("\"{}\"", escape(label.as_bytes()));
    let (title, mut details) = match request.action? {
        Action::Sudo(sudo) => sudo_command(&sudo)?,
        Action::Read(read) => ("Read secrets".to_owned(), targets(&read.targets)),
        Action::Delete(delete) => ("Delete".to_owned(), targets(&delete.targets)),
        Action::Write(write) => {
            let what = if write.replaces { "Replace" } else { "Save" };
            (format!("{what} a secret"), targets(write.target.as_slice()))
        }
        Action::ChangeMetadata(change) => {
            let both = [("from", change.before), ("to", change.after)];
            let lines = both
                .iter()
                .filter_map(|(word, one)| Some(format!("{word} {}", target(one.as_ref()?))));
            ("Change the label of a secret".to_owned(), lines.collect())
        }
        Action::CreateCollection(create) => (
            format!("Create the collection {}", quoted(&create.label)),
            vec![],
        ),
        Action::RenameCollection(rename) => {
            let (old, new) = (quoted(&rename.old_label), quoted(&rename.new_label));
            (format!("Rename the collection {old} to {new}"), vec![])
        }
        Action::RotateMaster(_) => ("Change the master key".to_owned(), vec![]),
        Action::RekeyHost(_) => ("Replace all keys of this machine".to_owned(), vec![]),
        // These are not in the list.
        Action::PairDevice(_) | Action::ConfirmPairing(_) | Action::SetBackupPassword(_) => {
            return None
        }
    };
    details.push(format!(
        "Asked by user {} ({})",
        escape(requester.username.as_bytes()),
        requester.uid
    ));
    for process in &requester.chain {
        let line = process.command_line.as_ref().map(text).unwrap_or_default();
        let comm = escape(process.comm.as_bytes());
        details.push(format!("  by process {} {comm}: {line}", process.pid));
        if let Some(spoof) = &process.spoof {
            let real = spoof.real_executable.as_ref();
            let real = real.map_or_else(String::new, |real| format!(" It is {}.", escape(real)));
            details.push(format!("  Warning: it hides what it is.{real}"));
        }
    }
    Some(Shown { id, title, details })
}

/// `None` if what it says of its arguments makes no sense.
fn sudo_command(sudo: &Sudo) -> Option<(String, Vec<String>)> {
    let argv: Vec<_> = sudo.argv.iter().map(text).collect();
    let mut details = vec![format!("In {}", escape(&sudo.working_directory))];
    // Each by itself, so that a space cannot look like the end of one.
    let lines = |from: usize, arguments: &[String]| {
        let lines = arguments.iter().zip(from..);
        let lines = lines.map(|(argument, at)| format!("  argument {at}: {argument}"));
        lines.collect::<Vec<_>>()
    };
    let title = match &sudo.omitted_arguments {
        None => {
            details.extend(lines(0, &argv));
            argv.join(" ")
        }
        Some(omitted) => {
            let (after, count) = (omitted.after.try_into().ok()?, omitted.count);
            let (first, last) = argv.split_at_checked(after)?;
            let gap = format!("[{count} arguments left out]");
            details.extend(lines(0, first));
            details.push(format!(
                "  Warning: {count} arguments with {} bytes are left out here.",
                omitted.bytes
            ));
            details.extend(lines(after.checked_add(count.try_into().ok()?)?, last));
            [first, &[gap], last].concat().join(" ")
        }
    };
    let user = sudo.target_user.as_deref().unwrap_or("root");
    details.push(format!("As {}", escape(user.as_bytes())));
    if let Some(group) = &sudo.target_group {
        details.push(format!("As group {}", escape(group.as_bytes())));
    }
    // It is certain only if nobody else than root decides what is there (6.1).
    let command = sudo.resolved_command.as_ref();
    let (command, target) = if command.is_some_and(|path| sudo.changeable_files.contains(path)) {
        (
            "Command, not verified",
            "The command now leads to, not verified",
        )
    } else {
        ("Command", "The command is a link to")
    };
    let paths = [
        ("Shell", &sudo.shell),
        (command, &sudo.resolved_command),
        (target, &sudo.command_target),
        ("Input from", &sudo.input_path),
    ];
    for (name, path) in paths {
        details.extend(
            path.as_ref()
                .map(|path| format!("{name}: {}", escape(path))),
        );
    }
    let warnings = [
        (
            sudo.operation() == Operation::Unknown,
            "it has an option that is not known here",
        ),
        (
            matches!(
                sudo.standard_input(),
                Input::Pipe | Input::File | Input::Other
            ),
            "it reads input that you cannot see",
        ),
        (
            matches!(sudo.operation(), Operation::Shell | Operation::Login),
            "it opens a shell, and what is typed there is not shown",
        ),
    ];
    let warnings = warnings.into_iter().filter(|(is_so, _)| *is_so);
    details.extend(warnings.map(|(_, warning)| format!("Warning: {warning}.")));
    for writer in &sudo.input_writers {
        details.push(format!("  input from {}", escape(writer.comm.as_bytes())));
    }
    for file in &sudo.changeable_files {
        let file = escape(file);
        details.push(format!("Warning: {file} can change after you approve."));
    }
    if sudo.omitted_changeable_files > 0 {
        let more = sudo.omitted_changeable_files;
        details.push(format!("Warning: and {more} more files can."));
    }
    for variable in &sudo.preserved_environment {
        let value = variable.value.as_ref().map(text).unwrap_or_default();
        details.push(format!(
            "Keeps {}={value}",
            escape(variable.name.as_bytes())
        ));
    }
    Some((title, details))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_can_control_the_terminal() {
        let cases: [(&[u8], &str); 7] = [
            (b"it's \"plain\"", "it's \"plain\""),
            (b"\x1b[2J\n", "\\u{1b}[2J\\u{a}"),
            (b"a\\b", "a\\\\b"),
            (b"\xff\xfe", "\\xff\\xfe"),
            ("Zoë\u{202e}\u{200b}".as_bytes(), "Zoë\\u{202e}\\u{200b}"),
            (b"a    b  c", "a[4 spaces]b  c"),
            (b"", ""),
        ];
        for (bytes, shown) in cases {
            assert_eq!(escape(bytes), shown);
        }
    }

    #[test]
    fn hardware_is_shown_with_every_warning() {
        let shows = |level| {
            hardware(&Attestation::Verified {
                level,
                patch_level: 202_601,
            })
        };
        assert_eq!(
            shows(SecurityLevel::StrongBox),
            ["Keys in a security chip (StrongBox), checked. Security update of 2026-01."]
        );
        assert_eq!(
            shows(SecurityLevel::TrustedEnvironment),
            ["Keys in secure hardware (TEE), checked. Security update of 2026-01."]
        );
        let warnings = vec!["One.".to_owned(), "\x1bTwo.".to_owned()];
        assert_eq!(
            hardware(&Attestation::Failed { warnings }),
            ["Warning: One.", "Warning: \\u{1b}Two."]
        );
    }

    fn fixture(name: &str) -> Shown {
        let path = format!(
            "{}/protocol/fixtures/ApprovalRequest/{name}.binpb",
            env!("CARGO_MANIFEST_DIR")
        );
        request(&std::fs::read(path).unwrap()).unwrap()
    }

    #[test]
    fn what_is_left_out_of_a_sudo_is_said_where_it_is() {
        let Shown { title, details, .. } = fixture("sudo-more-arguments");
        assert!(title.contains(" arguments left out]"), "{title}");
        let at = details
            .iter()
            .position(|line| line.contains("are left out here"))
            .unwrap();
        // The numbers go on where the complete list does.
        let number = |line: &str| {
            let number = line.strip_prefix("  argument ").unwrap();
            number.split_once(':').unwrap().0.parse::<u32>().unwrap()
        };
        let count = details[at].strip_prefix("  Warning: ").unwrap();
        let count: u32 = count.split_once(' ').unwrap().0.parse().unwrap();
        let (before, after) = (number(&details[at - 1]), number(&details[at + 1]));
        assert_eq!(after, before + count + 1);

        let Shown { details, .. } = fixture("sudo-more-files");
        let is_more = |line: &String| line.starts_with("Warning: and ");
        assert!(details.iter().any(is_more), "{details:?}");
    }

    #[test]
    fn a_command_that_can_change_is_not_shown_as_certain() {
        let sudo = |changeable: &[&[u8]]| Sudo {
            argv: vec![Text {
                start: b"sudo".to_vec(),
                ..Text::default()
            }],
            resolved_command: Some(b"tool".to_vec()),
            command_target: Some(b"/opt/tool".to_vec()),
            changeable_files: changeable.iter().map(|file| file.to_vec()).collect(),
            ..Sudo::default()
        };
        let shows = |sudo: &Sudo, line: &str| {
            let (_, details) = sudo_command(sudo).unwrap();
            assert!(details.iter().any(|shown| shown == line), "{details:?}");
        };
        shows(&sudo(&[]), "Command: tool");
        shows(&sudo(&[]), "The command is a link to: /opt/tool");
        shows(&sudo(&[b"tool"]), "Command, not verified: tool");
        shows(
            &sudo(&[b"tool"]),
            "The command now leads to, not verified: /opt/tool",
        );
    }

    #[test]
    fn a_qr_code_is_shown_only_if_it_fits() {
        let text = "x".repeat(150);
        assert_eq!(qr_code(&text, Some(40)), None);
        let shown = qr_code(&text, Some(80)).unwrap();
        let lines: Vec<_> = shown.lines().collect();
        // Black on white on every line, and white around it.
        assert!(lines
            .iter()
            .all(|line| line.starts_with("\x1b[38;5;16;48;5;231m    ")));
        assert!(!lines[0].contains(['█', '▀', '▄']) && lines[2].contains('█'));
        assert!(lines.len() < 30);
        // In a chat, colours would only be noise.
        let plain = qr_code(&text, None).unwrap();
        assert!(!plain.contains('\x1b') && plain.lines().count() == lines.len());
    }

    #[test]
    fn every_kind_of_request_can_be_shown() {
        let directory = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/protocol/fixtures/ApprovalRequest"
        );
        let mut shown = 0;
        for file in std::fs::read_dir(directory).unwrap() {
            let path = file.unwrap().path();
            if path
                .extension()
                .is_none_or(|extension| extension != "binpb")
            {
                continue;
            }
            let name = path.file_stem().unwrap().to_str().unwrap().to_owned();
            let request = request(&std::fs::read(&path).unwrap());
            let is_for_phones =
                ["pair-device", "confirm-pairing", "set-backup-password"].contains(&&name[..]);
            assert_eq!(request.is_none(), is_for_phones, "{name}");
            if let Some(Shown { id, title, details }) = request {
                assert_eq!(id.len(), 64);
                assert!(!title.is_empty() && !details.is_empty(), "{name}");
                let lines = [&[title], &details[..]].concat();
                assert!(!lines.concat().contains(char::is_control), "{name}");
                shown += 1;
            }
        }
        assert!(shown > 10);
    }
}
