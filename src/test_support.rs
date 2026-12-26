//! Helpers shared by unit tests.

use std::{
    path::{Path, PathBuf},
    sync::atomic::{AtomicU32, Ordering},
};

static COUNTER: AtomicU32 = AtomicU32::new(0);

/// Minimal self-cleaning temp dir (avoids a new dev-dependency).
pub struct TempDir(PathBuf);

impl TempDir {
    pub fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "alohomora-test-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&path).unwrap();
        TempDir(path)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Serialises unit tests that change process-wide environment variables
/// such as `ALOHOMORA_KEY_DIR`.
pub static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Names that must never reach the filesystem as they are.
pub fn hostile_names() -> Vec<String> {
    [
        "",
        ".",
        "..",
        "../x",
        "../../x",
        "a/../../x",
        "a/b",
        "a/",
        "/",
        "/absolute",
        "..\\x",
        "nul\0byte",
        "new\nline",
        "with space",
        ".hidden",
        "x.gpg",
        "%2e%2e%2fx",
        // fullwidth and one-dot-leader lookalikes, overline, right-to-left override
        "\u{ff0e}\u{ff0e}\u{ff0f}x",
        "\u{2024}\u{2024}\u{2215}x",
        "x\u{0305}",
        "\u{202e}x",
        "caf\u{e9}",
    ]
    .map(String::from)
    .into_iter()
    .chain(["a".repeat(100_000), "../".repeat(5_000)])
    .collect()
}
