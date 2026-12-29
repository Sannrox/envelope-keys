//! What each fuzz target does with one input, through the public API. The
//! targets and `tests/fuzz_replay.rs` both run this code.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::LazyLock;

use envelope_keys::{
    Dek, FileKeyProvider, KeyError, KeyProvider, RuntimeProfile, UnwrapGrant, WrappedDek,
};
use serde_json::Value;

pub const FIXTURE_KEK: &[u8] = include_bytes!("../tests/fixtures/sekai-keys-1.0.0/provider.kek");
pub const FIXTURE_ENVELOPE: &[u8] =
    include_bytes!("../tests/fixtures/sekai-keys-1.0.0/wrapped-dek.json");

/// Opens `bytes` as a KEK file. Bytes without its magic become the flags and
/// everything behind the first key of the fixture KEK file, so that inputs
/// reach the previous key and the revoked ids. The file is gone on return, so
/// the provider can unwrap but no longer save a change.
pub fn open_kek_file(bytes: &[u8]) -> Result<FileKeyProvider, KeyError> {
    let grafted;
    let bytes = match bytes {
        [flags, rest @ ..] if !bytes.starts_with(b"SKK1") => {
            grafted = [&FIXTURE_KEK[..5], &[*flags], &FIXTURE_KEK[6..76], rest].concat();
            &grafted
        }
        _ => bytes,
    };
    let dir = TempDir::new();
    let path = dir.0.join("provider.kek");
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    // The provider refuses a KEK file that is not owner-only.
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options
        .open(&path)
        .and_then(|mut file| file.write_all(bytes))
        .expect("write KEK file");
    FileKeyProvider::open(&path, RuntimeProfile::Development)
}

/// Unwraps `bytes` under the fixture KEK, with a grant that matches the
/// envelope so that only the provider's own decoding can refuse it. Bytes that
/// are no serialized envelope become the ciphertext of the fixture envelope,
/// so every input reaches the unwrap.
pub fn unwrap_envelope(bytes: &[u8]) -> Result<Dek, KeyError> {
    static PROVIDER: LazyLock<FileKeyProvider> =
        LazyLock::new(|| open_kek_file(FIXTURE_KEK).expect("fixture KEK"));
    let wrapped: WrappedDek = serde_json::from_slice(bytes).unwrap_or_else(|_| {
        let mut envelope: Value = serde_json::from_slice(FIXTURE_ENVELOPE).expect("fixture JSON");
        envelope["ciphertext"] = bytes.into();
        serde_json::from_value(envelope).expect("fixture envelope")
    });
    let grant = UnwrapGrant {
        tenant_id: wrapped.tenant_id.clone(),
        purpose: wrapped.purpose,
        expires_unix_secs: 1,
    };
    PROVIDER
        .unwrap(&wrapped, &grant, "fuzz", 0)
        .map(|outcome| outcome.dek)
}

/// One input's directory, unique to this process and call.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "envelope-keys-fuzz-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        fs::create_dir(&dir).expect("temp dir");
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
