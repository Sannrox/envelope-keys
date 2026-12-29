//! `scripts/fuzz.sh` against a stand-in cargo: a failing input fails the run
//! and never reaches the output, which is public in CI.
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

/// SHA-256 of `private-input`.
const DIGEST: &str = "d6d23386e88ade29f43f0e3152f0e18064e9a1eb6cb1fa49be41ddcf7dc271a2";

/// Quotes and saves the input when `$FAIL` is set, as the fuzzer does.
const CARGO: &str = r#"#!/bin/sh
[ "$2" = run ] || exit 0
echo "stat::number_of_executed_units: $EXECUTED"
[ -n "$FAIL" ] || exit 0
echo private-input
echo private-input >&2
for arg; do
  case "$arg" in -artifact_prefix=*) printf private-input >"${arg#*=}crash-1" ;; esac
done
exit 1
"#;

#[test]
fn a_failure_is_reported_without_its_input() {
    let root = std::env::temp_dir().join(format!(
        "envelope-keys-fuzz-script-{}-{:016x}",
        std::process::id(),
        rand::random::<u64>()
    ));
    let repo = Path::new(env!("CARGO_MANIFEST_DIR"));
    for dir in ["scripts", "fuzz", "bin"] {
        fs::create_dir_all(root.join(dir)).expect("temp dir");
    }
    for file in ["scripts/fuzz.sh", "fuzz/rust-toolchain.toml"] {
        fs::copy(repo.join(file), root.join(file)).expect("copy");
    }
    let rustup = "#!/bin/sh\necho \"$ACTIVE-host\"\n";
    for (name, script) in [("cargo", CARGO), ("rustup", rustup)] {
        let path = root.join("bin").join(name);
        fs::write(&path, script).expect("stand-in");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).expect("chmod");
    }
    let path = std::env::var("PATH").expect("PATH");
    let fuzz = |active: &str, executed: &str, fail: &str| {
        let output = Command::new("bash")
            .arg(root.join("scripts/fuzz.sh"))
            .args(["open_kek_file", "1", "7"])
            .env("PATH", format!("{}:{path}", root.join("bin").display()))
            .env("ACTIVE", active)
            .env("EXECUTED", executed)
            .env("FAIL", fail)
            .output()
            .expect("run fuzz.sh");
        let text = [output.stdout, output.stderr].concat();
        (
            output.status.success(),
            String::from_utf8(text).expect("UTF-8"),
        )
    };

    const PINNED: &str = "nightly-2026-11-04";
    let (passed, text) = fuzz(PINNED, "12", "");
    assert!(passed && text.contains("12 inputs"), "{text}");

    let (passed, text) = fuzz(PINNED, "12", "yes");
    assert!(!passed && text.contains(DIGEST), "{text}");
    assert!(!text.contains("private-input"), "{text}");
    assert!(text.contains("fuzz.sh open_kek_file 1 7"), "{text}");

    let (passed, text) = fuzz(PINNED, "0", "");
    assert!(!passed, "a run without inputs passed: {text}");
    let (passed, text) = fuzz("1.97.1", "12", "");
    assert!(!passed, "another toolchain passed: {text}");

    fs::remove_dir_all(root).expect("cleanup");
}
