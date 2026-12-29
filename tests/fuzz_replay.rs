//! Replays every saved fuzz input (`fuzz/seeds/<target>/`) on stable, through
//! the code the fuzz targets run.

use std::fs;
use std::path::Path;

#[path = "../fuzz/cases.rs"]
mod cases;

/// Without this, a harness that refused everything would pass the replay.
#[test]
fn the_cases_accept_the_fixtures() {
    cases::open_kek_file(cases::FIXTURE_KEK).expect("fixture KEK file");
    let dek = cases::unwrap_envelope(cases::FIXTURE_ENVELOPE).expect("fixture envelope");
    let expected: [u8; 32] = std::array::from_fn(|i| i as u8);
    assert_eq!(dek.as_bytes(), &expected);
}

#[test]
fn saved_kek_files_are_refused() {
    replay("open_kek_file", |bytes| {
        cases::open_kek_file(bytes).is_err()
    });
}

#[test]
fn saved_envelopes_are_refused() {
    replay("unwrap_envelope", |bytes| {
        cases::unwrap_envelope(bytes).is_err()
    });
}

/// Damage behind the first key: each input is the flags and what follows it.
#[test]
fn damaged_kek_files_are_refused() {
    // Every id is there, so only the limit of 10,000 refuses the longer list.
    let revoked = |count: u32| {
        let ids: String = (0..count).map(|i| format!("\0\x05{i:05}")).collect();
        [&[0], &count.to_be_bytes()[..], ids.as_bytes()].concat()
    };
    cases::open_kek_file(&revoked(10_000)).expect("as many revoked ids as allowed");
    for (damage, bytes) in [
        ("too many revoked ids", revoked(10_001)),
        ("revoked id cut", b"\0\0\0\0\x01\0\x05dek-".to_vec()),
        (
            "previous key cut",
            [b"\x02\0\x03kek", &[b'K'; 31][..]].concat(),
        ),
    ] {
        assert!(cases::open_kek_file(&bytes).is_err(), "{damage}");
    }
}

fn replay(target: &str, refused: impl Fn(&[u8]) -> bool) {
    let seeds = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fuzz/seeds")
        .join(target);
    let mut replayed = 0;
    for seed in fs::read_dir(seeds).expect("seed directory") {
        let path = seed.expect("seed").path();
        // Named first, so that a panic in the library shows its input.
        eprintln!("replay {}", path.display());
        assert!(refused(&fs::read(&path).expect("read seed")), "accepted");
        replayed += 1;
    }
    assert!(replayed > 0, "no saved input for {target}");
}
