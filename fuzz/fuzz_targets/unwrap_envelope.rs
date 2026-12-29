#![no_main]

#[path = "../cases.rs"]
#[allow(dead_code, reason = "each target runs one of the cases")]
mod cases;

libfuzzer_sys::fuzz_target!(|bytes: &[u8]| {
    let _ = cases::unwrap_envelope(bytes);
});
