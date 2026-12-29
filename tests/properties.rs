//! The envelope contract over generated inputs, through the public API.
//!
//! A failure prints the minimized input and saves its seed next to this file
//! in `properties.proptest-regressions`; commit that file with the fix. Keys
//! and nonces inside a provider stay random, so a seed replays the inputs.

use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;

use envelope_keys::{
    Dek, FileKeyProvider, KeyError, KeyId, KeyProvider, KeyPurpose, MemoryKeyProvider,
    RuntimeProfile, TenantId, UnwrapGrant, WrappedDek,
};
use proptest::prelude::*;
use proptest::sample::{Index, select};
use proptest::test_runner::{FileFailurePersistence, TestCaseResult};

const PURPOSES: [KeyPurpose; 5] = [
    KeyPurpose::Store,
    KeyPurpose::Spill,
    KeyPurpose::Cache,
    KeyPurpose::Backup,
    KeyPurpose::Export,
];

/// Any valid id: not blank, no NUL, and at most 63 characters, so it stays
/// within the 256-byte limit.
const ID: &str = r"[^\x00]{0,31}[^\x00\s][^\x00]{0,31}";

fn config(cases: u32) -> ProptestConfig {
    ProptestConfig {
        cases,
        // The default of four per case stops short of a minimal sequence.
        max_shrink_iters: 1024,
        failure_persistence: Some(Box::new(FileFailurePersistence::WithSource(
            "proptest-regressions",
        ))),
        ..ProptestConfig::default()
    }
}

fn tenant() -> impl Strategy<Value = TenantId> {
    ID.prop_map(|id| TenantId::new(id).expect("valid tenant"))
}

fn key_id() -> impl Strategy<Value = KeyId> {
    ID.prop_map(|id| KeyId::new(id).expect("valid key id"))
}

fn purpose() -> impl Strategy<Value = KeyPurpose> {
    select(&PURPOSES[..])
}

/// Unwraps with a grant that matches the envelope as presented, so only the
/// sealed binding can refuse a changed one.
fn open(provider: &impl KeyProvider, wrapped: &WrappedDek) -> Result<Dek, KeyError> {
    let grant = UnwrapGrant {
        tenant_id: wrapped.tenant_id.clone(),
        purpose: wrapped.purpose,
        expires_unix_secs: 1,
    };
    provider
        .unwrap(wrapped, &grant, "properties", 0)
        .map(|outcome| outcome.dek)
}

/// `wrapped` opens to `dek`; every single-field or single-byte change to it
/// is refused. `other_kek` is the provider's other live KEK.
fn check_binding(
    provider: &impl KeyProvider,
    wrapped: &WrappedDek,
    dek: &Dek,
    other_kek: &KeyId,
    other_tenant: &TenantId,
    other_id: &KeyId,
    mask: u8,
) -> TestCaseResult {
    let opened = open(provider, wrapped)?;
    prop_assert!(opened.as_bytes() == dek.as_bytes(), "opened another DEK");

    let refuses = |field: &str, changed: &WrappedDek, error: KeyError| {
        let result = open(provider, changed).map(|_| ());
        prop_assert_eq!(result, Err(error), "changed {}", field);
        Ok(())
    };

    let mut changed = wrapped.clone();
    changed.tenant_id = other_tenant.clone();
    refuses("tenant", &changed, KeyError::WrapFailed)?;

    for purpose in PURPOSES.into_iter().filter(|p| *p != wrapped.purpose) {
        let mut changed = wrapped.clone();
        changed.purpose = purpose;
        refuses("purpose", &changed, KeyError::WrapFailed)?;
    }

    let mut changed = wrapped.clone();
    changed.dek_id = other_id.clone();
    refuses("DEK id", &changed, KeyError::WrapFailed)?;

    let mut changed = wrapped.clone();
    changed.kek_id = other_kek.clone();
    refuses("KEK id to the other KEK", &changed, KeyError::WrapFailed)?;
    changed.kek_id = other_id.clone();
    refuses("KEK id to an unknown KEK", &changed, KeyError::UnknownKey)?;

    for position in 0..wrapped.ciphertext().len() {
        let mut ciphertext = wrapped.ciphertext().to_vec();
        ciphertext[position] ^= mask;
        let changed = WrappedDek::new(
            wrapped.kek_id.clone(),
            wrapped.dek_id.clone(),
            wrapped.tenant_id.clone(),
            wrapped.purpose,
            ciphertext,
        )?;
        refuses("ciphertext", &changed, KeyError::WrapFailed)?;
    }
    Ok(())
}

#[derive(Debug, Clone)]
enum Step {
    Wrap(TenantId, KeyPurpose, [u8; 32]),
    Rotate,
    Complete,
    /// The index picks one of the envelopes sealed so far.
    Rewrap(Index),
    RevokeDek(Index),
    RevokeKek,
}

/// Up to ten steps after a first wrap, so an index always has an envelope.
/// Ends by revoking the KEK, so every case covers it.
fn steps() -> impl Strategy<Value = Vec<Step>> {
    let wrap = || {
        (tenant(), purpose(), any::<[u8; 32]>().no_shrink())
            .prop_map(|(t, p, d)| Step::Wrap(t, p, d))
    };
    let step = prop_oneof![
        2 => wrap(),
        3 => Just(Step::Rotate),
        3 => Just(Step::Complete),
        3 => any::<Index>().prop_map(Step::Rewrap),
        2 => any::<Index>().prop_map(Step::RevokeDek),
        1 => Just(Step::RevokeKek),
    ];
    (wrap(), prop::collection::vec(step, 0..=10)).prop_map(|(first, mut rest)| {
        rest.insert(0, first);
        rest.push(Step::RevokeKek);
        rest
    })
}

/// What a provider must remember, without any key material of its own.
struct Model {
    current: KeyId,
    previous: Option<KeyId>,
    kek_revoked: bool,
    revoked_deks: HashSet<KeyId>,
    /// Every envelope ever sealed, including those a rewrap replaced.
    envelopes: Vec<(WrappedDek, Dek)>,
}

impl Model {
    /// Why this envelope must not open or be rewrapped, if it must not.
    fn refusal(&self, wrapped: &WrappedDek) -> Option<KeyError> {
        if self.kek_revoked || self.revoked_deks.contains(&wrapped.dek_id) {
            Some(KeyError::Revoked)
        } else if wrapped.kek_id != self.current && Some(&wrapped.kek_id) != self.previous.as_ref()
        {
            Some(KeyError::UnknownKey)
        } else {
            None
        }
    }

    /// Runs one step on the provider and the model; both must agree on it.
    fn apply(&mut self, provider: &impl KeyProvider, step: &Step) -> TestCaseResult {
        match step {
            Step::Wrap(tenant, purpose, dek) => {
                let dek = Dek::from_bytes(*dek);
                let result = provider.wrap(tenant, *purpose, &dek);
                if self.kek_revoked {
                    prop_assert_eq!(result, Err(KeyError::Revoked));
                } else {
                    self.envelopes.push((result?, dek));
                }
            }
            Step::Rotate => {
                let result = provider.rotate_kek();
                if self.kek_revoked {
                    prop_assert_eq!(result, Err(KeyError::Revoked));
                } else if self.previous.is_some() {
                    prop_assert_eq!(result, Err(KeyError::RotationOverlapActive));
                } else {
                    self.previous = Some(std::mem::replace(&mut self.current, result?));
                }
            }
            Step::Complete => {
                let result = provider.complete_kek_rotation();
                if self.kek_revoked {
                    prop_assert_eq!(result, Err(KeyError::Revoked));
                } else {
                    result?;
                    self.previous = None;
                }
            }
            Step::Rewrap(index) => {
                let (wrapped, dek) = index.get(&self.envelopes).clone();
                let result = provider.rewrap(&wrapped, &dek);
                if let Some(error) = self.refusal(&wrapped) {
                    prop_assert_eq!(result, Err(error));
                } else {
                    let rewrapped = result?;
                    prop_assert_eq!(&rewrapped.kek_id, &self.current);
                    prop_assert_eq!(&rewrapped.dek_id, &wrapped.dek_id);
                    self.envelopes.push((rewrapped, dek));
                }
            }
            Step::RevokeDek(index) => {
                let dek_id = index.get(&self.envelopes).0.dek_id.clone();
                provider.revoke_dek(&dek_id)?;
                self.revoked_deks.insert(dek_id);
            }
            Step::RevokeKek => {
                provider.revoke_kek()?;
                self.kek_revoked = true;
            }
        }
        Ok(())
    }

    /// Every envelope sealed so far opens, or is refused, as the model says.
    fn check(&self, provider: &impl KeyProvider) -> TestCaseResult {
        prop_assert_eq!(&provider.describe().kek_id, &self.current);
        for (wrapped, dek) in &self.envelopes {
            let result = open(provider, wrapped);
            if let Some(error) = self.refusal(wrapped) {
                prop_assert_eq!(result.map(|_| ()), Err(error));
            } else {
                prop_assert!(result?.as_bytes() == dek.as_bytes(), "opened another DEK");
            }
        }
        Ok(())
    }
}

/// Checks the provider against the model after each step, before and after
/// `reopen`.
fn run<P: KeyProvider>(steps: &[Step], mut provider: P, reopen: impl Fn(P) -> P) -> TestCaseResult {
    let mut model = Model {
        current: provider.describe().kek_id,
        previous: None,
        kek_revoked: false,
        revoked_deks: HashSet::new(),
        envelopes: Vec::new(),
    };
    for step in steps {
        model.apply(&provider, step)?;
        model.check(&provider)?;
        provider = reopen(provider);
        model.check(&provider)?;
    }
    Ok(())
}

/// One case's directory, removed even when the case fails.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "envelope-keys-properties-{}-{:016x}",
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

fn memory_provider() -> MemoryKeyProvider {
    MemoryKeyProvider::new(RuntimeProfile::Development).expect("provider")
}

proptest! {
    #![proptest_config(config(256))]

    #[test]
    fn an_envelope_opens_only_as_it_was_sealed(
        tenant in tenant(),
        purpose in purpose(),
        dek in any::<[u8; 32]>(),
        other_tenant in tenant(),
        other_id in key_id(),
        mask in 1..=u8::MAX,
    ) {
        prop_assume!(tenant != other_tenant);
        let provider = memory_provider();
        let dek = Dek::from_bytes(dek);
        let sealed = provider.wrap(&tenant, purpose, &dek)?;
        let new_kek = provider.rotate_kek()?;
        let rewrapped = provider.rewrap(&sealed, &dek)?;
        for (wrapped, other_kek) in [(&sealed, &new_kek), (&rewrapped, &sealed.kek_id)] {
            check_binding(&provider, wrapped, &dek, other_kek, &other_tenant, &other_id, mask)?;
        }
    }

    #[test]
    fn memory_provider_follows_the_model(steps in steps()) {
        run(&steps, memory_provider(), |provider| provider)?;
    }
}

proptest! {
    // Each state change syncs the KEK file to disk, so this runs fewer cases.
    #![proptest_config(config(16))]

    #[test]
    fn file_provider_follows_the_model_across_reopens(steps in steps()) {
        let dir = TempDir::new();
        let open = || {
            FileKeyProvider::open(dir.0.join("provider.kek"), RuntimeProfile::Development)
                .expect("open provider")
        };
        run(&steps, open(), |provider| {
            drop(provider);
            open()
        })?;
    }
}
