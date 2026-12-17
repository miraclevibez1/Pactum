//! In-place executable upgrade and storage-schema versioning (Phase B → Phase C).
//!
//! # Why there is no proxy contract here
//!
//! Soroban has no `delegatecall`, so the EVM "proxy holds storage, implementation
//! holds logic" split has no equivalent and no purpose. A Soroban contract instead
//! replaces its own executable in place via
//! [`soroban_sdk::deploy::Deployer::update_current_contract_wasm`]: the contract ID
//! and every persistent/instance storage entry survive untouched, and integrating
//! protocols keep calling the same address. That is precisely the property a proxy
//! is used to obtain on EVM, so this module implements the native mechanism and the
//! timelock contract is made the sole holder of the authority to trigger it.
//!
//! # Atomicity of the schema switch
//!
//! [`super::RegistryContract::upgrade`] flips the stored schema version *and* swaps
//! the executable in a single invocation, so both land in the same transaction or
//! neither does. The physical rewrite of individual reputation rows is deliberately
//! *not* done there — see [`crate::reputation`] for why, and for the lazy/batched
//! migration that replaces it.
//!
//! # Ordering constraint that shapes this design
//!
//! `update_current_contract_wasm` does not take effect until the invocation that
//! called it has finished. A contract therefore cannot call an entrypoint that only
//! exists in the *new* executable during the upgrade transaction. Anything that must
//! happen atomically with the upgrade has to already exist in the *old* executable —
//! which is why `upgrade` takes the target schema version as an argument rather than
//! delegating to a `migrate()` function shipped in the new Wasm.

use crate::errors::{Error, ProviderError};
use crate::events;
use soroban_sdk::{contracttype, panic_with_error, Address, BytesN, Env};

/// Schema version of the Phase B (pre-Attestor) reputation layout.
pub const SCHEMA_VERSION_V1: u32 = 1;

/// Schema version of the Phase C (Attestor-enabled) reputation layout.
pub const SCHEMA_VERSION_V2: u32 = 2;

/// Highest schema version this executable knows how to serve reads for.
///
/// `upgrade` refuses to set a version above this: doing so would leave the
/// *currently running* executable — the one that must survive until the end of the
/// upgrade transaction — unable to interpret its own storage if the transaction is
/// replayed or the new Wasm turns out to be unusable.
pub const MAX_SUPPORTED_SCHEMA_VERSION: u32 = SCHEMA_VERSION_V2;

/// Maximum number of addresses accepted by a single `migrate_reputation_batch` call.
///
/// Batches are bounded so an operator cannot build a transaction that is guaranteed
/// to exceed Soroban's per-transaction resource limits. The real ceiling is metered
/// by the network; this constant only rejects obviously-oversized batches early.
pub const MAX_MIGRATION_BATCH: u32 = 100;

/// Storage keys owned by the upgrade/governance layer.
///
/// Added as a separate enum rather than as new variants of
/// [`crate::commitments::DataKey`] so that the existing key encodings are provably
/// untouched by this change.
/// Pinned identity for the provider's deployment.
///
/// Records both the implementation Wasm hash and the upgrade authority in force
/// when the pin was created, so later verification can detect code or authority
/// drift.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProviderIdentity {
    pub implementation_hash: BytesN<32>,
    pub upgrade_authority: Address,
}

/// Storage keys owned by the upgrade/governance layer.
///
/// Added as a separate enum rather than as new variants of
/// [`crate::commitments::DataKey`] so that the existing key encodings are provably
/// untouched by this change.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum UpgradeKey {
    /// Instance storage: the address permitted to upgrade this contract.
    /// In production this is the Timelock contract's address.
    UpgradeAdmin,
    /// Instance storage: the reputation storage schema version currently in force.
    /// Absent means [`SCHEMA_VERSION_V1`].
    SchemaVersion,
    /// Instance storage: the pinned provider identity (Wasm hash + upgrade
    /// authority). Absent means the provider has never been pinned.
    ProviderIdentity,
    /// Instance storage: quarantine marker for a rejected provider deployment.
    /// While present, the provider's new deployment cannot be accepted, but
    /// existing exit procedures for already-accepted pacts remain available.
    ProviderQuarantined,
}

/// Returns the schema version currently in force.
///
/// A contract deployed before this module existed has no stored value; that is
/// indistinguishable from — and equivalent to — [`SCHEMA_VERSION_V1`].
pub fn schema_version(env: &Env) -> u32 {
    env.storage()
        .instance()
        .get(&UpgradeKey::SchemaVersion)
        .unwrap_or(SCHEMA_VERSION_V1)
}

/// Returns the configured upgrade admin, or `None` if governance was never installed.
pub fn upgrade_admin(env: &Env) -> Option<Address> {
    env.storage().instance().get(&UpgradeKey::UpgradeAdmin)
}

/// Loads the upgrade admin and requires its authorization.
///
/// # Panics
/// * [`Error::UpgradeAdminNotSet`] if governance has not been installed.
fn require_upgrade_admin(env: &Env) -> Address {
    let admin: Address =
        upgrade_admin(env).unwrap_or_else(|| panic_with_error!(env, Error::UpgradeAdminNotSet));
    admin.require_auth();
    admin
}

/// Installs the initial upgrade admin. Bootstrap path only.
///
/// # Authorization
/// * Authorized caller: the contract admin (via `require_auth`), checked by the
///   caller in `lib.rs` before this is invoked.
/// * Why: the contract admin is the authority responsible for managing upgrade
///   permissions. Once an upgrade admin is installed this path is permanently
///   closed and further changes must go through [`set_upgrade_admin`] — that is,
///   through the timelock.
pub fn init_upgrade_admin(env: &Env, admin: Address) {
    if env.storage().instance().has(&UpgradeKey::UpgradeAdmin) {
        panic_with_error!(env, Error::UpgradeAdminAlreadySet);
    }

    env.storage()
        .instance()
        .set(&UpgradeKey::UpgradeAdmin, &admin);
    extend_instance_ttl(env);

    events::upgrade_admin_changed(env, None, &admin);
}

/// Transfers upgrade authority to a different address.
///
/// # Authorization
/// * Authorized caller: the current upgrade admin.
/// * Why: rotating the address that owns every future upgrade is at least as
///   consequential as an upgrade itself, so it is routed through the same timelocked
///   authority and inherits the same 7-day public review window.
///
/// This is intentionally single-step. A two-step accept would protect against
/// mistyping the new admin, but the timelock already provides a stronger form of the
/// same protection: the new address is public and cancellable for seven days before
/// it takes effect. Handing authority to an address that cannot use it remains
/// possible and is covered in the threat model (`docs/upgradeability.md`).
pub fn set_upgrade_admin(env: &Env, new_admin: Address) {
    let old = require_upgrade_admin(env);

    env.storage()
        .instance()
        .set(&UpgradeKey::UpgradeAdmin, &new_admin);
    extend_instance_ttl(env);

    events::upgrade_admin_changed(env, Some(&old), &new_admin);
}

/// Replaces this contract's executable and moves the storage schema to
/// `new_schema_version`, atomically.
///
/// # Authorization
/// * Authorized caller: the upgrade admin (the Timelock contract).
/// * Why: this is the only entrypoint that can change what every other entrypoint
///   does, so it is gated on the one authority that cannot act without a 7-day delay.
///
/// # Panics
/// * [`Error::UpgradeAdminNotSet`] if governance has not been installed.
/// * [`ProviderError::ProviderQuarantined`] if the provider is quarantined.
/// * [`Error::UnsupportedSchemaVersion`] if `new_schema_version` is zero or exceeds
///   [`MAX_SUPPORTED_SCHEMA_VERSION`].
/// * [`Error::SchemaDowngrade`] if `new_schema_version` is below the current version.
/// * [`ProviderError::UnsupportedProviderUpgrade`] if a provider identity is pinned and
///   the candidate Wasm hash or upgrade authority does not match.
pub fn upgrade(env: &Env, new_wasm_hash: BytesN<32>, new_schema_version: u32) {
    let admin = require_upgrade_admin(env);

    if is_provider_quarantined(env) {
        panic_with_error!(env, ProviderError::ProviderQuarantined);
    }

    let current = schema_version(env);
    if !(SCHEMA_VERSION_V1..=MAX_SUPPORTED_SCHEMA_VERSION).contains(&new_schema_version) {
        panic_with_error!(env, Error::UnsupportedSchemaVersion);
    }
    if new_schema_version < current {
        panic_with_error!(env, Error::SchemaDowngrade);
    }

    if let Some(identity) = get_pinned_provider_implementation(env) {
        if identity.implementation_hash != new_wasm_hash || identity.upgrade_authority != admin {
            panic_with_error!(env, ProviderError::UnsupportedProviderUpgrade);
        }
    }

    if new_schema_version != current {
        env.storage()
            .instance()
            .set(&UpgradeKey::SchemaVersion, &new_schema_version);
    }
    extend_instance_ttl(env);

    // Emitted before the swap so the event is attributable to the *old* executable,
    // which is the code a reviewer audited during the timelock window.
    events::upgraded(env, &new_wasm_hash, current, new_schema_version);

    // Takes effect only once this invocation returns successfully. If anything after
    // this point panics, the executable is not replaced and the schema version write
    // is rolled back with the rest of the transaction.
    env.deployer().update_current_contract_wasm(new_wasm_hash);
}

/// Returns the pinned provider identity (Wasm hash + upgrade authority), if any.
pub fn get_pinned_provider_implementation(env: &Env) -> Option<ProviderIdentity> {
    env.storage().instance().get(&UpgradeKey::ProviderIdentity)
}

/// Returns the pinned implementation identity (Wasm hash), if any.
pub fn get_provider_implementation(env: &Env) -> Option<BytesN<32>> {
    get_pinned_provider_implementation(env).map(|identity| identity.implementation_hash)
}

/// Returns whether the provider is currently quarantined.
pub fn is_provider_quarantined(env: &Env) -> bool {
    env.storage()
        .instance()
        .has(&UpgradeKey::ProviderQuarantined)
}

/// Pins the implementation identity and upgrade authority for the provider.
///
/// The current upgrade admin is recorded as the pinned upgrade authority, so
/// later verification can detect authority drift as well as code drift.
///
/// # Authorization
/// * Authorized caller: the upgrade admin (the Timelock contract).
/// * Why: pinning the implementation identity is what prevents an accepted pact
///   from changing authority through a provider upgrade, so it must be gated on
///   the same timelocked authority as an upgrade itself.
///
/// # Behavior
/// * Idempotent when the same `implementation_hash` is pinned again.
/// * Rejects a conflicting re-pin with [`ProviderError::ProviderImplementationMismatch`].
/// * Rejects pinning while the provider is quarantined with
///   [`ProviderError::ProviderQuarantined`].
///
/// # Panics
/// * [`Error::UpgradeAdminNotSet`] if governance has not been installed.
/// * [`ProviderError::ProviderQuarantined`] if the provider is quarantined.
/// * [`ProviderError::ProviderImplementationMismatch`] if a different hash is already pinned.
pub fn pin_provider_implementation(env: &Env, implementation_hash: BytesN<32>) {
    let admin = require_upgrade_admin(env);

    if is_provider_quarantined(env) {
        panic_with_error!(env, ProviderError::ProviderQuarantined);
    }

    if let Some(existing) = get_pinned_provider_implementation(env) {
        if existing.implementation_hash != implementation_hash {
            panic_with_error!(env, ProviderError::ProviderImplementationMismatch);
        }
        // Idempotent: identical hash already pinned.
        return;
    }

    let identity = ProviderIdentity {
        implementation_hash: implementation_hash.clone(),
        upgrade_authority: admin.clone(),
    };
    env.storage()
        .instance()
        .set(&UpgradeKey::ProviderIdentity, &identity);
    extend_instance_ttl(env);

    events::provider_implementation_pinned(env, &implementation_hash, &admin);
}

/// Verifies that the observed implementation hash matches the pinned identity.
///
/// # Panics
/// * [`ProviderError::ProviderImplementationNotPinned`] if no identity is pinned.
/// * [`ProviderError::ProviderImplementationMismatch`] if the observed hash differs.
pub fn verify_provider_implementation(env: &Env, observed_hash: BytesN<32>) -> bool {
    let identity = get_pinned_provider_implementation(env)
        .unwrap_or_else(|| panic_with_error!(env, ProviderError::ProviderImplementationNotPinned));

    if identity.implementation_hash != observed_hash {
        events::provider_upgrade_rejected(env, &observed_hash, soroban_sdk::symbol_short!("drift"));
        events::provider_quarantined(env, &observed_hash);
        panic_with_error!(env, ProviderError::ProviderImplementationMismatch);
    }

    true
}

/// Verifies a proposed provider upgrade against the pinned identity and upgrade
/// authority.
///
/// A mismatch is recorded in persistent state in this successful invocation so
/// the quarantine survives a later transaction; this function returns `false`
/// instead of panicking because a panic would roll the quarantine back. Callers
/// then observe [`ProviderError::ProviderQuarantined`] on subsequent upgrade attempts.
/// Existing exit procedures for already-accepted pacts remain intact: quarantine
/// only blocks acceptance of the new deployment.
///
/// # Authorization
/// * Authorized caller: the upgrade admin (the Timelock contract).
///
/// # Returns
/// * `true` if the candidate matches the pinned identity and authority.
/// * `false` if the candidate is incompatible and the provider was quarantined.
///
/// # Panics
/// * [`ProviderError::ProviderImplementationNotPinned`] if no identity is pinned.
/// * [`Error::UpgradeAdminNotSet`] if governance has not been installed.
pub fn verify_provider_upgrade(
    env: &Env,
    candidate_hash: BytesN<32>,
    candidate_authority: Address,
) -> bool {
    let admin = require_upgrade_admin(env);

    let identity = get_pinned_provider_implementation(env)
        .unwrap_or_else(|| panic_with_error!(env, ProviderError::ProviderImplementationNotPinned));

    if is_provider_quarantined(env) {
        return false;
    }

    let compatible = candidate_hash == identity.implementation_hash
        && candidate_authority == identity.upgrade_authority
        && admin == identity.upgrade_authority;

    if !compatible {
        env.storage()
            .instance()
            .set(&UpgradeKey::ProviderQuarantined, &true);
        extend_instance_ttl(env);
        events::provider_upgrade_rejected(env, &candidate_hash, soroban_sdk::symbol_short!("quar"));
        events::provider_quarantined(env, &candidate_hash);
        return false;
    }

    true
}

/// Extends the instance TTL using the same thresholds the rest of the contract uses.
pub(crate) fn extend_instance_ttl(env: &Env) {
    env.storage().instance().extend_ttl(
        crate::commitments::TTL_THRESHOLD_LEDGERS,
        crate::commitments::TTL_EXTEND_LEDGERS,
    );
}
