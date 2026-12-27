//! ECC P-256 keys, HMAC keys and sealed data objects. The device's own are under the owner hierarchy:
//! `TPM2_CreatePrimary`, `TPM2_Create`, `TPM2_Load`, `TPM2_ReadPublic`, `TPM2_Sign` (ECC), `TPM2_HMAC` and
//! `TPM2_EvictControl`. A caller's public key, and verification, are in `external.rs`; `TPM2_Unseal` and
//! `TPM2_ObjectChangeAuth` are in `sealed.rs`; `TPM2_ECDH_KeyGen` and `ECDH_ZGen` are in
//! `ecdh.rs`.
//!
//! Basis: Library Rev 01.59 Part 3 12.1, 12.2, 20.2 and 24.1; Part 1 22.2 to 22.5 (the private area), 26.5 (Qualified
//! Name), 27.8 (creation data); Part 2 `TPMT_PUBLIC`, `TPMA_OBJECT`, `TPMS_CREATION_DATA`, `TPMT_TK_CREATION`.
//!
//! Only five shapes of object are taken, the fourth being a sealed data object (`sealed.rs`): a storage parent (ECC, restricted, decrypt, AES-128-CFB), an unrestricted ECC
//! signing key (ECDSA with SHA-256) and an unrestricted keyedHash signing key, which is an HMAC key with the scheme HMAC
//! over SHA-256 (Part 4 `SchemeChecks` allows a key that only signs no other). The fifth is an unrestricted ECC decryption
//! key for key agreement (`decrypt` SET, `restricted` and `sign` CLEAR), with the scheme ECDH with SHA-256 or none. All are `fixedTPM` and `fixedParent`, the
//! keys `sensitiveDataOrigin` too; with `noDA` clear, dictionary attack protection covers the key's `authValue` (`da.rs`). A
//! storage parent has `userWithAuth` and no `authPolicy`; a signing or key-agreement key may clear the one and name the other
//! (Part 1 19.7).
//!
//! An HMAC key is 32 octets that only the device has: random for a child, derived under a label of its own for a primary.
//! A caller cannot supply one (`sensitiveDataOrigin`), so it is never a proof, a `seedValue` or a key that protects a
//! private area or a session, and `TPM2_HMAC` cannot make a ticket or any other HMAC that the device trusts. Derivation
//! parents and keyedHash keys that decrypt are not taken.
//!
//! The seed and proof of the owner hierarchy are random, held in memory, and lost with the device. A primary key is
//! derived from the seed and the whole template by a derivation of this device's own; no other TPM derives the same key.
//!
//! A persistent object (Part 3 28.5) is a copy of a loaded one under a handle the caller chose. It survives any
//! `TPM2_Startup`, and so a TPM Reset, but only as long as the process: it is held in memory and nothing is written to
//! disk (decision D5). It takes no slot of the loaded objects, also while a command uses it, so such a command never
//! answers `TPM_RC_OBJECT_MEMORY` on its account. Every key here is in the owner hierarchy, so the platform can make
//! none persistent, its handle range is always empty, and it can only evict.

use std::collections::BTreeMap;

use hmac::{Hmac, Mac};
use p256::SecretKey;
use p256::ecdsa::signature::hazmat::PrehashSigner;
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use sha2::Sha256;

use crate::codes::{
    ALG_AES, ALG_CFB, ALG_ECC, ALG_ECDH, ALG_ECDSA, ALG_HMAC, ALG_KEYEDHASH, ALG_NULL, ALG_SHA256,
    ALG_SHA384, ALG_XOR, ECC_NIST_P256, HT_PERSISTENT, HT_TRANSIENT, PLATFORM_PERSISTENT,
    RC_ATTRIBUTES, RC_BINDING, RC_CURVE, RC_FAILURE, RC_HANDLE, RC_HASH, RC_HIERARCHY,
    RC_INSUFFICIENT, RC_INTEGRITY, RC_KDF, RC_KEY, RC_MODE, RC_NV_DEFINED, RC_NV_SPACE,
    RC_OBJECT_MEMORY, RC_RANGE, RC_REFERENCE_H0, RC_SCHEME, RC_SEQUENCE, RC_SIZE, RC_SYMMETRIC,
    RC_TICKET, RC_TYPE, RC_VALUE, RH_ENDORSEMENT, RH_NULL, RH_OWNER, RH_PLATFORM, ST_CREATION,
    ST_HASHCHECK, TRANSIENT_FIRST, in_handle, in_parameter,
};
use crate::crypto::{DIGEST, cfb, hash, hmac, kdfa, mac, random};
use crate::da::Guard;
use crate::hash as hash_check;
use crate::sequence::{self, Sequence};
use crate::wire::{buffer, end, push_buffer, take};

/// Objects that can be loaded at once: the profile's minimum (PTP 1.05 4.1, `TPM_PT_HR_TRANSIENT_MIN`).
pub(crate) const SLOTS: usize = 3;
/// Objects that can be persistent at once: the profile's minimum (PTP 1.05 4.1, `TPM_PT_HR_PERSISTENT_MIN`).
pub(crate) const PERSISTENT: usize = 7;

mod ecdh;
mod external;
mod sealed;

pub(crate) use ecdh::known_answer as ecdh_known_answer;

const FIXED_TPM: u32 = 1 << 1;
const FIXED_PARENT: u32 = 1 << 4;
const SENSITIVE_DATA_ORIGIN: u32 = 1 << 5;
const USER_WITH_AUTH: u32 = 1 << 6;
const ADMIN_WITH_POLICY: u32 = 1 << 7;
const NO_DA: u32 = 1 << 10;
const RESTRICTED: u32 = 1 << 16;
const DECRYPT: u32 = 1 << 17;
const SIGN: u32 = 1 << 18;
const COMMON: u32 = FIXED_TPM | FIXED_PARENT | SENSITIVE_DATA_ORIGIN | USER_WITH_AUTH | NO_DA;
const STORAGE: u32 = COMMON | RESTRICTED | DECRYPT;
const SIGNING: u32 = COMMON | SIGN;
const AGREEMENT: u32 = COMMON | DECRYPT;
/// What a sealed data object has to have; `userWithAuth`, `adminWithPolicy` and `noDA` are the caller's choice.
const SEALED: u32 = FIXED_TPM | FIXED_PARENT;
/// The most data a sealed object holds: `MAX_SYM_DATA` (Part 2 `TPMU_SENSITIVE_CREATE`).
const MOST_SEALED: usize = 128;

#[derive(Default)]
pub(crate) struct Keys {
    /// Made on first use.
    owner: Option<Hierarchy>,
    /// The proofs for platform and endorsement tickets, made on first use. Those hierarchies have nothing else.
    platform_proof: Option<[u8; DIGEST]>,
    endorsement_proof: Option<[u8; DIGEST]>,
    slots: [Option<Object>; SLOTS],
    /// By persistent handle; at most `PERSISTENT`.
    persistent: BTreeMap<u32, Object>,
}

#[cfg(test)]
impl Keys {
    /// Puts a key-agreement key with a private scalar of the test's into a slot.
    fn agreement_key(&mut self, private: [u8; DIGEST], hierarchy: u32) -> u32 {
        self.load_into_slot(Object {
            public: Vec::new(),
            name: Vec::new(),
            qualified_name: Vec::new(),
            auth: Vec::new(),
            policy: Vec::new(),
            secrets: Secrets::default(),
            user_with_auth: true,
            hierarchy,
            guard: Guard::Exempt,
            kind: Kind::Agreement(ecdh_key(&private).unwrap()),
        })
        .unwrap()
    }
}

/// Says how many objects are loaded and nothing of what is in them: seeds, proofs, `authValue`s and private keys are not
/// to leave the device, in a log either.
impl std::fmt::Debug for Keys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let loaded = self.slots.iter().flatten().count();
        f.debug_struct("Keys")
            .field("loaded", &loaded)
            .field("persistent", &self.persistent.len())
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy)]
struct Hierarchy {
    seed: [u8; DIGEST],
    proof: [u8; DIGEST],
}

struct Object {
    /// The `TPMT_PUBLIC` that `name` is the digest of.
    public: Vec<u8>,
    name: Vec<u8>,
    qualified_name: Vec<u8>,
    auth: Vec<u8>,
    /// Empty, or the digest that a policy session has to hold.
    policy: Vec<u8>,
    /// What a private area of the object carries besides `auth`.
    secrets: Secrets,
    user_with_auth: bool,
    /// The hierarchy whose proof a ticket about this object takes; `TPM_RH_NULL` for none.
    hierarchy: u32,
    /// `Exempt` with `noDA`, else `Counted`.
    guard: Guard,
    kind: Kind,
}

/// The `seedValue` and private part of a `TPMT_SENSITIVE`, kept for `TPM2_ObjectChangeAuth`, and the data of a sealed
/// object. Both are empty for an object with no private area.
#[derive(Clone, Default)]
struct Secrets {
    seed_value: Vec<u8>,
    private: Vec<u8>,
}

enum Kind {
    /// The `seedValue` that protects this parent's children, and its private key, which recovers the salt of a session.
    Storage([u8; DIGEST], Box<SecretKey>),
    Signing {
        key: Box<SigningKey>,
        /// The key's public area names a scheme, so `inScheme` need not.
        schemed: bool,
    },
    /// A key-agreement key (`TPM2_ECDH_ZGen`).
    Agreement(Box<SecretKey>),
    /// A keyedHash signing key: the HMAC key.
    Hmac([u8; DIGEST]),
    /// A sealed data object: the caller's data, its private part, is a key of nothing.
    Sealed,
    /// A public key that `TPM2_LoadExternal` brought, with no private part.
    External(Box<VerifyingKey>),
    /// A hash or event sequence, which has no public area and an empty Name.
    Sequence(Box<Sequence>),
}

/// The kinds of key that are made and loaded.
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Shape {
    /// An ECC storage parent.
    Storage,
    /// An ECC signing key.
    Signing,
    /// An ECC key-agreement key.
    Agreement,
    /// A keyedHash signing key.
    Hmac,
    /// A sealed data object: a keyedHash object that neither signs nor decrypts.
    Sealed,
}

/// A `TPMT_PUBLIC` that this device takes.
struct Public<'a> {
    shape: Shape,
    schemed: bool,
    policy: &'a [u8],
    user_with_auth: bool,
    /// What `noDA` says.
    guard: Guard,
    /// Every octet before `unique`.
    head: &'a [u8],
    /// An ECC key's `x`, or a keyedHash key's `unique`.
    x: &'a [u8],
    /// Empty for a keyedHash key.
    y: &'a [u8],
}

/// The authorized handle's entity, as far as its authorization goes.
pub(crate) struct Entity {
    pub(crate) name: Vec<u8>,
    pub(crate) auth: Vec<u8>,
    /// Nothing for an entity that a policy session cannot authorize here.
    pub(crate) policy: Option<Vec<u8>>,
    pub(crate) user_with_auth: bool,
    /// What a wrong `authValue` costs.
    pub(crate) guard: Guard,
}

/// What a command returns besides its authorization.
#[derive(Default)]
pub(crate) struct Output {
    pub(crate) handle: Option<u32>,
    pub(crate) parameters: Vec<u8>,
}

fn name_of(parts: &[&[u8]]) -> Vec<u8> {
    [&ALG_SHA256.to_be_bytes()[..], &hash(parts)].concat()
}

/// Reads `TPMT_PUBLIC`, all of it, with errors about parameter `n`.
fn public(octets: &[u8], n: u32) -> Result<Public<'_>, u32> {
    let short = in_parameter(RC_INSUFFICIENT, n);
    let bad = |code| in_parameter(code, n);
    let mut from = octets;
    let word = |from: &mut &[u8]| take(from).map(u16::from_be_bytes).ok_or(short);
    let keyed = match word(&mut from)? {
        ALG_ECC => false,
        ALG_KEYEDHASH => true,
        _ => return Err(bad(RC_TYPE)),
    };
    if word(&mut from)? != ALG_SHA256 {
        return Err(bad(RC_HASH));
    }
    let attributes = u32::from_be_bytes(take(&mut from).ok_or(short)?);
    let user_with_auth = attributes & USER_WITH_AUTH != 0;
    let chosen = NO_DA | USER_WITH_AUTH | ADMIN_WITH_POLICY;
    let shape = match attributes {
        _ if !keyed && attributes | NO_DA == STORAGE => Shape::Storage,
        _ if attributes & !chosen == SEALED && keyed => Shape::Sealed,
        _ if attributes | NO_DA | USER_WITH_AUTH == SIGNING && keyed => Shape::Hmac,
        _ if attributes | NO_DA | USER_WITH_AUTH == SIGNING => Shape::Signing,
        _ if !keyed && attributes | NO_DA | USER_WITH_AUTH == AGREEMENT => Shape::Agreement,
        _ => return Err(bad(RC_ATTRIBUTES)),
    };
    let storage = shape == Shape::Storage;
    let policy = buffer(&mut from).ok_or(short)?;
    // A storage parent's commands are not authorized by policy here.
    if storage && !policy.is_empty() {
        return Err(bad(RC_VALUE));
    }
    // A policy is a digest of the Name's hash.
    if !policy.is_empty() && policy.len() != DIGEST {
        return Err(bad(RC_SIZE));
    }
    if keyed {
        keyed_hash_scheme(&mut from, shape, n)?;
        let head = octets.get(..octets.len() - from.len()).unwrap_or_default();
        let unique = buffer(&mut from).ok_or(short)?;
        if unique.len() > DIGEST || !from.is_empty() {
            return Err(bad(RC_SIZE));
        }
        return Ok(Public {
            shape,
            schemed: true,
            policy,
            user_with_auth,
            guard: guard(attributes),
            head,
            x: unique,
            y: &[],
        });
    }
    let symmetric = word(&mut from)?;
    if storage {
        if symmetric != ALG_AES || word(&mut from)? != 128 || word(&mut from)? != ALG_CFB {
            return Err(bad(RC_SYMMETRIC));
        }
    } else if symmetric != ALG_NULL {
        return Err(bad(RC_SYMMETRIC));
    }
    let schemed = match word(&mut from)? {
        ALG_NULL => false,
        ALG_ECDSA if shape == Shape::Signing => {
            if word(&mut from)? != ALG_SHA256 {
                return Err(bad(RC_HASH));
            }
            true
        }
        // The hash is named for a KDF that `TPM2_ECDH_ZGen` does not run.
        ALG_ECDH if shape == Shape::Agreement => {
            if word(&mut from)? != ALG_SHA256 {
                return Err(bad(RC_HASH));
            }
            true
        }
        _ => return Err(bad(RC_SCHEME)),
    };
    if word(&mut from)? != ECC_NIST_P256 {
        return Err(bad(RC_CURVE));
    }
    if word(&mut from)? != ALG_NULL {
        return Err(bad(RC_KDF));
    }
    let head = octets.get(..octets.len() - from.len()).unwrap_or_default();
    let x = buffer(&mut from).ok_or(short)?;
    let y = buffer(&mut from).ok_or(short)?;
    if x.len() > DIGEST || y.len() > DIGEST || !from.is_empty() {
        return Err(bad(RC_SIZE));
    }
    Ok(Public {
        shape,
        schemed,
        policy,
        user_with_auth,
        guard: guard(attributes),
        head,
        x,
        y,
    })
}

/// What `noDA` says.
const fn guard(attributes: u32) -> Guard {
    if attributes & NO_DA != 0 {
        Guard::Exempt
    } else {
        Guard::Counted
    }
}

/// The `TPMT_KEYEDHASH_SCHEME` in parameter `n`: HMAC with SHA-256, the only hash taken, for a key that only signs, and
/// none for a sealed data object (Part 4 `SchemeChecks`).
pub(crate) fn keyed_hash_scheme(from: &mut &[u8], shape: Shape, n: u32) -> Result<(), u32> {
    let bad = |code| in_parameter(code, n);
    let mut word = || {
        take(from)
            .map(u16::from_be_bytes)
            .ok_or(bad(RC_INSUFFICIENT))
    };
    let sealed = shape == Shape::Sealed;
    match word()? {
        ALG_NULL if sealed => Ok(()),
        ALG_HMAC | ALG_XOR if sealed => Err(bad(RC_SCHEME)),
        ALG_HMAC if word()? == ALG_SHA256 => Ok(()),
        ALG_HMAC => Err(bad(RC_HASH)),
        ALG_NULL | ALG_XOR => Err(bad(RC_SCHEME)),
        _ => Err(bad(RC_VALUE)),
    }
}

/// The `unique` of a keyedHash object: the digest of its `seedValue` and then its secret (Part 2 12.2.3.1).
fn keyed_unique(seed_value: &[u8], secret: &[u8]) -> [u8; DIGEST] {
    hash(&[seed_value, secret])
}

fn keyed_octets(head: &[u8], unique: &[u8]) -> Vec<u8> {
    let mut out = head.to_vec();
    push_buffer(&mut out, unique);
    out
}

/// The point of a private key, or nothing if the octets are not one.
fn key_pair(private: &[u8]) -> Option<(SigningKey, [u8; DIGEST], [u8; DIGEST])> {
    if private.len() != DIGEST {
        return None;
    }
    let key = SigningKey::from_slice(private).ok()?;
    let point = key.verifying_key().to_encoded_point(false);
    let x = (*point.x()?).into();
    let y = (*point.y()?).into();
    Some((key, x, y))
}

/// The ECDH key of a private scalar that `key_pair` has taken.
fn ecdh_key(private: &[u8]) -> Result<Box<SecretKey>, u32> {
    let key = SecretKey::from_slice(private).map_err(|_| RC_FAILURE)?;
    Ok(Box::new(key))
}

/// The parameters that `TPM2_Create` and `TPM2_CreatePrimary` share.
struct Creation<'a> {
    auth: &'a [u8],
    /// What a sealed data object is to hold; empty for a key.
    data: &'a [u8],
    template: &'a [u8],
    public: Public<'a>,
    outside: &'a [u8],
}

fn creation(mut from: &[u8]) -> Result<Creation<'_>, u32> {
    let short = |n| in_parameter(RC_INSUFFICIENT, n);
    let mut sensitive = buffer(&mut from).ok_or(short(1))?;
    let auth = buffer(&mut sensitive).ok_or(short(1))?;
    let data = buffer(&mut sensitive).ok_or(short(1))?;
    if !sensitive.is_empty() {
        return Err(in_parameter(RC_SIZE, 1));
    }
    let auth = trimmed(auth);
    if auth.len() > DIGEST || data.len() > MOST_SEALED {
        return Err(in_parameter(RC_SIZE, 1));
    }
    let template = buffer(&mut from).ok_or(short(2))?;
    let public = public(template, 2)?;
    // A sealed data object has to be given its data (Part 3 12.1, Part 4 `CreateChecks`). No key takes data from the
    // caller: for a keyedHash key it is at odds with `sensitiveDataOrigin`.
    match (public.shape, data.is_empty()) {
        (Shape::Sealed, true) => return Err(in_parameter(RC_ATTRIBUTES, 2)),
        (Shape::Sealed, false) | (_, true) => {}
        (Shape::Hmac, false) => return Err(in_parameter(RC_ATTRIBUTES, 1)),
        (_, false) => return Err(in_parameter(RC_VALUE, 1)),
    }
    let outside = buffer(&mut from).ok_or(short(3))?;
    // sizeof(TPMT_HA) with the largest hash here, SHA-384.
    if outside.len() > 50 {
        return Err(in_parameter(RC_SIZE, 3));
    }
    // Creation PCR are not implemented.
    if u32::from_be_bytes(take(&mut from).ok_or(short(4))?) != 0 {
        return Err(in_parameter(RC_VALUE, 4));
    }
    end(from)?;
    Ok(Creation {
        auth,
        data,
        template,
        public,
        outside,
    })
}

/// An `authValue` without its trailing zeros (Part 1 19.6.4.3).
pub(crate) fn trimmed(auth: &[u8]) -> &[u8] {
    let kept = auth.iter().rposition(|b| *b != 0).map_or(0, |i| i + 1);
    auth.get(..kept).unwrap_or_default()
}

/// `outPublic`, `creationData`, `creationHash` and `creationTicket`, and the object's Name.
fn created(
    out: &mut Vec<u8>,
    owner: Hierarchy,
    public: &[u8],
    parent: (u16, &[u8], &[u8]),
    outside: &[u8],
) -> Result<Vec<u8>, u32> {
    let (parent_alg, parent_name, parent_qualified_name) = parent;
    let name = name_of(&[public]);
    // An empty PCR selection and its empty digest, then locality zero as a TPMA_LOCALITY.
    let mut data = vec![0, 0, 0, 0, 0, 0, 1];
    data.extend_from_slice(&parent_alg.to_be_bytes());
    push_buffer(&mut data, parent_name);
    push_buffer(&mut data, parent_qualified_name);
    push_buffer(&mut data, outside);
    let digest = hash(&[&data]);
    let ticket = hmac(&owner.proof, &[&ST_CREATION.to_be_bytes(), &name, &digest])?;
    push_buffer(out, public);
    push_buffer(out, &data);
    push_buffer(out, &digest);
    out.extend_from_slice(&ST_CREATION.to_be_bytes());
    out.extend_from_slice(&RH_OWNER.to_be_bytes());
    push_buffer(out, &ticket);
    Ok(name)
}

fn public_octets(head: &[u8], x: &[u8], y: &[u8]) -> Vec<u8> {
    let mut out = head.to_vec();
    push_buffer(&mut out, x);
    push_buffer(&mut out, y);
    out
}

/// The keys that protect one child of a storage parent (Part 1 22.4 and 22.5).
fn protection(seed: &[u8], name: &[u8]) -> Result<([u8; 16], [u8; DIGEST]), u32> {
    Ok((
        kdfa(seed, "STORAGE", name, &[])?,
        kdfa(seed, "INTEGRITY", &[], &[])?,
    ))
}

/// A `TPM2B_PRIVATE`'s contents: the outer HMAC, the IV and the encrypted `TPM2B_SENSITIVE`.
fn wrap(
    seed: &[u8],
    name: &[u8],
    kind: u16,
    auth: &[u8],
    seed_value: &[u8],
    private: &[u8],
) -> Result<Vec<u8>, u32> {
    let mut area = kind.to_be_bytes().to_vec();
    // Padded to its largest size, so that the blob does not show how long it is.
    let mut padded = auth.to_vec();
    padded.resize(DIGEST, 0);
    push_buffer(&mut area, &padded);
    push_buffer(&mut area, seed_value);
    push_buffer(&mut area, private);
    let mut encrypted = Vec::new();
    push_buffer(&mut encrypted, &area);
    let (key, integrity) = protection(seed, name)?;
    let iv = random::<16>()?;
    cfb(key, iv, &mut encrypted, true);
    let mut protected = Vec::new();
    push_buffer(&mut protected, &iv);
    protected.extend_from_slice(&encrypted);
    let mut out = Vec::new();
    push_buffer(&mut out, &hmac(&integrity, &[&protected, name])?);
    out.extend_from_slice(&protected);
    Ok(out)
}

/// The parts of a `TPMT_SENSITIVE`.
struct Sensitive {
    auth: Vec<u8>,
    seed_value: Vec<u8>,
    private: Vec<u8>,
}

/// The `authValue`, `seedValue` and private key out of what `wrap` made. The HMAC is checked before anything is read.
fn unwrap(seed: &[u8], name: &[u8], kind: u16, mut from: &[u8]) -> Result<Sensitive, u32> {
    let failed = in_parameter(RC_INTEGRITY, 1);
    let outer = buffer(&mut from).ok_or(failed)?;
    let (key, integrity) = protection(seed, name)?;
    mac(&integrity, &[from, name])?
        .verify_slice(outer)
        .map_err(|_| failed)?;
    let iv = buffer(&mut from)
        .and_then(|iv| <[u8; 16]>::try_from(iv).ok())
        .ok_or(failed)?;
    let mut plain = from.to_vec();
    cfb(key, iv, &mut plain, false);
    let mut rest = plain.as_slice();
    let mut area = buffer(&mut rest).ok_or(failed)?;
    if take(&mut area).map(u16::from_be_bytes) != Some(kind) {
        return Err(failed);
    }
    let mut next = || buffer(&mut area).map(<[u8]>::to_vec).ok_or(failed);
    let parts = Sensitive {
        auth: trimmed(&next()?).to_vec(),
        seed_value: next()?,
        private: next()?,
    };
    if rest.is_empty() && area.is_empty() {
        Ok(parts)
    } else {
        Err(failed)
    }
}

/// Whether `inScheme` names a scheme: ECDSA with SHA-256, or `TPM_ALG_NULL`.
fn scheme(from: &mut &[u8]) -> Result<bool, u32> {
    let mut word = || {
        take(from)
            .map(u16::from_be_bytes)
            .ok_or(in_parameter(RC_INSUFFICIENT, 2))
    };
    match word()? {
        ALG_NULL => Ok(false),
        ALG_ECDSA if word()? == ALG_SHA256 => Ok(true),
        _ => Err(in_parameter(RC_SCHEME, 2)),
    }
}

/// A `TPMI_ALG_HASH+` as parameter 2, of the hashes that this device has.
fn hash_alg(from: &mut &[u8]) -> Result<u16, u32> {
    let alg = take(from).map(u16::from_be_bytes);
    match alg.ok_or(in_parameter(RC_INSUFFICIENT, 2))? {
        alg @ (ALG_NULL | ALG_SHA256 | ALG_SHA384) => Ok(alg),
        _ => Err(in_parameter(RC_HASH, 2)),
    }
}

impl Object {
    /// The copy that `TPM2_EvictControl` keeps. A sequence is in the null hierarchy and has none, and an external key,
    /// having only its public part, has none either (Part 3 28.5).
    fn persistent_copy(&self) -> Option<Self> {
        let kind = match &self.kind {
            Kind::Storage(seed, key) => Kind::Storage(*seed, key.clone()),
            Kind::Hmac(key) => Kind::Hmac(*key),
            Kind::Sealed => Kind::Sealed,
            Kind::Agreement(key) => Kind::Agreement(key.clone()),
            Kind::Signing { key, schemed } => Kind::Signing {
                key: key.clone(),
                schemed: *schemed,
            },
            Kind::External(_) | Kind::Sequence(_) => return None,
        };
        Some(Self {
            public: self.public.clone(),
            name: self.name.clone(),
            qualified_name: self.qualified_name.clone(),
            auth: self.auth.clone(),
            policy: self.policy.clone(),
            secrets: self.secrets.clone(),
            user_with_auth: self.user_with_auth,
            hierarchy: self.hierarchy,
            guard: self.guard,
            kind,
        })
    }
}

impl Keys {
    /// The loaded or persistent object that a handle names.
    fn object(&self, handle: u32) -> Option<&Object> {
        if handle.to_be_bytes()[0] == HT_PERSISTENT {
            return self.persistent.get(&handle);
        }
        let slot = usize::try_from(handle.checked_sub(TRANSIENT_FIRST)?).ok()?;
        self.slots.get(slot)?.as_ref()
    }

    /// The entity of the loaded or persistent object that a handle names.
    pub(crate) fn entity(&self, handle: u32) -> Result<Entity, u32> {
        self.object_entity(handle, 1)
    }

    /// The object or sequence, loaded or persistent, that handle `n` of a command names.
    pub(crate) fn object_entity(&self, handle: u32, n: u32) -> Result<Entity, u32> {
        // What is missing is said differently for the two kinds of handle (Part 3 5.4).
        let missing = match handle.to_be_bytes()[0] {
            HT_TRANSIENT => RC_REFERENCE_H0 + n - 1,
            HT_PERSISTENT => in_handle(RC_HANDLE, n),
            _ => return Err(in_handle(RC_VALUE, n)),
        };
        let object = self.object(handle).ok_or(missing)?;
        // A policy never authorizes a sequence (Part 4 `IsAuthPolicyAvailable`).
        let sequence = matches!(object.kind, Kind::Sequence(_));
        Ok(Entity {
            name: object.name.clone(),
            auth: object.auth.clone(),
            policy: (!sequence).then(|| object.policy.clone()),
            user_with_auth: object.user_with_auth,
            guard: object.guard,
        })
    }

    /// Puts a new sequence in a slot and returns its handle.
    pub(crate) fn start_sequence(&mut self, auth: &[u8], sequence: Sequence) -> Result<u32, u32> {
        self.load_into_slot(Object {
            public: Vec::new(),
            name: Vec::new(),
            qualified_name: Vec::new(),
            auth: auth.to_vec(),
            policy: Vec::new(),
            secrets: Secrets::default(),
            user_with_auth: true,
            hierarchy: RH_NULL,
            // Never protected (Part 1 19.8.1).
            guard: Guard::Exempt,
            kind: Kind::Sequence(Box::new(sequence)),
        })
    }

    /// The sequence that handle `n` of a command names.
    pub(crate) fn sequence(&mut self, handle: u32, n: u32) -> Result<&mut Sequence, u32> {
        // A sequence is never persistent.
        if self.persistent.contains_key(&handle) {
            return Err(in_handle(RC_MODE, n));
        }
        let slot = handle
            .checked_sub(TRANSIENT_FIRST)
            .and_then(|i| usize::try_from(i).ok());
        let object = slot
            .and_then(|i| self.slots.get_mut(i))
            .and_then(Option::as_mut)
            .ok_or(RC_REFERENCE_H0 + n - 1)?;
        match &mut object.kind {
            Kind::Sequence(sequence) => Ok(sequence),
            _ => Err(in_handle(RC_MODE, n)),
        }
    }

    /// The handles of the loaded objects.
    pub(crate) fn handles(&self) -> Vec<u32> {
        (TRANSIENT_FIRST..)
            .zip(&self.slots)
            .filter_map(|(handle, slot)| slot.as_ref().map(|_| handle))
            .collect()
    }

    /// The handles of the persistent objects, in order.
    pub(crate) fn persistent_handles(&self) -> Vec<u32> {
        self.persistent.keys().copied().collect()
    }

    /// `TPM2_EvictControl` (Part 3 28.5): makes a copy of the loaded object `handle` persistent, or evicts the
    /// persistent object `handle`. `auth` is the owner or the platform, already authorized, and `handle` names an object.
    pub(crate) fn evict_control(
        &mut self,
        auth: u32,
        handle: u32,
        mut parameters: &[u8],
    ) -> Result<(), u32> {
        let wanted = take(&mut parameters)
            .map(u32::from_be_bytes)
            .ok_or(in_parameter(RC_INSUFFICIENT, 1))?;
        if wanted.to_be_bytes()[0] != HT_PERSISTENT {
            return Err(in_parameter(RC_VALUE, 1));
        }
        end(parameters)?;
        if handle.to_be_bytes()[0] == HT_PERSISTENT {
            if wanted != handle {
                return Err(in_handle(RC_HANDLE, 2));
            }
            // Either may evict: an object in the platform's range, which the owner may not, cannot exist here.
            self.persistent.remove(&handle);
            return Ok(());
        }
        let object = self.object(handle).ok_or(RC_REFERENCE_H0 + 1)?;
        let copy = object
            .persistent_copy()
            .ok_or(in_handle(RC_ATTRIBUTES, 2))?;
        // The platform persists only its own hierarchy's objects, and there are none here.
        if auth == RH_PLATFORM {
            return Err(in_handle(RC_HIERARCHY, 2));
        }
        if wanted >= PLATFORM_PERSISTENT {
            return Err(in_parameter(RC_RANGE, 1));
        }
        if self.persistent.contains_key(&wanted) {
            return Err(RC_NV_DEFINED);
        }
        if self.persistent.len() >= PERSISTENT {
            return Err(RC_NV_SPACE);
        }
        self.persistent.insert(wanted, copy);
        Ok(())
    }

    fn load_into_slot(&mut self, object: Object) -> Result<u32, u32> {
        let (handle, slot) = (TRANSIENT_FIRST..)
            .zip(self.slots.iter_mut())
            .find(|(_, slot)| slot.is_none())
            .ok_or(RC_OBJECT_MEMORY)?;
        *slot = Some(object);
        Ok(handle)
    }

    fn owner(&mut self) -> Result<Hierarchy, u32> {
        let owner = match self.owner {
            Some(owner) => owner,
            None => Hierarchy {
                seed: random()?,
                proof: random()?,
            },
        };
        self.owner = Some(owner);
        Ok(owner)
    }

    /// The proof of a hierarchy that a ticket can name, made if there is none yet.
    pub(crate) fn proof(&mut self, hierarchy: u32) -> Result<[u8; DIGEST], u32> {
        let slot = match hierarchy {
            RH_OWNER => return Ok(self.owner()?.proof),
            RH_PLATFORM => &mut self.platform_proof,
            RH_ENDORSEMENT => &mut self.endorsement_proof,
            _ => return Err(RC_FAILURE),
        };
        let proof = match *slot {
            Some(proof) => proof,
            None => random()?,
        };
        *slot = Some(proof);
        Ok(proof)
    }

    /// The proof of a hierarchy, if one has been made.
    fn made(&self, hierarchy: u32) -> Option<[u8; DIGEST]> {
        match hierarchy {
            RH_OWNER => self.owner.map(|owner| owner.proof),
            RH_PLATFORM => self.platform_proof,
            RH_ENDORSEMENT => self.endorsement_proof,
            _ => None,
        }
    }

    /// Whether this device made `proof` for `digest` under `hierarchy`. A proof not yet made has made no ticket.
    fn made_ticket(&self, hierarchy: u32, digest: &[u8], proof: &[u8]) -> Result<bool, u32> {
        let Some(secret) = self.made(hierarchy) else {
            return Ok(false);
        };
        // The only scheme here is ECDSA with SHA-256, so that is the algorithm the digest has to have been made with.
        let expected = hash_check::ticket(&secret, ALG_SHA256, digest)?;
        Ok(expected.verify_slice(proof).is_ok())
    }

    pub(crate) fn create_primary(&mut self, parameters: &[u8]) -> Result<Output, u32> {
        let wanted = creation(parameters)?;
        let owner = self.owner()?;
        // All of the template, unique included, and nothing else that the caller chose.
        let template = hash(&[wanted.template]);
        let (kind, secrets, public) = if wanted.public.shape == Shape::Sealed {
            // Template and data, as the reference code seeds its generator with both (Part 3 24.1 actions).
            let data = hash(&[wanted.data]);
            let seed_value: [u8; DIGEST] =
                kdfa(&owner.seed, "vtpm sealed seedValue", &template, &data)?;
            let unique = keyed_unique(&seed_value, wanted.data);
            let secrets = Secrets {
                seed_value: seed_value.to_vec(),
                private: wanted.data.to_vec(),
            };
            let public = keyed_octets(wanted.public.head, &unique);
            (Kind::Sealed, secrets, public)
        } else if wanted.public.shape == Shape::Hmac {
            // A label of its own: nothing else derived from the seed is this key.
            let key = kdfa(&owner.seed, "vtpm hmac key", &template, &[])?;
            let seed_value: [u8; DIGEST] = kdfa(&owner.seed, "vtpm seedValue", &template, &[])?;
            let unique = keyed_unique(&seed_value, &key);
            let secrets = Secrets {
                seed_value: seed_value.to_vec(),
                private: key.to_vec(),
            };
            let public = keyed_octets(wanted.public.head, &unique);
            (Kind::Hmac(key), secrets, public)
        } else {
            let (private, key, x, y) = (0u32..16)
                .find_map(|counter| {
                    let private: [u8; DIGEST] = kdfa(
                        &owner.seed,
                        "vtpm primary",
                        &template,
                        &counter.to_be_bytes(),
                    )
                    .ok()?;
                    key_pair(&private).map(|(key, x, y)| (private, key, x, y))
                })
                .ok_or(RC_FAILURE)?;
            let kind = if wanted.public.shape == Shape::Storage {
                let seed_value = kdfa(&owner.seed, "vtpm seedValue", &template, &[])?;
                Kind::Storage(seed_value, ecdh_key(&private)?)
            } else if wanted.public.shape == Shape::Agreement {
                Kind::Agreement(ecdh_key(&private)?)
            } else {
                Kind::Signing {
                    key: Box::new(key),
                    schemed: wanted.public.schemed,
                }
            };
            // A primary key's private area is never made, so there is nothing to keep for one.
            let public = public_octets(wanted.public.head, &x, &y);
            (kind, Secrets::default(), public)
        };
        let hierarchy = RH_OWNER.to_be_bytes();
        let mut out = Vec::new();
        let parent = (ALG_NULL, &hierarchy[..], &hierarchy[..]);
        let name = created(&mut out, owner, &public, parent, wanted.outside)?;
        push_buffer(&mut out, &name);
        let handle = self.load_into_slot(Object {
            public,
            qualified_name: name_of(&[&hierarchy, &name]),
            name,
            auth: wanted.auth.to_vec(),
            policy: wanted.public.policy.to_vec(),
            secrets,
            user_with_auth: wanted.public.user_with_auth,
            hierarchy: RH_OWNER,
            guard: wanted.public.guard,
            kind,
        })?;
        Ok(Output {
            handle: Some(handle),
            parameters: out,
        })
    }

    pub(crate) fn create(&mut self, parent: u32, parameters: &[u8]) -> Result<Output, u32> {
        let owner = self.owner()?;
        let parent = self.object(parent).ok_or(RC_REFERENCE_H0)?;
        let Kind::Storage(seed, _) = &parent.kind else {
            return Err(in_handle(RC_TYPE, 1));
        };
        let wanted = creation(parameters)?;
        let shape = wanted.public.shape;
        let (private, seed_value, public, alg) = if matches!(shape, Shape::Hmac | Shape::Sealed) {
            let secret = if shape == Shape::Sealed {
                wanted.data.to_vec()
            } else {
                random::<DIGEST>()?.to_vec()
            };
            let seed_value = random::<DIGEST>()?.to_vec();
            let unique = keyed_unique(&seed_value, &secret);
            let public = keyed_octets(wanted.public.head, &unique);
            (secret, seed_value, public, ALG_KEYEDHASH)
        } else {
            let (private, x, y) = loop {
                let private = random::<DIGEST>()?;
                // Fails only for zero or a value not below the order of the curve.
                if let Some((_, x, y)) = key_pair(&private) {
                    break (private.to_vec(), x, y);
                }
            };
            let seed_value = if wanted.public.shape == Shape::Storage {
                random::<DIGEST>()?.to_vec()
            } else {
                Vec::new()
            };
            let public = public_octets(wanted.public.head, &x, &y);
            (private, seed_value, public, ALG_ECC)
        };
        let wrapped = wrap(
            seed,
            &name_of(&[&public]),
            alg,
            wanted.auth,
            &seed_value,
            &private,
        )?;
        let mut out = Vec::new();
        push_buffer(&mut out, &wrapped);
        let parent = (
            ALG_SHA256,
            parent.name.as_slice(),
            parent.qualified_name.as_slice(),
        );
        created(&mut out, owner, &public, parent, wanted.outside)?;
        Ok(Output {
            handle: None,
            parameters: out,
        })
    }

    pub(crate) fn load(&mut self, parent: u32, mut parameters: &[u8]) -> Result<Output, u32> {
        let parent = self.object(parent).ok_or(RC_REFERENCE_H0)?;
        let Kind::Storage(seed, _) = &parent.kind else {
            return Err(in_handle(RC_TYPE, 1));
        };
        let wrapped = buffer(&mut parameters).ok_or(in_parameter(RC_INSUFFICIENT, 1))?;
        let octets = buffer(&mut parameters).ok_or(in_parameter(RC_INSUFFICIENT, 2))?;
        end(parameters)?;
        let area = public(octets, 2)?;
        let name = name_of(&[octets]);
        let Sensitive {
            auth,
            seed_value,
            private,
        } = unwrap(
            seed,
            &name,
            if matches!(area.shape, Shape::Hmac | Shape::Sealed) {
                ALG_KEYEDHASH
            } else {
                ALG_ECC
            },
            wrapped,
        )?;
        let binding = in_parameter(RC_BINDING, 1);
        let secrets = Secrets {
            seed_value: seed_value.clone(),
            private: private.clone(),
        };
        let kind = if area.shape == Shape::Sealed {
            let holds = (1..=MOST_SEALED).contains(&private.len());
            if !holds || area.x != keyed_unique(&seed_value, &private) {
                return Err(binding);
            }
            Kind::Sealed
        } else if area.shape == Shape::Hmac {
            let key = <[u8; DIGEST]>::try_from(private).map_err(|_| binding)?;
            if area.x != keyed_unique(&seed_value, &key) {
                return Err(binding);
            }
            Kind::Hmac(key)
        } else {
            let (key, x, y) = key_pair(&private).ok_or(binding)?;
            if area.x != x || area.y != y {
                return Err(binding);
            }
            if area.shape == Shape::Storage {
                let seed_value = seed_value.try_into().map_err(|_| binding)?;
                Kind::Storage(seed_value, ecdh_key(&private)?)
            } else if area.shape == Shape::Agreement {
                Kind::Agreement(ecdh_key(&private)?)
            } else {
                Kind::Signing {
                    key: Box::new(key),
                    schemed: area.schemed,
                }
            }
        };
        let qualified_name = name_of(&[&parent.qualified_name, &name]);
        let hierarchy = parent.hierarchy;
        let mut out = Vec::new();
        push_buffer(&mut out, &name);
        let handle = self.load_into_slot(Object {
            public: octets.to_vec(),
            name,
            qualified_name,
            auth,
            policy: area.policy.to_vec(),
            secrets,
            user_with_auth: area.user_with_auth,
            hierarchy,
            guard: area.guard,
            kind,
        })?;
        Ok(Output {
            handle: Some(handle),
            parameters: out,
        })
    }

    /// `TPM2_ReadPublic`: a handle and no parameters. It needs no authorization.
    pub(crate) fn read_public(&self, mut from: &[u8]) -> Result<Vec<u8>, u32> {
        let handle = take(&mut from)
            .map(u32::from_be_bytes)
            .ok_or(in_handle(RC_INSUFFICIENT, 1))?;
        // The same handles name an object here as in a command that authorizes one.
        self.entity(handle)?;
        end(from)?;
        let object = self.object(handle).ok_or(RC_REFERENCE_H0)?;
        if matches!(object.kind, Kind::Sequence(_)) {
            return Err(RC_SEQUENCE);
        }
        let mut out = Vec::new();
        push_buffer(&mut out, &object.public);
        push_buffer(&mut out, &object.name);
        push_buffer(&mut out, &object.qualified_name);
        Ok(out)
    }

    /// `TPM2_Sign` with an unrestricted key: the null ticket, or one that `TPM2_Hash` made for this digest.
    pub(crate) fn sign(&self, handle: u32, mut parameters: &[u8]) -> Result<Output, u32> {
        let object = self.object(handle).ok_or(RC_REFERENCE_H0)?;
        let Kind::Signing { key, schemed } = &object.kind else {
            return Err(in_handle(RC_KEY, 1));
        };
        let digest = buffer(&mut parameters).ok_or(in_parameter(RC_INSUFFICIENT, 1))?;
        if digest.len() != DIGEST {
            return Err(in_parameter(RC_SIZE, 1));
        }
        // A key's own scheme is ECDSA with SHA-256 or none; either way that is what inScheme may say. With no scheme in
        // the key, inScheme has to name one.
        let named = scheme(&mut parameters)?;
        let short = in_parameter(RC_INSUFFICIENT, 3);
        let tag = u16::from_be_bytes(take(&mut parameters).ok_or(short)?);
        let hierarchy = u32::from_be_bytes(take(&mut parameters).ok_or(short)?);
        let proof = buffer(&mut parameters).ok_or(short)?;
        let bad_ticket = in_parameter(RC_TICKET, 3);
        if tag != ST_HASHCHECK {
            return Err(bad_ticket);
        }
        if ![RH_OWNER, RH_PLATFORM, RH_ENDORSEMENT, RH_NULL].contains(&hierarchy) {
            return Err(in_parameter(RC_VALUE, 3));
        }
        end(parameters)?;
        if !named && !schemed {
            return Err(in_parameter(RC_SCHEME, 2));
        }
        // A ticket that is given is checked, though an unrestricted key needs none (Part 3 20.2).
        if !proof.is_empty() && !self.made_ticket(hierarchy, digest, proof)? {
            return Err(bad_ticket);
        }
        let signature: Signature = key.sign_prehash(digest).map_err(|_| RC_FAILURE)?;
        let (r, s) = signature.split_bytes();
        let mut out = ALG_ECDSA.to_be_bytes().to_vec();
        out.extend_from_slice(&ALG_SHA256.to_be_bytes());
        push_buffer(&mut out, &r);
        push_buffer(&mut out, &s);
        Ok(Output {
            handle: None,
            parameters: out,
        })
    }

    /// The HMAC that the key `handle` starts with `hashAlg`, the last parameter of `TPM2_HMAC` and `TPM2_HMAC_Start`,
    /// which has been read. Every HMAC key here is unrestricted, signs and has the scheme HMAC with SHA-256.
    fn keyed(&self, handle: u32, alg: u16) -> Result<Hmac<Sha256>, u32> {
        let object = self.object(handle).ok_or(RC_REFERENCE_H0)?;
        let key = match &object.kind {
            Kind::Hmac(key) => key,
            // A keyedHash object that does not sign (Part 3 15.5 actions).
            Kind::Sealed => return Err(in_handle(RC_KEY, 1)),
            _ => return Err(in_handle(RC_TYPE, 1)),
        };
        // TPM_ALG_NULL stands for the key's own; another hash is at odds with it.
        if alg != ALG_NULL && alg != ALG_SHA256 {
            return Err(in_parameter(RC_VALUE, 2));
        }
        mac(key, &[])
    }

    /// `TPM2_HMAC` (Part 3 15.5): `buffer` and `hashAlg`. Returns `outHMAC`.
    pub(crate) fn hmac(&self, handle: u32, mut parameters: &[u8]) -> Result<Vec<u8>, u32> {
        let data = sequence::limited(&mut parameters, sequence::MOST_DATA, 1)?;
        let alg = hash_alg(&mut parameters)?;
        end(parameters)?;
        let mut mac = self.keyed(handle, alg)?;
        mac.update(data);
        let mut out = Vec::new();
        push_buffer(&mut out, &mac.finalize().into_bytes());
        Ok(out)
    }

    /// `TPM2_HMAC_Start` (Part 3 17.2): `auth` and `hashAlg`. Returns the handle of the sequence, which keeps the key's
    /// state and so no longer needs the key.
    pub(crate) fn hmac_start(&mut self, handle: u32, mut parameters: &[u8]) -> Result<u32, u32> {
        let auth = sequence::limited(&mut parameters, sequence::MOST_AUTH, 1)?;
        let alg = hash_alg(&mut parameters)?;
        end(parameters)?;
        let mac = self.keyed(handle, alg)?;
        self.start_sequence(trimmed(auth), Sequence::Hmac(Box::new(mac)))
    }

    /// `TPM2_Clear` (Part 3 24.6): the objects of the storage and endorsement hierarchies go, persistent ones of the
    /// storage hierarchy too, with the storage seed and proof and the endorsement proof. New ones are made on first use.
    /// The platform proof stays.
    pub(crate) fn clear(&mut self) {
        // An external key of the platform or null hierarchy stays, and so does a sequence, which is in none.
        for slot in &mut self.slots {
            if slot
                .as_ref()
                .is_some_and(|object| matches!(object.hierarchy, RH_OWNER | RH_ENDORSEMENT))
            {
                *slot = None;
            }
        }
        self.persistent.clear();
        self.owner = None;
        self.endorsement_proof = None;
    }

    /// Unloads every loaded object, as any `TPM2_Startup` does. Persistent objects and the hierarchy's seed and proof
    /// stay.
    pub(crate) fn flush_all(&mut self) {
        self.slots = Default::default();
    }

    /// `TPM2_FlushContext` of a loaded object.
    pub(crate) fn flush(&mut self, handle: u32) -> Result<(), u32> {
        let slot = handle
            .checked_sub(TRANSIENT_FIRST)
            .and_then(|n| usize::try_from(n).ok());
        let slot = slot
            .and_then(|n| self.slots.get_mut(n))
            .filter(|slot| slot.is_some());
        *slot.ok_or(in_parameter(RC_HANDLE, 1))? = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use ring::hmac;

    use super::*;

    /// No command shows the key that encrypts a private area, so its dependence on the Name is checked here.
    #[test]
    fn the_key_that_protects_a_child_depends_on_its_name() {
        let seed = [1; DIGEST];
        let (first, _) = protection(&seed, b"one name").unwrap();
        let (second, _) = protection(&seed, b"another").unwrap();
        assert_ne!(first, second);
    }

    /// The parameters of a creation command for an HMAC key with no password.
    fn hmac_creation() -> Vec<u8> {
        let mut template = vec![0, 8, 0, 0x0B, 0, 4, 4, 0x72, 0, 0, 0, 5, 0, 0x0B, 0, 0];
        let mut out = vec![0, 4, 0, 0, 0, 0];
        push_buffer(&mut out, &std::mem::take(&mut template));
        out.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        out
    }

    fn secret(keys: &Keys, handle: u32) -> [u8; DIGEST] {
        match keys.object(handle).unwrap().kind {
            Kind::Hmac(key) => key,
            _ => panic!("not an HMAC key"),
        }
    }

    fn ring_hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
        let key = hmac::Key::new(hmac::HMAC_SHA256, key);
        hmac::sign(&key, data).as_ref().to_vec()
    }

    /// No command shows an HMAC key, so what `TPM2_HMAC` computes is compared with another implementation here.
    #[test]
    fn tpm2_hmac_is_hmac_sha256_under_the_keys_secret() {
        let mut keys = Keys::default();
        let handle = keys
            .create_primary(&hmac_creation())
            .unwrap()
            .handle
            .unwrap();
        let out = keys
            .hmac(handle, &[0, 4, b'd', b'a', b't', b'a', 0, 0x10])
            .unwrap();
        assert_eq!(out[2..], ring_hmac(&secret(&keys, handle), b"data"));
    }

    /// The secrets that the device's own HMACs are keyed with are none of an HMAC key's.
    #[test]
    fn an_hmac_key_is_no_secret_of_the_hierarchy_or_of_its_parent() {
        let mut keys = Keys::default();
        let handle = keys
            .create_primary(&hmac_creation())
            .unwrap()
            .handle
            .unwrap();
        let key = secret(&keys, handle);
        let owner = keys.owner.unwrap();
        assert_ne!(key, owner.proof);
        assert_ne!(key, owner.seed);
        // Nor the value that hides it in its own public area, which a parent of the same template would use.
        let template = [0, 8, 0, 0x0B, 0, 4, 4, 0x72, 0, 0, 0, 5, 0, 0x0B, 0, 0];
        let seed_value: [u8; DIGEST] =
            kdfa(&owner.seed, "vtpm seedValue", &hash(&[&template]), &[]).unwrap();
        assert_ne!(key, seed_value);
        let public = &keys.object(handle).unwrap().public;
        assert_eq!(
            public[public.len() - DIGEST..],
            keyed_unique(&seed_value, &key)
        );
    }

    /// The parameters of a creation command for a sealed object that holds `data`, with no password.
    fn sealed_creation(data: &[u8]) -> Vec<u8> {
        let template = [0, 8, 0, 0x0B, 0, 0, 4, 0x52, 0, 0, 0, 0x10, 0, 0];
        let mut sensitive = vec![0, 0];
        push_buffer(&mut sensitive, data);
        let mut out = Vec::new();
        push_buffer(&mut out, &sensitive);
        push_buffer(&mut out, &template);
        out.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        out
    }

    /// The `seedValue` of a sealed primary object is of its data as well as of its template.
    #[test]
    fn a_sealed_primarys_seed_value_depends_on_its_data() {
        let mut keys = Keys::default();
        let mut seed_value = |data: &[u8]| {
            let out = keys.create_primary(&sealed_creation(data)).unwrap();
            let handle = out.handle.unwrap();
            let value = keys.object(handle).unwrap().secrets.seed_value.clone();
            keys.flush(handle).unwrap();
            value
        };
        let first = seed_value(b"one");
        assert_eq!(seed_value(b"one"), first);
        assert_ne!(seed_value(b"two"), first);
    }

    /// Only a private area made with the parent's own keys gets this far, so these two checks are reached here.
    #[test]
    fn a_private_area_of_another_kind_or_secret_is_not_loaded() {
        let mut keys = Keys::default();
        let seed = [3; DIGEST];
        let parent = keys
            .load_into_slot(Object {
                public: Vec::new(),
                name: Vec::new(),
                qualified_name: Vec::new(),
                auth: Vec::new(),
                policy: Vec::new(),
                secrets: Secrets::default(),
                user_with_auth: true,
                hierarchy: RH_OWNER,
                guard: Guard::Exempt,
                kind: Kind::Storage(seed, ecdh_key(&[1; DIGEST]).unwrap()),
            })
            .unwrap();
        // A sealed object's public area too: its data has to be what unique says, and 1 to 128 octets.
        for (data, taken) in [
            (&[7; 1][..], true),
            (&[7; 128], true),
            (&[], false),
            (&[7; 129], false),
        ] {
            let seed_value = [4; DIGEST];
            let head = [0, 8, 0, 0x0B, 0, 0, 4, 0x52, 0, 0, 0, 0x10];
            let public = keyed_octets(&head, &keyed_unique(&seed_value, data));
            for (secret, taken) in [(data, taken), (b"other", false)] {
                let name = name_of(&[&public]);
                let wrapped = wrap(&seed, &name, ALG_KEYEDHASH, &[], &seed_value, secret).unwrap();
                let mut parameters = Vec::new();
                push_buffer(&mut parameters, &wrapped);
                push_buffer(&mut parameters, &public);
                let loaded = keys
                    .load(parent, &parameters)
                    .map(|out| out.handle.unwrap());
                if taken {
                    keys.flush(loaded.unwrap()).unwrap();
                } else {
                    assert_eq!(loaded, Err(in_parameter(RC_BINDING, 1)));
                }
            }
        }
        let (seed_value, key) = ([4; DIGEST], [5; DIGEST]);
        let head = [0, 8, 0, 0x0B, 0, 4, 4, 0x72, 0, 0, 0, 5, 0, 0x0B];
        let public = keyed_octets(&head, &keyed_unique(&seed_value, &key));
        let mut load = |kind, secret: &[u8]| {
            let name = name_of(&[&public]);
            let wrapped = wrap(&seed, &name, kind, &[], &seed_value, secret).unwrap();
            let mut parameters = Vec::new();
            push_buffer(&mut parameters, &wrapped);
            push_buffer(&mut parameters, &public);
            keys.load(parent, &parameters).map(|_| ())
        };
        assert_eq!(load(ALG_KEYEDHASH, &key), Ok(()));
        assert_eq!(
            load(ALG_KEYEDHASH, &[6; DIGEST]),
            Err(in_parameter(RC_BINDING, 1))
        );
        assert_eq!(load(ALG_ECC, &key), Err(in_parameter(RC_INTEGRITY, 1)));
    }
}
