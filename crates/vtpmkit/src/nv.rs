//! NV indexes, held in memory: `TPM2_NV_DefineSpace`, `UndefineSpace`, `ReadPublic`, `Write`, `Increment`, `SetBits`,
//! `Extend`, `Read`, `ReadLock`, `WriteLock` and `GlobalWriteLock`.
//!
//! Basis: Library Rev 01.59 Part 1 37.2, Part 3 31.1 to 31.4, 31.6 to 31.10 and 31.13; Part 2 `TPM_NT`,
//! `TPMS_NV_PUBLIC` and `TPMA_NV`. The locks: Part 3 31.11, 31.12 and 31.14 with their detailed actions, and Part 4 code
//! `NvSetStartupAttributes`, `NvSetGlobalLock`, `NvWriteAccessChecks` and `NvReadAccessChecks`.
//!
//! Nothing is written anywhere: what an index holds is lost with the device (decision D5). Only ordinary, counter, bit
//! field and extend indexes, under
//! owner authorization or the index's own `authValue`, which dictionary attack protection covers unless the index is
//! `noDA` (`da.rs`). Octets never written read as zero, which is this device's choice.
//!
//! A lock is a bit of the public area, so it changes the Name. It is looked at after the authorization, as the reference
//! actions do (Part 3 5.4 lists it with the handle checks). `TPMA_NV_ORDERLY` is taken for every type but a counter:
//! the data is forgotten by a TPM Reset and an update voids what `TPM2_Shutdown` saved. An orderly counter is refused,
//! as nothing here can be lost with the power. There is no `TPM2_NV_ChangeAuth`: it needs the ADMIN role, which for an
//! index is a policy, and indexes take none.

use crate::codes::{
    ALG_SHA256, HT_NV_INDEX, RC_ATTRIBUTES, RC_AUTH_UNAVAILABLE, RC_HANDLE, RC_HASH,
    RC_INSUFFICIENT, RC_NV_AUTHORIZATION, RC_NV_DEFINED, RC_NV_LOCKED, RC_NV_RANGE, RC_NV_SPACE,
    RC_NV_UNINITIALIZED, RC_SIZE, RC_VALUE, RH_OWNER, RH_PLATFORM, in_handle, in_parameter,
};
use crate::crypto::{DIGEST, hash};
use crate::da::Guard;
use crate::hierarchy::Hierarchies;
use crate::keys::{Entity, trimmed};
use crate::wire::{buffer, end, push_buffer, take};

/// Indexes that can be defined at once.
pub(crate) const INDEXES: usize = 8;
/// The largest data area, over the profile's minimum of 1600 (PTP 1.05, `TPM_PT_NV_INDEX_MAX`).
pub(crate) const LARGEST: u16 = 2048;
/// The most octets one write or read moves.
pub(crate) const BUFFER: usize = 1024;

const OWNERWRITE: u32 = 1 << 1;
const AUTHWRITE: u32 = 1 << 2;
/// `TPM_NT`, the type of an index, and the types this device has.
const TYPE: u32 = 0xF << 4;
const ORDINARY: u32 = 0x0 << 4;
const COUNTER: u32 = 0x1 << 4;
const BITS: u32 = 0x2 << 4;
const EXTEND: u32 = 0x4 << 4;
const WRITELOCKED: u32 = 1 << 11;
const WRITEALL: u32 = 1 << 12;
/// `TPM2_NV_WriteLock` locks the index for good once it has been written.
const WRITEDEFINE: u32 = 1 << 13;
/// `TPM2_NV_WriteLock` locks the index until the next TPM Reset or Restart.
const WRITE_STCLEAR: u32 = 1 << 14;
/// `TPM2_NV_GlobalWriteLock` locks the index.
const GLOBALLOCK: u32 = 1 << 15;
const OWNERREAD: u32 = 1 << 17;
const AUTHREAD: u32 = 1 << 18;
const NO_DA: u32 = 1 << 25;
/// The data need only be kept through an orderly shutdown.
const ORDERLY: u32 = 1 << 26;
/// The index is unwritten again after a TPM Reset or Restart.
const CLEAR_STCLEAR: u32 = 1 << 27;
const READLOCKED: u32 = 1 << 28;
const WRITTEN: u32 = 1 << 29;
/// The platform defined the index, so `TPM2_Clear` keeps it.
const PLATFORMCREATE: u32 = 1 << 30;
/// `TPM2_NV_ReadLock` locks the index until the next TPM Reset or Restart.
const READ_STCLEAR: u32 = 1 << 31;
/// What a definition may set besides the type. Everything else is refused.
const DEFINABLE: u32 = OWNERWRITE
    | AUTHWRITE
    | WRITEALL
    | WRITEDEFINE
    | WRITE_STCLEAR
    | GLOBALLOCK
    | OWNERREAD
    | AUTHREAD
    | NO_DA
    | ORDERLY
    | CLEAR_STCLEAR
    | PLATFORMCREATE
    | READ_STCLEAR;

#[derive(Default)]
pub(crate) struct Nv {
    indexes: Vec<Index>,
    /// The largest value any counter index has had, deleted ones included. Never lowered.
    highest_count: u64,
}

/// Says how many indexes there are and nothing of what is in them.
impl std::fmt::Debug for Nv {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Nv")
            .field("defined", &self.indexes.len())
            .finish_non_exhaustive()
    }
}

struct Index {
    handle: u32,
    attributes: u32,
    auth: Vec<u8>,
    data: Vec<u8>,
}

impl Index {
    /// `TPMS_NV_PUBLIC`: SHA-256 names and no policy.
    fn public(&self) -> Vec<u8> {
        let mut out = self.handle.to_be_bytes().to_vec();
        out.extend_from_slice(&ALG_SHA256.to_be_bytes());
        out.extend_from_slice(&self.attributes.to_be_bytes());
        push_buffer(&mut out, &[]);
        out.extend_from_slice(
            &u16::try_from(self.data.len())
                .unwrap_or(u16::MAX)
                .to_be_bytes(),
        );
        out
    }

    /// Refuses a write-locked index.
    fn writable(&self) -> Result<(), u32> {
        if self.attributes & WRITELOCKED == 0 {
            Ok(())
        } else {
            Err(RC_NV_LOCKED)
        }
    }

    /// The value of a counter or bit field, which is 8 octets.
    fn number(&self) -> u64 {
        self.data
            .first_chunk()
            .map_or(0, |d| u64::from_be_bytes(*d))
    }

    /// The whole new value of an index that is not ordinary; `value` is as long as the data area.
    fn set(&mut self, value: &[u8]) {
        self.data.copy_from_slice(value);
        self.attributes |= WRITTEN;
    }

    /// Changes with `WRITTEN` and the two locks.
    fn name(&self) -> Vec<u8> {
        [&ALG_SHA256.to_be_bytes()[..], &hash(&[&self.public()])].concat()
    }
}

impl Nv {
    fn index(&self, handle: u32) -> Option<&Index> {
        self.indexes.iter().find(|i| i.handle == handle)
    }

    /// The Name of the index with this handle, as it is now.
    pub(crate) fn name_of(&self, handle: u32) -> Option<Vec<u8>> {
        self.index(handle).map(Index::name)
    }

    /// The handles of the defined indexes, in no particular order.
    pub(crate) fn handles(&self) -> Vec<u32> {
        self.indexes.iter().map(|i| i.handle).collect()
    }

    /// How many of the defined indexes are counters.
    pub(crate) fn counters(&self) -> usize {
        let counter = |i: &&Index| i.attributes & TYPE == COUNTER;
        self.indexes.iter().filter(counter).count()
    }

    /// Part 3 5.4: each handle has to be of a kind the command takes and name something. This is answered before
    /// anything about sessions.
    pub(crate) fn check_handles(
        &self,
        auth_handle: u32,
        handle: u32,
        access: Access,
    ) -> Result<(), u32> {
        let is_index = |h: u32| h.to_be_bytes()[0] == HT_NV_INDEX;
        let hierarchy = auth_handle == RH_OWNER || auth_handle == RH_PLATFORM;
        if !hierarchy && (matches!(access, Access::Undefine) || !is_index(auth_handle)) {
            return Err(in_handle(RC_VALUE, 1));
        }
        if !hierarchy && self.index(auth_handle).is_none() {
            return Err(in_handle(RC_HANDLE, 1));
        }
        if !is_index(handle) {
            return Err(in_handle(RC_VALUE, 2));
        }
        self.index(handle).ok_or(in_handle(RC_HANDLE, 2))?;
        Ok(())
    }

    /// The entity of a command on an index: the Name and the `authValue` of `auth_handle`. Whether that handle may
    /// authorize the access at all is checked here, before the authorization itself (Part 1 37).
    pub(crate) fn entity(
        &self,
        auth_handle: u32,
        handle: u32,
        access: Access,
        hierarchies: &Hierarchies,
    ) -> Result<Entity, u32> {
        let index = self.index(handle).ok_or(in_handle(RC_HANDLE, 2))?;
        let (by_owner, by_index) = match access {
            // Who may remove an index does not depend on what it allows of its data (see `undefine`).
            Access::Undefine => (true, false),
            Access::Write => (
                index.attributes & OWNERWRITE != 0,
                index.attributes & AUTHWRITE != 0,
            ),
            Access::Read | Access::ReadLock => (
                index.attributes & OWNERREAD != 0,
                index.attributes & AUTHREAD != 0,
            ),
        };
        let platform_removes = auth_handle == RH_PLATFORM && matches!(access, Access::Undefine);
        let mut guard = Guard::Exempt;
        let (name, auth) = if (auth_handle == RH_OWNER && by_owner) || platform_removes {
            (
                auth_handle.to_be_bytes().to_vec(),
                hierarchies.auth(auth_handle).to_vec(),
            )
        } else if auth_handle == handle {
            // The index's authValue is not available for this (Part 3 5.6).
            if !by_index {
                return Err(RC_AUTH_UNAVAILABLE);
            }
            // Said before the authValue is looked at (Part 3 31.1), but a read lock is said first (Part 4
            // `NvReadAccessChecks`), and `read` says it.
            if matches!(access, Access::Read) && index.attributes & (WRITTEN | READLOCKED) == 0 {
                return Err(RC_NV_UNINITIALIZED);
            }
            if index.attributes & NO_DA == 0 {
                guard = Guard::Counted;
            }
            (index.name(), index.auth.clone())
        } else {
            return Err(RC_NV_AUTHORIZATION);
        };
        Ok(Entity {
            name,
            auth,
            // No index has a policy; its authorization attributes are judged above.
            policy: None,
            user_with_auth: true,
            guard,
        })
    }

    /// The entity of an index that is the `authHandle` of `TPM2_PolicySecret`: its own `authValue`, under its own Name.
    pub(crate) fn authorizing(&self, handle: u32) -> Result<Entity, u32> {
        let index = self.index(handle).ok_or(in_handle(RC_HANDLE, 1))?;
        Ok(Entity {
            name: index.name(),
            auth: index.auth.clone(),
            policy: None,
            user_with_auth: true,
            guard: if index.attributes & NO_DA == 0 {
                Guard::Counted
            } else {
                Guard::Exempt
            },
        })
    }

    /// Whether the handle is of an index whose `authValue` is not for `TPM2_PolicySecret`: one without
    /// `TPMA_NV_AUTHREAD` (Part 3 23.4).
    pub(crate) fn auth_read_refused(&self, handle: u32) -> bool {
        self.index(handle)
            .is_some_and(|index| index.attributes & AUTHREAD == 0)
    }

    pub(crate) fn define(&mut self, by: u32, mut parameters: &[u8]) -> Result<(), u32> {
        let short = |n| in_parameter(RC_INSUFFICIENT, n);
        let auth = trimmed(buffer(&mut parameters).ok_or(short(1))?);
        if auth.len() > DIGEST {
            return Err(in_parameter(RC_SIZE, 1));
        }
        let mut public = buffer(&mut parameters).ok_or(short(2))?;
        end(parameters)?;
        let handle = u32::from_be_bytes(take(&mut public).ok_or(short(2))?);
        let name_alg = u16::from_be_bytes(take(&mut public).ok_or(short(2))?);
        let attributes = u32::from_be_bytes(take(&mut public).ok_or(short(2))?);
        let policy = buffer(&mut public).ok_or(short(2))?;
        let size = u16::from_be_bytes(take(&mut public).ok_or(short(2))?);
        if !public.is_empty() {
            return Err(in_parameter(RC_SIZE, 2));
        }
        if handle.to_be_bytes()[0] != HT_NV_INDEX || !policy.is_empty() {
            return Err(in_parameter(RC_VALUE, 2));
        }
        if name_alg != ALG_SHA256 {
            return Err(in_parameter(RC_HASH, 2));
        }
        let kind = attributes & TYPE;
        let unusable = attributes & !(DEFINABLE | TYPE) != 0
            || !matches!(kind, ORDINARY | COUNTER | BITS | EXTEND)
            || attributes & (OWNERWRITE | AUTHWRITE) == 0
            || attributes & (OWNERREAD | AUTHREAD) == 0
            // A counter is never unwritten again (Part 3 31.1); an orderly one is this device's refusal.
            || kind == COUNTER && attributes & (ORDERLY | CLEAR_STCLEAR) != 0
            // A lock for good on what the next startup unwrites (Part 3 31.3 actions).
            || attributes & CLEAR_STCLEAR != 0 && attributes & WRITEDEFINE != 0;
        if unusable {
            return Err(in_parameter(RC_ATTRIBUTES, 2));
        }
        // PLATFORMCREATE says who defines the index, and has to be true (Part 3 31.3).
        if (attributes & PLATFORMCREATE != 0) != (by == RH_PLATFORM) {
            return Err(in_handle(RC_ATTRIBUTES, 1));
        }
        let right = match kind {
            ORDINARY => size <= LARGEST,
            // The size of a digest of the nameAlg.
            EXTEND => usize::from(size) == DIGEST,
            _ => size == 8,
        };
        // An index that must be written whole has to fit in one write.
        if !right || (attributes & WRITEALL != 0 && usize::from(size) > BUFFER) {
            return Err(in_parameter(RC_SIZE, 2));
        }
        if self.index(handle).is_some() {
            return Err(RC_NV_DEFINED);
        }
        if self.indexes.len() >= INDEXES {
            return Err(RC_NV_SPACE);
        }
        self.indexes.push(Index {
            handle,
            attributes,
            auth: auth.to_vec(),
            data: vec![0; usize::from(size)],
        });
        Ok(())
    }

    pub(crate) fn undefine(&mut self, by: u32, handle: u32, parameters: &[u8]) -> Result<(), u32> {
        end(parameters)?;
        // The platform may remove any index, the owner only the owner's (Part 3 31.4).
        let platforms = |i: &Index| i.attributes & PLATFORMCREATE != 0;
        if by == RH_OWNER && self.index(handle).is_some_and(platforms) {
            return Err(RC_NV_AUTHORIZATION);
        }
        self.indexes.retain(|i| i.handle != handle);
        Ok(())
    }

    /// `TPM2_Clear`: the owner's indexes go. The highest count stays, so no counter repeats a value.
    pub(crate) fn clear(&mut self) {
        self.indexes.retain(|i| i.attributes & PLATFORMCREATE != 0);
    }

    pub(crate) fn write(&mut self, handle: u32, mut parameters: &[u8]) -> Result<(), u32> {
        let data = buffer(&mut parameters).ok_or(in_parameter(RC_INSUFFICIENT, 1))?;
        let offset =
            u16::from_be_bytes(take(&mut parameters).ok_or(in_parameter(RC_INSUFFICIENT, 2))?);
        end(parameters)?;
        if data.len() > BUFFER {
            return Err(in_parameter(RC_SIZE, 1));
        }
        let index = self.indexes.iter_mut().find(|i| i.handle == handle);
        let index = index.ok_or(in_handle(RC_HANDLE, 2))?;
        index.writable()?;
        // The other types each have their own command.
        if index.attributes & TYPE != ORDINARY {
            return Err(RC_ATTRIBUTES);
        }
        if index.attributes & WRITEALL != 0 && data.len() != index.data.len() {
            return Err(RC_NV_RANGE);
        }
        let start = usize::from(offset);
        let area = index
            .data
            .get_mut(start..start + data.len())
            .ok_or(RC_NV_RANGE)?;
        area.copy_from_slice(data);
        index.attributes |= WRITTEN;
        Ok(())
    }

    /// `TPM2_NV_Increment`. The first one starts above every value any counter of this device has had, so a counter that
    /// is undefined and defined again, under the same Name or another, cannot repeat a value (Part 3 31.2).
    pub(crate) fn increment(&mut self, handle: u32, parameters: &[u8]) -> Result<(), u32> {
        end(parameters)?;
        let highest = self.highest_count;
        let index = self.of_type(handle, COUNTER)?;
        let from = if index.attributes & WRITTEN == 0 {
            highest
        } else {
            index.number()
        };
        // Saturating only to have no overflow: 2^64 commands are out of reach.
        let value = from.saturating_add(1);
        index.set(&value.to_be_bytes());
        self.highest_count = highest.max(value);
        Ok(())
    }

    /// `TPM2_NV_SetBits`: the bits are `ORed` in. An index not yet written holds zeros.
    pub(crate) fn set_bits(&mut self, handle: u32, mut parameters: &[u8]) -> Result<(), u32> {
        let bits = take(&mut parameters).map(u64::from_be_bytes);
        let bits = bits.ok_or(in_parameter(RC_INSUFFICIENT, 1))?;
        end(parameters)?;
        let index = self.of_type(handle, BITS)?;
        let value = index.number() | bits;
        index.set(&value.to_be_bytes());
        Ok(())
    }

    /// `TPM2_NV_Extend`: the new value is the SHA-256 of the old one and the data. An index not yet written holds a zero
    /// digest.
    pub(crate) fn extend(&mut self, handle: u32, mut parameters: &[u8]) -> Result<(), u32> {
        let data = buffer(&mut parameters).ok_or(in_parameter(RC_INSUFFICIENT, 1))?;
        end(parameters)?;
        if data.len() > BUFFER {
            return Err(in_parameter(RC_SIZE, 1));
        }
        let index = self.of_type(handle, EXTEND)?;
        let value = hash(&[&index.data, data]);
        index.set(&value);
        Ok(())
    }

    /// `TPM2_NV_WriteLock`. Locking a locked index is no error, whatever it was that locked it.
    pub(crate) fn write_lock(&mut self, handle: u32, parameters: &[u8]) -> Result<(), u32> {
        end(parameters)?;
        self.lock(handle, WRITELOCKED, WRITEDEFINE | WRITE_STCLEAR)
    }

    /// `TPM2_NV_ReadLock`, which an unwritten index takes too.
    pub(crate) fn read_lock(&mut self, handle: u32, parameters: &[u8]) -> Result<(), u32> {
        end(parameters)?;
        self.lock(handle, READLOCKED, READ_STCLEAR)
    }

    /// Sets `lock` on an index that has one of the attributes in `allowed`, or has the lock already.
    fn lock(&mut self, handle: u32, lock: u32, allowed: u32) -> Result<(), u32> {
        let index = self.indexes.iter_mut().find(|i| i.handle == handle);
        let index = index.ok_or(in_handle(RC_HANDLE, 2))?;
        if index.attributes & lock == 0 {
            if index.attributes & allowed == 0 {
                return Err(in_handle(RC_ATTRIBUTES, 2));
            }
            index.attributes |= lock;
        }
        Ok(())
    }

    /// `TPM2_NV_GlobalWriteLock`: every index with `GLOBALLOCK`, the platform's too, whoever asks.
    pub(crate) fn global_write_lock(&mut self, parameters: &[u8]) -> Result<(), u32> {
        end(parameters)?;
        for index in &mut self.indexes {
            if index.attributes & GLOBALLOCK != 0 {
                index.attributes |= WRITELOCKED;
            }
        }
        Ok(())
    }

    /// What a TPM Reset (`reset`) or Restart does to the indexes; a Resume does nothing (Part 4 `NvEntityStartup`).
    pub(crate) fn start_up(&mut self, reset: bool) {
        for index in &mut self.indexes {
            index.attributes &= !READLOCKED;
            // No counter has either attribute.
            let forgotten =
                index.attributes & CLEAR_STCLEAR != 0 || reset && index.attributes & ORDERLY != 0;
            if forgotten {
                index.attributes &= !WRITTEN;
                // An unwritten index is taken to hold zeros.
                index.data.fill(0);
            }
            // Only a written index with WRITEDEFINE stays locked.
            if index.attributes & WRITTEN == 0 || index.attributes & WRITEDEFINE == 0 {
                index.attributes &= !WRITELOCKED;
            }
        }
    }

    /// Whether an update of this index changes what `TPM2_Shutdown` saved.
    pub(crate) fn is_orderly(&self, handle: u32) -> bool {
        self.index(handle)
            .is_some_and(|i| i.attributes & ORDERLY != 0)
    }

    /// The index at `handle`, which has to be of this type.
    fn of_type(&mut self, handle: u32, kind: u32) -> Result<&mut Index, u32> {
        let index = self.indexes.iter_mut().find(|i| i.handle == handle);
        let index = index.ok_or(in_handle(RC_HANDLE, 2))?;
        index.writable()?;
        if index.attributes & TYPE != kind {
            return Err(in_handle(RC_ATTRIBUTES, 2));
        }
        Ok(index)
    }

    /// The response parameters of `TPM2_NV_Read`.
    pub(crate) fn read(&self, handle: u32, mut parameters: &[u8]) -> Result<Vec<u8>, u32> {
        let size =
            u16::from_be_bytes(take(&mut parameters).ok_or(in_parameter(RC_INSUFFICIENT, 1))?);
        let offset =
            u16::from_be_bytes(take(&mut parameters).ok_or(in_parameter(RC_INSUFFICIENT, 2))?);
        end(parameters)?;
        if usize::from(size) > BUFFER {
            return Err(in_parameter(RC_VALUE, 1));
        }
        let index = self.index(handle).ok_or(in_handle(RC_HANDLE, 2))?;
        // The lock before what has been written (Part 4 `NvReadAccessChecks`).
        if index.attributes & READLOCKED != 0 {
            return Err(RC_NV_LOCKED);
        }
        if index.attributes & WRITTEN == 0 {
            return Err(RC_NV_UNINITIALIZED);
        }
        let start = usize::from(offset);
        let data = index
            .data
            .get(start..start + usize::from(size))
            .ok_or(RC_NV_RANGE)?;
        let mut out = Vec::new();
        push_buffer(&mut out, data);
        Ok(out)
    }

    /// `TPM2_NV_ReadPublic`, which takes a handle, no authorization and no parameters.
    pub(crate) fn read_public(&self, mut command: &[u8]) -> Result<Vec<u8>, u32> {
        let handle = take(&mut command).map(u32::from_be_bytes);
        let handle = handle.ok_or(in_handle(RC_INSUFFICIENT, 1))?;
        end(command)?;
        if handle.to_be_bytes()[0] != HT_NV_INDEX {
            return Err(in_handle(RC_VALUE, 1));
        }
        let index = self.index(handle).ok_or(in_handle(RC_HANDLE, 1))?;
        let mut out = Vec::new();
        push_buffer(&mut out, &index.public());
        push_buffer(&mut out, &index.name());
        Ok(out)
    }
}

/// What a command does to an index.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Access {
    Undefine,
    /// The data or the write lock, both under the write attributes.
    Write,
    Read,
    /// Under the read attributes; unlike a read, it takes an index that has not been written.
    ReadLock,
}
