//! NV indexes, held in memory: `TPM2_NV_DefineSpace`, `UndefineSpace`, `ReadPublic`, `Write` and `Read`.
//!
//! Basis: Library Rev 01.59 Part 3 31.3, 31.4, 31.6, 31.7 and 31.13; Part 2 `TPMS_NV_PUBLIC` and `TPMA_NV`.
//!
//! Nothing is written anywhere: what an index holds is lost with the device (decision D5). Only ordinary indexes, under
//! owner authorization or the index's own `authValue`. There is no dictionary attack protection, so an index whose
//! `authValue` can be used has to be `noDA`. Octets never written read as zero, which is this device's choice.

use crate::codes::{
    ALG_SHA256, HT_NV_INDEX, RC_ATTRIBUTES, RC_AUTH_UNAVAILABLE, RC_HANDLE, RC_HASH,
    RC_INSUFFICIENT, RC_NV_AUTHORIZATION, RC_NV_DEFINED, RC_NV_RANGE, RC_NV_SPACE,
    RC_NV_UNINITIALIZED, RC_SIZE, RC_VALUE, RH_OWNER, RH_PLATFORM, in_handle, in_parameter,
};
use crate::crypto::{DIGEST, hash};
use crate::keys::{Entity, trimmed};
use crate::wire::{buffer, end, push_buffer, take};

/// Indexes that can be defined at once.
const INDEXES: usize = 8;
/// The largest data area, over the profile's minimum of 1600 (PTP 1.05, `TPM_PT_NV_INDEX_MAX`).
const LARGEST: u16 = 2048;
/// The most octets one write or read moves.
const BUFFER: usize = 1024;

const OWNERWRITE: u32 = 1 << 1;
const AUTHWRITE: u32 = 1 << 2;
const WRITEALL: u32 = 1 << 12;
const OWNERREAD: u32 = 1 << 17;
const AUTHREAD: u32 = 1 << 18;
const NO_DA: u32 = 1 << 25;
const WRITTEN: u32 = 1 << 29;
/// What a definition may set. Everything else, the index types included, is refused.
const DEFINABLE: u32 = OWNERWRITE | AUTHWRITE | WRITEALL | OWNERREAD | AUTHREAD | NO_DA;

#[derive(Default)]
pub(crate) struct Nv {
    indexes: Vec<Index>,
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

    /// Changes when `WRITTEN` is first set.
    fn name(&self) -> Vec<u8> {
        [&ALG_SHA256.to_be_bytes()[..], &hash(&[&self.public()])].concat()
    }
}

impl Nv {
    fn index(&self, handle: u32) -> Option<&Index> {
        self.indexes.iter().find(|i| i.handle == handle)
    }

    /// The handles of the defined indexes, in no particular order.
    pub(crate) fn handles(&self) -> Vec<u32> {
        self.indexes.iter().map(|i| i.handle).collect()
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

    /// The entity of a command on an index: both Names, and the `authValue` of `auth_handle`. Whether that handle may
    /// authorize the access at all is checked here, before the authorization itself (Part 1 37).
    pub(crate) fn entity(
        &self,
        auth_handle: u32,
        handle: u32,
        access: Access,
    ) -> Result<Entity, u32> {
        let index = self.index(handle).ok_or(in_handle(RC_HANDLE, 2))?;
        let (by_owner, by_index) = match access {
            // The owner removes what the owner defined, whatever the index allows of its data.
            Access::Undefine => (true, false),
            Access::Write => (
                index.attributes & OWNERWRITE != 0,
                index.attributes & AUTHWRITE != 0,
            ),
            Access::Read => (
                index.attributes & OWNERREAD != 0,
                index.attributes & AUTHREAD != 0,
            ),
        };
        let (name, auth) = if auth_handle == RH_OWNER && by_owner {
            (auth_handle.to_be_bytes().to_vec(), Vec::new())
        } else if auth_handle == handle {
            // The index's authValue is not available for this (Part 3 5.6).
            if !by_index {
                return Err(RC_AUTH_UNAVAILABLE);
            }
            // Said before the authValue is looked at (Part 3 31.1).
            if matches!(access, Access::Read) && index.attributes & WRITTEN == 0 {
                return Err(RC_NV_UNINITIALIZED);
            }
            (index.name(), index.auth.clone())
        } else {
            return Err(RC_NV_AUTHORIZATION);
        };
        Ok(Entity {
            name: [name, index.name()].concat(),
            auth,
            // No index has a policy; its authorization attributes are judged above.
            policy: None,
            user_with_auth: true,
        })
    }

    pub(crate) fn define(&mut self, mut parameters: &[u8]) -> Result<(), u32> {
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
        let unusable = attributes & !DEFINABLE != 0
            || attributes & (OWNERWRITE | AUTHWRITE) == 0
            || attributes & (OWNERREAD | AUTHREAD) == 0
            || (attributes & (AUTHWRITE | AUTHREAD) != 0 && attributes & NO_DA == 0);
        if unusable {
            return Err(in_parameter(RC_ATTRIBUTES, 2));
        }
        // An index that must be written whole has to fit in one write.
        if size > LARGEST || (attributes & WRITEALL != 0 && usize::from(size) > BUFFER) {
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

    pub(crate) fn undefine(&mut self, handle: u32, parameters: &[u8]) -> Result<(), u32> {
        end(parameters)?;
        self.indexes.retain(|i| i.handle != handle);
        Ok(())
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
    Write,
    Read,
}
