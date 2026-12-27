//! The authorization of the hierarchies and lockout: `TPM2_HierarchyChangeAuth`, `TPM2_ClearControl`, and the values
//! `TPM2_Clear` resets.
//!
//! Basis: Library Rev 01.59 Part 1 13.3, 13.4, 13.7 and 13.8; Part 3 24.6 to 24.8 with their detailed actions; Part 2
//! `TPMI_RH_HIERARCHY_AUTH`, `TPMI_RH_CLEAR` and `TPMI_YES_NO`; Part 4 code `HierarchyStartup`.
//!
//! Only the owner, platform and lockout values are kept. The endorsement hierarchy's is empty, which only
//! `TPM2_PolicySecret` asks for, and cannot be set. There is no hierarchy policy and no hierarchy can be disabled.

use crate::codes::{
    RC_AUTH_FAIL, RC_INSUFFICIENT, RC_SIZE, RC_VALUE, RH_LOCKOUT, RH_OWNER, RH_PLATFORM, in_handle,
    in_parameter,
};
use crate::crypto::DIGEST;
use crate::da::Guard;
use crate::keys::{Entity, trimmed};
use crate::wire::{buffer, end, take};

/// All in memory; a new device has empty values and `TPM2_Clear` allowed.
#[derive(Default)]
pub(crate) struct Hierarchies {
    owner: Vec<u8>,
    platform: Vec<u8>,
    lockout: Vec<u8>,
    /// `TPMA_PERMANENT.disableClear`.
    disable_clear: bool,
}

/// Says nothing of the `authValue`s.
impl std::fmt::Debug for Hierarchies {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hierarchies")
            .field("disable_clear", &self.disable_clear)
            .finish_non_exhaustive()
    }
}

impl Hierarchies {
    /// The `authValue` of a permanent handle; empty for one that has none set, as the endorsement hierarchy's always is.
    pub(crate) fn auth(&self, handle: u32) -> &[u8] {
        match handle {
            RH_OWNER => &self.owner,
            RH_PLATFORM => &self.platform,
            RH_LOCKOUT => &self.lockout,
            _ => &[],
        }
    }

    /// The entity of a command that takes one of the handles in `allowed`.
    pub(crate) fn entity(&self, handle: u32, allowed: &[u32]) -> Result<Entity, u32> {
        if !allowed.contains(&handle) {
            return Err(in_handle(RC_VALUE, 1));
        }
        Ok(Entity {
            name: handle.to_be_bytes().to_vec(),
            auth: self.auth(handle).to_vec(),
            policy: None,
            user_with_auth: true,
            // Of the permanent entities only lockout is protected (Part 1 19.8.1).
            guard: if handle == RH_LOCKOUT {
                Guard::Lockout
            } else {
                Guard::Exempt
            },
        })
    }

    /// The bits of `TPMA_PERMANENT` that are kept here: `ownerAuthSet`, `lockoutAuthSet` and `disableClear`.
    pub(crate) fn attributes(&self) -> u32 {
        u32::from(!self.owner.is_empty())
            | u32::from(!self.lockout.is_empty()) << 2
            | u32::from(self.disable_clear) << 8
    }

    /// `TPM2_HierarchyChangeAuth` on a handle that [`Self::entity`] has taken.
    pub(crate) fn change_auth(&mut self, handle: u32, mut parameters: &[u8]) -> Result<(), u32> {
        let new = buffer(&mut parameters).ok_or(in_parameter(RC_INSUFFICIENT, 1))?;
        end(parameters)?;
        let new = trimmed(new);
        // The device's own authorization digest, SHA-256.
        if new.len() > DIGEST {
            return Err(in_parameter(RC_SIZE, 1));
        }
        let auth = match handle {
            RH_OWNER => &mut self.owner,
            RH_PLATFORM => &mut self.platform,
            RH_LOCKOUT => &mut self.lockout,
            _ => return Err(in_handle(RC_VALUE, 1)),
        };
        new.clone_into(auth);
        Ok(())
    }

    /// `TPM2_ClearControl`.
    pub(crate) fn clear_control(&mut self, handle: u32, mut parameters: &[u8]) -> Result<(), u32> {
        let [disable] = take(&mut parameters).ok_or(in_parameter(RC_INSUFFICIENT, 1))?;
        if disable > 1 {
            return Err(in_parameter(RC_VALUE, 1));
        }
        end(parameters)?;
        // Lockout may set the flag and not clear it (Part 3 24.7).
        if handle == RH_LOCKOUT && disable == 0 {
            return Err(RC_AUTH_FAIL);
        }
        self.disable_clear = disable == 1;
        Ok(())
    }

    /// Whether `TPM2_Clear` has been disabled.
    pub(crate) fn clear_disabled(&self) -> bool {
        self.disable_clear
    }

    /// What `TPM2_Clear` resets: the owner and lockout values, not the platform's.
    pub(crate) fn clear(&mut self) {
        self.owner.clear();
        self.lockout.clear();
    }

    /// What a TPM Reset or Restart empties (Part 1 13.3).
    pub(crate) fn reset_platform(&mut self) {
        self.platform.clear();
    }
}
