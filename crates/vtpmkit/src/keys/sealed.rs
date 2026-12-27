//! Sealed data objects, `TPM2_Unseal` and `TPM2_ObjectChangeAuth`.
//!
//! Basis: Library Rev 01.59 Part 3 12.1, 12.7 and 12.8 with their detailed actions; Part 2 `TPMA_OBJECT`,
//! `TPMS_SENSITIVE_CREATE`; Part 4 code `CreateChecks`, `SchemeChecks`, `IsAuthValueAvailable`,
//! `IsPolicySessionRequired` and `CheckPolicyAuthSession`.
//!
//! A sealed data object is a keyedHash object with `sign`, `decrypt` and `restricted` CLEAR and no scheme. Its data is 1
//! to 128 octets of the caller's, so `sensitiveDataOrigin` is CLEAR. `userWithAuth`, `adminWithPolicy` and `noDA` are the
//! caller's choice; `fixedTPM` and `fixedParent` have to be SET, there being no duplication. `unique` is the digest of a
//! `seedValue` of the device's and the data, and the private area is bound to the Name and encrypted with the parent's
//! keys, so it loads with that public area under that parent and nothing else. The data is no key: no command signs or
//! computes an HMAC with it.
//!
//! `TPM2_Unseal` takes the USER role, so with `userWithAuth` CLEAR only a policy session. `TPM2_ObjectChangeAuth` takes
//! the ADMIN role: with `adminWithPolicy` CLEAR the `authValue` serves, whatever `userWithAuth` says; a policy session
//! serves too, but only after `TPM2_PolicyCommandCode` for this command. It returns a new private area and changes
//! neither the loaded object nor the old private area, which still loads with the old value.

use super::{ADMIN_WITH_POLICY, Entity, Keys, Kind, Output, Secrets, name_of, trimmed, wrap};
use crate::codes::{
    ALG_ECC, ALG_KEYEDHASH, RC_ATTRIBUTES, RC_INSUFFICIENT, RC_REFERENCE_H0, RC_SIZE, RC_TYPE,
    in_handle, in_parameter,
};
use crate::crypto::DIGEST;
use crate::wire::{buffer, end, push_buffer};

impl Keys {
    /// The entity of handle 1 of a command that takes the ADMIN role: the `authValue` alone serves it if, and only if,
    /// `adminWithPolicy` is CLEAR, which is what the returned `user_with_auth` says.
    pub(crate) fn admin_entity(&self, handle: u32) -> Result<Entity, u32> {
        let mut entity = self.entity(handle)?;
        // A sequence has no public area, and so no attribute.
        let attributes = self
            .object(handle)
            .and_then(|object| object.public.get(4..8))
            .and_then(|octets| <[u8; 4]>::try_from(octets).ok())
            .map_or(0, u32::from_be_bytes);
        entity.user_with_auth = attributes & ADMIN_WITH_POLICY == 0;
        Ok(entity)
    }

    /// `TPM2_Unseal` (Part 3 12.7): the data of a sealed data object.
    pub(crate) fn unseal(&self, handle: u32, parameters: &[u8]) -> Result<Output, u32> {
        end(parameters)?;
        let object = self.object(handle).ok_or(RC_REFERENCE_H0)?;
        match object.kind {
            Kind::Sealed => {}
            // The other keyedHash object, which signs.
            Kind::Hmac(_) => return Err(in_handle(RC_ATTRIBUTES, 1)),
            _ => return Err(in_handle(RC_TYPE, 1)),
        }
        let mut out = Vec::new();
        push_buffer(&mut out, &object.secrets.private);
        Ok(Output {
            handle: None,
            parameters: out,
        })
    }

    /// `TPM2_ObjectChangeAuth` (Part 3 12.8): a private area of the object `handle`, a child of `parent`, with `newAuth`.
    pub(crate) fn change_auth(
        &self,
        handle: u32,
        parent: u32,
        mut parameters: &[u8],
    ) -> Result<Output, u32> {
        let new = buffer(&mut parameters).ok_or(in_parameter(RC_INSUFFICIENT, 1))?;
        end(parameters)?;
        let object = self.object(handle).ok_or(RC_REFERENCE_H0)?;
        let alg = match object.kind {
            Kind::Storage(..) | Kind::Signing { .. } | Kind::Agreement(_) => ALG_ECC,
            Kind::Hmac(_) | Kind::Sealed => ALG_KEYEDHASH,
            // A public key never gets this far: it has no authorization.
            Kind::External(_) | Kind::Sequence(_) => return Err(in_handle(RC_TYPE, 1)),
        };
        let new = trimmed(new);
        if new.len() > DIGEST {
            return Err(in_parameter(RC_SIZE, 1));
        }
        // The Qualified Name says whose child the object is. A primary key is no object's.
        let parent = self.object(parent).ok_or(RC_REFERENCE_H0 + 1)?;
        let not_parent = in_handle(RC_TYPE, 2);
        if object.qualified_name != name_of(&[&parent.qualified_name, &object.name]) {
            return Err(not_parent);
        }
        let Kind::Storage(seed, _) = &parent.kind else {
            return Err(not_parent);
        };
        let Secrets {
            seed_value,
            private,
        } = &object.secrets;
        let wrapped = wrap(seed, &object.name, alg, new, seed_value, private)?;
        let mut out = Vec::new();
        push_buffer(&mut out, &wrapped);
        Ok(Output {
            handle: None,
            parameters: out,
        })
    }
}
