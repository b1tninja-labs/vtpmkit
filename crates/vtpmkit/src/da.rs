//! Dictionary attack protection: the failed-tries counter and lockout, lockoutAuth's own lockout,
//! `TPM2_DictionaryAttackLockReset` and `TPM2_DictionaryAttackParameters`.
//!
//! Basis: Library Rev 01.59 Part 1 19.8 with errata 1.8 2.2; Part 3 5.6, 9.3, 24.6, 25.1 to 25.3; Part 4 code
//! `IsDAExempted`, `IncrementLockout`, `CheckLockedOut`, `CheckAuthSession`, `DAPreInstall_Init`, `DAStartup`,
//! `DARegisterFailure` and `DASelfHeal`.
//!
//! Protected are the `authValue`s of keys without `noDA`, of NV indexes without `TPMA_NV_NO_DA` (the platform's too)
//! and of lockout. The device has no clock: time passes only as `Device::time_passed` says it does, and what has
//! accumulated towards a recovery is lost at a power cycle.

use core::time::Duration;

use crate::codes::{
    RC_AUTH_FAIL, RC_BAD_AUTH, RC_INSUFFICIENT, RC_LOCKOUT, in_parameter, in_session,
};
use crate::wire::{end, take};

/// What protects an entity's `authValue` from being guessed.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Guard {
    /// Nothing: a wrong value costs nothing.
    Exempt,
    /// The failed-tries counter.
    Counted,
    /// lockoutAuth's own lockout.
    Lockout,
}

/// All in memory. A new device has the values that the reference code installs (`DAPreInstall_Init`).
#[derive(Debug)]
pub(crate) struct Da {
    failed_tries: u32,
    max_tries: u32,
    /// Seconds for the counter to go down by one; zero turns the counter off.
    recovery_time: u32,
    /// Seconds for lockoutAuth to come back; zero leaves that to the next `TPM2_Startup`.
    lockout_recovery: u32,
    lockout_enabled: bool,
    /// A counted `authValue` has been used since the last `TPM2_Startup`.
    used: bool,
    /// A `TPM2_Shutdown` came after the last such use and still stands.
    orderly: bool,
    /// The time since the counter last went up or down.
    healing: Duration,
    /// The time since lockoutAuth failed.
    locked: Duration,
}

impl Default for Da {
    fn default() -> Self {
        Self {
            failed_tries: 0,
            max_tries: 3,
            recovery_time: 1000,
            lockout_recovery: 1000,
            lockout_enabled: true,
            used: false,
            orderly: false,
            healing: Duration::ZERO,
            locked: Duration::ZERO,
        }
    }
}

impl Da {
    /// Asked before an `authValue` is looked at, right or wrong.
    pub(crate) fn admit(&mut self, guard: Guard) -> Result<(), u32> {
        match guard {
            Guard::Exempt => {}
            Guard::Counted => {
                if self.in_lockout() {
                    return Err(RC_LOCKOUT);
                }
                self.used = true;
                // Also after a TPM2_Shutdown (errata 1.8 2.2).
                self.orderly = false;
            }
            Guard::Lockout => {
                if !self.lockout_enabled {
                    return Err(RC_LOCKOUT);
                }
            }
        }
        Ok(())
    }

    /// Records that the `authValue` of session `n` was wrong, and returns the response code.
    pub(crate) fn failed(&mut self, guard: Guard, n: u32) -> u32 {
        match guard {
            Guard::Exempt => return in_session(RC_BAD_AUTH, n),
            Guard::Counted => {
                // With the counter turned off, `pass` empties it before the next command.
                self.failed_tries = self.failed_tries.saturating_add(1);
                self.healing = Duration::ZERO;
            }
            Guard::Lockout => {
                self.lockout_enabled = false;
                self.locked = Duration::ZERO;
            }
        }
        in_session(RC_AUTH_FAIL, n)
    }

    /// `DASelfHeal`, after `elapsed` more of powered time.
    pub(crate) fn pass(&mut self, elapsed: Duration) {
        if self.recovery_time == 0 {
            self.failed_tries = 0;
        } else {
            self.healing = self.healing.saturating_add(elapsed);
            let steps = self.healing.as_secs() / u64::from(self.recovery_time);
            self.healing -= Duration::from_secs(steps * u64::from(self.recovery_time));
            let steps = u32::try_from(steps).unwrap_or(u32::MAX);
            self.failed_tries = self.failed_tries.saturating_sub(steps);
        }
        if !self.lockout_enabled && self.lockout_recovery != 0 {
            self.locked = self.locked.saturating_add(elapsed);
            self.lockout_enabled =
                self.locked >= Duration::from_secs(u64::from(self.lockout_recovery));
        }
    }

    /// What any successful `TPM2_Startup` does.
    pub(crate) fn start_up(&mut self) {
        // A failure that was not recorded before the power went could otherwise be tried again.
        if self.used && !self.orderly && !self.in_lockout() {
            self.failed_tries += 1;
        }
        self.used = false;
        // A Shutdown before this Startup is used up.
        self.orderly = false;
        if self.lockout_recovery == 0 {
            self.lockout_enabled = true;
        }
        self.healing = Duration::ZERO;
        self.locked = Duration::ZERO;
    }

    /// Whether a `TPM2_Shutdown` came after the last `TPM2_Startup` and still stands.
    pub(crate) fn is_orderly(&self) -> bool {
        self.orderly
    }

    /// `TPM2_Shutdown` of either type.
    pub(crate) fn shut_down(&mut self) {
        self.orderly = true;
    }

    /// A later command has voided what `TPM2_Shutdown(STATE)` saved.
    pub(crate) fn void_shutdown(&mut self) {
        self.orderly = false;
    }

    /// `TPM2_Clear` installs the first values again.
    pub(crate) fn clear(&mut self) {
        *self = Self {
            used: self.used,
            orderly: self.orderly,
            ..Self::default()
        };
    }

    /// `TPM2_DictionaryAttackLockReset`.
    pub(crate) fn lock_reset(&mut self, parameters: &[u8]) -> Result<(), u32> {
        end(parameters)?;
        self.failed_tries = 0;
        Ok(())
    }

    /// `TPM2_DictionaryAttackParameters`: the counter is left as it is (Part 3 25.3 actions).
    pub(crate) fn set_parameters(&mut self, mut parameters: &[u8]) -> Result<(), u32> {
        let mut next = |n| {
            take(&mut parameters)
                .map(u32::from_be_bytes)
                .ok_or(in_parameter(RC_INSUFFICIENT, n))
        };
        let (max_tries, recovery_time, lockout_recovery) = (next(1)?, next(2)?, next(3)?);
        end(parameters)?;
        self.max_tries = max_tries;
        self.recovery_time = recovery_time;
        self.lockout_recovery = lockout_recovery;
        Ok(())
    }

    pub(crate) fn in_lockout(&self) -> bool {
        self.failed_tries >= self.max_tries
    }

    /// `TPM_PT_LOCKOUT_COUNTER`, `MAX_AUTH_FAIL`, `LOCKOUT_INTERVAL` and `LOCKOUT_RECOVERY`.
    pub(crate) fn properties(&self) -> [u32; 4] {
        [
            self.failed_tries,
            self.max_tries,
            self.recovery_time,
            self.lockout_recovery,
        ]
    }
}
