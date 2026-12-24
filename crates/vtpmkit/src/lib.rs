//! A software TPM 2.0 device that answers tpmkit's command stream, for virtual-TPM work with Hyper-V guests and passkey and key-attestation tests

mod codes;
mod crypto;
mod device;
mod keys;
mod nv;
mod pcr;
mod session;
mod wire;

pub use device::Device;

/// The name of this crate, as Cargo knows it.
#[must_use]
pub const fn name() -> &'static str {
    env!("CARGO_PKG_NAME")
}

#[cfg(test)]
mod tests {
    #[test]
    fn name_is_the_package_name() {
        assert_eq!(super::name(), "vtpmkit");
    }
}
