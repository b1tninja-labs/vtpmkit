//! `TPM2_SelfTest`, `TPM2_IncrementalSelfTest` and `TPM2_GetTestResult`: known-answer tests of the primitives.
//!
//! Basis: Library Rev 01.59 Part 3 10.1 to 10.4 with their detailed actions; Part 2 Table 107 (`TPML_ALG`).
//!
//! The tests are software checking software: each runs the code that the commands use on an input whose answer is
//! published. They say nothing about the machine as hardware. They run only when one of these commands asks, and are
//! done when it returns, so nothing is ever `TPM_RC_TESTING`. A command does not wait for them: there is no on-demand
//! testing. A test that fails puts the device in failure mode until the next `_TPM_Init`.

use p256::ecdsa::signature::hazmat::{PrehashSigner, PrehashVerifier};
use p256::ecdsa::{Signature, SigningKey};
use sha2::{Digest, Sha384};

use crate::codes::{
    ALG_AES, ALG_CFB, ALG_ECC, ALG_ECDH, ALG_ECDSA, ALG_HMAC, ALG_KEYEDHASH, ALG_SHA256,
    ALG_SHA384, ALG_XOR, RC_FAILURE, RC_INSUFFICIENT, RC_NEEDS_TEST, RC_SIZE, RC_SUCCESS, RC_VALUE,
    in_parameter,
};
use crate::crypto::{cfb, hash, hmac};
use crate::keys::ecdh_known_answer;
use crate::wire::{end, length, take};

/// `MAX_ALG_LIST_SIZE`: the most algorithms in the list of a command.
const MOST_ALGORITHMS: u32 = 64;

/// SHA-256 and SHA-384 of "abc", computed with Python's `hashlib`.
const SHA256_ABC: [u8; 32] = [
    0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
    0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
];
const SHA384_ABC: [u8; 48] = [
    0xcb, 0x00, 0x75, 0x3f, 0x45, 0xa3, 0x5e, 0x8b, 0xb5, 0xa0, 0x3d, 0x69, 0x9a, 0xc6, 0x50, 0x07,
    0x27, 0x2c, 0x32, 0xab, 0x0e, 0xde, 0xd1, 0x63, 0x1a, 0x8b, 0x60, 0x5a, 0x43, 0xff, 0x5b, 0xed,
    0x80, 0x86, 0x07, 0x2b, 0xa1, 0xe7, 0xcc, 0x23, 0x58, 0xba, 0xec, 0xa1, 0x34, 0xc8, 0x25, 0xa7,
];
/// RFC 4231 4.3, test case 2.
const HMAC_JEFE: [u8; 32] = [
    0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e, 0x6a, 0x04, 0x24, 0x26, 0x08, 0x95, 0x75, 0xc7,
    0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83, 0x9d, 0xec, 0x58, 0xb9, 0x64, 0xec, 0x38, 0x43,
];
/// SP 800-38A F.3.13, `CFB128-AES128.Encrypt`, segments 1 and 2.
const CFB_KEY: [u8; 16] = [
    0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c,
];
const CFB_PLAIN: [u8; 32] = [
    0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a,
    0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c, 0x9e, 0xb7, 0x6f, 0xac, 0x45, 0xaf, 0x8e, 0x51,
];
const CFB_CIPHER: [u8; 32] = [
    0x3b, 0x3f, 0xd9, 0x2e, 0xb7, 0x2d, 0xad, 0x20, 0x33, 0x34, 0x49, 0xf8, 0xe8, 0x3c, 0xfb, 0x4a,
    0xc8, 0xa6, 0x45, 0x37, 0xa0, 0xb3, 0xa9, 0x3f, 0xcd, 0xe3, 0xcd, 0xad, 0x9f, 0x1c, 0xe5, 0x8b,
];
/// RFC 6979 A.2.5: the P-256 private key, and `r` and `s` for SHA-256 of "sample".
const ECDSA_PRIVATE: [u8; 32] = [
    0xc9, 0xaf, 0xa9, 0xd8, 0x45, 0xba, 0x75, 0x16, 0x6b, 0x5c, 0x21, 0x57, 0x67, 0xb1, 0xd6, 0x93,
    0x4e, 0x50, 0xc3, 0xdb, 0x36, 0xe8, 0x9b, 0x12, 0x7b, 0x8a, 0x62, 0x2b, 0x12, 0x0f, 0x67, 0x21,
];
const ECDSA_SIGNATURE: [u8; 64] = [
    0xef, 0xd4, 0x8b, 0x2a, 0xac, 0xb6, 0xa8, 0xfd, 0x11, 0x40, 0xdd, 0x9c, 0xd4, 0x5e, 0x81, 0xd6,
    0x9d, 0x2c, 0x87, 0x7b, 0x56, 0xaa, 0xf9, 0x91, 0xc3, 0x4d, 0x0e, 0xa8, 0x4e, 0xaf, 0x37, 0x16,
    0xf7, 0xcb, 0x1c, 0x94, 0x2d, 0x65, 0x7c, 0x41, 0xd4, 0x36, 0xc7, 0xa1, 0xb6, 0xe2, 0x9f, 0x65,
    0xf3, 0xe9, 0x00, 0xdb, 0xb9, 0xaf, 0xf4, 0x06, 0x4d, 0xc4, 0xab, 0x2f, 0x84, 0x3a, 0xcd, 0xa8,
];

/// One test.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Test {
    Sha256,
    Sha384,
    Hmac,
    Cfb,
    Ecdsa,
    Ecdh,
}

const TESTS: [Test; 6] = [
    Test::Sha256,
    Test::Sha384,
    Test::Hmac,
    Test::Cfb,
    Test::Ecdsa,
    Test::Ecdh,
];

/// Which test covers each algorithm that the device reports, in identifier order.
const COVERS: [(u16, Test); 10] = [
    (ALG_HMAC, Test::Hmac),
    (ALG_AES, Test::Cfb),
    (ALG_KEYEDHASH, Test::Hmac),
    // The XOR mask is `KDFa`, which is HMAC.
    (ALG_XOR, Test::Hmac),
    (ALG_SHA256, Test::Sha256),
    (ALG_SHA384, Test::Sha384),
    (ALG_ECDSA, Test::Ecdsa),
    (ALG_ECDH, Test::Ecdh),
    (ALG_ECC, Test::Ecdsa),
    (ALG_CFB, Test::Cfb),
];

/// Whether the primitive gives the known answer.
fn passes(test: Test) -> bool {
    match test {
        Test::Sha256 => hash(&[b"abc"]) == SHA256_ABC,
        Test::Sha384 => Sha384::digest(b"abc").as_slice() == SHA384_ABC,
        Test::Hmac => hmac(b"Jefe", &[b"what do ya want for nothing?"]) == Ok(HMAC_JEFE),
        Test::Cfb => {
            let iv = std::array::from_fn(|i| u8::try_from(i).unwrap_or_default());
            let mut data = CFB_PLAIN;
            cfb(CFB_KEY, iv, &mut data, true);
            let encrypted = data == CFB_CIPHER;
            cfb(CFB_KEY, iv, &mut data, false);
            encrypted && data == CFB_PLAIN
        }
        Test::Ecdsa => ecdsa(),
        Test::Ecdh => ecdh_known_answer(),
    }
}

/// Signs, compares with the known signature, verifies it, and refuses it for another digest.
fn ecdsa() -> bool {
    let Ok(key) = SigningKey::from_slice(&ECDSA_PRIVATE) else {
        return false;
    };
    let mut digest = hash(&[b"sample"]);
    let Ok::<Signature, _>(signature) = key.sign_prehash(&digest) else {
        return false;
    };
    let public = key.verifying_key();
    let good = signature.to_bytes().as_slice() == ECDSA_SIGNATURE
        && public.verify_prehash(&digest, &signature).is_ok();
    digest[0] ^= 1;
    good && public.verify_prehash(&digest, &signature).is_err()
}

/// What has been tested since `_TPM_Init`, and whether a test has failed.
#[derive(Debug, Default)]
pub(crate) struct SelfTests {
    /// One bit for each of `TESTS`.
    passed: u8,
    failed: bool,
}

impl SelfTests {
    /// Failure mode.
    pub(crate) fn failed(&self) -> bool {
        self.failed
    }

    fn done(&self, test: Test) -> bool {
        self.passed & (1 << test as u8) != 0
    }

    /// Runs those of `wanted` that have not passed, and stops at the first failure.
    fn run(
        &mut self,
        wanted: impl IntoIterator<Item = Test>,
        passes: impl Fn(Test) -> bool,
    ) -> Result<(), u32> {
        for test in wanted {
            if self.done(test) {
                continue;
            }
            if !passes(test) {
                self.failed = true;
                return Err(RC_FAILURE);
            }
            self.passed |= 1 << test as u8;
        }
        Ok(())
    }

    /// `TPM2_SelfTest`: every test with `fullTest`, else those not yet passed.
    pub(crate) fn self_test(&mut self, mut parameters: &[u8]) -> Result<Vec<u8>, u32> {
        let [full] = take(&mut parameters).ok_or(in_parameter(RC_INSUFFICIENT, 1))?;
        if full > 1 {
            return Err(in_parameter(RC_VALUE, 1));
        }
        end(parameters)?;
        self.test_all(full == 1, passes)?;
        Ok(Vec::new())
    }

    /// Every test, or with `again` not set only those that have not passed.
    fn test_all(&mut self, again: bool, passes: impl Fn(Test) -> bool) -> Result<(), u32> {
        if again {
            self.passed = 0;
        }
        self.run(TESTS, passes)
    }

    /// `TPM2_IncrementalSelfTest`: tests the algorithms listed and answers with those still untested.
    pub(crate) fn incremental(&mut self, mut parameters: &[u8]) -> Result<Vec<u8>, u32> {
        let short = in_parameter(RC_INSUFFICIENT, 1);
        let count = u32::from_be_bytes(take(&mut parameters).ok_or(short)?);
        if count > MOST_ALGORITHMS {
            return Err(in_parameter(RC_SIZE, 1));
        }
        // All of the list is checked before anything is tested.
        let mut wanted = Vec::new();
        for _ in 0..count {
            let alg = u16::from_be_bytes(take(&mut parameters).ok_or(short)?);
            let (_, test) = COVERS
                .iter()
                .find(|(covered, _)| *covered == alg)
                .ok_or(in_parameter(RC_VALUE, 1))?;
            wanted.push(*test);
        }
        end(parameters)?;
        self.run(wanted, passes)?;
        let left: Vec<u16> = COVERS
            .iter()
            .filter(|(_, test)| !self.done(*test))
            .map(|(alg, _)| *alg)
            .collect();
        let mut out = length(left.len()).to_be_bytes().to_vec();
        for alg in left {
            out.extend_from_slice(&alg.to_be_bytes());
        }
        Ok(out)
    }

    /// `TPM2_GetTestResult`: no data of the maker's, and the state of the tests.
    pub(crate) fn result(&self, parameters: &[u8]) -> Result<Vec<u8>, u32> {
        end(parameters)?;
        let result = if self.failed {
            RC_FAILURE
        } else if TESTS.iter().all(|test| self.done(*test)) {
            RC_SUCCESS
        } else {
            RC_NEEDS_TEST
        };
        let mut out = vec![0, 0];
        out.extend_from_slice(&result.to_be_bytes());
        Ok(out)
    }

    /// Puts the device in failure mode, as a failed test does.
    #[cfg(test)]
    pub(crate) fn fail(&mut self) {
        let _ = self.run(TESTS, |_| false);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each known answer is the primitive's, so each test can pass.
    #[test]
    fn every_test_passes() {
        for test in TESTS {
            assert!(passes(test), "{test:?}");
        }
    }

    /// An algorithm that is reported has a test.
    #[test]
    fn the_tests_cover_the_algorithms_that_are_reported() {
        let covered: Vec<u16> = COVERS.iter().map(|(alg, _)| *alg).collect();
        let reported = crate::capability::ALGORITHMS.map(|(alg, _)| alg);
        assert_eq!(covered, reported);
    }

    #[test]
    fn only_a_full_test_runs_a_passed_test_again() {
        let mut tests = SelfTests::default();
        assert_eq!(tests.test_all(false, |_| true), Ok(()));
        assert_eq!(tests.test_all(false, |_| false), Ok(()));
        assert_eq!(tests.test_all(true, |_| false), Err(RC_FAILURE));
    }

    #[test]
    fn a_failed_test_is_remembered_and_the_others_stop() {
        let mut tests = SelfTests::default();
        let failed = tests.run(TESTS, |test| test != Test::Hmac);
        assert_eq!(failed, Err(RC_FAILURE));
        assert!(tests.failed());
        assert!(tests.done(Test::Sha384));
        assert!(!tests.done(Test::Hmac) && !tests.done(Test::Cfb));
        assert_eq!(tests.result(&[]), Ok(vec![0, 0, 0, 0, 0x01, 0x01]));
    }
}
