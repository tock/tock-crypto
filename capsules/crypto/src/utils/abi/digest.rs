// Licensed under the Apache License, Version 2.0 or the MIT License.
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright Tock Contributors 2026.

use kernel::{
    ErrorCode,
    hil::crypto::digest::{self, DigestAlgorithm},
};

use crate::utils::abi::AbiId;

/// A digest algorithm marker that userspace can select.
///
/// Combines the two facts a crypto capsule needs about an algorithm:
///
/// - [`DigestAlgorithm`]: its properties in the kernel (digest length, block
///   length, output type), as defined by the HIL.
/// - [`AbiId<Algorithm>`]: its number in the userspace ABI, as defined by
///   [`Algorithm`].
///
/// The digest and HMAC capsules share this numbering, so an algorithm has the
/// same number in both.
pub trait AlgorithmId: AbiId<Algorithm> + DigestAlgorithm {}

impl<T: AbiId<Algorithm> + DigestAlgorithm> AlgorithmId for T {}

macro_rules! algorithms {
    ($($name:ident = $num:literal),+ $(,)?) => {
        /// Algorithm selected by userspace in command 1, argument 0.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        #[repr(usize)]
        pub enum Algorithm {
            $($name = $num),+
        }

        impl TryFrom<usize> for Algorithm {
            type Error = ErrorCode;
            fn try_from(value: usize) -> Result<Self, ErrorCode> {
                match value {
                    $($num => Ok(Self::$name),)+
                    _ => Err(ErrorCode::NOSUPPORT),
                }
            }
        }

        impl Algorithm {
            /// Output length in bytes.
            pub const fn digest_len(self) -> usize {
                match self {
                    $(Self::$name => <digest::$name as DigestAlgorithm>::DIGEST_LEN,)+
                }
            }
        }

        $(
            impl AbiId<Algorithm> for digest::$name {
                const ID: Algorithm = Algorithm::$name;
            }
        )+
    };
}

algorithms! {
    Md5 = 0,
    Sha1 = 1,
    Sha224 = 2,
    Sha256 = 3,
    Sha384 = 4,
    Sha512_224 = 5,
    Sha512_256 = 6,
    Sha512 = 7,
    Sha3_224 = 8,
    Sha3_256 = 9,
    Sha3_384 = 10,
    Sha3_512 = 11,
    Sm3 = 12,
}
