// Licensed under the Apache License, Version 2.0 or the MIT License.
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright Tock Contributors 2026.

use kernel::hil::crypto::digest::{DigestAlgorithm, algos::*};

crate::abi_enum!(
    Algorithm,
    AlgorithmId,
    DigestAlgorithm,
    [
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
    ]
);

impl Algorithm {
    pub const fn block_len(&self) -> usize {
        match self {
            Algorithm::Md5 => Md5::BLOCK_LEN,
            Algorithm::Sha1 => Sha1::BLOCK_LEN,
            Algorithm::Sha224 => Sha224::BLOCK_LEN,
            Algorithm::Sha256 => Sha256::BLOCK_LEN,
            Algorithm::Sha384 => Sha384::BLOCK_LEN,
            Algorithm::Sha512_224 => Sha512_224::BLOCK_LEN,
            Algorithm::Sha512_256 => Sha512_256::BLOCK_LEN,
            Algorithm::Sha512 => Sha512::BLOCK_LEN,
            Algorithm::Sha3_224 => Sha3_224::BLOCK_LEN,
            Algorithm::Sha3_256 => Sha3_256::BLOCK_LEN,
            Algorithm::Sha3_384 => Sha3_384::BLOCK_LEN,
            Algorithm::Sha3_512 => Sha3_512::BLOCK_LEN,
            Algorithm::Sm3 => Sm3::BLOCK_LEN,
        }
    }

    pub const fn digest_len(&self) -> usize {
        match self {
            Algorithm::Md5 => Md5::DIGEST_LEN,
            Algorithm::Sha1 => Sha1::DIGEST_LEN,
            Algorithm::Sha224 => Sha224::DIGEST_LEN,
            Algorithm::Sha256 => Sha256::DIGEST_LEN,
            Algorithm::Sha384 => Sha384::DIGEST_LEN,
            Algorithm::Sha512_224 => Sha512_224::DIGEST_LEN,
            Algorithm::Sha512_256 => Sha512_256::DIGEST_LEN,
            Algorithm::Sha512 => Sha512::DIGEST_LEN,
            Algorithm::Sha3_224 => Sha3_224::DIGEST_LEN,
            Algorithm::Sha3_256 => Sha3_256::DIGEST_LEN,
            Algorithm::Sha3_384 => Sha3_384::DIGEST_LEN,
            Algorithm::Sha3_512 => Sha3_512::DIGEST_LEN,
            Algorithm::Sm3 => Sm3::DIGEST_LEN,
        }
    }
}
