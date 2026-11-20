// Licensed under the Apache License, Version 2.0 or the MIT License.
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright Tock Contributors 2026.

//! Components for cryptographic capsules.

pub mod digest;
pub mod hmac;
pub mod signer;

#[macro_export]
macro_rules! count_tts {
    () => { 0usize };
    ($head:tt $($tail:tt)*) => { 1usize + $crate::count_tts!($($tail)*) };
}
