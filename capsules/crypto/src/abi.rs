// Licensed under the Apache License, Version 2.0 or the MIT License.
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright Tock Contributors 2026.

pub mod digest;

/// A HIL marker type that userspace selects by number in enum `E`.
///
/// Lets select between different modes / algorithms which are different types.
pub trait AbiId<E> {
    const ID: E;
}
