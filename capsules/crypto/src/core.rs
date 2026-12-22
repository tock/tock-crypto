// Licensed under the Apache License, Version 2.0 or the MIT License.
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright Tock Contributors 2026.

//! Multiplexing infrastructure for heterogeneous entities.

mod abi;
mod engine;
mod list;

pub use abi::AbiId;
pub use engine::{Engine, EngineClient, EngineProtocol, OpSet};
pub use list::EngineList;
