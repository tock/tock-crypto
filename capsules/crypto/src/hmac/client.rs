// Licensed under the Apache License, Version 2.0 or the MIT License.
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright Tock Contributors 2026.

use kernel::{
    ErrorCode,
    hil::crypto::{
        digest::DigestAlgorithm,
        hmac::{HmacClient, HmacSink},
    },
    processbuffer::ReadableProcessByte,
};

use crate::{
    core::{Engine, EngineClient, EngineProtocol, OpSet},
    hmac::abi::Algorithm,
};

pub struct HmacProtocol;

impl EngineProtocol for HmacProtocol {
    type Op = Algorithm;

    type Args = (usize, usize);

    type Client = dyn HmacEngineClient;
}

pub trait HmacEngineClient: EngineClient<HmacProtocol> {
    fn read_input(
        &self,
        e: u8,
        absorb: &mut dyn FnMut(&[ReadableProcessByte]) -> usize,
    ) -> Result<usize, ErrorCode>;

    fn read_key(
        &self,
        e: u8,
        absorb: &mut dyn FnMut(&[ReadableProcessByte]) -> usize,
    ) -> Result<usize, ErrorCode>;

    fn write_digest(&self, e: u8, digest: &[u8]) -> Result<(), ErrorCode>;

    fn op_done(&self, e: u8, result: Result<(), ErrorCode>);
}

impl<D, K, A, S> HmacClient<A, S> for Engine<D, K>
where
    D: 'static,
    K: OpSet<D, Protocol = HmacProtocol> + 'static,
    A: DigestAlgorithm,
    S: HmacSink,
{
    fn read_input(&self, sink: &S) -> Result<usize, ErrorCode> {
        self.client()
            .ok_or(ErrorCode::OFF)?
            .read_input(self.index(), &mut |src| sink.absorb(src))
    }

    fn read_key(&self, sink: &S) -> Result<usize, ErrorCode> {
        self.client()
            .ok_or(ErrorCode::OFF)?
            .read_key(self.index(), &mut |src| sink.absorb(src))
    }

    fn write_digest(&self, output: &<A as DigestAlgorithm>::Output) -> Result<(), ErrorCode> {
        self.client()
            .ok_or(ErrorCode::OFF)?
            .write_digest(self.index(), output.as_ref())
    }

    fn authorization_done(&self, result: Result<(), ErrorCode>) {
        self.release();
        if let Some(client) = self.client() {
            client.op_done(self.index(), result);
        }
    }
}
