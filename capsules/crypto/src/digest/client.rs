use kernel::{
    ErrorCode,
    hil::crypto::digest::{DigestAlgorithm, DigestClient, DigestSink},
    processbuffer::ReadableProcessByte,
};

use crate::utils::{
    abi::digest::Algorithm,
    engine::{Engine, EngineClient, OpSet},
};

pub trait DigestEngineClient: EngineClient<Algorithm, usize> {
    fn read_input(
        &self,
        e: u8,
        absorb: &mut dyn FnMut(&[ReadableProcessByte]) -> usize,
    ) -> Result<usize, ErrorCode>;

    fn write_digest(&self, e: u8, digest: &[u8]) -> Result<(), ErrorCode>;

    fn op_done(&self, e: u8, result: Result<(), ErrorCode>);
}

impl<D, K, A, S> DigestClient<A, S> for Engine<D, K>
where
    D: 'static,
    K: OpSet<D, Client = dyn DigestEngineClient> + 'static,
    A: DigestAlgorithm,
    S: DigestSink,
{
    fn read_input(&self, sink: &S) -> Result<usize, ErrorCode> {
        self.client()
            .ok_or(ErrorCode::OFF)?
            .read_input(self.index(), &mut |src| sink.absorb(src))
    }

    fn write_digest(&self, output: &<A as DigestAlgorithm>::Output) -> Result<(), ErrorCode> {
        self.client()
            .ok_or(ErrorCode::OFF)?
            .write_digest(self.index(), output.as_ref())
    }

    fn digest_done(&self, result: Result<(), ErrorCode>) {
        self.release();
        if let Some(client) = self.client() {
            client.op_done(self.index(), result);
        }
    }
}
