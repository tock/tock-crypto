use core::marker::PhantomData;

use kernel::{
    ErrorCode,
    hil::crypto::digest::{Digest, DigestAlgorithm, DigestClient},
};

use crate::{
    core::{Engine, EngineProtocol, OpSet},
    digest::{
        abi::{Algorithm, AlgorithmId},
        client::DigestProtocol,
    },
};

pub trait AsDigestClient<D: 'static> {
    fn as_client<A: DigestAlgorithm>(
        &'static self,
    ) -> &'static dyn DigestClient<A, <D as Digest<'static, A>>::Sink>
    where
        D: Digest<'static, A>,
        A: 'static,
        <D as Digest<'static, A>>::Sink: 'static;
}

impl<D: 'static, K> AsDigestClient<D> for Engine<D, K>
where
    K: OpSet<D, Protocol = DigestProtocol> + 'static,
{
    fn as_client<A: DigestAlgorithm>(
        &'static self,
    ) -> &'static dyn DigestClient<A, <D as Digest<'static, A>>::Sink>
    where
        D: Digest<'static, A>,
    {
        self
    }
}

pub trait DigestAlgs<D: 'static> {
    fn supports(op: Algorithm) -> bool;
    fn start<E: AsDigestClient<D>>(
        op: Algorithm,
        driver: &D,
        engine: &'static E,
        len: usize,
    ) -> Result<(), ErrorCode>;
}

impl<D: 'static> DigestAlgs<D> for () {
    #[inline(always)]
    fn supports(_op: Algorithm) -> bool {
        false
    }

    #[inline(always)]
    fn start<E: AsDigestClient<D>>(
        _op: Algorithm,
        _driver: &D,
        _engine: &'static E,
        _len: usize,
    ) -> Result<(), ErrorCode> {
        Err(ErrorCode::NOSUPPORT)
    }
}

impl<D: 'static, A: AlgorithmId, Rest: DigestAlgs<D>> DigestAlgs<D> for (A, Rest)
where
    D: Digest<'static, A>,
{
    #[inline(always)]
    fn supports(op: Algorithm) -> bool {
        op == A::ID || Rest::supports(op)
    }

    #[inline(always)]
    fn start<E: AsDigestClient<D>>(
        op: Algorithm,
        driver: &D,
        engine: &'static E,
        len: usize,
    ) -> Result<(), ErrorCode> {
        if op == A::ID {
            Digest::<A>::set_client(driver, engine.as_client::<A>());
            Digest::digest(driver, len)
        } else {
            Rest::start(op, driver, engine, len)
        }
    }
}

/// Digest algorithm set offered by the peripheral.
pub struct DigestOps<T>(PhantomData<T>);

impl<T> DigestOps<T> {
    pub const fn new() -> Self {
        Self(PhantomData)
    }
}

impl<D: 'static, T: DigestAlgs<D> + 'static> OpSet<D> for DigestOps<T> {
    type Protocol = DigestProtocol;

    #[inline(always)]
    fn supports(&self, op: <Self::Protocol as EngineProtocol>::Op) -> bool {
        T::supports(op)
    }

    #[inline(always)]
    fn start(
        &self,
        op: <Self::Protocol as EngineProtocol>::Op,
        driver: &D,
        engine: &'static Engine<D, Self>,
        args: <Self::Protocol as EngineProtocol>::Args,
    ) -> Result<(), ErrorCode> {
        T::start(op, driver, engine, args)
    }
}
