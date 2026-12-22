use core::marker::PhantomData;

use kernel::{
    ErrorCode,
    hil::crypto::{
        digest::DigestAlgorithm,
        hmac::{Hmac, HmacClient},
    },
};

use crate::{
    core::{Engine, EngineProtocol, OpSet},
    hmac::{
        abi::{Algorithm, AlgorithmId},
        client::HmacProtocol,
    },
};

pub trait AsHmacClient<H: 'static> {
    fn as_client<A: DigestAlgorithm>(
        &'static self,
    ) -> &'static dyn HmacClient<A, <H as Hmac<'static, A>>::Sink>
    where
        H: Hmac<'static, A>,
        A: 'static,
        <H as Hmac<'static, A>>::Sink: 'static;
}

impl<H: 'static, K> AsHmacClient<H> for Engine<H, K>
where
    K: OpSet<H, Protocol = HmacProtocol> + 'static,
{
    fn as_client<A: DigestAlgorithm>(
        &'static self,
    ) -> &'static dyn HmacClient<A, <H as Hmac<'static, A>>::Sink>
    where
        H: Hmac<'static, A>,
    {
        self
    }
}

pub trait HmacAlgs<H: 'static> {
    fn supports(op: Algorithm) -> bool;
    fn start<E: AsHmacClient<H>>(
        op: Algorithm,
        driver: &H,
        engine: &'static E,
        data_len: usize,
        key_len: usize,
    ) -> Result<(), ErrorCode>;
}

impl<H: 'static> HmacAlgs<H> for () {
    #[inline(always)]
    fn supports(_op: Algorithm) -> bool {
        false
    }

    #[inline(always)]
    fn start<E: AsHmacClient<H>>(
        _op: Algorithm,
        _driver: &H,
        _engine: &'static E,
        _data_len: usize,
        _key_len: usize,
    ) -> Result<(), ErrorCode> {
        Err(ErrorCode::NOSUPPORT)
    }
}

impl<H: 'static, A: AlgorithmId, Rest: HmacAlgs<H>> HmacAlgs<H> for (A, Rest)
where
    H: Hmac<'static, A>,
{
    #[inline(always)]
    fn supports(op: Algorithm) -> bool {
        op == A::ID || Rest::supports(op)
    }

    #[inline(always)]
    fn start<E: AsHmacClient<H>>(
        op: Algorithm,
        driver: &H,
        engine: &'static E,
        data_len: usize,
        key_len: usize,
    ) -> Result<(), ErrorCode> {
        if op == A::ID {
            Hmac::<A>::set_client(driver, engine.as_client::<A>());
            Hmac::authorize(driver, data_len, key_len)
        } else {
            Rest::start(op, driver, engine, data_len, key_len)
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

impl<D: 'static, T: HmacAlgs<D> + 'static> OpSet<D> for DigestOps<T> {
    type Protocol = HmacProtocol;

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
        T::start(op, driver, engine, args.0, args.1)
    }
}
