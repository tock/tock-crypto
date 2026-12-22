// Licensed under the Apache License, Version 2.0 or the MIT License.
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright Tock Contributors 2026.

use kernel::ErrorCode;

use crate::core::engine::{Engine, EngineProtocol, OpSet};

pub trait EngineList<P: EngineProtocol> {
    const LEN: u8;

    /// Registers every engine with its mutex and `client`; indices start at `base`.
    fn register(&'static self, client: &'static P::Client, base: u8) -> Result<(), ErrorCode>;

    /// Returns first idle engine supporting `op` that permits.
    /// `BUSY` if supported but all busy, `NOSUPPORT` if unsupported.
    fn select<F: Fn(u8) -> bool>(&self, op: P::Op, base: u8, idle: &F) -> Result<u8, ErrorCode>;

    /// Requests the underlying mutex.
    fn request(&self, engine: u8) -> Result<(), ErrorCode>;

    /// Checks if requested operation is supported by the engine.
    fn engine_supports(&self, engine: u8, op: P::Op) -> bool;
}

impl<P: EngineProtocol> EngineList<P> for () {
    const LEN: u8 = 0;

    #[inline(always)]
    fn register(&'static self, _client: &'static P::Client, _base: u8) -> Result<(), ErrorCode> {
        Ok(())
    }

    #[inline(always)]
    fn select<F: Fn(u8) -> bool>(&self, _op: P::Op, _base: u8, _idle: &F) -> Result<u8, ErrorCode> {
        Err(ErrorCode::NOSUPPORT)
    }

    #[inline(always)]
    fn request(&self, _engine: u8) -> Result<(), ErrorCode> {
        Err(ErrorCode::INVAL)
    }

    #[inline(always)]
    fn engine_supports(&self, _engine: u8, _op: P::Op) -> bool {
        false
    }
}

impl<P, D, K, Rest> EngineList<P> for (Engine<D, K>, Rest)
where
    P: EngineProtocol,
    D: 'static,
    K: OpSet<D, Protocol = P> + 'static,
    Rest: EngineList<P> + 'static,
{
    const LEN: u8 = 1 + Rest::LEN;

    #[inline(always)]
    fn register(&'static self, client: &'static P::Client, base: u8) -> Result<(), ErrorCode> {
        self.0.register(client, base)?;
        self.1.register(client, base + 1)
    }

    #[inline(always)]
    fn select<F: Fn(u8) -> bool>(&self, op: P::Op, base: u8, idle: &F) -> Result<u8, ErrorCode> {
        let is_supported = self.0.ops.supports(op);
        if is_supported && idle(base) {
            return Ok(base);
        }

        match self.1.select(op, base, idle) {
            Err(ErrorCode::NOSUPPORT) if is_supported => Err(ErrorCode::BUSY),
            other => other,
        }
    }

    #[inline(always)]
    fn request(&self, engine: u8) -> Result<(), ErrorCode> {
        if engine == 0 {
            self.0.request()
        } else {
            self.1.request(engine - 1)
        }
    }

    #[inline(always)]
    fn engine_supports(&self, engine: u8, op: P::Op) -> bool {
        if engine == 0 {
            self.0.ops.supports(op)
        } else {
            self.1.engine_supports(engine - 1, op)
        }
    }
}

impl<P, D, K, Rest, const N: usize> EngineList<P> for ([Engine<D, K>; N], Rest)
where
    P: EngineProtocol,
    D: 'static,
    K: OpSet<D, Protocol = P> + 'static,
    Rest: EngineList<P> + 'static,
{
    const LEN: u8 = N as u8 + Rest::LEN;

    #[inline(always)]
    fn register(
        &'static self,
        client: &'static <P as EngineProtocol>::Client,
        base: u8,
    ) -> Result<(), ErrorCode> {
        for (i, engine) in self.0.iter().enumerate() {
            engine.register(client, base + i as u8)?;
        }
        self.1.register(client, base + N as u8)
    }

    #[inline(always)]
    fn select<F: Fn(u8) -> bool>(
        &self,
        op: <P as EngineProtocol>::Op,
        base: u8,
        idle: &F,
    ) -> Result<u8, ErrorCode> {
        let next = base + N as u8;
        let Some(first) = self.0.first() else {
            return self.1.select(op, next, idle);
        };
        match first.ops.supports(op) {
            true => {
                if let Some(i) = (0..N as u8).find(|&i| idle(base + i)) {
                    return Ok(base + i);
                }
                match self.1.select(op, next, idle) {
                    Err(ErrorCode::NOSUPPORT) => Err(ErrorCode::BUSY),
                    other => other,
                }
            }
            false => self.1.select(op, next, idle),
        }
    }

    #[inline(always)]
    fn request(&self, engine: u8) -> Result<(), ErrorCode> {
        match self.0.get(engine as usize) {
            Some(engine) => engine.request(),
            None => self.1.request(engine - N as u8),
        }
    }

    #[inline(always)]
    fn engine_supports(&self, engine: u8, op: <P as EngineProtocol>::Op) -> bool {
        if (engine as usize) < N {
            match self.0.first().and_then(|e| Some(e.ops.supports(op))) {
                Some(true) => true,
                _ => self.1.engine_supports(engine - N as u8, op),
            }
        } else {
            self.1.engine_supports(engine - N as u8, op)
        }
    }
}

#[macro_export]
macro_rules! List {
    () => { () };
    ($t:ty $(, $r:ty)* $(,)?) => { ($t, $crate::List![$($r),*]) };
}
#[macro_export]
macro_rules! list {
    () => { () };
    ($e:expr $(, $r:expr)* $(,)?) => { ($e, $crate::list![$($r),*]) };
}
