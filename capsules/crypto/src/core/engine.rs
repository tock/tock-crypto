// Licensed under the Apache License, Version 2.0 or the MIT License.
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright Tock Contributors 2026.

use core::cell::Cell;

use capsules_core::driver_mutex::{
    DriverMutex, DriverMutexAny, DriverMutexClient, DriverMutexHandle, DriverMutexRef,
};
use kernel::{
    ErrorCode,
    utilities::cells::{MapCell, OptionalCell},
};

/// What a peripheral `D` offers to one capsule, and how to start it.
pub trait OpSet<D>: Sized {
    type Protocol: EngineProtocol;
    /// Supports the requested operation.
    fn supports(&self, op: <Self::Protocol as EngineProtocol>::Op) -> bool;

    /// Start operation on driver.
    fn start(
        &self,
        op: <Self::Protocol as EngineProtocol>::Op,
        driver: &D,
        engine: &'static Engine<D, Self>,
        args: <Self::Protocol as EngineProtocol>::Args,
    ) -> Result<(), ErrorCode>;
}

/// What a capsule and its engines exchange.
pub trait EngineProtocol: 'static {
    /// What userspace selects
    type Op: Copy + Eq;
    /// What starting an operation needs
    type Args: Copy;
    /// Client callbacks
    type Client: ?Sized + EngineClient<Self> + 'static;
}

/// Callbacks an engine makes to its client
pub trait EngineClient<P: EngineProtocol + ?Sized> {
    /// The operation waiting on `engine`, or `None` to skip it.
    fn pending_op(&self, engine: u8) -> Option<(P::Op, P::Args)>;

    /// The peripheral was started (`Ok`) or refused to start (`Err`).
    fn op_started(&self, engine: u8, result: Result<(), ErrorCode>);
}

pub struct Engine<D: 'static, K: OpSet<D>> {
    mutex: &'static DriverMutex<D>,
    handle: OptionalCell<DriverMutexHandle>,
    guard: MapCell<DriverMutexRef<D>>,
    index: Cell<u8>,
    client: OptionalCell<&'static <K::Protocol as EngineProtocol>::Client>,
    pub(crate) ops: K,
}

impl<D: 'static, K: OpSet<D> + 'static> Engine<D, K> {
    pub fn new(mutex: &'static DriverMutex<D>, ops: K) -> Self {
        Self {
            mutex,
            handle: OptionalCell::empty(),
            guard: MapCell::empty(),
            index: Cell::new(0),
            client: OptionalCell::empty(),
            ops,
        }
    }

    pub(crate) fn register(
        &'static self,
        client: &'static <K::Protocol as EngineProtocol>::Client,
        index: u8,
    ) -> Result<(), ErrorCode> {
        self.index.set(index);
        self.client.set(client);
        let handle = self.mutex.add_client(self).ok_or(ErrorCode::NOMEM)?;
        self.handle.set(handle);
        Ok(())
    }

    pub(crate) fn request(&self) -> Result<(), ErrorCode> {
        self.mutex
            .request(self.handle.get().ok_or(ErrorCode::RESERVE)?)
    }

    pub(crate) fn release(&self) {
        self.guard.take();
    }

    pub(crate) fn index(&self) -> u8 {
        self.index.get()
    }

    pub(crate) fn client(&self) -> Option<&'static <K::Protocol as EngineProtocol>::Client> {
        self.client.get()
    }
}

impl<D: 'static, K: OpSet<D> + 'static> DriverMutexClient for Engine<D, K> {
    fn ready(&'static self, resource: DriverMutexAny) {
        let Some(client) = self.client.get() else {
            return;
        };
        let e = self.index.get();
        let Some((op, args)) = client.pending_op(e) else {
            return;
        };

        let result = resource
            .downcast::<D>()
            .map_err(|_| ErrorCode::INVAL)
            .and_then(|guard| {
                self.ops.start(op, &*guard, self, args)?;
                self.guard.replace(guard);
                Ok(())
            });
        client.op_started(e, result);
    }
}
