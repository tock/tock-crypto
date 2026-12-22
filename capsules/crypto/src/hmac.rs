// Licensed under the Apache License, Version 2.0 or the MIT License.
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright Tock Contributors 2026.

//! Userspace message digests using mutex-protected digest peripherals.
//!
//! Read-only allow 0 contains the entire input; read-write allow 0 receives the
//! digest. Command 0 checks driver presence. Command 1 starts a digest, with
//! argument 0 selecting [`Algorithm`] and argument 1 unused. Subscribe 0 reports
//! `(status, digest_length, 0)`, with status 0 on success and an ErrorCode on
//! failure; digest_length is zero on failure. A synchronous command error does
//! not produce an upcall.
//!
//! One request may be outstanding across all processes, including time waiting
//! for a peripheral mutex. Other requests return BUSY. Unknown or unconfigured
//! algorithms return NOSUPPORT. A short output buffer returns SIZE. Empty input
//! is supported. Applications must keep both allows and their contents unchanged
//! until completion; input is read incrementally, not snapshotted. Buffer access
//! is checked again at every callback, and process exit releases the mutex when
//! the peripheral finishes.

use core::array::from_fn;

use capsules_core::driver;
use kernel::errorcode::into_statuscode;
use kernel::grant::{AllowRoCount, AllowRwCount, Grant, GrantKernelData, UpcallCount};
use kernel::processbuffer::{ReadableProcessBuffer, ReadableProcessByte, WriteableProcessBuffer};
use kernel::syscall::{CommandReturn, SyscallDriver};
use kernel::utilities::cells::OptionalCell;
use kernel::{ErrorCode, ProcessId};

mod abi;
mod client;
mod ops;

pub use client::{HmacEngineClient, HmacProtocol};
pub use ops::DigestOps;

use crate::core::{EngineClient, EngineList};
use crate::hmac::abi::Algorithm;

/// Syscall driver number.
pub const DRIVER_NUM: usize = driver::NUM::Hmac as usize;

/// Upcalls for HMAC operations completing.
mod upcall {
    pub const DONE: usize = 0;
    pub const COUNT: u8 = 1;
}

/// Ids for read-only allow buffers
mod ro_allow {
    pub const KEY: usize = 0;
    pub const INPUT: usize = 1;
    /// The number of allow buffers the kernel stores for this grant
    pub const COUNT: u8 = 2;
}

/// Ids for read-write allow buffers
mod rw_allow {
    pub const OUTPUT: usize = 0;
    /// The number of allow buffers the kernel stores for this grant
    pub const COUNT: u8 = 1;
}

#[derive(Clone, Copy, Default)]
enum RequestState {
    #[default]
    Idle,
    Active,
}

#[derive(Default)]
pub struct App {
    state: RequestState,
}

/// One input allow, one output allow, and one completion upcall per process.
pub type HmacGrant = Grant<
    App,
    UpcallCount<{ upcall::COUNT }>,
    AllowRoCount<{ ro_allow::COUNT }>,
    AllowRwCount<{ rw_allow::COUNT }>,
>;

#[derive(Clone, Copy)]
struct Request {
    processid: ProcessId,
    algorithm: Algorithm,
    input_len: usize,
    key_len: usize,
    input_offset: usize,
    key_offset: usize,
    written: bool,
    started: bool,
}

/// One digest syscall interface spanning independent or shared peripherals.
///
/// Multiple algorithm slots may refer to the same mutex. Boards must not
/// wrap a shared peripheral in different mutex instances. The active guard
/// is retained until completion, even if the requesting process exits.
pub struct HmacDriver<L: 'static, const N: usize> {
    apps: HmacGrant,
    engines: L,
    inflight: [OptionalCell<Request>; N],
}

impl<L, const N: usize> HmacDriver<L, N>
where
    L: EngineList<HmacProtocol>,
{
    /// Create the capsule with optional per-algorithm mutexes.
    ///
    /// Call [`Self::register`] after placing the capsule in static memory.
    pub fn new(apps: HmacGrant, engines: L) -> Self {
        const { assert!(L::LEN as usize == N, "N must equal the number of engines") };
        Self {
            apps,
            engines,
            inflight: from_fn(|_| OptionalCell::empty()),
        }
    }

    pub fn register(&'static self) -> Result<(), ErrorCode> {
        self.engines.register(self, 0)
    }

    fn start(&self, processid: ProcessId, algorithm: Algorithm) -> Result<(), ErrorCode> {
        let (engine, (input_len, key_len)) = self
            .apps
            .enter(processid, |app, kernel_data| {
                if !matches!(app.state, RequestState::Idle) {
                    return Err(ErrorCode::BUSY);
                }
                let (input_len, key_len) = check_allows(kernel_data, algorithm)?;
                let idle = |e| self.inflight[e as usize].get().is_none();
                let engine = self.engines.select(algorithm, 0, &idle)?;
                app.state = RequestState::Active;
                Ok((engine, (input_len, key_len)))
            })
            .map_err(ErrorCode::from)??;
        self.inflight[engine as usize].set(Request {
            processid,
            algorithm,
            input_len,
            key_len,
            input_offset: 0,
            key_offset: 0,
            written: false,
            started: false,
        });
        self.engines.request(engine).inspect_err(|_| {
            self.inflight[engine as usize].clear();
            self.set_state(processid, RequestState::Idle)
        })
    }

    fn finish(&self, e: u8, result: Result<(), ErrorCode>) {
        let Some(request) = self.inflight[e as usize].take() else {
            return;
        };
        let result = result.and(if request.written {
            Ok(())
        } else {
            Err(ErrorCode::FAIL)
        });
        let length = if result.is_ok() {
            request.algorithm.digest_len()
        } else {
            0
        };
        let _ = self.apps.enter(request.processid, |app, kernel_data| {
            app.state = RequestState::Idle;
            let _ = kernel_data.schedule_upcall(upcall::DONE, (into_statuscode(result), length, 0));
        });
    }

    fn set_state(&self, processid: ProcessId, state: RequestState) {
        let _ = self.apps.enter(processid, |app, _| app.state = state);
    }

    fn update(&self, e: u8, f: impl FnOnce(&mut Request)) {
        let slot = &self.inflight[e as usize];
        if let Some(mut request) = slot.get() {
            f(&mut request);
            slot.set(request);
        }
    }
}

fn check_allows(
    kernel_data: &GrantKernelData,
    algorithm: Algorithm,
) -> Result<(usize, usize), ErrorCode> {
    let output = kernel_data
        .get_readwrite_processbuffer(rw_allow::OUTPUT)
        .map_err(|_| ErrorCode::RESERVE)?;
    if output.len() < algorithm.digest_len() {
        return Err(ErrorCode::SIZE);
    }
    let key = kernel_data
        .get_readwrite_processbuffer(ro_allow::KEY)
        .map_err(|_| ErrorCode::RESERVE)?;
    if key.len() > algorithm.block_len() {
        return Err(ErrorCode::SIZE);
    }
    let input = kernel_data
        .get_readonly_processbuffer(ro_allow::INPUT)
        .map_err(|_| ErrorCode::RESERVE)?;
    Ok((input.len(), key.len()))
}

impl<L, const N: usize> SyscallDriver for HmacDriver<L, N>
where
    L: EngineList<HmacProtocol>,
{
    fn command(
        &self,
        command_num: usize,
        algorithm: usize,
        _unused: usize,
        processid: ProcessId,
    ) -> CommandReturn {
        match command_num {
            0 => CommandReturn::success(),
            1 => Algorithm::try_from(algorithm)
                .and_then(|algorithm| self.start(processid, algorithm))
                .into(),
            _ => CommandReturn::failure(ErrorCode::NOSUPPORT),
        }
    }

    fn allocate_grant(&self, processid: ProcessId) -> Result<(), kernel::process::Error> {
        self.apps.enter(processid, |_, _| {})
    }
}

impl<L, const N: usize> EngineClient<HmacProtocol> for HmacDriver<L, N>
where
    L: EngineList<HmacProtocol>,
{
    fn pending_op(&self, engine: u8) -> Option<(Algorithm, (usize, usize))> {
        let request = self.inflight[engine as usize]
            .get()
            .filter(|r| !r.started)?;
        if self.apps.enter(request.processid, |_, _| ()).is_err() {
            self.inflight[engine as usize].clear();
            return None;
        }
        Some((request.algorithm, (request.input_len, request.key_len)))
    }

    fn op_started(&self, engine: u8, result: Result<(), ErrorCode>) {
        match result {
            Ok(()) => self.update(engine, |r| r.started = true),
            Err(error) => self.finish(engine, Err(error)),
        }
    }
}

impl<L, const N: usize> HmacEngineClient for HmacDriver<L, N>
where
    L: EngineList<HmacProtocol>,
{
    fn read_input(
        &self,
        e: u8,
        absorb: &mut dyn FnMut(&[ReadableProcessByte]) -> usize,
    ) -> Result<usize, ErrorCode> {
        let mut request = self.inflight[e as usize].get().ok_or(ErrorCode::OFF)?;
        let remaining = request.input_len - request.input_offset;
        if remaining == 0 {
            return Err(ErrorCode::ALREADY);
        }
        let n = self.apps.enter(request.processid, |_, kernel_data| {
            kernel_data
                .get_readonly_processbuffer(ro_allow::INPUT)
                .map_err(|_| ErrorCode::RESERVE)?
                .enter(|source| {
                    let src = source
                        .iter()
                        .as_slice()
                        .get(request.input_offset..request.input_len)
                        .ok_or(ErrorCode::SIZE)?;
                    let n = absorb(src);
                    if n == 0 || n > remaining {
                        Err(ErrorCode::SIZE)
                    } else {
                        Ok(n)
                    }
                })
                .map_err(|_| ErrorCode::RESERVE)?
        })??;
        request.input_offset += n;
        self.inflight[e as usize].set(request);
        Ok(n)
    }

    fn read_key(
        &self,
        e: u8,
        absorb: &mut dyn FnMut(&[ReadableProcessByte]) -> usize,
    ) -> Result<usize, ErrorCode> {
        let mut request = self.inflight[e as usize].get().ok_or(ErrorCode::OFF)?;
        let remaining = request.key_len - request.key_offset;
        if remaining == 0 {
            return Err(ErrorCode::ALREADY);
        }
        let n = self.apps.enter(request.processid, |_, kernel_data| {
            kernel_data
                .get_readonly_processbuffer(ro_allow::KEY)
                .map_err(|_| ErrorCode::RESERVE)?
                .enter(|source| {
                    let src = source
                        .iter()
                        .as_slice()
                        .get(request.key_offset..request.key_len)
                        .ok_or(ErrorCode::SIZE)?;
                    let n = absorb(src);
                    if n == 0 || n > remaining {
                        Err(ErrorCode::SIZE)
                    } else {
                        Ok(n)
                    }
                })
                .map_err(|_| ErrorCode::RESERVE)?
        })??;
        request.key_offset += n;
        if request.key_offset == request.key_len {
            request.key_offset = 0;
        }
        self.inflight[e as usize].set(request);
        Ok(n)
    }

    fn write_digest(&self, e: u8, digest: &[u8]) -> Result<(), ErrorCode> {
        let mut request = self.inflight[e as usize].get().ok_or(ErrorCode::OFF)?;
        if request.written
            || request.input_offset != request.input_len
            || request.key_offset != request.key_len
        {
            return Err(ErrorCode::FAIL);
        }
        if digest.len() != request.algorithm.digest_len() {
            return Err(ErrorCode::SIZE);
        }

        self.apps
            .enter(request.processid, |_, kernel_data| {
                kernel_data
                    .get_readwrite_processbuffer(rw_allow::OUTPUT)
                    .map_err(|_| ErrorCode::RESERVE)?
                    .mut_enter(|output| {
                        if output.len() < digest.len() {
                            return Err(ErrorCode::SIZE);
                        }
                        output[..digest.len()].copy_from_slice_or_err(digest)
                    })
                    .map_err(|_| ErrorCode::RESERVE)?
            })
            .map_err(ErrorCode::from)??;
        request.written = true;
        self.inflight[e as usize].set(request);
        Ok(())
    }

    fn op_done(&self, e: u8, result: Result<(), ErrorCode>) {
        self.finish(e, result);
    }
}
