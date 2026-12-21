use kernel::ErrorCode;

use crate::engine::{Engine, OpSet};

pub trait EngineList<Op: Copy + Eq, Args: Copy, C: ?Sized + 'static> {
    const LEN: u8;

    /// Registers every engine with its mutex and `client`; indices start at `base`.
    fn register(&'static self, client: &'static C, base: u8) -> Result<(), ErrorCode>;

    /// Returns first idle engine supporting `op` that permits.
    /// `BUSY` if supported but all busy, `NOSUPPORT` if unsupported.
    fn select<F: Fn(u8) -> bool>(&self, op: Op, base: u8, idle: &F) -> Result<u8, ErrorCode>;

    /// Requests the underlying mutex.
    fn request(&self, engine: u8) -> Result<(), ErrorCode>;

    /// Checks if requested operation is supported by the engine.
    fn engine_supports(&self, engine: u8, op: Op) -> bool;
}

impl<Op: Copy + Eq, Args: Copy, C: ?Sized + 'static> EngineList<Op, Args, C> for () {
    const LEN: u8 = 0;

    fn register(&'static self, _client: &'static C, _base: u8) -> Result<(), ErrorCode> {
        Ok(())
    }

    fn select<F: Fn(u8) -> bool>(&self, _op: Op, _base: u8, _idle: &F) -> Result<u8, ErrorCode> {
        Err(ErrorCode::NOSUPPORT)
    }

    fn request(&self, _engine: u8) -> Result<(), ErrorCode> {
        Err(ErrorCode::INVAL)
    }

    fn engine_supports(&self, _engine: u8, _op: Op) -> bool {
        false
    }
}

impl<Op, Args, C, D, K, Rest> EngineList<Op, Args, C> for (Engine<D, K>, Rest)
where
    Op: Copy + Eq,
    Args: Copy,
    C: ?Sized + 'static,
    D: 'static,
    K: OpSet<D, Op = Op, Args = Args, Client = C> + 'static,
    Rest: EngineList<Op, Args, C> + 'static,
{
    const LEN: u8 = 1 + Rest::LEN;

    fn register(&'static self, client: &'static C, base: u8) -> Result<(), ErrorCode> {
        self.0.register(client, base)?;
        self.1.register(client, base + 1)
    }

    fn select<F: Fn(u8) -> bool>(&self, op: Op, base: u8, idle: &F) -> Result<u8, ErrorCode> {
        let is_supported = self.0.ops.supports(op);
        if is_supported && idle(base) {
            return Ok(base);
        }

        match self.1.select(op, base, idle) {
            Err(ErrorCode::NOSUPPORT) if is_supported => Err(ErrorCode::BUSY),
            other => other,
        }
    }

    fn request(&self, engine: u8) -> Result<(), ErrorCode> {
        if engine == 0 {
            self.0.request()
        } else {
            self.1.request(engine - 1)
        }
    }

    fn engine_supports(&self, engine: u8, op: Op) -> bool {
        if engine == 0 {
            self.0.ops.supports(op)
        } else {
            self.1.engine_supports(engine - 1, op)
        }
    }
}

/// Engine list type helper: `Engines![E0, E1]` = `(E0, (E1, ()))`.
#[macro_export]
macro_rules! Engines {
    () => { () };
    ($t:ty $(, $r:ty)* $(,)?) => { ($t, $crate::Engines![$($r),*]) };
}

/// Engine list value helper: `engines![e0, e1]` = `(e0, (e1, ()))`.
#[macro_export]
macro_rules! engines {
    () => { () };
    ($e:expr $(, $r:expr)* $(,)?) => { ($e, $crate::engines![$($r),*]) };
}
