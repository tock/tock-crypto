// Licensed under the Apache License, Version 2.0 or the MIT License.
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright Tock Contributors 2026.

use core::mem::MaybeUninit;

use capsules_crypto::{
    core::EngineList,
    hmac::{HmacDriver, HmacProtocol},
};
use kernel::{ErrorCode, capabilities::MemoryAllocationCapability, component::Component};

#[macro_export]
macro_rules! hmac_crypto_component_static {
    ($engines:ty, $n:expr $(,)?) => {
        kernel::static_buf!(capsules_crypto::digest::HmacDriver<$engines, $n>)
    };
}

pub struct HmacComponent<L: 'static, CAP: MemoryAllocationCapability + 'static, const N: usize> {
    board_kernel: &'static kernel::Kernel,
    driver_num: usize,
    engines: L,
    mem_cap: CAP,
}

impl<L: 'static, CAP: MemoryAllocationCapability + 'static, const N: usize>
    HmacComponent<L, CAP, N>
{
    pub fn new(
        board_kernel: &'static kernel::Kernel,
        driver_num: usize,
        engines: L,
        mem_cap: CAP,
    ) -> Self {
        Self {
            board_kernel,
            driver_num,
            engines,
            mem_cap,
        }
    }
}

impl<L, CAP, const N: usize> Component for HmacComponent<L, CAP, N>
where
    L: EngineList<HmacProtocol> + 'static,
    CAP: MemoryAllocationCapability + 'static,
{
    type StaticInput = &'static mut MaybeUninit<HmacDriver<L, N>>;
    type Output = Result<&'static HmacDriver<L, N>, ErrorCode>;

    fn finalize(self, static_memory: Self::StaticInput) -> Self::Output {
        let driver = static_memory.write(HmacDriver::new(
            self.board_kernel
                .create_grant(self.driver_num, &self.mem_cap),
            self.engines,
        ));
        driver.register()?;
        Ok(driver)
    }
}

#[macro_export]
macro_rules! hmac_component {
    ($kernel:expr, $num:expr, $mem_cap:expr, [
        $( $mutex:expr => $periph:ty : [$($alg:ty),+ $(,)?] ),+ $(,)?
    ] $(,)?) => {{
        use kernel::component::Component;
        type Engines = capsules_crypto::List![
            $( capsules_crypto::core::Engine<
                   $periph,
                   capsules_crypto::hmac::HmacOps<capsules_crypto::List![$($alg),+]>,
               > ),+
        ];
        const N: usize = $crate::count_tts!($($mutex)+);
        $crate::crypto::hmac::HmacComponent::<Engines, _, N>::new(
            $kernel,
            $num,
            capsules_crypto::list![
                $( capsules_crypto::core::Engine::new(
                       $mutex,
                       capsules_crypto::hmac::HmacOps::new(),
                   ) ),+
            ],
            $mem_cap,
        )
        .finalize($crate::hmac_crypto_component_static!(Engines, N))
    }};
}
