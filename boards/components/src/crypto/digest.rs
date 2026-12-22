use core::mem::MaybeUninit;

use capsules_crypto::{
    core::EngineList,
    digest::{DigestDriver, DigestProtocol},
};
use kernel::{ErrorCode, capabilities::MemoryAllocationCapability, component::Component};

#[macro_export]
macro_rules! digest_component_static {
    ($engines:ty, $n:expr $(,)?) => {
        kernel::static_buf!(capsules_crypto::digest::DigestDriver<$engines, $n>)
    };
}

pub struct DigestComponent<L: 'static, CAP: MemoryAllocationCapability + 'static, const N: usize> {
    board_kernel: &'static kernel::Kernel,
    driver_num: usize,
    engines: L,
    mem_cap: CAP,
}

impl<L: 'static, CAP: MemoryAllocationCapability + 'static, const N: usize>
    DigestComponent<L, CAP, N>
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

impl<L, CAP, const N: usize> Component for DigestComponent<L, CAP, N>
where
    L: EngineList<DigestProtocol> + 'static,
    CAP: MemoryAllocationCapability + 'static,
{
    type StaticInput = &'static mut MaybeUninit<DigestDriver<L, N>>;
    type Output = Result<&'static DigestDriver<L, N>, ErrorCode>;

    fn finalize(self, static_memory: Self::StaticInput) -> Self::Output {
        let driver = static_memory.write(DigestDriver::new(
            self.board_kernel
                .create_grant(self.driver_num, &self.mem_cap),
            self.engines,
        ));
        driver.register()?;
        Ok(driver)
    }
}

#[macro_export]
macro_rules! digest_component {
    ($kernel:expr, $num:expr, $mem_cap:expr, [
        $( $mutex:expr => $periph:ty : [$($alg:ty),+ $(,)?] ),+ $(,)?
    ] $(,)?) => {{
        use kernel::component::Component;
        type Engines = capsules_crypto::List![
            $( capsules_crypto::core::Engine<
                   $periph,
                   capsules_crypto::digest::DigestOps<capsules_crypto::List![$($alg),+]>,
               > ),+
        ];
        const N: usize = $crate::count_tts!($($mutex)+);
        $crate::crypto::digest::DigestComponent::<Engines, _, N>::new(
            $kernel,
            $num,
            capsules_crypto::list![
                $( capsules_crypto::core::Engine::new(
                       $mutex,
                       capsules_crypto::digest::DigestOps::new(),
                   ) ),+
            ],
            $mem_cap,
        )
        .finalize($crate::digest_component_static!(Engines, N))
    }};
}
