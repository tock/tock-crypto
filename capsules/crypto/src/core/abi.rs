// Licensed under the Apache License, Version 2.0 or the MIT License.
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright Tock Contributors 2026.

/// A HIL marker type that userspace selects by number in enum `E`.
///
/// Lets select between different modes / algorithms which are different types.
pub trait AbiId<E> {
    const ID: E;
}

/// Declares a userspace numbering for HIL marker structs.
///
/// Generates the enum whose variants match the marker names with `TryFrom<usize>` included.
///
/// There is an option to declare a shorthand trait for a HIL markers
/// that userspace can select in this enum. The trait is implemented
/// automatically for every such marker.
#[macro_export]
macro_rules! abi_enum {
    ($Enum:ident, $Trait:ident, $Marker:path, [$($name:ident = $num:literal),+ $(,)?] $(,)?) => {
        #[doc = concat!(
            "Userspace numbering of [`", stringify!($Marker), "`] markers. ",
            "Syscall ABI: never renumber or reuse."
        )]
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        #[repr(usize)]
        pub enum $Enum {
            $($name = $num),+
        }

        impl TryFrom<usize> for $Enum {
            type Error = ::kernel::ErrorCode;
            fn try_from(value: usize) -> Result<Self, Self::Error> {
                match value {
                    $($num => Ok(Self::$name),)+
                    _ => Err(::kernel::ErrorCode::NOSUPPORT),
                }
            }
        }

        $(
            impl $crate::core::AbiId<$Enum> for $name {
                const ID: $Enum = $Enum::$name;
            }
        )+

        #[doc = concat!(
            "A [`", stringify!($Marker), "`] marker that userspace can select via [`",
            stringify!($Enum), "`]. Implemented automatically; add markers to the table instead."
        )]
        pub trait $Trait: $crate::core::AbiId<$Enum> + $Marker {}
        impl<T: $crate::core::AbiId<$Enum> + $Marker> $Trait for T {}

        const _: () = {
            const fn is_member<T: $Trait>() {}
            $( is_member::<$name>(); )+
        };
    };
}
