#![forbid(unsafe_code)]

#[path = "test_host_lock.rs"]
pub mod sync;

pub mod parser {
    pub fn to_writer<T: core::fmt::Debug>(
        v: &T,
        f: &mut core::fmt::Formatter<'_>,
    ) -> core::fmt::Result {
        write!(f, "{:?}", v)
    }
}

#[macro_export]
macro_rules! bitflags {
    (
        $(#[$meta:meta])*
        $vis:vis struct $name:ident: $ty:ty {
            $( $(#[$cmeta:meta])* const $cname:ident = $cval:expr; )*
        }
    ) => {
        $(#[$meta])*
        $vis struct $name($ty);
        impl $name {
            $( $(#[$cmeta])* pub const $cname: Self = Self($cval); )*
            pub const fn empty() -> Self { Self(0) }
            pub const fn bits(&self) -> $ty { self.0 }
            pub const fn from_bits_truncate(bits: $ty) -> Self { Self(bits & Self::ALL.0) }
            pub const fn contains(&self, other: Self) -> bool { (self.0 & other.0) == other.0 }
        }
        impl core::ops::BitOr for $name {
            type Output = Self;
            fn bitor(self, rhs: Self) -> Self { Self(self.0 | rhs.0) }
        }
        impl core::ops::BitAnd for $name {
            type Output = Self;
            fn bitand(self, rhs: Self) -> Self { Self(self.0 & rhs.0) }
        }
    };
}

pub mod process {
    pub struct Process;
}
pub mod thread {
    pub struct Thread;
}
pub mod vmo {
    pub struct Vmo;
}
#[allow(dead_code)]
#[path = "../../kernel_objects/src/service.rs"]
pub mod service;
