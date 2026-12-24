//! Linux error numbers.

/// A Linux error number. Two are only for this engine: `WAIT`, when a call has to be tried again
/// after something changes, and `OUTSIDE`, when it has to be done without the lock.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Errno(pub i32);

macro_rules! numbers {
    ($($name:ident = $number:literal),* $(,)?) => {
        #[allow(dead_code, reason = "the list is the one of Linux")]
        impl Errno {
            $(pub const $name: Self = Self($number);)*
        }
        impl std::fmt::Debug for Errno {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                match *self {
                    $(Self::$name => f.write_str(stringify!($name)),)*
                    Self(number) => write!(f, "error {number}"),
                }
            }
        }
    };
}

numbers! {
    PERM = 1, NOENT = 2, SRCH = 3, INTR = 4, IO = 5, TOOBIG = 7, NOEXEC = 8, BADF = 9, CHILD = 10,
    AGAIN = 11, NOMEM = 12, ACCES = 13, FAULT = 14, EXIST = 17, NODEV = 19, NOTDIR = 20,
    ISDIR = 21, INVAL = 22, MFILE = 24, NOTTY = 25, FBIG = 27, SPIPE = 29, ROFS = 30, PIPE = 32,
    RANGE = 34, WAIT = 512, OUTSIDE = 513, NAMETOOLONG = 36, NOSYS = 38, NOTEMPTY = 39, LOOP = 40, OVERFLOW = 75, TIMEDOUT = 110,
}

impl From<std::io::Error> for Errno {
    fn from(error: std::io::Error) -> Self {
        use std::io::ErrorKind as Kind;
        match error.kind() {
            Kind::NotFound => Self::NOENT,
            Kind::PermissionDenied => Self::ACCES,
            Kind::BrokenPipe => Self::PIPE,
            Kind::Interrupted => Self::INTR,
            Kind::WouldBlock => Self::AGAIN,
            Kind::OutOfMemory => Self::NOMEM,
            _ => Self::IO,
        }
    }
}
