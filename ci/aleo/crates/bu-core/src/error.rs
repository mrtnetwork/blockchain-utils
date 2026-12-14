



use core::fmt;


#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {

    InvalidLength,

    InvalidEncoding,

    InvalidChecksum,

    InvalidCharacter,

    VerificationFailed,

    InvalidPrivateKey,

    InvalidPublicKey,

    InvalidSignature,

    InvalidPoint,

    InvalidScalar,

    InvalidMnemonic,

    InvalidPath,

    Unsupported,

    Unimplemented,

    Failure(&'static str),



    TransportUnavailable,

    TransportWrite,


    TransportRead,


    TransportTimeout,


    TransportDisconnected,


    TransportCancelled,
}

impl Error {

    pub const fn as_str(self) -> &'static str {
        match self {
            Error::InvalidLength => "invalid length",
            Error::InvalidEncoding => "invalid encoding",
            Error::InvalidChecksum => "invalid checksum",
            Error::InvalidCharacter => "invalid character",
            Error::VerificationFailed => "verification failed",
            Error::InvalidPrivateKey => "invalid private key",
            Error::InvalidPublicKey => "invalid public key",
            Error::InvalidSignature => "invalid signature",
            Error::InvalidPoint => "invalid point",
            Error::InvalidScalar => "invalid scalar",
            Error::InvalidMnemonic => "invalid mnemonic",
            Error::InvalidPath => "invalid derivation path",
            Error::Unsupported => "unsupported operation",
            Error::Unimplemented => "unimplemented",
            Error::Failure(msg) => msg,
            Error::TransportUnavailable => "transport unavailable",
            Error::TransportWrite => "transport write failed",
            Error::TransportRead => "transport read failed",
            Error::TransportTimeout => "transport timeout",
            Error::TransportDisconnected => "transport disconnected",
            Error::TransportCancelled => "transport cancelled",
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}


pub type Result<T> = core::result::Result<T, Error>;
