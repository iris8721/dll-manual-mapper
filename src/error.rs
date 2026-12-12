use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidDosSignature,
    InvalidNtSignature,
    UnsupportedImage,
    MalformedImage,
    ProcessNotFound,
    ThreadNotFound,
    OpenProcessFailed,
    OpenThreadFailed,
    SuspendThreadFailed,
    ThreadContextFailed,
    AllocationFailed,
    ReadFailed,
    WriteFailed,
    ProtectionFailed,
    PatternNotFound,
    ImportModuleMissing,
    ImportResolutionFailed,
    ModuleInitializationFailed,
    RemoteCallTimedOut,
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::InvalidDosSignature => "invalid DOS signature",
            Self::InvalidNtSignature => "invalid NT signature",
            Self::UnsupportedImage => "only PE32+ images are supported",
            Self::MalformedImage => "malformed PE image",
            Self::ProcessNotFound => "target process was not found",
            Self::ThreadNotFound => "target thread was not found",
            Self::OpenProcessFailed => "failed to open target process",
            Self::OpenThreadFailed => "failed to open target thread",
            Self::SuspendThreadFailed => "failed to suspend target thread",
            Self::ThreadContextFailed => "failed to update target thread context",
            Self::AllocationFailed => "failed to allocate target memory",
            Self::ReadFailed => "failed to read target memory",
            Self::WriteFailed => "failed to write target memory",
            Self::ProtectionFailed => "failed to protect target memory",
            Self::PatternNotFound => "required ntdll routine was not found",
            Self::ImportModuleMissing => "an imported module could not be loaded",
            Self::ImportResolutionFailed => "an imported symbol could not be resolved",
            Self::ModuleInitializationFailed => "the mapped module rejected initialization",
            Self::RemoteCallTimedOut => "remote call timed out",
        };
        formatter.write_str(message)
    }
}

impl std::error::Error for Error {}
