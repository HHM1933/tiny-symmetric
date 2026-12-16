//! Error types and the macros that turn OpenSSL return codes into them.

extern crate alloc;
use alloc::{string::String, vec::Vec};
use core::{
    error::Error as StdError,
    ffi::{CStr, c_char, c_int, c_ulong},
    fmt, ptr,
};
use openssl_sys::*;

const ERR_TXT_STRING: c_int = 0x02;
const ERR_LIB_OFFSET: c_ulong = 23;
const ERR_LIB_MASK: c_ulong = 0xff;
const ERR_REASON_MASK: c_ulong = 0x7FFFFF;
const ERR_LIB_SYS: c_int = 2;
const ERR_SYSTEM_FLAG: c_ulong = c_int::MAX as c_ulong + 1;

/// Returns `Err(Error::OpenSsl(..))` (draining the error queue) unless the
/// expression equals `1`.
macro_rules! is_ossl_err {
    ($n: expr) => {
        if $n != 1 {
            return Err($crate::error::Error::OpenSsl(
                $crate::error::ErrorStack::take(),
            ));
        }
    };
}

/// Returns `Err(Error::NullPointer)` if the pointer expression is null.
macro_rules! is_null_err {
    ($n: expr) => {
        if $n.is_null() {
            return Err($crate::error::Error::NullPointer);
        }
    };
}

/// Result alias used throughout the crate.
pub type Result<T> = core::result::Result<T, Error>;

/// Errors returned by this crate.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// OpenSSL returned a null pointer (allocation failure, or the
    /// algorithm is not available in the linked OpenSSL).
    NullPointer,
    /// AEAD tag verification failed: wrong tag, key, IV, AAD or ciphertext.
    ///
    /// Any plaintext already written to the output buffer is
    /// unauthenticated and must be discarded.
    AuthenticationFailed,
    /// An OpenSSL call failed; the drained error queue is attached.
    OpenSsl(ErrorStack),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OpenSsl(error) => error.fmt(f),
            Self::NullPointer => f.write_str("null pointer"),
            Self::AuthenticationFailed => f.write_str("authentication failed"),
        }
    }
}

impl StdError for Error {}

/// The contents of OpenSSL's thread-local error queue at the time of a
/// failure.
#[derive(Debug, Clone)]
pub struct ErrorStack {
    errors: Vec<OpenSslError>,
}

impl ErrorStack {
    /// Drains all errors currently present in OpenSSL's thread-local
    /// error queue.
    pub fn take() -> Self {
        let mut errors = Vec::new();

        while let Some(error) = OpenSslError::take() {
            errors.push(error);
        }

        Self { errors }
    }

    /// The individual errors, oldest first.
    pub fn errors(&self) -> &[OpenSslError] {
        &self.errors
    }

    /// Whether the queue was empty (OpenSSL failed without queueing a
    /// reason).
    pub fn is_empty(&self) -> bool {
        self.errors.is_empty()
    }
}

impl fmt::Display for ErrorStack {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.errors.is_empty() {
            return f.write_str("OpenSSL operation failed");
        }

        for (index, error) in self.errors.iter().enumerate() {
            if index != 0 {
                f.write_str(", ")?;
            }

            error.fmt(f)?;
        }

        Ok(())
    }
}

impl StdError for ErrorStack {}

/// One entry of OpenSSL's error queue.
///
/// Only the code, source location and optional data are captured when the
/// error is taken; the human-readable library and reason strings are looked
/// up lazily, so the failure path does not allocate for them.
#[derive(Debug, Clone)]
pub struct OpenSslError {
    code: c_ulong,
    file: Option<&'static CStr>,
    function: Option<&'static CStr>,
    line: c_int,
    data: Option<String>,
}

impl OpenSslError {
    /// Gets and removes the oldest error from OpenSSL's thread-local
    /// error queue.
    pub fn take() -> Option<Self> {
        let mut file: *const c_char = ptr::null();
        let mut line: c_int = 0;
        let mut function: *const c_char = ptr::null();
        let mut data: *const c_char = ptr::null();
        let mut flags: c_int = 0;

        // SAFETY: all out-pointers are valid for writes.
        let code = unsafe {
            ERR_get_error_all(&mut file, &mut line, &mut function, &mut data, &mut flags)
        };

        if code == 0 {
            return None;
        }

        // The data pointer is only valid until the next error-queue
        // operation, so it is copied.
        let data = if !data.is_null() && (flags & ERR_TXT_STRING) != 0 {
            // SAFETY: OpenSSL guarantees a NUL-terminated string here.
            Some(unsafe { CStr::from_ptr(data) }.to_string_lossy().into_owned())
        } else {
            None
        };

        Some(Self {
            code,
            // SAFETY: OpenSSL stores `__FILE__`/`__func__` literals in the
            // queue, which live for the whole program.
            file: unsafe { static_cstr(file) },
            function: unsafe { static_cstr(function) },
            line,
            data,
        })
    }

    /// The packed OpenSSL error code.
    pub fn code(&self) -> c_ulong {
        self.code
    }

    /// Name of the OpenSSL library that raised the error, if known.
    pub fn library(&self) -> Option<String> {
        // SAFETY: the returned pointer is null or a valid C string.
        unsafe { c_string(ERR_lib_error_string(self.code)) }
    }

    /// Reason string, if known.
    pub fn reason(&self) -> Option<String> {
        // SAFETY: the returned pointer is null or a valid C string.
        unsafe { c_string(ERR_reason_error_string(self.code)) }
    }

    /// OpenSSL function that raised the error, if recorded.
    pub fn function(&self) -> Option<&str> {
        self.function.and_then(|s| s.to_str().ok())
    }

    /// Source file in OpenSSL that raised the error, if recorded.
    pub fn file(&self) -> Option<&str> {
        self.file.and_then(|s| s.to_str().ok())
    }

    /// Source line in OpenSSL that raised the error.
    pub fn line(&self) -> c_int {
        self.line
    }

    /// Extra text data attached to the error, if any.
    pub fn data(&self) -> Option<&str> {
        self.data.as_deref()
    }

    /// Numeric library code extracted from [`code`](Self::code).
    pub fn library_code(&self) -> c_int {
        ERR_GET_LIB(self.code)
    }

    /// Numeric reason code extracted from [`code`](Self::code).
    pub fn reason_code(&self) -> c_int {
        ERR_GET_REASON(self.code)
    }
}

impl fmt::Display for OpenSslError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "error:{:08X}", self.code)?;

        match self.library() {
            Some(library) => write!(f, ":{library}")?,
            None => write!(f, ":lib({})", self.library_code())?,
        }

        if let Some(function) = self.function() {
            write!(f, ":{function}")?;
        }

        match self.reason() {
            Some(reason) => write!(f, ":{reason}")?,
            None => write!(f, ":reason({})", self.reason_code())?,
        }

        if let Some(file) = self.file() {
            write!(f, ":{file}:{}", self.line)?;
        }

        if let Some(data) = self.data() {
            write!(f, ":{data}")?;
        }

        Ok(())
    }
}

impl StdError for OpenSslError {}

/// # Safety
///
/// `ptr` must be null or point to a valid NUL-terminated string.
unsafe fn c_string(ptr: *const c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }

    Some(unsafe { CStr::from_ptr(ptr) }.to_string_lossy().into_owned())
}

/// # Safety
///
/// `ptr` must be null or point to a NUL-terminated string that is never
/// freed or modified.
unsafe fn static_cstr(ptr: *const c_char) -> Option<&'static CStr> {
    if ptr.is_null() {
        return None;
    }

    Some(unsafe { CStr::from_ptr(ptr) })
}

#[allow(non_snake_case)]
const fn ERR_SYSTEM_ERROR(errcode: c_ulong) -> bool {
    errcode & ERR_SYSTEM_FLAG != 0
}

#[allow(non_snake_case)]
const fn ERR_GET_REASON(errcode: c_ulong) -> c_int {
    if ERR_SYSTEM_ERROR(errcode) {
        ERR_LIB_SYS
    } else {
        (errcode & ERR_REASON_MASK) as c_int
    }
}

#[allow(non_snake_case)]
const fn ERR_GET_LIB(errcode: c_ulong) -> c_int {
    if ERR_SYSTEM_ERROR(errcode) {
        ERR_LIB_SYS
    } else {
        ((errcode >> ERR_LIB_OFFSET) & ERR_LIB_MASK) as c_int
    }
}
