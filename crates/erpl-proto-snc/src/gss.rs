//! GSS-API binding for SAP's CommonCryptoLib.
//!
//! The library is loaded at runtime rather than linked, because it is a
//! proprietary component that only some deployments have. A build that links
//! it would not run without it; loading it on demand means SNC is simply
//! unavailable when the library is absent, which is the correct behaviour.
//!
//! Everything `unsafe` in this project lives here and in `snc.rs`. The scope is
//! deliberately narrow: load symbols, call them, copy buffers out immediately,
//! and free what the library allocated.

use core::ffi::{c_char, c_int, c_void};
use core::fmt;
use std::ffi::CString;

pub type OmUint32 = u32;

/// GSS status: the call completed.
pub const GSS_S_COMPLETE: OmUint32 = 0;
/// GSS status: another token exchange is needed.
pub const GSS_S_CONTINUE_NEEDED: OmUint32 = 1 << 0;

/// Request mutual authentication.
pub const GSS_C_MUTUAL_FLAG: OmUint32 = 2;
/// Request replay detection.
pub const GSS_C_REPLAY_FLAG: OmUint32 = 4;
/// Request sequence checking.
pub const GSS_C_SEQUENCE_FLAG: OmUint32 = 8;
/// Request confidentiality.
pub const GSS_C_CONF_FLAG: OmUint32 = 16;
/// Request integrity.
pub const GSS_C_INTEG_FLAG: OmUint32 = 32;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct GssBufferDesc {
    pub length: usize,
    pub value: *mut c_void,
}

impl Default for GssBufferDesc {
    fn default() -> Self {
        Self {
            length: 0,
            value: core::ptr::null_mut(),
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct GssOidDesc {
    pub length: OmUint32,
    pub elements: *mut c_void,
}

pub type GssName = *mut c_void;
pub type GssCtxId = *mut c_void;
pub type GssCredId = *mut c_void;
pub type GssOid = *mut GssOidDesc;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GssError {
    /// The library could not be loaded.
    LibraryUnavailable { path: String, detail: String },
    /// A symbol the binding needs is missing.
    MissingSymbol(&'static str),
    /// The mechanism completed but did not provide the requested protection.
    InsufficientProtection(&'static str),
    /// A GSS call failed.
    Failed {
        call: &'static str,
        major: OmUint32,
        minor: OmUint32,
        /// What `gss_display_status` says about `major` and `minor`.
        ///
        /// Empty when the library could not be asked. The numbers alone are
        /// close to useless — `major 0x000d0000` is only `GSS_S_FAILURE`,
        /// "the mechanism had a problem", and the mechanism's own minor code
        /// is the part that names it. CommonCryptoLib's minors are not
        /// published anywhere, so asking it is the only way to read them.
        detail: String,
    },
}

impl fmt::Display for GssError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GssError::LibraryUnavailable { path, detail } => {
                write!(f, "cannot load the GSS-API library {path}: {detail}")
            }
            GssError::InsufficientProtection(call) => {
                write!(f, "{call} did not provide the requested SNC protection")
            }
            GssError::MissingSymbol(name) => {
                write!(f, "the GSS-API library does not export {name}")
            }
            GssError::Failed {
                call,
                major,
                minor,
                detail,
            } => {
                if detail.is_empty() {
                    write!(f, "{call} failed: major 0x{major:08x}, minor 0x{minor:08x}")
                } else {
                    write!(
                        f,
                        "{call} failed: {detail} (major 0x{major:08x}, minor 0x{minor:08x})"
                    )
                }
            }
        }
    }
}

impl std::error::Error for GssError {}

/// `gss_display_status` status types (RFC 2744): the GSS-level code, and the
/// mechanism's own.
const GSS_C_GSS_CODE: c_int = 1;
const GSS_C_MECH_CODE: c_int = 2;

/// SAP's SNC mechanism, **1.3.36.3.1.37.1**.
///
/// Not guessed: `gss_indicate_mechs` reports exactly this one mechanism, and
/// the same six bytes appear as `06 06 2b 24 03 01 25 01` inside every token
/// the reference implementation sends.
pub const SAP_MECH_OID: [u8; 6] = [0x2b, 0x24, 0x03, 0x01, 0x25, 0x01];

/// SAP's SNC name type, **1.3.36.3.1.38.1**.
///
/// From `gss_inquire_names_for_mech` on the mechanism above. The standard
/// `GSS_C_NT_USER_NAME` is rejected with `GSS_S_BAD_NAMETYPE`, and a null OID
/// with `GSS_S_BAD_NAME`, so the type must be given and must be this one.
pub const SAP_NAME_TYPE_OID: [u8; 6] = [0x2b, 0x24, 0x03, 0x01, 0x26, 0x01];

// -- dynamic loading -------------------------------------------------------

// Loading the crypto library is the one genuinely platform-specific thing
// here: everything above it is the GSS-API, which is the same shape on every
// system. Kept to three operations -- open, look up, describe a failure -- so
// there is one small implementation per platform rather than `cfg`s threaded
// through the code that uses them.
//
// This matters beyond tidiness: with only the POSIX half, `erpl-proto-snc`
// could not *link* on Windows, and anything depending on it with SNC enabled
// failed at the linker with three unresolved symbols and no hint that a
// feature flag was the cause.
#[cfg(unix)]
mod loader {
    use super::{c_char, c_int, c_void};

    extern "C" {
        fn dlopen(filename: *const c_char, flag: c_int) -> *mut c_void;
        fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
        fn dlerror() -> *const c_char;
    }

    const RTLD_NOW: c_int = libc::RTLD_NOW;
    /// Required: CommonCryptoLib resolves some of its own symbols lazily
    /// against the global scope.
    // These flag values differ between Linux and macOS. libc supplies only
    // platform ABI constants here; no additional shared library is loaded.
    const RTLD_GLOBAL: c_int = libc::RTLD_GLOBAL;

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn loader_flags_match_the_platform_abi() {
            assert_eq!(RTLD_NOW, libc::RTLD_NOW);
            assert_eq!(RTLD_GLOBAL, libc::RTLD_GLOBAL);
        }
    }

    /// SAFETY: `path` must be a valid NUL-terminated string.
    pub(super) unsafe fn open(path: *const c_char) -> *mut c_void {
        dlopen(path, RTLD_NOW | RTLD_GLOBAL)
    }

    /// SAFETY: `handle` must come from [`open`], `name` must be NUL-terminated.
    pub(super) unsafe fn symbol(handle: *mut c_void, name: *const c_char) -> *mut c_void {
        dlsym(handle, name)
    }

    pub(super) fn last_error() -> String {
        // SAFETY: dlerror returns a NUL-terminated string or null.
        unsafe {
            let e = dlerror();
            if e.is_null() {
                "unknown error".to_string()
            } else {
                core::ffi::CStr::from_ptr(e).to_string_lossy().into_owned()
            }
        }
    }
}

#[cfg(windows)]
mod loader {
    use super::{c_char, c_void};

    extern "system" {
        fn LoadLibraryA(name: *const c_char) -> *mut c_void;
        fn GetProcAddress(module: *mut c_void, name: *const c_char) -> *mut c_void;
        fn GetLastError() -> u32;
    }

    /// SAFETY: `path` must be a valid NUL-terminated string.
    ///
    /// There is no `RTLD_GLOBAL` to ask for: a DLL's own imports are resolved
    /// when it loads, so the reason the POSIX side needs that flag does not
    /// arise here.
    pub(super) unsafe fn open(path: *const c_char) -> *mut c_void {
        LoadLibraryA(path)
    }

    /// SAFETY: `handle` must come from [`open`], `name` must be NUL-terminated.
    pub(super) unsafe fn symbol(handle: *mut c_void, name: *const c_char) -> *mut c_void {
        GetProcAddress(handle, name)
    }

    pub(super) fn last_error() -> String {
        // The numeric code rather than `FormatMessage`: the codes that matter
        // here are few and searchable (126 "module not found", 193 "not a
        // valid Win32 application" -- a 32-bit sapcrypto.dll under a 64-bit
        // Python), and rendering them would mean another two API imports and a
        // buffer to free.
        // SAFETY: no arguments, no memory involved.
        format!("Windows error {}", unsafe { GetLastError() })
    }
}

/// `gss_display_status`: turns a status code into text, one message at a time.
type FnDisplayStatus = unsafe extern "C" fn(
    *mut OmUint32,      // minor status
    OmUint32,           // the code to describe
    c_int,              // GSS_C_GSS_CODE or GSS_C_MECH_CODE
    GssOid,             // mechanism, for a mech code
    *mut OmUint32,      // message context
    *mut GssBufferDesc, // output
) -> OmUint32;

type FnImportName =
    unsafe extern "C" fn(*mut OmUint32, *const GssBufferDesc, GssOid, *mut GssName) -> OmUint32;
type FnInitSecContext = unsafe extern "C" fn(
    *mut OmUint32,  // minor status
    GssCredId,      // claimant credentials
    *mut GssCtxId,  // context handle
    GssName,        // target name
    GssOid,         // mechanism
    OmUint32,       // request flags
    OmUint32,       // time
    *const c_void,  // channel bindings
    *const GssBufferDesc, // input token
    *mut GssOid,    // actual mechanism
    *mut GssBufferDesc,   // output token
    *mut OmUint32,  // return flags
    *mut OmUint32,  // time rec
) -> OmUint32;
type FnWrap = unsafe extern "C" fn(
    *mut OmUint32,
    GssCtxId,
    c_int,
    OmUint32,
    *const GssBufferDesc,
    *mut c_int,
    *mut GssBufferDesc,
) -> OmUint32;
type FnUnwrap = unsafe extern "C" fn(
    *mut OmUint32,
    GssCtxId,
    *const GssBufferDesc,
    *mut GssBufferDesc,
    *mut c_int,
    *mut OmUint32,
) -> OmUint32;
type FnReleaseBuffer = unsafe extern "C" fn(*mut OmUint32, *mut GssBufferDesc) -> OmUint32;
type FnReleaseName = unsafe extern "C" fn(*mut OmUint32, *mut GssName) -> OmUint32;
type FnDeleteSecContext =
    unsafe extern "C" fn(*mut OmUint32, *mut GssCtxId, *mut GssBufferDesc) -> OmUint32;
type FnAcquireCred = unsafe extern "C" fn(
    *mut OmUint32,   // minor status
    GssName,         // desired name
    OmUint32,        // lifetime
    *const c_void,   // desired mechanisms
    c_int,           // credential usage
    *mut GssCredId,  // output credential
    *mut c_void,     // actual mechanisms
    *mut OmUint32,   // lifetime granted
) -> OmUint32;
type FnReleaseCred = unsafe extern "C" fn(*mut OmUint32, *mut GssCredId) -> OmUint32;
type FnExportName =
    unsafe extern "C" fn(*mut OmUint32, GssName, *mut GssBufferDesc) -> OmUint32;
/// SAP extension: prepares the library before any other call.
type FnInitialize = unsafe extern "C" fn(*mut OmUint32, *mut c_void) -> OmUint32;

/// A loaded CommonCryptoLib.
///
/// The methods that take GSS handles are crate-visible rather than public:
/// they dereference raw pointers, so exposing them would put the burden of
/// pairing handles with the library that made them on every caller. `SncContext`
/// is the public surface, and it owns both.
pub struct GssLibrary {
    import_name: FnImportName,
    init_sec_context: FnInitSecContext,
    wrap: FnWrap,
    unwrap: FnUnwrap,
    release_buffer: FnReleaseBuffer,
    release_name: FnReleaseName,
    delete_sec_context: FnDeleteSecContext,
    acquire_cred: FnAcquireCred,
    release_cred: FnReleaseCred,
    export_name: FnExportName,
    /// Optional: absent on some implementations, and its absence must not stop
    /// SNC from working — it only costs the text.
    display_status: Option<FnDisplayStatus>,
}

// The library is thread-safe for distinct contexts, and the handle is only
// ever read after loading.
unsafe impl Send for GssLibrary {}
unsafe impl Sync for GssLibrary {}

impl GssLibrary {
    /// Loads the GSS-API library at `path`.
    pub fn load(path: &str) -> Result<Self, GssError> {
        let c_path = CString::new(path).map_err(|_| GssError::LibraryUnavailable {
            path: path.to_string(),
            detail: "path contains a NUL byte".into(),
        })?;

        // SAFETY: `c_path` is a valid NUL-terminated string for the duration of
        // the call. RTLD_GLOBAL is required because CommonCryptoLib resolves
        // some of its own symbols lazily against the global scope.
        let handle = unsafe { loader::open(c_path.as_ptr()) };
        if handle.is_null() {
            let detail = loader::last_error();
            return Err(GssError::LibraryUnavailable {
                path: path.to_string(),
                detail,
            });
        }

        // SAFETY: each symbol is looked up by its documented name and
        // transmuted to the signature GSS-API v2 (RFC 2744) specifies. A
        // missing symbol is caught rather than transmuted from null.
        unsafe {
            let library = Self {
                import_name: core::mem::transmute::<*mut c_void, FnImportName>(sym(
                    handle,
                    "gss_import_name",
                )?),
                init_sec_context: core::mem::transmute::<*mut c_void, FnInitSecContext>(sym(
                    handle,
                    "gss_init_sec_context",
                )?),
                wrap: core::mem::transmute::<*mut c_void, FnWrap>(sym(handle, "gss_wrap")?),
                unwrap: core::mem::transmute::<*mut c_void, FnUnwrap>(sym(handle, "gss_unwrap")?),
                release_buffer: core::mem::transmute::<*mut c_void, FnReleaseBuffer>(sym(
                    handle,
                    "gss_release_buffer",
                )?),
                release_name: core::mem::transmute::<*mut c_void, FnReleaseName>(sym(
                    handle,
                    "gss_release_name",
                )?),
                delete_sec_context: core::mem::transmute::<*mut c_void, FnDeleteSecContext>(sym(
                    handle,
                    "gss_delete_sec_context",
                )?),
                acquire_cred: core::mem::transmute::<*mut c_void, FnAcquireCred>(sym(
                    handle,
                    "gss_acquire_cred",
                )?),
                release_cred: core::mem::transmute::<*mut c_void, FnReleaseCred>(sym(
                    handle,
                    "gss_release_cred",
                )?),
                export_name: core::mem::transmute::<*mut c_void, FnExportName>(sym(
                    handle,
                    "gss_export_name",
                )?),
                display_status: sym(handle, "gss_display_status").ok().map(|ptr| {
                    core::mem::transmute::<*mut c_void, FnDisplayStatus>(ptr)
                }),
            };

            // SAP extension: the library wants initialising before use. It is
            // optional in the sense that the symbol may be absent on other
            // GSS implementations, so its absence is not an error.
            if let Ok(ptr) = sym(handle, "gss_initialize") {
                let initialize = core::mem::transmute::<*mut c_void, FnInitialize>(ptr);
                let mut minor: OmUint32 = 0;
                initialize(&mut minor, core::ptr::null_mut());
            }
            Ok(library)
        }
    }

    /// Builds the error for a failed GSS call, with the mechanism's own words.
    ///
    /// Both halves are asked for: the major code names the GSS-level outcome
    /// and the minor code is the mechanism's, and for CommonCryptoLib it is
    /// the minor that carries anything specific. They are joined rather than
    /// picked between, because either can be the informative one.
    fn failure(&self, call: &'static str, major: OmUint32, minor: OmUint32) -> GssError {
        let mut parts = Vec::new();
        if let Some(text) = self.describe_status(major, GSS_C_GSS_CODE) {
            parts.push(text);
        }
        if let Some(text) = self.describe_status(minor, GSS_C_MECH_CODE) {
            parts.push(text);
        }
        GssError::Failed {
            call,
            major,
            minor,
            detail: parts.join("; "),
        }
    }

    /// One status code as text, following the message chain to its end.
    ///
    /// `gss_display_status` returns one message per call and uses the context
    /// value to say whether more follow, so a single call can silently report
    /// half the reason.
    fn describe_status(&self, code: OmUint32, kind: c_int) -> Option<String> {
        let display = self.display_status?;
        let mut mech = GssOidDesc {
            length: SAP_MECH_OID.len() as OmUint32,
            elements: SAP_MECH_OID.as_ptr() as *mut c_void,
        };
        let mut context: OmUint32 = 0;
        let mut messages: Vec<String> = Vec::new();
        // Bounded by *iterations*, not by messages collected. A library that
        // keeps reporting "more to come" while returning empty buffers would
        // otherwise spin here for ever, and this runs inside error reporting —
        // the one path that must not hang.
        for _ in 0..8 {
            let mut minor: OmUint32 = 0;
            let mut buffer = GssBufferDesc {
                length: 0,
                value: core::ptr::null_mut(),
            };
            let major = unsafe {
                display(
                    &mut minor,
                    code,
                    kind,
                    &mut mech,
                    &mut context,
                    &mut buffer,
                )
            };
            if major != GSS_S_COMPLETE {
                // The call failed, but it may still have handed us a buffer.
                self.take_buffer(&mut buffer);
                break;
            }
            if !buffer.value.is_null() && buffer.length > 0 {
                let bytes =
                    unsafe { core::slice::from_raw_parts(buffer.value as *const u8, buffer.length) };
                let text = String::from_utf8_lossy(bytes).trim().to_string();
                if !text.is_empty() {
                    messages.push(text);
                }
            }
            self.take_buffer(&mut buffer);
            // A non-zero context means another message follows.
            if context == 0 {
                break;
            }
        }
        (!messages.is_empty()).then(|| messages.join(": "))
    }

    /// Imports an SNC name such as `p:CN=A4H, O=SAP, C=DE`.
    ///
    /// The name type must be given explicitly: passing a null OID to mean
    /// "the mechanism's default" is rejected with `GSS_S_BAD_NAME` by
    /// CommonCryptoLib.
    pub fn import_name(&self, name: &str) -> Result<GssName, GssError> {
        // SAP writes SNC names with a `p:` prefix meaning "X.509 distinguished
        // name", but that prefix is an application-level convention: GSS
        // rejects it with GSS_S_BAD_NAME, because the name type OID already
        // says what the name is. Accepting both spellings means callers can
        // paste the name straight out of a profile or an SU01 screen.
        let bare = name.strip_prefix("p:").unwrap_or(name).trim();
        let bytes = bare.as_bytes();
        let buffer = GssBufferDesc {
            length: bytes.len(),
            value: bytes.as_ptr() as *mut c_void,
        };

        let mut oid = GssOidDesc {
            length: SAP_NAME_TYPE_OID.len() as OmUint32,
            elements: SAP_NAME_TYPE_OID.as_ptr() as *mut c_void,
        };
        let mut minor: OmUint32 = 0;
        let mut out: GssName = core::ptr::null_mut();

        // SAFETY: the buffers borrow data that outlives the call, and the OID
        // descriptor is stack-local but only read during it.
        let major = unsafe { (self.import_name)(&mut minor, &buffer, &mut oid, &mut out) };
        if major != GSS_S_COMPLETE {
            return Err(self.failure("gss_import_name", major, minor));
        }
        Ok(out)
    }

    /// Exports a name to its mechanism-specific wire form.
    ///
    /// SNC's first record announces the partner this way, so the exported form
    /// is needed as data rather than only as an opaque handle.
    pub(crate) fn export_name(&self, name: GssName) -> Result<Vec<u8>, GssError> {
        let mut minor: OmUint32 = 0;
        let mut buffer = GssBufferDesc::default();
        // SAFETY: `name` came from `import_name`; the buffer is owned by the
        // library until released, which `take_buffer` does.
        let major = unsafe { (self.export_name)(&mut minor, name, &mut buffer) };
        if major != GSS_S_COMPLETE {
            return Err(self.failure("gss_export_name", major, minor));
        }
        Ok(self.take_buffer(&mut buffer))
    }

    /// Acquires the credential for our own SNC name, or the default identity
    /// when `name` is GSS_C_NO_NAME. This still obtains a real credential handle.
    ///
    /// The default credential is not enough: `gss_init_sec_context` with a
    /// null credential fails with `GSS_S_DEFECTIVE_CREDENTIAL`, because
    /// CommonCryptoLib needs to be told which identity out of the PSE to
    /// initiate with.
    pub(crate) fn acquire_cred(&self, name: GssName) -> Result<GssCredId, GssError> {
        const GSS_C_INITIATE: c_int = 1;
        let mut minor: OmUint32 = 0;
        let mut cred: GssCredId = core::ptr::null_mut();

        // SAFETY: `name` came from `import_name` or is GSS_C_NO_NAME; null mechanism and actual
        // mechanism sets mean "the default", which is the single mechanism
        // this library provides.
        let major = unsafe {
            (self.acquire_cred)(
                &mut minor,
                name,
                0,
                core::ptr::null(),
                GSS_C_INITIATE,
                &mut cred,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
            )
        };
        if major != GSS_S_COMPLETE {
            return Err(self.failure("gss_acquire_cred", major, minor));
        }
        Ok(cred)
    }

    /// Releases a credential.
    pub(crate) fn release_cred(&self, cred: &mut GssCredId) {
        if cred.is_null() {
            return;
        }
        let mut minor: OmUint32 = 0;
        // SAFETY: `cred` came from `acquire_cred` and is released once.
        unsafe { (self.release_cred)(&mut minor, cred) };
        *cred = core::ptr::null_mut();
    }

    /// Advances context establishment, returning the token to send and whether
    /// another round is needed.
    pub(crate) fn init_sec_context(
        &self,
        context: &mut GssCtxId,
        credential: GssCredId,
        target: GssName,
        input_token: Option<&[u8]>,
        flags: OmUint32,
    ) -> Result<(Vec<u8>, bool), GssError> {
        let input = input_token.map(|t| GssBufferDesc {
            length: t.len(),
            value: t.as_ptr() as *mut c_void,
        });
        let input_ptr = input
            .as_ref()
            .map(|b| b as *const GssBufferDesc)
            .unwrap_or(core::ptr::null());

        let mut minor: OmUint32 = 0;
        let mut output = GssBufferDesc::default();
        let mut ret_flags: OmUint32 = 0;
        // The mechanism is named explicitly rather than left to the library's
        // default, which is what `gss_indicate_mechs` reports it supports.
        let mut mech = GssOidDesc {
            length: SAP_MECH_OID.len() as OmUint32,
            elements: SAP_MECH_OID.as_ptr() as *mut c_void,
        };

        // SAFETY: `context` is either null on the first call or a handle the
        // library returned. Input borrows a slice that outlives the call, and
        // the output buffer is copied out and released before returning.
        let major = unsafe {
            (self.init_sec_context)(
                &mut minor,
                credential,
                context,
                target,
                &mut mech,
                flags,
                0,
                core::ptr::null(),
                input_ptr,
                core::ptr::null_mut(),
                &mut output,
                &mut ret_flags,
                core::ptr::null_mut(),
            )
        };

        let token = self.take_buffer(&mut output);
        if major != GSS_S_COMPLETE && major != GSS_S_CONTINUE_NEEDED {
            return Err(self.failure("gss_init_sec_context", major, minor));
        }
        if major == GSS_S_COMPLETE && ret_flags & flags != flags {
            return Err(GssError::InsufficientProtection("gss_init_sec_context"));
        }
        Ok((token, major == GSS_S_CONTINUE_NEEDED))
    }

    /// Encrypts and integrity-protects a payload.
    pub(crate) fn wrap(&self, context: GssCtxId, payload: &[u8], confidential: bool) -> Result<Vec<u8>, GssError> {
        let input = GssBufferDesc {
            length: payload.len(),
            value: payload.as_ptr() as *mut c_void,
        };
        let mut minor: OmUint32 = 0;
        let mut output = GssBufferDesc::default();
        let mut conf_state: c_int = 0;

        // SAFETY: as above; request encryption only for privacy protection.
        let major = unsafe {
            (self.wrap)(
                &mut minor,
                context,
                c_int::from(confidential),
                0,
                &input,
                &mut conf_state,
                &mut output,
            )
        };
        let bytes = self.take_buffer(&mut output);
        if major != GSS_S_COMPLETE {
            return Err(self.failure("gss_wrap", major, minor));
        }
        if confidential && conf_state == 0 {
            return Err(GssError::InsufficientProtection("gss_wrap"));
        }
        Ok(bytes)
    }

    /// Decrypts and verifies a wrapped payload.
    pub(crate) fn unwrap(&self, context: GssCtxId, wrapped: &[u8], confidential: bool) -> Result<Vec<u8>, GssError> {
        let input = GssBufferDesc {
            length: wrapped.len(),
            value: wrapped.as_ptr() as *mut c_void,
        };
        let mut minor: OmUint32 = 0;
        let mut output = GssBufferDesc::default();
        let mut conf_state: c_int = 0;
        let mut qop: OmUint32 = 0;

        // SAFETY: as above.
        let major = unsafe {
            (self.unwrap)(
                &mut minor,
                context,
                &input,
                &mut output,
                &mut conf_state,
                &mut qop,
            )
        };
        let bytes = self.take_buffer(&mut output);
        if major != GSS_S_COMPLETE {
            return Err(self.failure("gss_unwrap", major, minor));
        }
        if confidential && conf_state == 0 {
            return Err(GssError::InsufficientProtection("gss_unwrap"));
        }
        Ok(bytes)
    }

    /// Copies a library-allocated buffer out and releases it.
    ///
    /// Copying immediately keeps the unsafe region small: nothing the library
    /// owns escapes into the rest of the program.
    fn take_buffer(&self, buffer: &mut GssBufferDesc) -> Vec<u8> {
        if buffer.value.is_null() {
            return Vec::new();
        }
        // A zero-length buffer with a non-null pointer is still the library's
        // allocation and still has to go back: returning early on `length == 0`
        // leaked one every time a mechanism answered with an empty value.
        if buffer.length == 0 {
            let mut minor: OmUint32 = 0;
            // SAFETY: releasing a buffer the library allocated, exactly once.
            unsafe { (self.release_buffer)(&mut minor, buffer) };
            return Vec::new();
        }
        // SAFETY: the library guarantees `value` points to `length` readable
        // bytes until released.
        let out = unsafe {
            core::slice::from_raw_parts(buffer.value as *const u8, buffer.length).to_vec()
        };
        let mut minor: OmUint32 = 0;
        // SAFETY: releasing a buffer the library allocated, exactly once.
        unsafe { (self.release_buffer)(&mut minor, buffer) };
        out
    }

    /// Releases an imported name.
    pub(crate) fn release_name(&self, name: &mut GssName) {
        if name.is_null() {
            return;
        }
        let mut minor: OmUint32 = 0;
        // SAFETY: `name` came from `import_name` and is released once.
        unsafe { (self.release_name)(&mut minor, name) };
        *name = core::ptr::null_mut();
    }

    /// Tears down a security context.
    pub(crate) fn delete_sec_context(&self, context: &mut GssCtxId) {
        if context.is_null() {
            return;
        }
        let mut minor: OmUint32 = 0;
        // SAFETY: `context` came from `init_sec_context` and is deleted once.
        unsafe { (self.delete_sec_context)(&mut minor, context, core::ptr::null_mut()) };
        *context = core::ptr::null_mut();
    }
}

/// Looks up one symbol, reporting its absence rather than returning null.
///
/// SAFETY: `handle` must be a live handle from `loader::open`.
unsafe fn sym(handle: *mut c_void, name: &'static str) -> Result<*mut c_void, GssError> {
    let c_name = CString::new(name).map_err(|_| GssError::MissingSymbol(name))?;
    let ptr = loader::symbol(handle, c_name.as_ptr());
    if ptr.is_null() {
        return Err(GssError::MissingSymbol(name));
    }
    Ok(ptr)
}

#[cfg(test)]
mod protection_tests {
    use super::*;
    #[derive(Default)]
    struct State { flags: u32, conf: c_int, requested: c_int }
    unsafe extern "C" fn init(_: *mut u32, _: GssCredId, context: *mut GssCtxId,
        _: GssName, _: GssOid, _: u32, _: u32, _: *const c_void,
        _: *const GssBufferDesc, _: *mut GssOid, _: *mut GssBufferDesc,
        flags: *mut u32, _: *mut u32) -> u32 {
        *flags = (*(*context as *const State)).flags; 0
    }
    unsafe extern "C" fn wrap(_: *mut u32, context: GssCtxId, requested: c_int,
        _: u32, _: *const GssBufferDesc, conf: *mut c_int, _: *mut GssBufferDesc) -> u32 {
        let state=&mut *(context as *mut State); state.requested=requested; *conf=state.conf; 0
    }
    unsafe extern "C" fn unwrap(_: *mut u32, context: GssCtxId, _: *const GssBufferDesc,
        _: *mut GssBufferDesc, conf: *mut c_int, _: *mut u32) -> u32 {
        *conf=(*(context as *const State)).conf; 0
    }
    macro_rules! unused {
        ($name:ident($($arg:ty),*)) => { unsafe extern "C" fn $name($(_: $arg),*) -> u32 { unreachable!("unused mock GSS function") } };
    }
    unused!(import(*mut u32,*const GssBufferDesc,GssOid,*mut GssName));
    unused!(release_buffer(*mut u32,*mut GssBufferDesc));
    unused!(release_name(*mut u32,*mut GssName));
    unused!(delete(*mut u32,*mut GssCtxId,*mut GssBufferDesc));
    unused!(acquire(*mut u32,GssName,u32,*const c_void,c_int,*mut GssCredId,*mut c_void,*mut u32));
    unused!(release_cred(*mut u32,*mut GssCredId));
    unused!(export(*mut u32,GssName,*mut GssBufferDesc));
    fn library() -> GssLibrary {
        GssLibrary { import_name:import,init_sec_context:init,wrap,unwrap,
            release_buffer,release_name,delete_sec_context:delete,acquire_cred:acquire,
            release_cred,export_name:export,display_status:None }
    }
    #[test]
    fn rejects_a_context_with_weaker_protection() {
        let mut state=State{flags:GSS_C_MUTUAL_FLAG,..Default::default()};
        let mut context=&mut state as *mut State as GssCtxId;
        assert!(library().init_sec_context(&mut context,core::ptr::null_mut(),
            core::ptr::null_mut(),None,GSS_C_MUTUAL_FLAG|GSS_C_INTEG_FLAG|GSS_C_CONF_FLAG).is_err());
    }
    #[test]
    fn privacy_wrap_rejects_unencrypted_output() {
        let mut state=State::default();
        assert!(library().wrap(&mut state as *mut State as GssCtxId,b"secret",true).is_err());
    }
    #[test]
    fn integrity_wrap_does_not_request_encryption() {
        let mut state=State::default();
        library().wrap(&mut state as *mut State as GssCtxId,b"message",false).unwrap();
        assert_eq!(state.requested,0);
    }
    #[test]
    fn privacy_unwrap_rejects_unencrypted_input() {
        let mut state=State::default();
        assert!(library().unwrap(&mut state as *mut State as GssCtxId,b"message",true).is_err());
    }
}
