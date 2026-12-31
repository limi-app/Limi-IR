//! Stable C99 FFI surface for `Limi-IR`.
//!
//! Compiles to `liblimi_ir_ffi.so` / `.dylib` / `.a` for direct consumption by:
//! - Android (JNI / JNA / KMP `cinterop`)
//! - HarmonyOS NEXT (N-API `libace_napi.z.so` / Cangjie `foreign func`)
//! - Desktop / CLI / Python / Go hosts

use std::cell::RefCell;
use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;

use limi_ir_adapters::{IrSourceInputs, LimiIrEngine};
use limi_ir_core::{IrConflictPolicy, IrNetworkResolver, RuleOverrides, Url, LIMI_IR_VERSION};

pub const LIMI_IR_OK: c_int = 0;
pub const LIMI_IR_ERR_NULL_PTR: c_int = -1;
pub const LIMI_IR_ERR_INVALID_UTF8: c_int = -2;
pub const LIMI_IR_ERR_INVALID_JSON: c_int = -3;
pub const LIMI_IR_ERR_INTERNAL: c_int = -4;
pub const LIMI_IR_ERR_PANIC: c_int = -99;

pub const LIMI_IR_CONFLICT_PER_SOURCE_EXACT: u32 = 0;
pub const LIMI_IR_CONFLICT_EXEMPTION_WINS: u32 = 1;

/// Opaque handle owning a thread-safe `LimiIrEngine`.
pub struct LimiIrEngineHandle {
    engine: LimiIrEngine,
}

/// C callback fetching either a 3xx `Location` header or an HTTP body text for `url`.
/// Return `NULL` if unavailable/failed. Non-null strings are freed via `LimiIrCallbackFree`.
pub type LimiIrFetchCallback =
    Option<unsafe extern "C" fn(url: *const c_char, user_data: *mut c_void) -> *mut c_char>;

/// Optional destructor called by `limi-ir-ffi` to release strings returned by `LimiIrFetchCallback`.
pub type LimiIrCallbackFree =
    Option<unsafe extern "C" fn(ptr: *mut c_char, user_data: *mut c_void)>;

thread_local! {
    static LAST_ERROR: RefCell<Option<CString>> = const { RefCell::new(None) };
}

fn clear_last_error() {
    LAST_ERROR.with(|slot| *slot.borrow_mut() = None);
}

fn set_last_error(msg: impl Into<String>) {
    let raw = msg.into().replace('\0', " ");
    let cstr = CString::new(raw).ok();
    LAST_ERROR.with(|slot| *slot.borrow_mut() = cstr);
}

fn to_owned_c_string(s: String) -> *mut c_char {
    match CString::new(s) {
        Ok(c) => c.into_raw(),
        Err(e) => {
            set_last_error(format!("interior NUL byte in output string: {e}"));
            ptr::null_mut()
        }
    }
}

unsafe fn read_c_str<'a>(ptr: *const c_char, field: &str) -> Result<&'a str, c_int> {
    if ptr.is_null() {
        set_last_error(format!("{field} is null"));
        return Err(LIMI_IR_ERR_NULL_PTR);
    }
    match CStr::from_ptr(ptr).to_str() {
        Ok(s) => Ok(s),
        Err(e) => {
            set_last_error(format!("{field} is not valid UTF-8: {e}"));
            Err(LIMI_IR_ERR_INVALID_UTF8)
        }
    }
}

fn parse_conflict_policy(code: u32) -> IrConflictPolicy {
    match code {
        LIMI_IR_CONFLICT_EXEMPTION_WINS => IrConflictPolicy::ExemptionWins,
        _ => IrConflictPolicy::PerSourceExact,
    }
}

fn parse_overrides_optional(ptr: *const c_char) -> Result<RuleOverrides, c_int> {
    if ptr.is_null() {
        return Ok(RuleOverrides::default());
    }
    let raw = unsafe { read_c_str(ptr, "overrides_json")? };
    if raw.trim().is_empty() {
        return Ok(RuleOverrides::default());
    }
    serde_json::from_str::<RuleOverrides>(raw).map_err(|e| {
        set_last_error(format!("invalid overrides_json: {e}"));
        LIMI_IR_ERR_INVALID_JSON
    })
}

struct CNetworkResolver {
    fetch_redirect_cb: LimiIrFetchCallback,
    fetch_body_cb: LimiIrFetchCallback,
    free_cb: LimiIrCallbackFree,
    user_data: *mut c_void,
}

// SAFETY: `CNetworkResolver` lives solely on the calling thread stack during a synchronous
// `limi_ir_engine_clean_url_with_network` call and is never shared across threads.
unsafe impl Send for CNetworkResolver {}
unsafe impl Sync for CNetworkResolver {}

impl CNetworkResolver {
    fn invoke(&self, cb: LimiIrFetchCallback, url: &Url) -> Option<String> {
        let func = cb?;
        let c_url = CString::new(url.as_str()).ok()?;
        let raw_out = unsafe { func(c_url.as_ptr(), self.user_data) };
        if raw_out.is_null() {
            return None;
        }
        let result = unsafe { CStr::from_ptr(raw_out).to_str().ok().map(str::to_string) };
        if let Some(free) = self.free_cb {
            unsafe { free(raw_out, self.user_data) };
        }
        result
    }
}

impl IrNetworkResolver for CNetworkResolver {
    fn fetch_redirect_location(&self, url: &Url) -> Option<String> {
        self.invoke(self.fetch_redirect_cb, url)
    }

    fn fetch_body_text(&self, url: &Url) -> Option<String> {
        self.invoke(self.fetch_body_cb, url)
    }
}

/// Returns the Limi IR wire schema version (`1`).
#[no_mangle]
pub extern "C" fn limi_ir_version() -> u32 {
    LIMI_IR_VERSION
}

/// Returns the last thread-local error message, or `NULL` if the previous call succeeded.
/// The returned pointer is borrowed and valid until the next `limi_ir_*` call on this thread.
#[no_mangle]
pub extern "C" fn limi_ir_last_error() -> *const c_char {
    LAST_ERROR.with(|slot| match slot.borrow().as_ref() {
        Some(cstr) => cstr.as_ptr(),
        None => ptr::null(),
    })
}

/// Frees a UTF-8 string previously returned by any `limi_ir_*` function. Safe to pass `NULL`.
///
/// # Safety
/// `ptr` must be `NULL` or a pointer returned by a `limi_ir_*` function and freed at most once.
#[no_mangle]
pub unsafe extern "C" fn limi_ir_string_free(ptr: *mut c_char) {
    if !ptr.is_null() {
        let _ = CString::from_raw(ptr);
    }
}

/// Creates a new thread-safe `LimiIrEngine` preloaded with built-in UTM rules.
#[no_mangle]
pub extern "C" fn limi_ir_engine_new() -> *mut LimiIrEngineHandle {
    clear_last_error();
    match catch_unwind(|| {
        Box::into_raw(Box::new(LimiIrEngineHandle {
            engine: LimiIrEngine::new(),
        }))
    }) {
        Ok(handle) => handle,
        Err(_) => {
            set_last_error("panic while initializing LimiIrEngine");
            ptr::null_mut()
        }
    }
}

/// Destroys a `LimiIrEngineHandle`. Safe to pass `NULL`.
///
/// # Safety
/// `handle` must be `NULL` or a valid pointer returned by `limi_ir_engine_new`, not concurrently
/// in use by another thread, and freed at most once.
#[no_mangle]
pub unsafe extern "C" fn limi_ir_engine_free(handle: *mut LimiIrEngineHandle) {
    if !handle.is_null() {
        let _ = catch_unwind(AssertUnwindSafe(|| {
            drop(Box::from_raw(handle));
        }));
    }
}

/// Incrementally compiles & links upstream rule payloads described by `inputs_json` (`IrSourceInputs`).
/// Returns `LIMI_IR_OK` (0) on success or a negative error code on failure.
///
/// # Safety
/// `handle` must be a valid pointer from `limi_ir_engine_new`; `inputs_json` must be NUL-terminated UTF-8.
#[no_mangle]
pub unsafe extern "C" fn limi_ir_engine_update_sources(
    handle: *mut LimiIrEngineHandle,
    inputs_json: *const c_char,
) -> c_int {
    clear_last_error();
    let res = catch_unwind(AssertUnwindSafe(|| -> Result<(), c_int> {
        if handle.is_null() {
            set_last_error("handle is null");
            return Err(LIMI_IR_ERR_NULL_PTR);
        }
        let raw = read_c_str(inputs_json, "inputs_json")?;
        let inputs: IrSourceInputs = serde_json::from_str(raw).map_err(|e| {
            set_last_error(format!("invalid inputs_json: {e}"));
            LIMI_IR_ERR_INVALID_JSON
        })?;
        (*handle).engine.update_sources(inputs);
        Ok(())
    }));

    match res {
        Ok(Ok(())) => LIMI_IR_OK,
        Ok(Err(code)) => code,
        Err(_) => {
            set_last_error("panic during limi_ir_engine_update_sources");
            LIMI_IR_ERR_PANIC
        }
    }
}

/// Cleans a URL synchronously using all local rules and returns JSON-encoded `IrCleanResult`.
/// Caller must free the returned string with `limi_ir_string_free`. Returns `NULL` on error.
///
/// # Safety
/// `handle` must be valid; `url` must be NUL-terminated UTF-8; `overrides_json` may be `NULL`.
#[no_mangle]
pub unsafe extern "C" fn limi_ir_engine_clean_url_sync(
    handle: *const LimiIrEngineHandle,
    url: *const c_char,
    active_mask: u32,
    overrides_json: *const c_char,
    conflict_policy: u32,
    collect_trace: bool,
) -> *mut c_char {
    limi_ir_engine_clean_url_with_network(
        handle,
        url,
        active_mask,
        overrides_json,
        conflict_policy,
        collect_trace,
        None,
        None,
        None,
        ptr::null_mut(),
    )
}

/// Cleans a URL using local rules plus optional platform HTTP callbacks for short-link expansion.
/// Returns JSON-encoded `IrCleanResult` (free with `limi_ir_string_free`), or `NULL` on error.
///
/// # Safety
/// `handle` must be valid; `url` must be NUL-terminated UTF-8; `overrides_json` and callbacks may be `NULL`.
#[no_mangle]
pub unsafe extern "C" fn limi_ir_engine_clean_url_with_network(
    handle: *const LimiIrEngineHandle,
    url: *const c_char,
    active_mask: u32,
    overrides_json: *const c_char,
    conflict_policy: u32,
    collect_trace: bool,
    fetch_redirect_cb: LimiIrFetchCallback,
    fetch_body_cb: LimiIrFetchCallback,
    free_cb: LimiIrCallbackFree,
    user_data: *mut c_void,
) -> *mut c_char {
    clear_last_error();
    let res = catch_unwind(AssertUnwindSafe(|| -> Result<String, c_int> {
        if handle.is_null() {
            set_last_error("handle is null");
            return Err(LIMI_IR_ERR_NULL_PTR);
        }
        let url_str = read_c_str(url, "url")?;
        let overrides = parse_overrides_optional(overrides_json)?;
        let policy = parse_conflict_policy(conflict_policy);

        let resolver_holder = if fetch_redirect_cb.is_some() || fetch_body_cb.is_some() {
            Some(CNetworkResolver {
                fetch_redirect_cb,
                fetch_body_cb,
                free_cb,
                user_data,
            })
        } else {
            None
        };
        let resolver_ref = resolver_holder
            .as_ref()
            .map(|r| r as &dyn IrNetworkResolver);

        let clean = (*handle).engine.clean_url(
            url_str,
            active_mask,
            &overrides,
            policy,
            resolver_ref,
            collect_trace,
        );
        serde_json::to_string(&clean).map_err(|e| {
            set_last_error(format!("failed to serialize IrCleanResult: {e}"));
            LIMI_IR_ERR_INTERNAL
        })
    }));

    match res {
        Ok(Ok(json)) => to_owned_c_string(json),
        Ok(Err(_)) => ptr::null_mut(),
        Err(_) => {
            set_last_error("panic during limi_ir_engine_clean_url");
            ptr::null_mut()
        }
    }
}

/// Lists all native rule groups (`Vec<IrRuleGroupInfo>`) for a source (e.g. `"clear_urls"` or `"untracker"`).
/// Caller must free the returned JSON string with `limi_ir_string_free`.
///
/// # Safety
/// `handle` must be valid and `source_id` must be NUL-terminated UTF-8.
#[no_mangle]
pub unsafe extern "C" fn limi_ir_engine_list_groups(
    handle: *const LimiIrEngineHandle,
    source_id: *const c_char,
) -> *mut c_char {
    clear_last_error();
    let res = catch_unwind(AssertUnwindSafe(|| -> Result<String, c_int> {
        if handle.is_null() {
            set_last_error("handle is null");
            return Err(LIMI_IR_ERR_NULL_PTR);
        }
        let sid = read_c_str(source_id, "source_id")?;
        let groups = (*handle).engine.groups_for_source(sid);
        serde_json::to_string(&groups).map_err(|e| {
            set_last_error(format!("failed to serialize groups: {e}"));
            LIMI_IR_ERR_INTERNAL
        })
    }));

    match res {
        Ok(Ok(json)) => to_owned_c_string(json),
        Ok(Err(_)) => ptr::null_mut(),
        Err(_) => {
            set_last_error("panic during limi_ir_engine_list_groups");
            ptr::null_mut()
        }
    }
}

/// Exports the linked, deduplicated declarative `IrBundle` as JSON.
/// Caller must free the returned string with `limi_ir_string_free`.
///
/// # Safety
/// `handle` must be valid.
#[no_mangle]
pub unsafe extern "C" fn limi_ir_engine_export_bundle(
    handle: *const LimiIrEngineHandle,
) -> *mut c_char {
    clear_last_error();
    let res = catch_unwind(AssertUnwindSafe(|| -> Result<String, c_int> {
        if handle.is_null() {
            set_last_error("handle is null");
            return Err(LIMI_IR_ERR_NULL_PTR);
        }
        let bundle = (*handle).engine.export_bundle();
        serde_json::to_string(&bundle).map_err(|e| {
            set_last_error(format!("failed to serialize IrBundle: {e}"));
            LIMI_IR_ERR_INTERNAL
        })
    }));

    match res {
        Ok(Ok(json)) => to_owned_c_string(json),
        Ok(Err(_)) => ptr::null_mut(),
        Err(_) => {
            set_last_error("panic during limi_ir_engine_export_bundle");
            ptr::null_mut()
        }
    }
}
