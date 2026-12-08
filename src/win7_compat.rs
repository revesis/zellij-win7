//! Runtime shims for Windows Runtime / COM entry points that the dependency
//! graph imports statically but that are missing on Windows 7.
//!
//! `windows-core` 0.62 references `RoGetActivationFactory`, `RoInitialize`,
//! `CoIncrementMTAUsage` and `CoCreateFreeThreadedMarshaler` through `raw-dylib`
//! imports bound to `combase.dll` / the WinRT API set. Those modules only exist
//! from Windows 8 on, so on Windows 7 the loader rejects the whole executable
//! with `STATUS_ENTRYPOINT_NOT_FOUND` (0xC0000139). Defining the symbols here,
//! in the final binary crate, makes the linker resolve the references to these
//! definitions instead of emitting the fatal import stubs.
//!
//! Each shim forwards to the real implementation when the running Windows has
//! it (so Windows 8+ keeps full toast support) and otherwise reports a failure
//! the notification code already tolerates, so the executable loads and runs
//! on Windows 7 without desktop toasts.

#![allow(non_snake_case)]

use std::ffi::c_void;
use std::ptr;

type Hresult = i32;
const E_NOTIMPL: Hresult = 0x8000_4001u32 as Hresult;

#[repr(C)]
pub struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

type RoGetActivationFactoryFn =
    unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> Hresult;
type RoInitializeFn = unsafe extern "system" fn(i32) -> Hresult;
type CoIncrementMtaUsageFn = unsafe extern "system" fn(*mut *mut c_void) -> Hresult;
type CoCreateFreeThreadedMarshalerFn =
    unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> Hresult;

#[link(name = "kernel32")]
extern "system" {
    fn GetModuleHandleA(name: *const u8) -> *mut c_void;
    fn LoadLibraryA(name: *const u8) -> *mut c_void;
    fn GetProcAddress(module: *mut c_void, name: *const u8) -> *mut c_void;
}

/// Address of `function` in `library`, loading that module if it is not already
/// present. The handle is deliberately never freed: a module that backs a live
/// function pointer has to stay resident for the rest of the process.
unsafe fn resolve(library: &[u8], function: &[u8]) -> *mut c_void {
    let mut module = unsafe { GetModuleHandleA(library.as_ptr()) };
    if module.is_null() {
        module = unsafe { LoadLibraryA(library.as_ptr()) };
    }
    if module.is_null() {
        return ptr::null_mut();
    }
    unsafe { GetProcAddress(module, function.as_ptr()) }
}

/// `RoGetActivationFactory` and `RoInitialize` live in `combase.dll` from
/// Windows 8 on; the WinRT API set that the dependency imports simply forwards
/// there.
unsafe fn winrt(export: &[u8]) -> *mut c_void {
    unsafe { resolve(b"combase.dll\0", export) }
}

#[no_mangle]
pub unsafe extern "system" fn RoGetActivationFactory(
    class_id: *mut c_void,
    iid: *const Guid,
    factory: *mut *mut c_void,
) -> Hresult {
    let raw = unsafe { winrt(b"RoGetActivationFactory\0") };
    if raw.is_null() {
        return E_NOTIMPL;
    }
    let real: RoGetActivationFactoryFn = unsafe { std::mem::transmute(raw) };
    unsafe { real(class_id, iid, factory) }
}

#[no_mangle]
pub unsafe extern "system" fn RoInitialize(init_type: i32) -> Hresult {
    let raw = unsafe { winrt(b"RoInitialize\0") };
    if raw.is_null() {
        return E_NOTIMPL;
    }
    let real: RoInitializeFn = unsafe { std::mem::transmute(raw) };
    unsafe { real(init_type) }
}

#[no_mangle]
pub unsafe extern "system" fn CoIncrementMTAUsage(cookie: *mut *mut c_void) -> Hresult {
    let raw = unsafe { winrt(b"CoIncrementMTAUsage\0") };
    if raw.is_null() {
        return E_NOTIMPL;
    }
    let real: CoIncrementMtaUsageFn = unsafe { std::mem::transmute(raw) };
    unsafe { real(cookie) }
}

/// `ole32.dll` has exported `CoCreateFreeThreadedMarshaler` since before
/// Windows 7, so this one works on every supported version.
#[no_mangle]
pub unsafe extern "system" fn CoCreateFreeThreadedMarshaler(
    outer: *mut c_void,
    marshaler: *mut *mut c_void,
) -> Hresult {
    let raw = unsafe { resolve(b"ole32.dll\0", b"CoCreateFreeThreadedMarshaler\0") };
    if raw.is_null() {
        return E_NOTIMPL;
    }
    let real: CoCreateFreeThreadedMarshalerFn = unsafe { std::mem::transmute(raw) };
    unsafe { real(outer, marshaler) }
}
