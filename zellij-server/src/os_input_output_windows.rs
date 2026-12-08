use crate::os_input_output::{resolve_command, AsyncReader, PaneEnv};
use crate::panes::PaneId;

use std::{
    collections::BTreeMap,
    ffi::{c_void, OsStr, OsString},
    io::{self, Read},
    mem,
    os::windows::ffi::OsStrExt,
    os::windows::io::{FromRawHandle, IntoRawHandle, OwnedHandle},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU32, AtomicU64, Ordering},
        Arc, Mutex, OnceLock,
    },
};

use tokio::net::windows::named_pipe::{NamedPipeClient, NamedPipeServer};

use windows_sys::core::HRESULT;
use windows_sys::Win32::Foundation::{
    CloseHandle, FreeLibrary, SetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT,
    INVALID_HANDLE_VALUE, S_OK,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FlushFileBuffers, WriteFile, FILE_FLAG_OVERLAPPED, OPEN_EXISTING,
};
use windows_sys::Win32::System::Console::{GenerateConsoleCtrlEvent, COORD, CTRL_C_EVENT, HPCON};
use windows_sys::Win32::System::Diagnostics::Debug::WriteProcessMemory;
use windows_sys::Win32::System::LibraryLoader::{
    GetModuleFileNameW, GetModuleHandleW, GetProcAddress, LoadLibraryExW, LoadLibraryW,
    LOAD_LIBRARY_SEARCH_DEFAULT_DIRS, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR,
};
use windows_sys::Win32::System::Memory::{
    CreateFileMappingW, MapViewOfFile, UnmapViewOfFile, VirtualAllocEx, VirtualFreeEx,
    FILE_MAP_ALL_ACCESS, MEMORY_MAPPED_VIEW_ADDRESS, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE,
    PAGE_READWRITE,
};
use windows_sys::Win32::System::Pipes::{CreateNamedPipeW, CreatePipe, PIPE_REJECT_REMOTE_CLIENTS};
use windows_sys::Win32::System::Threading::{
    CreateProcessW, CreateRemoteThread, DeleteProcThreadAttributeList, GetExitCodeProcess,
    GetExitCodeThread, GetProcessId, InitializeProcThreadAttributeList, OpenProcess, ResumeThread,
    TerminateProcess, UpdateProcThreadAttribute, WaitForSingleObject, CREATE_SUSPENDED,
    CREATE_UNICODE_ENVIRONMENT, EXTENDED_STARTUPINFO_PRESENT, INFINITE, LPTHREAD_START_ROUTINE,
    PROCESS_CREATE_THREAD, PROCESS_INFORMATION, PROCESS_TERMINATE, PROCESS_VM_OPERATION,
    PROCESS_VM_READ, PROCESS_VM_WRITE, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, STARTF_USESTDHANDLES,
    STARTUPINFOEXW, STARTUPINFOW,
};

use zellij_utils::{errors::prelude::*, input::command::RunCommand};

pub use async_trait::async_trait;

// Not exported by windows-sys; value from the Windows SDK.
const PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE: usize = 0x00020016;
const FILE_FLAG_FIRST_PIPE_INSTANCE: u32 = 0x00080000;
const PIPE_ACCESS_INBOUND: u32 = 0x00000001;
const PIPE_TYPE_BYTE: u32 = 0;
const PIPE_WAIT: u32 = 0;
const GENERIC_READ: u32 = 0x80000000;
const GENERIC_WRITE: u32 = 0x40000000;

/// Monotonic counter so each ConPTY output pipe gets a unique name, even when
/// re-spawning on the same `terminal_id` (the old async reader may still hold
/// the previous pipe handle).
static PIPE_SEQ: AtomicU64 = AtomicU64::new(0);

// --- ConPTY API loader ---------------------------------------------------
//
// The pseudoconsole implementation baked into `kernel32.dll` predates a
// lot of the terminal-emulation work Microsoft has done in the console
// host code that lives in `microsoft/terminal`. That newer implementation
// forwards VT queries from the child to the consumer (so apps inside a
// pane can, for example, ask the host for its fg/bg via OSC 10/11 and
// actually get an answer), supports more VT sequences, and carries years
// of accumulated bug fixes.
//
// The kernel32 one also drops every DCS, APC and PM sequence a child
// writes, which breaks nested Zellij session detection (the guest
// announces itself with a DCS) as well as sixel and kitty graphics.
//
// Microsoft publishes the newer pseudoconsole (`conpty.dll` +
// `OpenConsole.exe`) as the `Microsoft.Windows.Console.ConPTY` NuGet
// package, and some apps bundle it (WezTerm, Visual Studio's terminal
// component). `conpty.dll` starts the `OpenConsole.exe` that sits next to
// it; without one it quietly falls back to the system console host, so we
// only use a `conpty.dll` that has its `OpenConsole.exe` beside it.
//
// Where we look, in order:
// - `ZELLIJ_CONPTY_DLL`, if set: a path to a `conpty.dll`, or `system` to
//   always use kernel32.
// - zellij's own folder, then each absolute folder on PATH. Unlike
//   loading by bare name, this never looks in the current directory, so a
//   `conpty.dll` in whatever folder zellij was started from is not loaded.
// - Otherwise, kernel32.
//
// Which backend was picked, and from where, is logged once at startup.

const CONPTY_DLL_ENV_VAR: &str = "ZELLIJ_CONPTY_DLL";
const CONPTY_DLL_NAME: &str = "conpty.dll";
const OPEN_CONSOLE_EXE_NAME: &str = "OpenConsole.exe";

/// Where to get the pseudoconsole from.
#[derive(Debug, PartialEq)]
enum ConptySource {
    /// kernel32's pseudoconsole.
    System,
    /// Exactly this `conpty.dll`, from `ZELLIJ_CONPTY_DLL`.
    Explicit(PathBuf),
    /// The first usable `conpty.dll` in these folders, in order.
    Search(Vec<PathBuf>),
}

fn conpty_source(
    override_value: Option<OsString>,
    exe_dir: Option<PathBuf>,
    path_var: Option<OsString>,
) -> ConptySource {
    if let Some(value) = override_value.filter(|value| !value.is_empty()) {
        if value.to_string_lossy().eq_ignore_ascii_case("system") {
            return ConptySource::System;
        }
        return ConptySource::Explicit(PathBuf::from(value));
    }
    let mut dirs: Vec<PathBuf> = exe_dir.into_iter().collect();
    if let Some(path_var) = path_var {
        for dir in std::env::split_paths(&path_var) {
            if dir.is_absolute() && !dirs.contains(&dir) {
                dirs.push(dir);
            }
        }
    }
    ConptySource::Search(dirs)
}

/// Why a `conpty.dll` can't be used, checked before loading it.
fn conpty_dll_problem(dll: &Path) -> Option<String> {
    if !dll.is_file() {
        return Some("the file does not exist".to_owned());
    }
    if !dll.with_file_name(OPEN_CONSOLE_EXE_NAME).is_file() {
        return Some(format!(
            "{} is not in the same folder (without it, conpty.dll falls back to the system \
             console host)",
            OPEN_CONSOLE_EXE_NAME
        ));
    }
    None
}

type CreatePseudoConsoleFn =
    unsafe extern "system" fn(COORD, HANDLE, HANDLE, u32, *mut HPCON) -> HRESULT;
type ResizePseudoConsoleFn = unsafe extern "system" fn(HPCON, COORD) -> HRESULT;
type ClosePseudoConsoleFn = unsafe extern "system" fn(HPCON);

// E_NOTIMPL: returned by `resize` when ConPTY is unavailable.
const E_NOTIMPL: HRESULT = 0x8000_4001u32 as HRESULT;

// ConPTY does not exist before Windows 10 1809, so the functions are resolved
// at runtime (from conpty.dll when present, otherwise from kernel32.dll via
// GetProcAddress) instead of being statically imported. A static import makes
// the executable fail to even load on older Windows with STATUS_ENTRYPOINT_NOT_FOUND.
struct ConptyApi {
    create_fn: Option<CreatePseudoConsoleFn>,
    resize_fn: Option<ResizePseudoConsoleFn>,
    close_fn: Option<ClosePseudoConsoleFn>,
}

impl ConptyApi {
    /// True when a real pseudoconsole implementation is available (Windows 10
    /// 1809+, or a loaded conpty.dll). False on Windows 7/8, where spawning must
    /// fall back to winpty.
    fn is_available(&self) -> bool {
        self.create_fn.is_some()
    }

    fn create(&self, size: COORD, input: HANDLE, output: HANDLE) -> io::Result<HPCON> {
        let create = match self.create_fn {
            Some(create) => create,
            None => return Err(conpty_unavailable_error()),
        };
        let mut hpcon: HPCON = 0;
        let hr = unsafe { create(size, input, output, 0, &mut hpcon) };
        if hr != S_OK {
            Err(io::Error::from_raw_os_error(hr))
        } else {
            Ok(hpcon)
        }
    }

    fn resize(&self, hpcon: HPCON, size: COORD) -> HRESULT {
        match self.resize_fn {
            Some(resize) => unsafe { resize(hpcon, size) },
            None => E_NOTIMPL,
        }
    }

    fn close(&self, hpcon: HPCON) {
        if let Some(close) = self.close_fn {
            unsafe { close(hpcon) };
        }
    }
}

fn conpty_unavailable_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "the pseudoconsole (ConPTY) API is not available on this Windows version; \
         terminal panes require Windows 10 1809 or later",
    )
}

// The function pointers are plain fn pointers and thread-safe.
unsafe impl Sync for ConptyApi {}
unsafe impl Send for ConptyApi {}

impl ConptyApi {
    fn load() -> Self {
        let source = conpty_source(
            std::env::var_os(CONPTY_DLL_ENV_VAR),
            std::env::current_exe()
                .ok()
                .and_then(|exe| exe.parent().map(Path::to_path_buf)),
            std::env::var_os("PATH"),
        );
        match source {
            ConptySource::System => {
                log::info!(
                    "Windows pseudoconsole: {}=system, using the system default from \
                     kernel32.dll.",
                    CONPTY_DLL_ENV_VAR
                );
            },
            ConptySource::Explicit(dll) => match Self::try_load_conpty_dll(&dll) {
                Ok(api) => return api,
                Err(problem) => log::warn!(
                    "Windows pseudoconsole: {} is set to {}, but {}. Using the system default \
                     from kernel32.dll.",
                    CONPTY_DLL_ENV_VAR,
                    dll.display(),
                    problem
                ),
            },
            ConptySource::Search(dirs) => {
                for dll in dirs.iter().map(|dir| dir.join(CONPTY_DLL_NAME)) {
                    if !dll.is_file() {
                        continue;
                    }
                    match Self::try_load_conpty_dll(&dll) {
                        Ok(api) => return api,
                        Err(problem) => log::warn!(
                            "Windows pseudoconsole: skipping {}: {}.",
                            dll.display(),
                            problem
                        ),
                    }
                }
                log::info!(
                    "Windows pseudoconsole: using the system default from kernel32.dll. It drops \
                     some escape sequences programs rely on, which breaks nested Zellij \
                     sessions, sixel and kitty graphics, and OSC 10/11 color queries. To use \
                     the newer one, get conpty.dll and OpenConsole.exe (from Microsoft's \
                     Microsoft.Windows.Console.ConPTY NuGet package, or from an app that \
                     bundles them such as WezTerm) and put both next to zellij.exe or in a \
                     folder on PATH, or set {} to the path of conpty.dll.",
                    CONPTY_DLL_ENV_VAR
                );
            },
        }
        Self::from_kernel32()
    }

    /// Resolve the pseudoconsole functions from the running system's
    /// kernel32.dll. They exist from Windows 10 1809 onwards; on older systems
    /// the pointers are None and spawning a terminal reports a clear error
    /// instead of the process failing to start at load time.
    fn from_kernel32() -> Self {
        unsafe {
            let kernel32_name: [u16; 13] =
                [107, 101, 114, 110, 101, 108, 51, 50, 46, 100, 108, 108, 0]; // "kernel32.dll\0"
            let kernel32 = GetModuleHandleW(kernel32_name.as_ptr());
            if kernel32.is_null() {
                return ConptyApi {
                    create_fn: None,
                    resize_fn: None,
                    close_fn: None,
                };
            }
            ConptyApi {
                create_fn: mem::transmute::<_, Option<CreatePseudoConsoleFn>>(GetProcAddress(
                    kernel32,
                    b"CreatePseudoConsole\0".as_ptr(),
                )),
                resize_fn: mem::transmute::<_, Option<ResizePseudoConsoleFn>>(GetProcAddress(
                    kernel32,
                    b"ResizePseudoConsole\0".as_ptr(),
                )),
                close_fn: mem::transmute::<_, Option<ClosePseudoConsoleFn>>(GetProcAddress(
                    kernel32,
                    b"ClosePseudoConsole\0".as_ptr(),
                )),
            }
        }
    }

    fn try_load_conpty_dll(dll: &Path) -> std::result::Result<Self, String> {
        if let Some(problem) = conpty_dll_problem(dll) {
            return Err(problem);
        }
        let wide_path: Vec<u16> = dll.as_os_str().encode_wide().chain(Some(0)).collect();
        unsafe {
            // Resolve conpty.dll's own dependencies from its folder and the
            // system folders only, never from the current directory.
            let hmod = LoadLibraryExW(
                wide_path.as_ptr(),
                std::ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS,
            );
            if hmod.is_null() {
                return Err(format!(
                    "it could not be loaded ({})",
                    io::Error::last_os_error()
                ));
            }
            let functions = (
                GetProcAddress(hmod, b"CreatePseudoConsole\0".as_ptr()),
                GetProcAddress(hmod, b"ResizePseudoConsole\0".as_ptr()),
                GetProcAddress(hmod, b"ClosePseudoConsole\0".as_ptr()),
            );
            let (Some(create), resize, close) = functions else {
                FreeLibrary(hmod);
                return Err("it does not export the pseudoconsole functions".to_owned());
            };
            let path = module_path(hmod).unwrap_or_else(|| dll.display().to_string());
            log::info!(
                "Windows pseudoconsole: loaded conpty.dll from {}. Child processes use it \
                 instead of the system default in kernel32.dll.",
                path
            );
            Ok(Self {
                create_fn: Some(mem::transmute::<_, CreatePseudoConsoleFn>(create)),
                resize_fn: mem::transmute::<_, Option<ResizePseudoConsoleFn>>(resize),
                close_fn: mem::transmute::<_, Option<ClosePseudoConsoleFn>>(close),
            })
        }
    }
}

/// Resolve the full on-disk path of a loaded module for logging.
/// Returns None on API failure.
unsafe fn module_path(hmod: *mut core::ffi::c_void) -> Option<String> {
    let mut buf = vec![0u16; 260]; // start at MAX_PATH; grow if needed
    loop {
        let len = GetModuleFileNameW(hmod, buf.as_mut_ptr(), buf.len() as u32);
        if len == 0 {
            return None;
        }
        // If len == buf.len(), Win32 truncated and did not null-terminate.
        // Grow and retry (with a sanity cap to avoid runaway allocation).
        if (len as usize) < buf.len() {
            buf.truncate(len as usize);
            return Some(String::from_utf16_lossy(&buf));
        }
        if buf.len() >= 32_768 {
            return None;
        }
        buf.resize(buf.len() * 2, 0);
    }
}

fn conpty_api() -> &'static ConptyApi {
    static API: OnceLock<ConptyApi> = OnceLock::new();
    API.get_or_init(ConptyApi::load)
}

/// Per-terminal ConPTY state.
struct ConPtyTerminal {
    hpcon: HPCON,
    input_write_handle: HANDLE,
}

// HANDLE/HPCON are raw pointers in windows-sys >= 0.59; OS handles are
// safe to send across threads.
unsafe impl Send for ConPtyTerminal {}
unsafe impl Sync for ConPtyTerminal {}

impl Drop for ConPtyTerminal {
    fn drop(&mut self) {
        unsafe {
            // Close the pseudo console first — it may write a final VT frame
            // to the output pipe. The async reader task (if still alive) will
            // drain it. Then close the remaining handle.
            conpty_api().close(self.hpcon);
            CloseHandle(self.input_write_handle);
        }
    }
}

/// An `AsyncReader` backed by a named pipe connected to ConPTY output.
///
/// Construction stores the raw `OwnedHandle`. The first `read()` call promotes
/// it to a `NamedPipeServer` (IOCP registration requires a live Tokio reactor,
/// which is not available at `spawn_terminal` time).
struct ConPtyAsyncReader {
    pending: Option<OwnedHandle>,
    pipe: Option<NamedPipeServer>,
}

// OwnedHandle is Send+Sync; NamedPipeServer is Send.
// The reader is only ever used from a single async task (via &mut self),
// so Sync is safe.
unsafe impl Sync for ConPtyAsyncReader {}

impl ConPtyAsyncReader {
    fn new(handle: OwnedHandle) -> Self {
        Self {
            pending: Some(handle),
            pipe: None,
        }
    }
}

#[async_trait]
impl AsyncReader for ConPtyAsyncReader {
    async fn read_chunk(&mut self, max: usize) -> Result<Vec<u8>, io::Error> {
        let pipe = self.pipe()?;
        loop {
            pipe.readable().await?;
            let mut buf = vec![0u8; max];
            match pipe.try_read(&mut buf) {
                Ok(n) => return Ok(buf[..n].to_vec()),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => return Err(e),
            }
        }
    }
}

impl ConPtyAsyncReader {
    fn pipe(&mut self) -> Result<&mut NamedPipeServer, io::Error> {
        if let Some(handle) = self.pending.take() {
            let pipe = unsafe { NamedPipeServer::from_raw_handle(handle.into_raw_handle()) }?;
            self.pipe = Some(pipe);
        }
        Ok(self
            .pipe
            .as_mut()
            .expect("ConPtyAsyncReader used after init"))
    }
}

// --- winpty fallback loader ----------------------------------------------
//
// Windows 7 predates the pseudoconsole (ConPTY) API, which Microsoft never
// backported, so the ConPTY backend above cannot create a terminal pane there
// at all. winpty (bundled with Git for Windows; it is how Git Bash itself gets
// a pty on pre-1809 Windows) is the only PTY mechanism available on those
// systems. It is loaded at runtime only when ConPTY is missing, so a single
// binary keeps the native ConPTY path on Windows 10 1809+ and still works on
// Windows 7 (and on 8/8.1, which also predate ConPTY).

const WINPTY_DLL_ENV_VAR: &str = "ZELLIJ_WINPTY_DLL";
const WINPTY_DLL_NAME: &str = "winpty.dll";
// WINPTY_FLAG_COLOR_ESCAPES: force the child to emit VT sequences even though
// it is attached to a real console.
const WINPTY_FLAG_COLOR_ESCAPES: u64 = 0x0000_0001;
// WINPTY_SPAWN_FLAG_AUTO_SHUTDOWN: let winpty-agent exit once the child does,
// so the output pipe reaches EOF and the reader task finishes.
const WINPTY_SPAWN_FLAG_AUTO_SHUTDOWN: u64 = 0x0000_0001;

// --- vtty --------------------------------------------------------------
//
// The vtty backend is a raw-byte pty: the child is spawned with pipe handles
// as its standard streams, and `spoof.dll` is injected into it to IAT-patch
// the kernel32 console APIs so those pipes look like a console (GetFileType,
// console modes, ReadConsoleInput producing KEY_EVENTs, etc.). Because bytes
// flow unchanged in both directions, bracketed paste, terminal replies and
// wezterm/ConPTY-style query passthrough all just work, unlike winpty which
// re-encodes pty bytes into Windows console key events. Window size is shared
// through a tiny `Local\vtty-size-<pid>` mapping (two i32: cols, rows).
const SPOOF_DLL_ENV_VAR: &str = "ZELLIJ_SPOOF_DLL";
const SPOOF_DLL_NAME: &str = "spoof.dll";
// Size sharing map name format, matching the vtty spoof.dll convention.
fn vtty_size_map_name(pid: u32) -> String {
    format!("Local\\vtty-size-{}", pid)
}

type WinptyConfigNewFn = unsafe extern "system" fn(u64, *mut *mut c_void) -> *mut c_void;
type WinptyConfigSetInitialSizeFn = unsafe extern "system" fn(*mut c_void, i32, i32);
type WinptyConfigFreeFn = unsafe extern "system" fn(*mut c_void);
type WinptyOpenFn = unsafe extern "system" fn(*const c_void, *mut *mut c_void) -> *mut c_void;
type WinptyFreeFn = unsafe extern "system" fn(*mut c_void);
type WinptyPipeNameFn = unsafe extern "system" fn(*mut c_void) -> *const u16;
type WinptySpawnConfigNewFn = unsafe extern "system" fn(
    u64,
    *const u16,
    *const u16,
    *const u16,
    *const c_void,
    *mut *mut c_void,
) -> *mut c_void;
type WinptySpawnConfigFreeFn = unsafe extern "system" fn(*mut c_void);
type WinptySpawnFn = unsafe extern "system" fn(
    *mut c_void,
    *const c_void,
    *mut HANDLE,
    *mut HANDLE,
    *mut u32,
    *mut *mut c_void,
) -> i32;
type WinptySetSizeFn = unsafe extern "system" fn(*mut c_void, i32, i32, *mut *mut c_void) -> i32;
type WinptyErrorMsgFn = unsafe extern "system" fn(*mut c_void) -> *const u16;
type WinptyErrorFreeFn = unsafe extern "system" fn(*mut c_void);

struct WinptyApi {
    config_new: WinptyConfigNewFn,
    config_set_initial_size: WinptyConfigSetInitialSizeFn,
    config_free: WinptyConfigFreeFn,
    open: WinptyOpenFn,
    free: WinptyFreeFn,
    conin_name: WinptyPipeNameFn,
    conout_name: WinptyPipeNameFn,
    spawn_config_new: WinptySpawnConfigNewFn,
    spawn_config_free: WinptySpawnConfigFreeFn,
    spawn: WinptySpawnFn,
    set_size: WinptySetSizeFn,
    error_msg: WinptyErrorMsgFn,
    error_free: WinptyErrorFreeFn,
}

unsafe impl Sync for WinptyApi {}
unsafe impl Send for WinptyApi {}

impl WinptyApi {
    fn load() -> Option<Self> {
        let dll = winpty_dll_path()?;
        let wide: Vec<u16> = dll
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        unsafe {
            let hmod = LoadLibraryW(wide.as_ptr());
            if hmod.is_null() {
                log::warn!(
                    "Windows pseudoconsole: could not load winpty from {}: {}",
                    dll.display(),
                    io::Error::last_os_error()
                );
                return None;
            }
            macro_rules! sym {
                ($n:expr, $t:ty) => {{
                    let raw = GetProcAddress(hmod, concat!($n, "\0").as_ptr());
                    match mem::transmute::<_, Option<$t>>(raw) {
                        Some(f) => f,
                        None => {
                            log::warn!(
                                "Windows pseudoconsole: {} does not export {}",
                                dll.display(),
                                $n
                            );
                            FreeLibrary(hmod);
                            return None;
                        },
                    }
                }};
            }
            let api = Self {
                config_new: sym!("winpty_config_new", WinptyConfigNewFn),
                config_set_initial_size: sym!(
                    "winpty_config_set_initial_size",
                    WinptyConfigSetInitialSizeFn
                ),
                config_free: sym!("winpty_config_free", WinptyConfigFreeFn),
                open: sym!("winpty_open", WinptyOpenFn),
                free: sym!("winpty_free", WinptyFreeFn),
                conin_name: sym!("winpty_conin_name", WinptyPipeNameFn),
                conout_name: sym!("winpty_conout_name", WinptyPipeNameFn),
                spawn_config_new: sym!("winpty_spawn_config_new", WinptySpawnConfigNewFn),
                spawn_config_free: sym!("winpty_spawn_config_free", WinptySpawnConfigFreeFn),
                spawn: sym!("winpty_spawn", WinptySpawnFn),
                set_size: sym!("winpty_set_size", WinptySetSizeFn),
                error_msg: sym!("winpty_error_msg", WinptyErrorMsgFn),
                error_free: sym!("winpty_error_free", WinptyErrorFreeFn),
            };
            log::info!(
                "Windows pseudoconsole: ConPTY is unavailable on this Windows version, using \
                 winpty from {}.",
                dll.display()
            );
            Some(api)
        }
    }

    /// Read and free a winpty error object, returning its message.
    unsafe fn error_string(&self, err: *mut c_void) -> String {
        if err.is_null() {
            return "(no error)".to_owned();
        }
        let msg = unsafe { (self.error_msg)(err) };
        let text = if msg.is_null() {
            "(no message)".to_owned()
        } else {
            let mut len = 0usize;
            while unsafe { *msg.add(len) } != 0 {
                len += 1;
            }
            String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(msg, len) })
        };
        unsafe { (self.error_free)(err) };
        text
    }
}

/// Directories searched for a runtime-loaded helper DLL, in priority order:
/// the executable's own directory, then every absolute entry on PATH.
fn dll_search_dirs() -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(Path::to_path_buf))
        .into_iter()
        .collect();
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            if dir.is_absolute() && !dirs.contains(&dir) {
                dirs.push(dir);
            }
        }
    }
    dirs
}

/// Resolve a helper DLL by name, honoring an explicit environment override.
fn resolve_helper_dll(env_var: &str, name: &str) -> Option<PathBuf> {
    if let Some(value) = std::env::var_os(env_var).filter(|value| !value.is_empty()) {
        let path = PathBuf::from(value);
        if path.is_file() {
            return Some(path);
        }
        log::warn!(
            "Windows pseudoconsole: {} is set to {}, which is not a file; searching for {} \
             instead.",
            env_var,
            path.display(),
            name
        );
    }
    dll_search_dirs()
        .into_iter()
        .map(|dir| dir.join(name))
        .find(|candidate| candidate.is_file())
}

fn winpty_dll_path() -> Option<PathBuf> {
    resolve_helper_dll(WINPTY_DLL_ENV_VAR, WINPTY_DLL_NAME)
}

fn spoof_dll_path() -> Option<PathBuf> {
    resolve_helper_dll(SPOOF_DLL_ENV_VAR, SPOOF_DLL_NAME)
}

fn winpty_api() -> Option<&'static WinptyApi> {
    static API: OnceLock<Option<WinptyApi>> = OnceLock::new();
    API.get_or_init(WinptyApi::load).as_ref()
}

/// Per-terminal winpty state. Dropping it frees the winpty handle and closes
/// the child's stdin pipe; callers are expected to kill the child first (as the
/// ConPTY path does).
struct WinptyTerminal {
    wp: *mut c_void,
    input_write_handle: HANDLE,
}

unsafe impl Send for WinptyTerminal {}
unsafe impl Sync for WinptyTerminal {}

impl Drop for WinptyTerminal {
    fn drop(&mut self) {
        unsafe {
            if let Some(api) = winpty_api() {
                (api.free)(self.wp);
            }
            CloseHandle(self.input_write_handle);
        }
    }
}

/// `AsyncReader` over winpty's output pipe (the client end of a named pipe the
/// winpty-agent owns). The raw handle is promoted to a `NamedPipeClient` on the
/// first read, for the same reactor-availability reason as `ConPtyAsyncReader`.
struct WinptyAsyncReader {
    pending: Option<OwnedHandle>,
    pipe: Option<NamedPipeClient>,
}

unsafe impl Sync for WinptyAsyncReader {}

impl WinptyAsyncReader {
    fn new(handle: OwnedHandle) -> Self {
        Self {
            pending: Some(handle),
            pipe: None,
        }
    }

    fn pipe(&mut self) -> Result<&mut NamedPipeClient, io::Error> {
        if let Some(handle) = self.pending.take() {
            let client = unsafe { NamedPipeClient::from_raw_handle(handle.into_raw_handle()) }?;
            self.pipe = Some(client);
        }
        Ok(self
            .pipe
            .as_mut()
            .expect("WinptyAsyncReader used after init"))
    }
}

#[async_trait]
impl AsyncReader for WinptyAsyncReader {
    async fn read_chunk(&mut self, max: usize) -> Result<Vec<u8>, io::Error> {
        let pipe = self.pipe()?;
        loop {
            pipe.readable().await?;
            let mut buf = vec![0u8; max];
            match pipe.try_read(&mut buf) {
                // A zero-byte read is EOF: the child (and its agent) exited.
                Ok(0) => return Ok(Vec::new()),
                Ok(n) => return Ok(buf[..n].to_vec()),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => return Err(e),
            }
        }
    }
}

/// Inject a helper DLL into a (suspended) child process by allocating the
/// UTF-16 path in its address space and starting a remote thread on
/// `LoadLibraryW`. Returns the `HMODULE` value the remote load produced.
///
/// The child must still be suspended: injection and `ResumeThread` must be
/// ordered so the loader sees a single-threaded process.
fn inject_dll(pid: u32, dll: &Path) -> io::Result<isize> {
    let wide = to_wide(&dll.to_string_lossy());
    let process = unsafe {
        OpenProcess(
            PROCESS_CREATE_THREAD | PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ,
            0,
            pid,
        )
    };
    if process.is_null() {
        return Err(io::Error::last_os_error());
    }

    let bytes = wide.len() * std::mem::size_of::<u16>();
    let remote = unsafe {
        VirtualAllocEx(
            process,
            std::ptr::null(),
            bytes,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        )
    };
    if remote.is_null() {
        let e = io::Error::last_os_error();
        unsafe { CloseHandle(process) };
        return Err(e);
    }

    let result = (|| -> io::Result<isize> {
        let mut written: usize = 0;
        if unsafe { WriteProcessMemory(process, remote, wide.as_ptr().cast(), bytes, &mut written) }
            == 0
        {
            return Err(io::Error::last_os_error());
        }

        let kernel32 = unsafe { GetModuleHandleW(to_wide("kernel32.dll").as_ptr()) };
        if kernel32.is_null() {
            return Err(io::Error::last_os_error());
        }
        let load_library = unsafe { GetProcAddress(kernel32, b"LoadLibraryW\0".as_ptr()) };
        let start: LPTHREAD_START_ROUTINE = unsafe {
            match load_library {
                Some(f) => std::mem::transmute_copy(&f),
                None => return Err(io::Error::last_os_error()),
            }
        };

        let thread = unsafe {
            CreateRemoteThread(
                process,
                std::ptr::null(),
                0,
                start,
                remote,
                0,
                std::ptr::null_mut(),
            )
        };
        if thread.is_null() {
            return Err(io::Error::last_os_error());
        }

        let wait = unsafe { WaitForSingleObject(thread, 10_000) };
        let mut module: u32 = 0;
        unsafe { GetExitCodeThread(thread, &mut module) };
        unsafe { CloseHandle(thread) };

        // WAIT_OBJECT_0 == 0; a truncated HMODULE is still non-zero on success,
        // and LoadLibraryW returns 0 on failure.
        if wait != 0 || module == 0 {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                format!(
                    "LoadLibraryW({}) in pid {} returned 0x{:x} (wait={})",
                    dll.display(),
                    pid,
                    module,
                    wait
                ),
            ));
        }
        Ok(module as isize)
    })();

    unsafe {
        VirtualFreeEx(process, remote, 0, MEM_RELEASE);
        CloseHandle(process);
    }
    result
}

/// Whether the vtty backend can run: its helper DLL must be locatable.
fn vtty_available() -> bool {
    spoof_dll_path().is_some()
}

// --- pty helper ---------------------------------------------------------
//
// A Cygwin/MSYS program cannot be given a usable console by a native process (see
// `is_cygwin_program`), and emulating one with winpty loses screen-level operations.
// Cygwin/MSYS *can* create real ptys, so a small helper that runs on that runtime does
// it for us: it forkpty()s the pane's command and relays the bytes over stdin/stdout.
const PTY_HELPER_ENV_VAR: &str = "ZELLIJ_PTY_HELPER";
const PTY_HELPER_NAME: &str = "zellij-pty-helper.exe";

/// Locate the pty helper: `ZELLIJ_PTY_HELPER`, next to zellij.exe, next to the MSYS
/// runtime that the panes will use, or on PATH.
fn pty_helper_path() -> Option<PathBuf> {
    if let Some(configured) = std::env::var_os(PTY_HELPER_ENV_VAR) {
        let configured = PathBuf::from(configured);
        if configured.is_file() {
            return Some(configured);
        }
        log::warn!(
            "{} is set to {}, which is not a file",
            PTY_HELPER_ENV_VAR,
            configured.display()
        );
    }
    if let Some(git_usr_bin) = git_usr_bin_dir() {
        let candidate = git_usr_bin.join(PTY_HELPER_NAME);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    dll_search_dirs()
        .into_iter()
        .map(|dir| dir.join(PTY_HELPER_NAME))
        .find(|candidate| candidate.is_file())
}

/// `<git installation>\usr\bin`, where the MSYS runtime and its programs live.
///
/// Derived from the values the shell that started zellij exports: `EXEPATH` is
/// `C:\Git\bin` and `MINGW_PREFIX` is `C:/Git/mingw64`, both one level below the root.
fn git_usr_bin_dir() -> Option<PathBuf> {
    for variable in ["EXEPATH", "MINGW_PREFIX", "MSYSTEM_PREFIX"] {
        let Ok(prefix) = std::env::var(variable) else {
            continue;
        };
        let Some(root) = PathBuf::from(prefix).parent().map(Path::to_path_buf) else {
            continue;
        };
        let candidate = root.join("usr").join("bin");
        if candidate.join("msys-2.0.dll").is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Per-pane state for the pty helper: the child's stdin pipe and the file its window
/// size is published in (the helper polls it and calls TIOCSWINSZ).
struct PtyHelperTerminal {
    input_write_handle: HANDLE,
    size_file: PathBuf,
}

unsafe impl Send for PtyHelperTerminal {}
unsafe impl Sync for PtyHelperTerminal {}

impl Drop for PtyHelperTerminal {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.input_write_handle);
        }
        let _ = std::fs::remove_file(&self.size_file);
    }
}

impl PtyHelperTerminal {
    fn set_size(&self, cols: u16, rows: u16) {
        // Written atomically-ish: the helper polls, so a short write race is fine, but a
        // partially written file would be parsed as garbage, hence the temp+rename.
        let temporary = self.size_file.with_extension("tmp");
        if std::fs::write(&temporary, format!("{} {}\n", rows, cols)).is_ok() {
            let _ = std::fs::rename(&temporary, &self.size_file);
        }
    }
}

/// Whether `exe` links the Cygwin/MSYS runtime (`msys-2.0.dll`, `cygwin1.dll`).
///
/// Those programs carry their own terminal layer and reach the console through the
/// imports of that runtime, which the loader only maps after `spoof.dll` has been
/// injected (a child created with `CREATE_SUSPENDED` is injected before its DLLs
/// are loaded). The IAT patch therefore never reaches them, the real console APIs
/// fail on the pane's pipes, and the child dies on its first read or write — a
/// git-bash pane exited with code 0 before printing anything. Such a child is given a
/// real pty by `zellij-pty-helper`, which runs on its own runtime (winpty, a console
/// emulation, is only the fallback).
fn is_cygwin_program(exe: &Path) -> bool {
    // Fast path: Git for Windows and MSYS2 keep the runtime next to their programs.
    if let Some(directory) = exe.parent() {
        if directory.join("msys-2.0.dll").is_file() || directory.join("cygwin1.dll").is_file() {
            return true;
        }
    }
    // Otherwise the runtime name is in the image's import directory; scanning the
    // bytes for it avoids parsing PE headers just to choose a backend.
    const RUNTIMES: [&[u8]; 2] = [b"msys-2.0.dll\0", b"cygwin1.dll\0"];
    // Import tables live near the start of the image; no need to read all of it.
    const SCAN_LIMIT: u64 = 4 * 1024 * 1024;
    let Ok(file) = std::fs::File::open(exe) else {
        return false;
    };
    let mut image = Vec::new();
    if file.take(SCAN_LIMIT).read_to_end(&mut image).is_err() {
        return false;
    }
    RUNTIMES.iter().any(|runtime| {
        image
            .windows(runtime.len())
            .any(|window| window == *runtime)
    })
}

/// Per-terminal vtty state. Dropping it unmaps the size view, closes the
/// size mapping, and closes the child's stdin pipe.
struct VttyTerminal {
    input_write_handle: HANDLE,
    size_map: HANDLE,
    size_view: MEMORY_MAPPED_VIEW_ADDRESS,
}

unsafe impl Send for VttyTerminal {}
unsafe impl Sync for VttyTerminal {}

impl Drop for VttyTerminal {
    fn drop(&mut self) {
        unsafe {
            if !self.size_view.Value.is_null() {
                UnmapViewOfFile(self.size_view);
            }
            if !self.size_map.is_null() {
                CloseHandle(self.size_map);
            }
            CloseHandle(self.input_write_handle);
        }
    }
}

impl VttyTerminal {
    /// Publish a new window size into the shared map the injected spoof.dll
    /// polls. Layout is two `i32` (cols, rows), written atomically per field.
    fn set_size(&self, cols: u16, rows: u16) {
        if self.size_view.Value.is_null() {
            return;
        }
        let fields = self.size_view.Value.cast::<i32>();
        unsafe {
            std::ptr::write_volatile(fields, cols as i32);
            std::ptr::write_volatile(fields.add(1), rows as i32);
        }
    }
}

/// Which backend owns a live terminal pane.
enum TerminalKind {
    ConPty(ConPtyTerminal),
    Winpty(WinptyTerminal),
    Vtty(VttyTerminal),
    PtyHelper(PtyHelperTerminal),
}

// ---------------------------------------------------------------------------
// Helper utilities
// ---------------------------------------------------------------------------

/// Encode a Rust string as null-terminated UTF-16.
fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// Quote a single argument per the `CommandLineToArgvW` convention.
///
/// Rules:
///   * n backslashes not followed by a quote are n literal backslashes.
///   * 2n backslashes followed by a quote produce n backslashes and a
///     delimiting quote.
///   * 2n+1 backslashes followed by a quote produce n backslashes and
///     a literal quote.
fn append_quoted_arg(cmdline: &mut String, arg: &str) {
    if !(arg.is_empty() || arg.contains(' ') || arg.contains('\t') || arg.contains('"')) {
        cmdline.push_str(arg);
        return;
    }
    cmdline.push('"');
    let mut backslashes: usize = 0;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                cmdline.push('\\');
            }
            backslashes = 0;
            cmdline.push('"');
        } else {
            for _ in 0..backslashes {
                cmdline.push('\\');
            }
            backslashes = 0;
            cmdline.push(ch);
        }
    }
    // Double any trailing backslashes so the closing quote still terminates
    // the argument rather than being escaped.
    for _ in 0..(backslashes * 2) {
        cmdline.push('\\');
    }
    cmdline.push('"');
}

/// Build a Windows command-line string from a `RunCommand`, following the
/// `CommandLineToArgvW` quoting convention.
fn build_command_line_string(cmd: &RunCommand) -> String {
    let mut cmdline = String::new();

    // Executable — always quote to handle spaces in paths.
    let exe = cmd.command.to_string_lossy();
    cmdline.push('"');
    cmdline.push_str(&exe);
    cmdline.push('"');

    for arg in &cmd.args {
        cmdline.push(' ');
        append_quoted_arg(&mut cmdline, arg);
    }

    cmdline
}

fn build_command_line(cmd: &RunCommand) -> Vec<u16> {
    to_wide(&build_command_line_string(cmd))
}

/// Build a UTF-16 environment block (each entry `KEY=VALUE\0`, terminated by
/// an extra `\0`) from the current process environment, adding
/// `ZELLIJ_PANE_ID` and any `extra` entries (which win over the inherited
/// environment and `pane_env`).
fn build_environment_block(
    terminal_id: u32,
    pane_env: &PaneEnv,
    extra: &[(&str, String)],
) -> Vec<u16> {
    let mut variables: BTreeMap<String, String> = std::env::vars()
        .filter(|(key, _)| !key.eq_ignore_ascii_case("ZELLIJ_PANE_ID"))
        .collect();
    for (key, value) in pane_env {
        variables.retain(|existing, _| !existing.eq_ignore_ascii_case(key));
        if let Some(value) = value {
            variables.insert(key.clone(), value.clone());
        }
    }
    for (key, value) in extra {
        variables.retain(|existing, _| !existing.eq_ignore_ascii_case(key));
        variables.insert((*key).to_owned(), value.clone());
    }
    let mut block: Vec<u16> = Vec::new();
    for (key, value) in variables {
        let entry = format!("{}={}", key, value);
        block.extend(OsStr::new(&entry).encode_wide());
        block.push(0);
    }
    let pane_entry = format!("ZELLIJ_PANE_ID={}", terminal_id);
    block.extend(OsStr::new(&pane_entry).encode_wide());
    block.push(0);
    block.push(0); // double-null terminator
    block
}

/// Create an overlapped named-pipe pair for a pty's output.
///
/// Returns `(server_read_handle, client_write_handle)` where the server
/// (read) end has `FILE_FLAG_OVERLAPPED` for IOCP and the client (write) end
/// is synchronous. When `client_inheritable` is set the write end is marked
/// inheritable so a spawned child can adopt it as its stdout (vtty backend).
fn create_overlapped_output_pipe(
    terminal_id: u32,
    client_inheritable: bool,
) -> io::Result<(HANDLE, HANDLE)> {
    let seq = PIPE_SEQ.fetch_add(1, Ordering::Relaxed);
    let name = format!(
        r"\\.\pipe\zellij-pty-{}-{}-{}",
        std::process::id(),
        terminal_id,
        seq
    );
    let wide_name = to_wide(&name);
    let private = zellij_utils::pipe_access::PrivateAttributes::new()?;
    let attributes = private.attributes();

    let server = unsafe {
        CreateNamedPipeW(
            wide_name.as_ptr(),
            PIPE_ACCESS_INBOUND | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,     // max instances
            0,     // out buffer (we only read)
            65536, // in buffer
            0,     // default timeout
            &attributes,
        )
    };
    if server == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }

    let client_attrs = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: std::ptr::null_mut(),
        bInheritHandle: if client_inheritable { 1 } else { 0 },
    };
    let client = unsafe {
        CreateFileW(
            wide_name.as_ptr(),
            GENERIC_WRITE,
            0, // no sharing
            if client_inheritable {
                &client_attrs
            } else {
                std::ptr::null()
            },
            OPEN_EXISTING,        // pipe already exists
            0,                    // synchronous
            std::ptr::null_mut(), // no template
        )
    };
    if client == INVALID_HANDLE_VALUE {
        unsafe { CloseHandle(server) };
        return Err(io::Error::last_os_error());
    }

    Ok((server, client))
}

/// Create a ConPTY pseudo console of the given size attached to the provided
/// pipes.
fn create_conpty(
    cols: u16,
    rows: u16,
    input_read: HANDLE,
    output_write: HANDLE,
) -> io::Result<HPCON> {
    let size = COORD {
        X: cols as i16,
        Y: rows as i16,
    };
    conpty_api().create(size, input_read, output_write)
}

/// Spawn a child process attached to the given ConPTY.
///
/// Returns `(process_handle, thread_handle, child_pid)`.
fn spawn_child_process(
    hpcon: HPCON,
    cmd: &RunCommand,
    terminal_id: u32,
    pane_env: &PaneEnv,
) -> io::Result<(HANDLE, HANDLE, u32)> {
    // --- proc thread attribute list ---
    let mut attr_size: usize = 0;
    unsafe {
        InitializeProcThreadAttributeList(std::ptr::null_mut(), 1, 0, &mut attr_size);
    }
    let mut attr_buf = vec![0u8; attr_size];
    let attr_list = attr_buf.as_mut_ptr().cast();

    if unsafe { InitializeProcThreadAttributeList(attr_list, 1, 0, &mut attr_size) } == 0 {
        return Err(io::Error::last_os_error());
    }

    // N.B. For PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, lpValue is the HPCON
    // value itself (not a pointer to it). In C, HPCON is `void*` so passing
    // it directly as PVOID is natural. In Rust, HPCON is `isize`, so we cast
    // the value to a pointer. This matches the Microsoft ConPTY sample.
    // See: https://github.com/microsoft/terminal/issues/6705
    if unsafe {
        UpdateProcThreadAttribute(
            attr_list,
            0,
            PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE,
            hpcon as *const core::ffi::c_void,
            std::mem::size_of::<HPCON>(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    } == 0
    {
        unsafe { DeleteProcThreadAttributeList(attr_list) };
        return Err(io::Error::last_os_error());
    }

    // --- startup info ---
    let mut si: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
    si.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
    // Null standard handles make the child use the pseudo console. Without this flag a child
    // takes the server's own standard handles whenever those are redirected (as they are when
    // the server is started without a console), and a shell reading a NUL stdin exits at once.
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si.lpAttributeList = attr_list;

    // --- command line & environment ---
    let mut cmd_line = build_command_line(cmd);
    let env_block = build_environment_block(terminal_id, pane_env, &[]);

    let cwd: Option<Vec<u16>> = cmd.cwd.as_ref().and_then(|p| {
        if p.exists() && p.is_dir() {
            Some(to_wide(&p.to_string_lossy()))
        } else {
            log::error!(
                "CWD for new pane '{}' does not exist or is not a directory",
                p.display()
            );
            None
        }
    });
    let cwd_ptr = cwd.as_ref().map_or(std::ptr::null(), |v| v.as_ptr());

    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };

    let ok = unsafe {
        CreateProcessW(
            std::ptr::null(),      // lpApplicationName
            cmd_line.as_mut_ptr(), // lpCommandLine (mutable)
            std::ptr::null(),      // lpProcessAttributes
            std::ptr::null(),      // lpThreadAttributes
            0,                     // bInheritHandles = FALSE
            EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT,
            env_block.as_ptr().cast(),              // lpEnvironment
            cwd_ptr,                                // lpCurrentDirectory
            &si.StartupInfo as *const STARTUPINFOW, // lpStartupInfo
            &mut pi,                                // lpProcessInformation
        )
    };

    unsafe { DeleteProcThreadAttributeList(attr_list) };

    if ok == 0 {
        return Err(io::Error::last_os_error());
    }

    Ok((pi.hProcess, pi.hThread, pi.dwProcessId))
}

fn terminate_process(pid: u32) -> std::result::Result<(), std::io::Error> {
    unsafe {
        let handle = OpenProcess(PROCESS_TERMINATE, 0, pid);
        if handle.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        let ok = TerminateProcess(handle, 1);
        CloseHandle(handle);
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// WindowsPtyBackend
// ---------------------------------------------------------------------------

/// Windows PTY backend: native ConPTY on Windows 10 1809+, winpty on older
/// Windows (7/8/8.1), selected per spawn.
#[derive(Clone)]
pub(crate) struct WindowsPtyBackend {
    terminals: Arc<Mutex<BTreeMap<u32, Option<TerminalKind>>>>,
    next_terminal_id_counter: Arc<AtomicU32>,
}

impl WindowsPtyBackend {
    pub fn new() -> Result<Self, io::Error> {
        Ok(Self {
            terminals: Arc::new(Mutex::new(BTreeMap::new())),
            next_terminal_id_counter: Arc::new(AtomicU32::new(0)),
        })
    }

    /// Core spawn logic — creates ConPTY, spawns child, sets up exit monitor.
    fn do_spawn_conpty(
        &self,
        cmd: RunCommand,
        quit_cb: Box<dyn Fn(PaneId, Option<i32>, RunCommand) + Send>,
        terminal_id: u32,
        pane_env: &PaneEnv,
    ) -> Result<(Box<dyn AsyncReader>, u32)> {
        let err_context = |c: &RunCommand| {
            format!(
                "failed to spawn terminal for '{}'",
                c.command.to_string_lossy()
            )
        };

        // 1. Output pipe pair (named, overlapped read end for IOCP)
        let (output_read, output_write) =
            create_overlapped_output_pipe(terminal_id, false).with_context(|| err_context(&cmd))?;

        // 2. Input pipe pair (anonymous, both synchronous)
        let mut input_read: HANDLE = std::ptr::null_mut();
        let mut input_write: HANDLE = std::ptr::null_mut();
        if unsafe { CreatePipe(&mut input_read, &mut input_write, std::ptr::null(), 0) } == 0 {
            unsafe {
                CloseHandle(output_read);
                CloseHandle(output_write);
            }
            return Err(io::Error::last_os_error()).with_context(|| err_context(&cmd));
        }

        // 3. Create pseudo console
        let hpcon = match create_conpty(80, 24, input_read, output_write) {
            Ok(h) => h,
            Err(e) => {
                unsafe {
                    CloseHandle(output_read);
                    CloseHandle(output_write);
                    CloseHandle(input_read);
                    CloseHandle(input_write);
                }
                return Err(e).with_context(|| err_context(&cmd));
            },
        };

        // 4. ConPTY duplicated the pipe ends it needs; close our copies.
        unsafe {
            CloseHandle(input_read);
            CloseHandle(output_write);
        }

        // 5. Spawn child process
        let (process_handle, thread_handle, child_pid) =
            match spawn_child_process(hpcon, &cmd, terminal_id, pane_env) {
                Ok(r) => r,
                Err(e) => {
                    unsafe {
                        conpty_api().close(hpcon);
                        CloseHandle(input_write);
                        CloseHandle(output_read);
                    }
                    return Err(e).with_context(|| err_context(&cmd));
                },
            };

        // Thread handle is not needed after spawn.
        unsafe { CloseHandle(thread_handle) };

        // 6. Store per-terminal state
        self.terminals.lock().unwrap().insert(
            terminal_id,
            Some(TerminalKind::ConPty(ConPtyTerminal {
                hpcon,
                input_write_handle: input_write,
            })),
        );

        // 7. Exit-monitoring thread (zero CPU — spends all time in kernel wait)
        // Pass the HANDLE through as `usize` because raw pointers are not
        // Send. Windows OS handles are safe to use cross-thread.
        let cmd_for_monitor = cmd.clone();
        let process_handle_addr = process_handle as usize;
        std::thread::spawn(move || {
            let process_handle = process_handle_addr as HANDLE;
            let exit_code = unsafe {
                WaitForSingleObject(process_handle, INFINITE);
                let mut code: u32 = 0;
                GetExitCodeProcess(process_handle, &mut code);
                CloseHandle(process_handle);
                code
            };
            quit_cb(
                PaneId::Terminal(terminal_id),
                Some(exit_code as i32),
                cmd_for_monitor,
            );
        });

        // 8. Wrap the output read handle in an async reader
        let owned = unsafe { OwnedHandle::from_raw_handle(output_read as *mut core::ffi::c_void) };
        let reader = Box::new(ConPtyAsyncReader::new(owned)) as Box<dyn AsyncReader>;

        Ok((reader, child_pid))
    }

    /// Winpty fallback for Windows versions without ConPTY (7/8/8.1). Opens a
    /// winpty terminal, spawns the child inside it, and wires the conin/conout
    /// pipes to the same async reader / stdin path the ConPTY backend uses.
    fn do_spawn_winpty(
        &self,
        cmd: RunCommand,
        quit_cb: Box<dyn Fn(PaneId, Option<i32>, RunCommand) + Send>,
        terminal_id: u32,
        pane_env: &PaneEnv,
    ) -> Result<(Box<dyn AsyncReader>, u32)> {
        let api = winpty_api().ok_or_else(|| {
            anyhow!(
                "no pseudoconsole backend available: this Windows version has neither ConPTY \
                 (Windows 10 1809+) nor winpty ({}). Install winpty, e.g. alongside Git for \
                 Windows, and put it on PATH or set {}.",
                WINPTY_DLL_NAME,
                WINPTY_DLL_ENV_VAR
            )
        })?;
        let err_context = |c: &RunCommand| {
            format!(
                "failed to spawn terminal for '{}'",
                c.command.to_string_lossy()
            )
        };

        unsafe {
            let mut err: *mut c_void = std::ptr::null_mut();
            let cfg = (api.config_new)(WINPTY_FLAG_COLOR_ESCAPES, &mut err);
            if cfg.is_null() {
                return Err(anyhow!(
                    "winpty_config_new failed: {}",
                    api.error_string(err)
                ))
                .with_context(|| err_context(&cmd));
            }
            (api.config_set_initial_size)(cfg, 80, 24);
            let wp = (api.open)(cfg, &mut err);
            (api.config_free)(cfg);
            if wp.is_null() {
                return Err(anyhow!("winpty_open failed: {}", api.error_string(err)))
                    .with_context(|| err_context(&cmd));
            }

            // Open the child's stdin (conin) and the console output (conout).
            // conout is overlapped so tokio can drive it through IOCP.
            let conin_name = (api.conin_name)(wp);
            let conout_name = (api.conout_name)(wp);
            let conin = CreateFileW(
                conin_name,
                GENERIC_WRITE,
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            );
            let conout = CreateFileW(
                conout_name,
                GENERIC_READ,
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED,
                std::ptr::null_mut(),
            );
            if conin == INVALID_HANDLE_VALUE || conout == INVALID_HANDLE_VALUE {
                if conin != INVALID_HANDLE_VALUE {
                    CloseHandle(conin);
                }
                if conout != INVALID_HANDLE_VALUE {
                    CloseHandle(conout);
                }
                (api.free)(wp);
                return Err(io::Error::last_os_error()).with_context(|| err_context(&cmd));
            }

            // Build command line / environment / cwd.
            let mut cmd_line = build_command_line(&cmd);
            let env_block = build_environment_block(terminal_id, pane_env, &[]);
            let cwd: Option<Vec<u16>> = cmd.cwd.as_ref().and_then(|p| {
                if p.exists() && p.is_dir() {
                    Some(to_wide(&p.to_string_lossy()))
                } else {
                    log::error!(
                        "CWD for new pane '{}' does not exist or is not a directory",
                        p.display()
                    );
                    None
                }
            });
            let cwd_ptr = cwd.as_ref().map_or(std::ptr::null(), |v| v.as_ptr());

            let scfg = (api.spawn_config_new)(
                WINPTY_SPAWN_FLAG_AUTO_SHUTDOWN,
                std::ptr::null(), // appname (derive from cmdline)
                cmd_line.as_mut_ptr(),
                cwd_ptr,
                env_block.as_ptr().cast(),
                &mut err,
            );
            if scfg.is_null() {
                CloseHandle(conin);
                CloseHandle(conout);
                (api.free)(wp);
                return Err(anyhow!(
                    "winpty_spawn_config_new failed: {}",
                    api.error_string(err)
                ))
                .with_context(|| err_context(&cmd));
            }

            let mut process_handle: HANDLE = std::ptr::null_mut();
            let mut thread_handle: HANDLE = std::ptr::null_mut();
            let mut child_pid: u32 = 0;
            let ok = (api.spawn)(
                wp,
                scfg,
                &mut process_handle,
                &mut thread_handle,
                &mut child_pid,
                &mut err,
            );
            (api.spawn_config_free)(scfg);
            if ok == 0 {
                let message = api.error_string(err);
                CloseHandle(conin);
                CloseHandle(conout);
                (api.free)(wp);
                return Err(anyhow!("winpty_spawn failed: {}", message))
                    .with_context(|| err_context(&cmd));
            }
            if !thread_handle.is_null() {
                CloseHandle(thread_handle);
            }
            let real_pid = GetProcessId(process_handle);
            if real_pid != 0 {
                child_pid = real_pid;
            }

            self.terminals.lock().unwrap().insert(
                terminal_id,
                Some(TerminalKind::Winpty(WinptyTerminal {
                    wp,
                    input_write_handle: conin,
                })),
            );

            // Exit-monitoring thread.
            let cmd_for_monitor = cmd.clone();
            let process_handle_addr = process_handle as usize;
            std::thread::spawn(move || {
                let process_handle = process_handle_addr as HANDLE;
                let exit_code = {
                    WaitForSingleObject(process_handle, INFINITE);
                    let mut code: u32 = 0;
                    GetExitCodeProcess(process_handle, &mut code);
                    CloseHandle(process_handle);
                    code
                };
                log::info!(
                    "winpty: pane terminal {} (pid {}) exited with code {}",
                    terminal_id,
                    child_pid,
                    exit_code as i32
                );
                quit_cb(
                    PaneId::Terminal(terminal_id),
                    Some(exit_code as i32),
                    cmd_for_monitor,
                );
            });

            let owned = OwnedHandle::from_raw_handle(conout as *mut c_void);
            let reader = Box::new(WinptyAsyncReader::new(owned)) as Box<dyn AsyncReader>;

            Ok((reader, child_pid))
        }
    }

    /// vtty backend: spawn the child on raw pipes and inject `spoof.dll` so
    /// those pipes masquerade as a console. Selected on Windows versions
    /// without ConPTY when spoof.dll is available; preferred over winpty there
    /// because it preserves raw byte traffic (bracketed paste, terminal
    /// replies, resize) instead of re-encoding into console key events.
    fn do_spawn_vtty(
        &self,
        cmd: RunCommand,
        quit_cb: Box<dyn Fn(PaneId, Option<i32>, RunCommand) + Send>,
        terminal_id: u32,
        pane_env: &PaneEnv,
    ) -> Result<(Box<dyn AsyncReader>, u32)> {
        let dll = spoof_dll_path().ok_or_else(|| {
            anyhow!(
                "spoof.dll not found; set {} or place it next to zellij.exe",
                SPOOF_DLL_ENV_VAR
            )
        })?;
        log::info!(
            "Windows pseudoconsole: ConPTY is unavailable on this Windows version, using vtty \
             with {}.",
            dll.display()
        );
        let err_context = |c: &RunCommand| {
            format!(
                "failed to spawn terminal for '{}'",
                c.command.to_string_lossy()
            )
        };

        // Initial geometry. zellij calls set_terminal_size almost immediately
        // after spawn, which updates the shared map.
        let (init_cols, init_rows): (u16, u16) = (80, 24);

        // 1. Output pipe pair. The write end must be inheritable by the child;
        //    the server (read) end stays parent-only.
        let (output_read, output_write) = match create_overlapped_output_pipe(terminal_id, true) {
            Ok(pair) => pair,
            Err(e) => return Err(e).with_context(|| err_context(&cmd)),
        };
        // Inheritable-ness of the server end is irrelevant (it is created
        // non-inheritable), but be explicit.
        unsafe { SetHandleInformation(output_read, HANDLE_FLAG_INHERIT, 0) };

        // 2. Input pipe pair. Create both inheritable, then clear the inherit
        //    bit on the parent's write end.
        let sa_inherit = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: std::ptr::null_mut(),
            bInheritHandle: 1,
        };
        let mut input_read: HANDLE = std::ptr::null_mut();
        let mut input_write: HANDLE = std::ptr::null_mut();
        if unsafe { CreatePipe(&mut input_read, &mut input_write, &sa_inherit, 0) } == 0 {
            unsafe {
                CloseHandle(output_read);
                CloseHandle(output_write);
            }
            return Err(io::Error::last_os_error()).with_context(|| err_context(&cmd));
        }
        unsafe { SetHandleInformation(input_write, HANDLE_FLAG_INHERIT, 0) };

        // 3. Proc thread attribute list whitelisting exactly the two child
        //    handles, so no other inheritable handle in the server leaks in.
        let mut attr_size: usize = 0;
        unsafe {
            InitializeProcThreadAttributeList(std::ptr::null_mut(), 1, 0, &mut attr_size);
        }
        let mut attr_buf = vec![0u8; attr_size];
        let attr_list = attr_buf.as_mut_ptr().cast();
        if unsafe { InitializeProcThreadAttributeList(attr_list, 1, 0, &mut attr_size) } == 0 {
            unsafe {
                CloseHandle(output_read);
                CloseHandle(output_write);
                CloseHandle(input_read);
                CloseHandle(input_write);
            }
            return Err(io::Error::last_os_error()).with_context(|| err_context(&cmd));
        }
        let child_handles: [HANDLE; 2] = [input_read, output_write];
        if unsafe {
            UpdateProcThreadAttribute(
                attr_list,
                0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                child_handles.as_ptr().cast(),
                std::mem::size_of_val(&child_handles),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        } == 0
        {
            unsafe {
                DeleteProcThreadAttributeList(attr_list);
                CloseHandle(output_read);
                CloseHandle(output_write);
                CloseHandle(input_read);
                CloseHandle(input_write);
            }
            return Err(io::Error::last_os_error()).with_context(|| err_context(&cmd));
        }

        // 4. Startup info: child's std streams are the pipes.
        let mut si: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
        si.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
        si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        si.StartupInfo.hStdInput = input_read;
        si.StartupInfo.hStdOutput = output_write;
        si.StartupInfo.hStdError = output_write;
        si.lpAttributeList = attr_list;

        // 5. Command line / environment (authoritative COLUMNS/LINES seed so
        //    spoof.dll reports a sane size before the shared map is opened).
        let mut cmd_line = build_command_line(&cmd);
        let extra_env = [
            ("COLUMNS", init_cols.to_string()),
            ("LINES", init_rows.to_string()),
        ];
        let env_block = build_environment_block(terminal_id, pane_env, &extra_env);

        let cwd: Option<Vec<u16>> = cmd.cwd.as_ref().and_then(|p| {
            if p.exists() && p.is_dir() {
                Some(to_wide(&p.to_string_lossy()))
            } else {
                log::error!(
                    "CWD for new pane '{}' does not exist or is not a directory",
                    p.display()
                );
                None
            }
        });
        let cwd_ptr = cwd.as_ref().map_or(std::ptr::null(), |v| v.as_ptr());

        // 6. Create the child suspended so spoof.dll / the size map are in
        //    place before it runs.
        let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
        let ok = unsafe {
            CreateProcessW(
                std::ptr::null(),
                cmd_line.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                1, // bInheritHandles = TRUE (filtered by the handle list)
                EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | CREATE_SUSPENDED,
                env_block.as_ptr().cast(),
                cwd_ptr,
                &si.StartupInfo as *const STARTUPINFOW,
                &mut pi,
            )
        };
        unsafe { DeleteProcThreadAttributeList(attr_list) };
        if ok == 0 {
            let e = io::Error::last_os_error();
            unsafe {
                CloseHandle(output_read);
                CloseHandle(output_write);
                CloseHandle(input_read);
                CloseHandle(input_write);
            }
            return Err(e).with_context(|| err_context(&cmd));
        }

        let child_pid = pi.dwProcessId;
        // Parent no longer needs the child's ends.
        unsafe {
            CloseHandle(input_read);
            CloseHandle(output_write);
        }

        // 7. Shared size map, created before resuming so spoof.dll can never
        //    race ahead of it.
        let map_name = to_wide(&vtty_size_map_name(child_pid));
        let size_map = unsafe {
            CreateFileMappingW(
                INVALID_HANDLE_VALUE,
                std::ptr::null(),
                PAGE_READWRITE,
                0,
                16,
                map_name.as_ptr(),
            )
        };
        let mut size_view = MEMORY_MAPPED_VIEW_ADDRESS {
            Value: std::ptr::null_mut(),
        };
        if !size_map.is_null() {
            size_view = unsafe { MapViewOfFile(size_map, FILE_MAP_ALL_ACCESS, 0, 0, 16) };
            if !size_view.Value.is_null() {
                let fields = size_view.Value.cast::<i32>();
                unsafe {
                    std::ptr::write_volatile(fields, init_cols as i32);
                    std::ptr::write_volatile(fields.add(1), init_rows as i32);
                }
            }
        }
        if size_view.Value.is_null() {
            log::warn!(
                "vtty: could not create/open size map for pid {}: {}",
                child_pid,
                io::Error::last_os_error()
            );
            unsafe {
                if !size_map.is_null() {
                    CloseHandle(size_map);
                }
                CloseHandle(input_write);
                CloseHandle(output_read);
                TerminateProcess(pi.hProcess, 1);
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            }
            return Err(anyhow!("failed to set up pane size map"))
                .with_context(|| err_context(&cmd));
        }

        // 8. Inject spoof.dll while the child is suspended.
        if let Err(e) = inject_dll(child_pid, &dll) {
            log::error!(
                "vtty: failed to inject {} into pid {}: {}",
                dll.display(),
                child_pid,
                e
            );
            unsafe {
                UnmapViewOfFile(size_view);
                CloseHandle(size_map);
                CloseHandle(input_write);
                CloseHandle(output_read);
                TerminateProcess(pi.hProcess, 1);
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            }
            return Err(anyhow!("failed to inject spoof.dll: {}", e))
                .with_context(|| err_context(&cmd));
        }

        // 9. Let the child run.
        unsafe {
            ResumeThread(pi.hThread);
            CloseHandle(pi.hThread);
        }

        // 10. Store per-terminal state.
        self.terminals.lock().unwrap().insert(
            terminal_id,
            Some(TerminalKind::Vtty(VttyTerminal {
                input_write_handle: input_write,
                size_map,
                size_view,
            })),
        );

        // 11. Exit-monitor thread (mirrors the ConPTY/winpty backends).
        let cmd_for_monitor = cmd.clone();
        let process_handle_addr = pi.hProcess as usize;
        std::thread::spawn(move || {
            let process_handle = process_handle_addr as HANDLE;
            let exit_code = unsafe {
                WaitForSingleObject(process_handle, INFINITE);
                let mut code: u32 = 0;
                GetExitCodeProcess(process_handle, &mut code);
                CloseHandle(process_handle);
                code
            };
            log::info!(
                "vtty: pane terminal {} (pid {}) exited with code {}",
                terminal_id,
                child_pid,
                exit_code as i32
            );
            quit_cb(
                PaneId::Terminal(terminal_id),
                Some(exit_code as i32),
                cmd_for_monitor,
            );
        });

        let owned = unsafe { OwnedHandle::from_raw_handle(output_read as *mut core::ffi::c_void) };
        let reader = Box::new(ConPtyAsyncReader::new(owned)) as Box<dyn AsyncReader>;
        Ok((reader, child_pid))
    }

    /// pty helper backend: give a Cygwin/MSYS child a real pty.
    ///
    /// The helper itself runs on the MSYS runtime, so the pane's program (git-bash, ls,
    /// vim, ...) gets a genuine tty — isatty, termios, SIGWINCH, and VT sequences that
    /// reach zellij untouched, with no console emulation in between. It relays bytes
    /// between the pty master and the pipes we hand it, and polls a small file for
    /// window size changes.
    fn do_spawn_pty_helper(
        &self,
        cmd: RunCommand,
        quit_cb: Box<dyn Fn(PaneId, Option<i32>, RunCommand) + Send>,
        terminal_id: u32,
        pane_env: &PaneEnv,
    ) -> Result<(Box<dyn AsyncReader>, u32)> {
        let helper = pty_helper_path().ok_or_else(|| {
            anyhow!(
                "no pty helper found: put {} next to the MSYS runtime ({}), or point {} at \
                 it",
                PTY_HELPER_NAME,
                git_usr_bin_dir()
                    .map(|dir| dir.display().to_string())
                    .unwrap_or_else(|| "<git>\\usr\\bin".to_owned()),
                PTY_HELPER_ENV_VAR
            )
        })?;
        log::info!(
            "Windows pseudoconsole: '{}' links the Cygwin/MSYS runtime, so it gets a real \
             pty through {}.",
            cmd.command.display(),
            helper.display()
        );
        let err_context = |c: &RunCommand| {
            format!(
                "failed to spawn terminal for '{}'",
                c.command.to_string_lossy()
            )
        };
        // The real geometry arrives through set_terminal_size right after the spawn.
        let (init_cols, init_rows): (u16, u16) = (80, 24);

        let (output_read, output_write) = match create_overlapped_output_pipe(terminal_id, true) {
            Ok(pair) => pair,
            Err(e) => return Err(e).with_context(|| err_context(&cmd)),
        };
        unsafe { SetHandleInformation(output_read, HANDLE_FLAG_INHERIT, 0) };

        let sa_inherit = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: std::ptr::null_mut(),
            bInheritHandle: 1,
        };
        let mut input_read: HANDLE = std::ptr::null_mut();
        let mut input_write: HANDLE = std::ptr::null_mut();
        if unsafe { CreatePipe(&mut input_read, &mut input_write, &sa_inherit, 0) } == 0 {
            unsafe {
                CloseHandle(output_read);
                CloseHandle(output_write);
            }
            return Err(io::Error::last_os_error()).with_context(|| err_context(&cmd));
        }
        unsafe { SetHandleInformation(input_write, HANDLE_FLAG_INHERIT, 0) };

        let mut attr_size: usize = 0;
        unsafe {
            InitializeProcThreadAttributeList(std::ptr::null_mut(), 1, 0, &mut attr_size);
        }
        let mut attr_buf = vec![0u8; attr_size];
        let attr_list = attr_buf.as_mut_ptr().cast();
        if unsafe { InitializeProcThreadAttributeList(attr_list, 1, 0, &mut attr_size) } == 0 {
            unsafe {
                CloseHandle(output_read);
                CloseHandle(output_write);
                CloseHandle(input_read);
                CloseHandle(input_write);
            }
            return Err(io::Error::last_os_error()).with_context(|| err_context(&cmd));
        }
        let child_handles: [HANDLE; 2] = [input_read, output_write];
        if unsafe {
            UpdateProcThreadAttribute(
                attr_list,
                0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                child_handles.as_ptr().cast(),
                std::mem::size_of_val(&child_handles),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        } == 0
        {
            unsafe {
                DeleteProcThreadAttributeList(attr_list);
                CloseHandle(output_read);
                CloseHandle(output_write);
                CloseHandle(input_read);
                CloseHandle(input_write);
            }
            return Err(io::Error::last_os_error()).with_context(|| err_context(&cmd));
        }

        let mut si: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
        si.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
        si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        si.StartupInfo.hStdInput = input_read;
        si.StartupInfo.hStdOutput = output_write;
        si.StartupInfo.hStdError = output_write;
        si.lpAttributeList = attr_list;

        let size_file = std::env::temp_dir().join(format!(
            "zellij-pane-size-{}-{}.txt",
            std::process::id(),
            terminal_id
        ));
        let _ = std::fs::write(&size_file, format!("{} {}\n", init_rows, init_cols));

        let extra_env = [
            ("COLUMNS", init_cols.to_string()),
            ("LINES", init_rows.to_string()),
            ("PTY_SIZE_FILE", size_file.display().to_string()),
        ];
        let env_block = build_environment_block(terminal_id, pane_env, &extra_env);
        let mut cmd_line = to_wide(&format!(
            "\"{}\" --size {}x{} -- {}",
            helper.display(),
            init_cols,
            init_rows,
            build_command_line_string(&cmd)
        ));

        let cwd: Option<Vec<u16>> = cmd.cwd.as_ref().and_then(|p| {
            if p.exists() && p.is_dir() {
                Some(to_wide(&p.to_string_lossy()))
            } else {
                None
            }
        });
        let cwd_ptr = cwd.as_ref().map_or(std::ptr::null(), |v| v.as_ptr());

        let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
        let ok = unsafe {
            CreateProcessW(
                std::ptr::null(),
                cmd_line.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                1,
                EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT,
                env_block.as_ptr().cast(),
                cwd_ptr,
                &si.StartupInfo as *const STARTUPINFOW,
                &mut pi,
            )
        };
        unsafe { DeleteProcThreadAttributeList(attr_list) };
        if ok == 0 {
            let e = io::Error::last_os_error();
            unsafe {
                CloseHandle(output_read);
                CloseHandle(output_write);
                CloseHandle(input_read);
                CloseHandle(input_write);
            }
            let _ = std::fs::remove_file(&size_file);
            return Err(e).with_context(|| err_context(&cmd));
        }
        unsafe {
            CloseHandle(input_read);
            CloseHandle(output_write);
            CloseHandle(pi.hThread);
        }

        self.terminals.lock().unwrap().insert(
            terminal_id,
            Some(TerminalKind::PtyHelper(PtyHelperTerminal {
                input_write_handle: input_write,
                size_file,
            })),
        );

        let cmd_for_monitor = cmd.clone();
        let helper_pid = pi.dwProcessId;
        let process_handle_addr = pi.hProcess as usize;
        std::thread::spawn(move || {
            let process_handle = process_handle_addr as HANDLE;
            let exit_code = unsafe {
                WaitForSingleObject(process_handle, INFINITE);
                let mut code: u32 = 0;
                GetExitCodeProcess(process_handle, &mut code);
                CloseHandle(process_handle);
                code
            };
            log::info!(
                "pty-helper: pane terminal {} (helper pid {}) exited with code {}",
                terminal_id,
                helper_pid,
                exit_code as i32
            );
            quit_cb(
                PaneId::Terminal(terminal_id),
                Some(exit_code as i32),
                cmd_for_monitor,
            );
        });

        let owned = unsafe { OwnedHandle::from_raw_handle(output_read as *mut core::ffi::c_void) };
        let reader = Box::new(ConPtyAsyncReader::new(owned)) as Box<dyn AsyncReader>;
        Ok((reader, helper_pid))
    }

    /// Spawn a terminal using whichever pseudoconsole backend this Windows
    /// version supports.
    fn do_spawn(
        &self,
        cmd: RunCommand,
        quit_cb: Box<dyn Fn(PaneId, Option<i32>, RunCommand) + Send>,
        terminal_id: u32,
        pane_env: &PaneEnv,
    ) -> Result<(Box<dyn AsyncReader>, u32)> {
        if conpty_api().is_available() {
            self.do_spawn_conpty(cmd, quit_cb, terminal_id, pane_env)
        } else if is_cygwin_program(&cmd.command) {
            // Cygwin/MSYS programs need a real pty: their console cannot be faked from a
            // native process (see `is_cygwin_program`), and winpty merely mirrors a
            // console screen. The helper runs on their runtime and provides one.
            if pty_helper_path().is_some() {
                self.do_spawn_pty_helper(cmd, quit_cb, terminal_id, pane_env)
            } else if winpty_api().is_some() {
                log::info!(
                    "Windows pseudoconsole: '{}' links the Cygwin/MSYS runtime and {} was \
                     not found, falling back to winpty (a console emulation, so screen-level \
                     operations such as `clear` will not work). Build it with \
                     zellij-server/win/pty-helper/build.sh or set {}.",
                    cmd.command.display(),
                    PTY_HELPER_NAME,
                    PTY_HELPER_ENV_VAR
                );
                self.do_spawn_winpty(cmd, quit_cb, terminal_id, pane_env)
            } else {
                log::warn!(
                    "Windows pseudoconsole: '{}' links the Cygwin/MSYS runtime, which cannot \
                     see the pane's pipes as a console, and neither {} nor {} is available; \
                     the pane will most likely exit immediately.",
                    cmd.command.display(),
                    PTY_HELPER_NAME,
                    WINPTY_DLL_NAME
                );
                self.do_spawn_vtty(cmd, quit_cb, terminal_id, pane_env)
            }
        } else if vtty_available() {
            if is_cygwin_program(&cmd.command) {
                log::warn!(
                    "Windows pseudoconsole: '{}' links the Cygwin/MSYS runtime, which cannot see \
                     the pane's pipes as a console, and winpty is not available to give it a real \
                     one; the pane will most likely exit immediately. Put {} next to zellij.exe or \
                     set {} to its path.",
                    cmd.command.display(),
                    WINPTY_DLL_NAME,
                    WINPTY_DLL_ENV_VAR
                );
            }
            log::info!(
                "Windows pseudoconsole: spawning '{}' with vtty.",
                cmd.command.display()
            );
            self.do_spawn_vtty(cmd, quit_cb, terminal_id, pane_env)
        } else {
            self.do_spawn_winpty(cmd, quit_cb, terminal_id, pane_env)
        }
    }

    pub fn spawn_terminal(
        &self,
        mut cmd: RunCommand,
        failover_cmd: Option<RunCommand>,
        quit_cb: Box<dyn Fn(PaneId, Option<i32>, RunCommand) + Send>,
        terminal_id: u32,
        pane_env: &PaneEnv,
    ) -> Result<(Box<dyn AsyncReader>, u32)> {
        if let Some(resolved) = resolve_command(&cmd, pane_env) {
            cmd.command = resolved;
            return self.do_spawn(cmd, quit_cb, terminal_id, pane_env);
        }
        log::warn!(
            "could not resolve the command '{}' (arguments: {:?}) for a new pane",
            cmd.command.display(),
            cmd.args
        );
        if let Some(mut failover) = failover_cmd {
            if let Some(resolved) = resolve_command(&failover, pane_env) {
                failover.command = resolved;
                return self.do_spawn(failover, quit_cb, terminal_id, pane_env);
            }
            log::warn!(
                "could not resolve the failover command '{}' either",
                failover.command.display()
            );
        }
        Err(ZellijError::CommandNotFound {
            terminal_id,
            command: cmd.command.to_string_lossy().to_string(),
        })
        .context("failed to spawn terminal")
    }

    pub fn set_terminal_size(
        &self,
        terminal_id: u32,
        cols: u16,
        rows: u16,
        _width_in_pixels: Option<u16>,
        _height_in_pixels: Option<u16>,
    ) -> Result<()> {
        let err_context = || {
            format!(
                "failed to set terminal {} to size ({}, {})",
                terminal_id, cols, rows
            )
        };

        match self
            .terminals
            .lock()
            .to_anyhow()
            .with_context(err_context)?
            .get(&terminal_id)
        {
            Some(Some(TerminalKind::ConPty(term))) => {
                if cols > 0 && rows > 0 {
                    let size = COORD {
                        X: cols as i16,
                        Y: rows as i16,
                    };
                    let hr = conpty_api().resize(term.hpcon, size);
                    if hr != S_OK {
                        Err::<(), _>(anyhow!("ResizePseudoConsole failed: HRESULT 0x{:08x}", hr))
                            .with_context(err_context)
                            .non_fatal();
                    }
                }
            },
            Some(Some(TerminalKind::Winpty(term))) => {
                if cols > 0 && rows > 0 {
                    if let Some(api) = winpty_api() {
                        let mut err: *mut c_void = std::ptr::null_mut();
                        let ok =
                            unsafe { (api.set_size)(term.wp, cols as i32, rows as i32, &mut err) };
                        if ok == 0 {
                            let message = unsafe { api.error_string(err) };
                            Err::<(), _>(anyhow!("winpty_set_size failed: {}", message))
                                .with_context(err_context)
                                .non_fatal();
                        }
                    }
                }
            },
            Some(Some(TerminalKind::Vtty(term))) => {
                if cols > 0 && rows > 0 {
                    term.set_size(cols, rows);
                }
            },
            Some(Some(TerminalKind::PtyHelper(term))) => {
                if cols > 0 && rows > 0 {
                    log::info!(
                        "pty-helper: resizing pane terminal {} to {}x{}",
                        terminal_id,
                        cols,
                        rows
                    );
                    term.set_size(cols, rows);
                }
            },
            _ => {
                Err::<(), _>(anyhow!("no terminal found for id {}", terminal_id))
                    .with_context(err_context)
                    .non_fatal();
            },
        }
        Ok(())
    }

    pub fn write_to_tty_stdin(&self, terminal_id: u32, buf: &[u8]) -> Result<usize> {
        let err_context = || format!("failed to write to stdin of terminal {}", terminal_id);

        let handle = {
            let terminals = self
                .terminals
                .lock()
                .to_anyhow()
                .with_context(err_context)?;
            match terminals.get(&terminal_id) {
                Some(Some(TerminalKind::ConPty(term))) => term.input_write_handle,
                Some(Some(TerminalKind::Winpty(term))) => term.input_write_handle,
                Some(Some(TerminalKind::Vtty(term))) => term.input_write_handle,
                Some(Some(TerminalKind::PtyHelper(term))) => term.input_write_handle,
                _ => {
                    return Err(anyhow!("no terminal found for id {}", terminal_id))
                        .with_context(err_context)
                },
            }
        };

        let mut written: u32 = 0;
        let ok = unsafe {
            WriteFile(
                handle,
                buf.as_ptr(),
                buf.len() as u32,
                &mut written,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            Err(io::Error::last_os_error()).with_context(err_context)
        } else {
            Ok(written as usize)
        }
    }

    pub fn tcdrain(&self, terminal_id: u32) -> Result<()> {
        let err_context = || format!("failed to drain terminal {}", terminal_id);

        let handle = {
            let terminals = self
                .terminals
                .lock()
                .to_anyhow()
                .with_context(err_context)?;
            match terminals.get(&terminal_id) {
                Some(Some(TerminalKind::ConPty(term))) => term.input_write_handle,
                Some(Some(TerminalKind::Winpty(term))) => term.input_write_handle,
                Some(Some(TerminalKind::Vtty(term))) => term.input_write_handle,
                Some(Some(TerminalKind::PtyHelper(term))) => term.input_write_handle,
                _ => {
                    return Err(anyhow!("no terminal found for id {}", terminal_id))
                        .with_context(err_context)
                },
            }
        };

        let ok = unsafe { FlushFileBuffers(handle) };
        if ok == 0 {
            // FlushFileBuffers can legitimately fail on pipe handles
            // (ERROR_INVALID_FUNCTION) — treat as non-fatal.
            let e = io::Error::last_os_error();
            log::debug!("FlushFileBuffers on terminal {}: {}", terminal_id, e);
        }
        Ok(())
    }

    pub fn kill(&self, pid: u32) -> Result<()> {
        terminate_process(pid).with_context(|| format!("failed to kill pid {}", pid))?;
        Ok(())
    }

    pub fn force_kill(&self, pid: u32) -> Result<()> {
        terminate_process(pid).with_context(|| format!("failed to force-kill pid {}", pid))?;
        Ok(())
    }

    pub fn send_sigint(&self, pid: u32) -> Result<()> {
        let ok = unsafe { GenerateConsoleCtrlEvent(CTRL_C_EVENT, pid) };
        if ok != 0 {
            Ok(())
        } else {
            terminate_process(pid)
                .with_context(|| format!("failed to send SIGINT to pid {}", pid))?;
            Ok(())
        }
    }

    pub fn reserve_terminal_id(&self, terminal_id: u32) {
        self.terminals.lock().unwrap().insert(terminal_id, None);
    }

    pub fn clear_terminal_id(&self, terminal_id: u32) {
        self.terminals.lock().unwrap().remove(&terminal_id);
    }

    pub fn next_terminal_id(&self) -> Option<u32> {
        Some(
            self.next_terminal_id_counter
                .fetch_add(1, Ordering::Relaxed),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn cmd(exe: &str, args: &[&str]) -> RunCommand {
        RunCommand {
            command: PathBuf::from(exe),
            args: args.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn plain_arg_is_left_unquoted() {
        let s = build_command_line_string(&cmd("nvim", &["hello"]));
        assert_eq!(s, "\"nvim\" hello");
    }

    #[test]
    fn arg_with_space_is_quoted() {
        let s = build_command_line_string(&cmd("nvim", &["hello world"]));
        assert_eq!(s, "\"nvim\" \"hello world\"");
    }

    // Regression: zellij edit with a Windows backslash path plus a space in
    // the path used to eat every backslash inside the quoted arg. See
    // https://github.com/zellij-org/zellij/issues/5293.
    #[test]
    fn backslash_path_with_space_preserves_backslashes() {
        let path = r"C:\Users\me\Folder With Space\README.md";
        let s = build_command_line_string(&cmd("nvim", &[path]));
        assert_eq!(
            s,
            "\"nvim\" \"C:\\Users\\me\\Folder With Space\\README.md\""
        );
    }

    #[test]
    fn embedded_quote_is_escaped_with_odd_backslashes() {
        // Input arg: a"b (contains a literal quote). It should be emitted
        // as a\"b inside a quoted arg.
        let s = build_command_line_string(&cmd("prog", &["a\"b"]));
        assert_eq!(s, "\"prog\" \"a\\\"b\"");
    }

    #[test]
    fn backslash_before_embedded_quote_gets_doubled() {
        // Input arg: a\"b — one literal backslash, then a literal quote.
        // Must emit 3 backslashes then a quote so CommandLineToArgvW parses
        // back to a\"b.
        let s = build_command_line_string(&cmd("prog", &["a\\\"b c"]));
        assert_eq!(s, "\"prog\" \"a\\\\\\\"b c\"");
    }

    #[test]
    fn trailing_backslash_before_closing_quote_gets_doubled() {
        // "path with space\" would let the trailing backslash escape the
        // closing quote. The trailing backslash must be doubled.
        let s = build_command_line_string(&cmd("prog", &["C:\\my path\\"]));
        assert_eq!(s, "\"prog\" \"C:\\my path\\\\\"");
    }

    fn os(value: &str) -> Option<OsString> {
        Some(OsString::from(value))
    }

    #[test]
    fn conpty_override_system_uses_kernel32() {
        assert_eq!(
            conpty_source(os("system"), None, None),
            ConptySource::System
        );
        assert_eq!(
            conpty_source(os("SYSTEM"), None, None),
            ConptySource::System
        );
    }

    #[test]
    fn conpty_override_path_is_used_instead_of_searching() {
        assert_eq!(
            conpty_source(
                os(r"C:\tools\conpty\conpty.dll"),
                Some(PathBuf::from(r"C:\zellij")),
                os(r"C:\Program Files\WezTerm"),
            ),
            ConptySource::Explicit(PathBuf::from(r"C:\tools\conpty\conpty.dll"))
        );
    }

    #[test]
    fn empty_conpty_override_is_ignored() {
        assert_eq!(
            conpty_source(os(""), Some(PathBuf::from(r"C:\zellij")), None),
            ConptySource::Search(vec![PathBuf::from(r"C:\zellij")])
        );
    }

    // Loading conpty.dll by bare name would also look in the current
    // directory. The search must only cover zellij's folder and absolute
    // PATH entries.
    #[test]
    fn conpty_search_covers_zellij_folder_then_absolute_path_entries() {
        let source = conpty_source(
            None,
            Some(PathBuf::from(r"C:\zellij")),
            os(r"C:\Program Files\WezTerm;.;bin;;\rooted;C:\zellij;C:\Windows"),
        );
        assert_eq!(
            source,
            ConptySource::Search(vec![
                PathBuf::from(r"C:\zellij"),
                PathBuf::from(r"C:\Program Files\WezTerm"),
                PathBuf::from(r"C:\Windows"),
            ])
        );
    }

    #[test]
    fn missing_conpty_dll_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        assert!(conpty_dll_problem(&dir.path().join(CONPTY_DLL_NAME)).is_some());
    }

    // Without OpenConsole.exe beside it, conpty.dll quietly uses the system
    // console host, which drops the same sequences as kernel32.
    #[test]
    fn conpty_dll_needs_open_console_beside_it() {
        let dir = tempfile::tempdir().unwrap();
        let dll = dir.path().join(CONPTY_DLL_NAME);
        std::fs::write(&dll, b"").unwrap();
        let problem = conpty_dll_problem(&dll).unwrap();
        assert!(problem.contains(OPEN_CONSOLE_EXE_NAME), "{}", problem);

        std::fs::write(dir.path().join(OPEN_CONSOLE_EXE_NAME), b"").unwrap();
        assert_eq!(conpty_dll_problem(&dll), None);
    }
}
