# Zellij on Windows 7

This branch (`win7`) keeps Zellij running on Windows 7. Upstream targets Windows 10+
because it relies on ConPTY and on the process having a real console; neither exists
here, so the work below is deliberately kept out of `main`.

This is a personal fork: upstream does not support Windows 7 and is unlikely to take
these changes. Paths such as `C:\3rd_part\bin` or `/c/rust-win7` are the author's
local layout - substitute your own. Zellij is MIT licensed; `LICENSE.md` applies
unchanged to this branch.

`main` mirrors `zellij-org/zellij`, so updating is a plain rebase:

```sh
git fetch upstream
git rebase upstream/main win7
git push -f origin win7
```

## What is different

| Area | Change | Why |
|---|---|---|
| build | `-Wl,--stack,8388608` for the gcc toolchain | Windows' 1 MB main-thread stack |
| load | `src/win7_compat.rs` shims `RoGetActivationFactory`, `RoInitialize`, `CoIncrementMTAUsage`, `CoCreateFreeThreadedMarshaler` | `windows-core` imports them from `combase.dll`; Windows 7 has no such module, so the image would fail to load with `STATUS_ENTRYPOINT_NOT_FOUND` |
| panes | ConPTY resolved at runtime; a Cygwin/MSYS child gets **a real pty** from `zellij-pty-helper`; native children get raw pipes + `spoof.dll` (vtty) | ConPTY starts at Windows 10 1809 |
| client | trust the terminal, not the hidden console; read raw VT bytes; size from `stty size` / a size file / `CSI 18 t` | see "mintty" below |

## Toolchain

Upstream requires a recent Rust; upstream Rust dropped Windows 7 support (1.78+), and
the `x86_64-win7-windows-gnu` target is tier-3 (no published `std`). So this branch is
built with a self-built toolchain:

```
/c/rust-win7/bin/rustc     # 1.102.0-dev, host & target x86_64-win7-windows-gnu (MinGW)
```

Build the binary:

```sh
C_INCLUDE_PATH='C:/3rd_part/include' LIBRARY_PATH='C:/3rd_part/lib' \
RUSTC=/c/rust-win7/bin/rustc RUSTUP_TOOLCHAIN= \
/c/rust-win7/bin/cargo build --bin zellij \
    --no-default-features --features "web_server_capability,terminal"
```

`--no-default-features` drops `plugins_from_target` (needs the `wasm32-wasip1` target,
not installed in this toolchain) and `vendored_curl` (does not build with it). Plugins
are loaded from the asset cache at runtime instead.

## The pty helper

A native process cannot give a Cygwin/MSYS program a console it can use: the program's
console calls live in `msys-2.0.dll` and operate on a *console*, not on pipes, which is
why a git-bash pane used to exit instantly. Cygwin/MSYS *can* create real ptys, so a
small helper does it: `forkpty()` + relay bytes over stdio (`zellij-server/win/pty-helper`).

It must run on the MSYS2 runtime so the pane's program is a normal Git Bash program on
a genuine tty. There is no MSYS2 compiler on the machine, but `build.sh` produces an
MSYS2-ABI binary with Cygwin's gcc, taking the import library from Git for Windows' own
`msys-2.0.dll` (`gendef` + `dlltool`) and Cygwin's crt glue plus three stubs:

```sh
zellij-server/win/pty-helper/build.sh          # -> <git>/usr/bin/zellij-pty-helper.exe
objdump -p zellij-pty-helper.exe | grep "DLL Name"   # must be KERNEL32 + msys-2.0 only
```

Deploy it **next to `msys-2.0.dll`** (`C:\Git\usr\bin`), so it loads the same runtime
as the panes it hosts. Rebuild it after a Git for Windows upgrade if `msys-2.0.dll`
changes significantly; `ZELLIJ_PTY_HELPER` can point at another copy.

## Deployment layout

```
C:\3rd_part\bin\
  zellij            # sh wrapper: mintty entry point (see below)
  zellij.cmd        # cmd.exe / PowerShell entry point (real console: straight to the exe)
  zellij-bin.exe    # the actual binary
  spoof.dll         # injected into native child processes by the vtty backend
  winpty.dll        # fallback for Cygwin/MSYS children if the pty helper is missing
C:\Git\usr\bin\
  zellij-pty-helper.exe
```

`spoof.dll` is not part of this repository: it is built from the vtty repo
(<https://github.com/revesis/vtty>) with `./build.sh` (needs MinGW-w64 gcc) and copied
next to `zellij-bin.exe`. `winpty.dll` comes with Git for Windows.

## Panes: backend selection

| Child | Backend |
|---|---|
| any, Windows 10 1809+ | ConPTY (unchanged) |
| links `msys-2.0.dll`/`cygwin1.dll` (`bash.exe`, `ls.exe`, `vim.exe`, ...) | `zellij-pty-helper` — real pty |
| ↑ but helper missing | winpty (console emulation: `clear`/Ctrl-L do not work) |
| native (`node.exe`, `cmd.exe`, ...) | vtty — pipes + injected `spoof.dll` |

`is_cygwin_program()` decides by looking for the runtime name in the child's imports.

## mintty (Git Bash) specifics

mintty provides **no Win32 console**, and it hands out a *hidden* one for API
compatibility. Consequences, all handled in the client:

* `crossterm::terminal::size()` reads that hidden console (always 80x25). The client
  therefore distrusts it when `GetConsoleMode(stdout)` fails, and asks the pty instead
  (`stty size`, or `ZELLIJ_HOST_SIZE_FILE`, or a `CSI 18 t` reply).
* mintty exports no `COLUMNS`/`LINES`, and a native process gets no SIGWINCH and no
  console resize event, so the launcher keeps the pty size in a file the client polls.
* the pty is in canonical+echo mode unless something runs `stty raw -echo`; a native
  process cannot change termios itself, which is why the launcher does it:

```sh
zellij      # wrapper: stty raw -echo, publish size, run zellij-bin.exe, restore
```

The wrapper steps aside (`exec zellij-bin.exe`) when `$ZELLIJ` is set (inside a pane) or
when stdin is not a tty, so `zellij action ...` never disturbs the pane it acts on.

## Troubleshooting

Log: `%TEMP%\zellij\zellij-log\zellij.log`

| Line | Meaning |
|---|---|
| `stdin path: VT byte reader` | mintty path taken (raw bytes), correct |
| `host terminal size: console=... ` | where the initial size came from |
| `host terminal reported size WxH` | a size change was picked up |
| `... links the Cygwin/MSYS runtime, so it gets a real pty through ...` | pty helper in use |
| `pty-helper: resizing pane terminal N to WxH` | pane resize propagated |
| `... falling back to winpty` | pty helper missing (build it) |
| `first stdin bytes came from the terminal` | keyboard input reached the client |

`PTY_DEBUG=1` makes `zellij-pty-helper.exe` append diagnostics to `pty-helper.log` in
its working directory; `SPOOF_DEBUG=1` does the same for `spoof.dll`
(`%TEMP%\spoof.log`).

## Known limitations

* Windows 7 has no ConPTY: panes never get one; the pty helper only covers Cygwin/MSYS
  children, native children use the vtty console emulation.
* `spoof.dll` cannot hook console calls that a child makes through a DLL loaded later
  (that is why Cygwin/MSYS children use the pty helper instead of vtty).
* The pty helper is version-coupled to Git for Windows' `msys-2.0.dll` (rebuild after
  major upgrades).
