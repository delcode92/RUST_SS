---
name: Rust Ethical Cybersecurity
description: Compact guide for ethical cybersecurity research and low-level systems labs in Rust—focused on Linux memory management (mmap/mprotect/W^X), byte payloads, educational shellcode execution, threads (std::thread/pthread), and multiprocessing (fork/exec/IPC).
---

# Rust Ethical Cybersecurity (Systems & Low-Level)

## Scope & Principles

- **Authorized Local Research Only**: Build for local labs, VMs, or explicitly authorized targets. No weaponized malware or unauthorized persistence.
- **KISS & Readable**: Prefer flat, linear code and minimal wrappers (`std`, `libc`, `nix`) over heavy abstractions.
- **Contained `unsafe`**: Keep every `unsafe` block small, isolated, and documented with a `// SAFETY:` comment.

## Core Crates

| Crate | Purpose |
|---|---|
| `std` | `thread`, `process::Command`, `io::Result`, byte/endianness primitives |
| `libc` | Direct POSIX/Linux syscalls (`mmap`, `mprotect`, `munmap`, `pthread_*`) |
| `nix` | Safe Linux wrappers (`fs`, `process`, `env`, `mman`, `unistd`) |
| `goblin` | Safe ELF/PE/Mach-O binary & section inspection |
| `zeroize` | Securely wipe sensitive byte buffers from memory |

---

## 1. Memory (`mmap`, `mprotect`, `munmap`)

- **Enforce W^X (Write XOR Execute)**: Allocate `PROT_READ | PROT_WRITE` (RW), write bytes, then switch to `PROT_READ | PROT_EXEC` (RX) via `mprotect`. Never allocate RWX.
- **RAII Cleanup**: Wrap `mmap` pointers in a tiny `Drop` guard (`MmapGuard`) so `munmap` always runs even on early `?` error returns.
- **Validate Every Syscall**: Check `ptr == MAP_FAILED` and `mprotect(...) != 0`, returning `io::Error::last_os_error()`.

```rust
struct MmapGuard { ptr: *mut libc::c_void, len: usize }
impl Drop for MmapGuard {
    fn drop(&mut self) {
        // SAFETY: `ptr` and `len` came from a successful `mmap` call.
        unsafe { libc::munmap(self.ptr, self.len); }
    }
}
```

## 2. Bytes & Data Payloads

- **Bounds & Overflow Safety**: Always verify `payload.len() <= region_len` before copying (`ptr::copy_nonoverlapping`). Use `.get()` and `checked_add`/`checked_mul` on untrusted lengths.
- **Explicit Endianness**: Use `u32::to_le_bytes` / `from_le_bytes` (or `be_bytes` for network protocols) instead of raw pointer casts.
- **No Panics on Untrusted Bytes**: Avoid `.unwrap()` / `.expect()` when parsing raw byte buffers or binary headers.
- **Memory Hygiene**: Wipe sensitive keys or temporary payloads with `zeroize` before dropping.

## 3. Shellcode (Local Educational Labs)

- **Compile-Time Arch/OS Guard**: Always guard raw machine-code bytes so they cannot compile on the wrong target:
  ```rust
  #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
  compile_error!("Linux x86_64 required.");
  ```
- **Respect Target ABI**: For `pthread` execution on Linux x86_64, follow System V AMD64 ABI (`mov rax, <val>; ret`) instead of raw `sys_exit`, so thread teardown and `pthread_join` work cleanly.
- **Typed Code Pointers**: Transmute to an explicit `extern "C" fn` type alias, never an inferred `transmute`.

## 4. Threads (`std::thread` & `pthread`)

- **Prefer `std::thread`** for normal Rust concurrency; use `libc::pthread_create`/`pthread_join` only when jumping to raw function pointers or OS-level thread attributes.
- **glibc & musl Portability**: Initialize handles with `MaybeUninit::<pthread_t>::zeroed()` (not `0`, which breaks on musl where `pthread_t` is a pointer).
- **Correct Error Handling**: `pthread_*` functions return POSIX error numbers directly—use `io::Error::from_raw_os_error(ret)`, **not** `last_os_error()`.
- **Join Before Unmap**: Always `pthread_join` before `MmapGuard` drops to prevent use-after-unmap `SIGSEGV`.

## 5. Multiprocessing (`Command`, `fork`, `exec`, IPC)

- **Spawning Processes Safely**: Prefer `std::process::Command` with `.arg(...)` (never shell string interpolation via `sh -c`).
- **Low-Level `fork` / `exec` (`nix::unistd`)**:
  - In multi-threaded programs, call only async-signal-safe functions between `fork()` and `exec()` (avoid allocating or locking mutexes).
  - Always reap children with `waitpid` to prevent zombie processes.
  - Close unused pipe file descriptors immediately in both parent and child.
- **Least Privilege**: Drop privileges or use scoped Linux capabilities instead of running whole binaries as `root`.

---

## Hardening Checklist

- [ ] W^X enforced (`mmap` RW -> copy -> `mprotect` RX), no RWX pages
- [ ] `MmapGuard` / RAII ensures `munmap` and FD closure on all paths
- [ ] Bounds checks + checked arithmetic on all byte/payload sizes
- [ ] `pthread_*` uses `MaybeUninit` + `from_raw_os_error` + join before drop
- [ ] `fork` children reaped (`waitpid`), unused IPC pipes closed
- [ ] Minimal `unsafe` blocks with explicit `// SAFETY:` comments

## Quick Verification Commands

| Command | Purpose |
|---|---|
| `cargo check --all-targets` | Fast compile & type check |
| `cargo clippy --all-targets -- -W clippy::pedantic` | Catch `unsafe`, cast, and panic issues |
| `cargo test` | Run unit/lab tests |
| `cargo audit` | Check dependencies against RustSec |
