//! The address-space calls a restore needs, as the two systems give them.
//!
//! Linux has one step that both reserves and makes usable later (`mmap`
//! `PROT_NONE`, then `mprotect` per granule); Windows has two (`VirtualAlloc`
//! `MEM_RESERVE`, then `MEM_COMMIT` per granule). The granule this file maps is
//! 64 KiB, which is exactly Windows' allocation granularity, so one granule of
//! the restore is one Windows allocation and a commit can never straddle two.
//!
//! Neither side may move: every caller writes title memory at the title's own
//! address, so a call that cannot get the address asked for must fail rather
//! than land elsewhere (`MAP_FIXED_NOREPLACE` on Linux, a non-null base on
//! Windows, which fails when the range is in use).

use std::fs::File;
use std::io;

/// Reserve `len` bytes at `base` that cannot be read or written yet.
pub fn reserve_at(base: u64, len: u64) -> io::Result<()> {
    imp::reserve_at(base, len)
}

/// Map one fresh read-write region at `addr` (memory the recorder held outside
/// the listed regions: its upload arena, mapped on demand, granule by granule).
pub fn map_rw_at(addr: u64, len: u64) -> io::Result<()> {
    imp::map_rw_at(addr, len)
}

/// Make a reserved range readable and writable, committing it on Windows.
pub fn commit(addr: u64, len: u64) -> io::Result<()> {
    imp::commit(addr, len)
}

/// Read exactly `buf.len()` bytes at `offset`.
pub fn read_exact_at(f: &File, buf: &mut [u8], offset: u64) -> io::Result<()> {
    imp::read_exact_at(f, buf, offset)
}

/// The mappings of this process: start, end, name.
pub fn self_maps() -> Vec<(u64, u64, String)> {
    imp::self_maps()
}

#[cfg(unix)]
mod imp {
    use std::ffi::c_void;
    use std::fs::File;
    use std::io;
    use std::os::unix::fs::FileExt;

    pub(super) fn reserve_at(base: u64, len: u64) -> io::Result<()> {
        // SAFETY: MAP_FIXED_NOREPLACE never replaces an existing mapping.
        let p = unsafe {
            libc::mmap(
                base as *mut c_void,
                len as usize,
                libc::PROT_NONE,
                libc::MAP_PRIVATE
                    | libc::MAP_ANONYMOUS
                    | libc::MAP_NORESERVE
                    | libc::MAP_FIXED_NOREPLACE,
                -1,
                0,
            )
        };
        if p == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        if p as u64 != base {
            // Old kernels ignore the flag and treat it as a hint.
            // SAFETY: the mapping `mmap` just made, unmapped once.
            unsafe { libc::munmap(p, len as usize) };
            return Err(io::Error::other(format!(
                "mapped at {:#x}, not {base:#x}",
                p as u64
            )));
        }
        Ok(())
    }

    pub(super) fn map_rw_at(addr: u64, len: u64) -> io::Result<()> {
        // SAFETY: MAP_FIXED_NOREPLACE never replaces an existing mapping.
        let p = unsafe {
            libc::mmap(
                addr as *mut c_void,
                len as usize,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED_NOREPLACE,
                -1,
                0,
            )
        };
        if p == libc::MAP_FAILED || p as u64 != addr {
            return Err(io::Error::other(format!("{addr:#x} cannot be mapped")));
        }
        Ok(())
    }

    pub(super) fn commit(addr: u64, len: u64) -> io::Result<()> {
        // SAFETY: the range lies inside a reservation of ours.
        let r = unsafe {
            libc::mprotect(
                addr as *mut c_void,
                len as usize,
                libc::PROT_READ | libc::PROT_WRITE,
            )
        };
        if r != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub(super) fn read_exact_at(f: &File, buf: &mut [u8], offset: u64) -> io::Result<()> {
        f.read_exact_at(buf, offset)
    }

    pub(super) fn self_maps() -> Vec<(u64, u64, String)> {
        let text = std::fs::read_to_string("/proc/self/maps").unwrap_or_default();
        text.lines()
            .filter_map(|l| {
                let mut f = l.split_whitespace();
                let (s, e) = f.next()?.split_once('-')?;
                let name = f.nth(4).unwrap_or("").to_owned();
                Some((
                    u64::from_str_radix(s, 16).ok()?,
                    u64::from_str_radix(e, 16).ok()?,
                    name,
                ))
            })
            .collect()
    }
}

#[cfg(windows)]
mod imp {
    use std::ffi::c_void;
    use std::fs::File;
    use std::io;
    use std::os::windows::fs::FileExt;
    use windows_sys::Win32::Foundation::{ERROR_INVALID_ADDRESS, GetLastError};
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_NOACCESS, PAGE_READWRITE, VirtualAlloc,
        VirtualFree, VirtualQuery,
    };
    use windows_sys::Win32::System::ProcessStatus::GetMappedFileNameW;
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    /// One call that both reserves and commits, as `mmap` does.
    fn alloc_at(addr: u64, len: u64, commit: bool) -> io::Result<()> {
        let kind = MEM_RESERVE | if commit { MEM_COMMIT } else { 0 };
        let prot = if commit {
            PAGE_READWRITE
        } else {
            PAGE_NOACCESS
        };
        // SAFETY: plain allocation; a non-null base that is in use fails.
        let p = unsafe { VirtualAlloc(addr as *const c_void, len as usize, kind, prot) };
        if p.is_null() || p as u64 != addr {
            if !p.is_null() {
                // SAFETY: the allocation this call just made, released once.
                unsafe { VirtualFree(p, 0, MEM_RELEASE) };
            }
            let e = io::Error::last_os_error();
            // A base already in use: the Windows form of MAP_FIXED_NOREPLACE failing.
            return Err(if unsafe { GetLastError() } == ERROR_INVALID_ADDRESS {
                io::Error::other(format!("{addr:#x} is in use"))
            } else {
                e
            });
        }
        Ok(())
    }

    pub(super) fn reserve_at(base: u64, len: u64) -> io::Result<()> {
        alloc_at(base, len, false)
    }

    pub(super) fn map_rw_at(addr: u64, len: u64) -> io::Result<()> {
        alloc_at(addr, len, true)
    }

    /// A commit inside a reservation. `PAGE_READWRITE` on a fresh page reads as
    /// zero, which is what the restore assumes of memory the recorder never wrote.
    pub(super) fn commit(addr: u64, len: u64) -> io::Result<()> {
        // SAFETY: the range lies inside a reservation of ours.
        let p = unsafe {
            VirtualAlloc(
                addr as *const c_void,
                len as usize,
                MEM_COMMIT,
                PAGE_READWRITE,
            )
        };
        if p.is_null() || p as u64 != addr {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// `seek_read` fills what it can per call: loop until the buffer is full.
    pub(super) fn read_exact_at(f: &File, buf: &mut [u8], offset: u64) -> io::Result<()> {
        let mut done = 0;
        while done < buf.len() {
            match f.seek_read(&mut buf[done..], offset + done as u64) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "the capture ends inside a record",
                    ));
                }
                Ok(n) => done += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// The Windows counterpart of `/proc/self/maps`: a `VirtualQuery` walk, with
    /// the file behind each region when it has one.
    pub(super) fn self_maps() -> Vec<(u64, u64, String)> {
        use windows_sys::Win32::System::Memory::{MEM_IMAGE, MEM_MAPPED, MEMORY_BASIC_INFORMATION};
        use windows_sys::Win32::System::SystemInformation::{GetSystemInfo, SYSTEM_INFO};

        let mut out = Vec::new();
        // SAFETY: a plain query of a fixed struct.
        let mut info: SYSTEM_INFO = unsafe { std::mem::zeroed() };
        // SAFETY: `GetSystemInfo` writes the struct it is given.
        unsafe { GetSystemInfo(&mut info) };
        let step = info.dwPageSize.max(0x1000) as u64;
        let mut at = info.lpMinimumApplicationAddress as usize as u64;
        let end = info.lpMaximumApplicationAddress as usize as u64;
        let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
        while at < end {
            // SAFETY: `VirtualQuery` writes the struct it is given.
            let wrote = unsafe {
                VirtualQuery(
                    at as *const c_void,
                    &mut mbi,
                    std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
                )
            };
            if wrote == 0 {
                at = at.saturating_add(step);
                continue;
            }
            let base = mbi.BaseAddress as usize as u64;
            let len = mbi.RegionSize as u64;
            if mbi.Type == MEM_IMAGE || mbi.Type == MEM_MAPPED {
                let mut name = [0u16; 260];
                // SAFETY: `GetMappedFileNameW` writes at most `name.len()` units.
                let n = unsafe {
                    GetMappedFileNameW(
                        GetCurrentProcess(),
                        base as *const c_void,
                        name.as_mut_ptr(),
                        name.len() as u32,
                    )
                };
                let name = String::from_utf16_lossy(&name[..n as usize]);
                out.push((base, base + len, name));
            }
            at = base.saturating_add(len.max(step));
        }
        out
    }
}
