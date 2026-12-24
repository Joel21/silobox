//! Compares ways to have one more process: making it, cloning, or waking one that waits.

use std::ffi::c_void;
use std::process::{Command, Stdio};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Instant;

use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE, STATUS_GUARD_PAGE_VIOLATION};
use windows_sys::Win32::System::Diagnostics::Debug::{
    AddVectoredExceptionHandler, EXCEPTION_POINTERS,
};
use windows_sys::Win32::System::Memory::*;
use windows_sys::Win32::System::Threading::*;

const PAGE: usize = 4096;

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

fn each(name: &str, n: u32, mut f: impl FnMut()) {
    let mut times: Vec<f64> = (0..n)
        .map(|_| {
            let start = Instant::now();
            f();
            start.elapsed().as_secs_f64() * 1e6
        })
        .collect();
    times.sort_by(f64::total_cmp);
    let middle = times[times.len() / 2];
    println!("{name:<46} {middle:>9.1} us  (best {:.1})", times[0]);
}

unsafe extern "system" fn handler(info: *mut EXCEPTION_POINTERS) -> i32 {
    // SAFETY: Windows passes valid pointers; the page belongs to this process.
    unsafe {
        let record = &*(*info).ExceptionRecord;
        if record.ExceptionCode != 0xC000_0005_u32 as i32
            && record.ExceptionCode != STATUS_GUARD_PAGE_VIOLATION
        {
            return 0;
        }
        let page = (record.ExceptionInformation[1] & !(PAGE - 1)) as *const c_void;
        let mut old = 0;
        VirtualProtect(page, PAGE, PAGE_READWRITE, &mut old);
        -1
    }
}

struct Shared {
    memory: *const AtomicU32,
    go: HANDLE,
    done: HANDLE,
}

fn shared(id: &str) -> Shared {
    // SAFETY: the names are NUL-terminated and the view is never unmapped.
    unsafe {
        let section = CreateFileMappingW(
            INVALID_HANDLE_VALUE,
            null(),
            PAGE_READWRITE,
            0,
            PAGE as u32,
            wide(&format!("Local\\silobox-m-{id}")).as_ptr(),
        );
        let memory = MapViewOfFile(section, FILE_MAP_ALL_ACCESS, 0, 0, PAGE).Value;
        let event =
            |n: &str| CreateEventW(null(), 0, 0, wide(&format!("Local\\{n}-{id}")).as_ptr());
        Shared {
            memory: memory.cast(),
            go: event("go"),
            done: event("done"),
        }
    }
}

fn main() {
    let mut arguments = std::env::args().skip(1);
    match arguments.next().as_deref() {
        Some("end") => return,
        Some("wait") => {
            let s = shared(&arguments.next().unwrap());
            // SAFETY: the events and the memory last as long as the process.
            unsafe {
                loop {
                    WaitForSingleObject(s.go, INFINITE);
                    if (*s.memory).load(Ordering::Acquire) == u32::MAX {
                        return;
                    }
                    SetEvent(s.done);
                }
            }
        }
        _ => {}
    }
    let me = std::env::current_exe().unwrap();
    each("make a process, end and wait", 60, || {
        let status = Command::new(&me).arg("end").stdin(Stdio::null()).status();
        assert!(status.unwrap().success());
    });
    let id = std::process::id().to_string();
    let s = shared(&id);
    let mut child = Command::new(&me).args(["wait", &id]).spawn().unwrap();
    // SAFETY: as above; the area is reserved here.
    unsafe {
        each("wake a process that waits, and back", 20_000, || {
            SetEvent(s.go);
            WaitForSingleObject(s.done, INFINITE);
        });
        (*s.memory).store(u32::MAX, Ordering::Release);
        SetEvent(s.go);
        child.wait().unwrap();

        AddVectoredExceptionHandler(1, Some(handler));
        for megabytes in [1, 16] {
            let size = megabytes << 20;
            let area = VirtualAlloc(null_mut(), size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            std::slice::from_raw_parts_mut(area.cast::<u8>(), size).fill(1);
            let mut old = 0;
            each(
                &format!("protect {megabytes} MB and unprotect"),
                500,
                || {
                    VirtualProtect(area, size, PAGE_READONLY, &mut old);
                    VirtualProtect(area, size, PAGE_READWRITE, &mut old);
                },
            );
            each(
                &format!("the same, and 30 pages written ({megabytes} MB)"),
                500,
                || {
                    VirtualProtect(area, size, PAGE_READONLY, &mut old);
                    for i in 0..30 {
                        area.cast::<u8>().add(i * 7 * PAGE).write_volatile(2);
                    }
                    VirtualProtect(area, size, PAGE_READWRITE, &mut old);
                },
            );
            each(
                &format!("empty {megabytes} MB to use it again"),
                200,
                || {
                    VirtualFree(area, size, MEM_DECOMMIT);
                    VirtualAlloc(area, size, MEM_COMMIT, PAGE_READWRITE);
                },
            );
        }
    }
}
