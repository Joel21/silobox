//! Measures a `fork` made by copying the memory of a program to a process that waits, at the
//! same addresses.

use std::ffi::c_void;
use std::os::windows::io::AsRawHandle;
use std::process::Command;
use std::ptr::null;
use std::time::Instant;

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::System::Diagnostics::Debug::WriteProcessMemory;
use windows_sys::Win32::System::Memory::*;
use windows_sys::Win32::System::Threading::*;

const AT: *const c_void = 0x1000_0000_0000 as *const c_void;
const ROOM: usize = 256 << 20;

fn event(name: &str, id: u32) -> HANDLE {
    let name: Vec<u16> = format!("Local\\silobox-{name}-{id}")
        .encode_utf16()
        .chain([0])
        .collect();
    // SAFETY: the name ends in NUL.
    unsafe { CreateEventW(null(), 0, 0, name.as_ptr()) }
}

fn reserve() {
    // SAFETY: only takes free addresses.
    let area = unsafe { VirtualAlloc(AT, ROOM, MEM_RESERVE, PAGE_NOACCESS) };
    assert_eq!(area.cast_const(), AT);
}

fn main() {
    let mut arguments = std::env::args().skip(1);
    let waits = arguments.next().is_some_and(|a| a == "wait");
    let id = match arguments.next() {
        Some(id) => id.parse().unwrap(),
        None => std::process::id(),
    };
    let (go, done) = (event("go", id), event("done", id));
    reserve();
    if waits {
        loop {
            // SAFETY: the events last as long as the process. The other one has put a word there.
            unsafe {
                SetEvent(done);
                WaitForSingleObject(go, INFINITE);
                if AT.cast::<u8>().read_volatile() != 7 {
                    return;
                }
            }
        }
    }
    let me = std::env::current_exe().unwrap();
    let mut child = Command::new(me)
        .args(["wait", &id.to_string()])
        .spawn()
        .unwrap();
    let process = child.as_raw_handle();
    // SAFETY: both processes have the same range reserved, and only this one writes on it.
    unsafe {
        WaitForSingleObject(done, INFINITE);
        for kilobytes in [256, 1536, 16 << 10, 128 << 10] {
            let size = kilobytes << 10;
            VirtualAlloc(AT, size, MEM_COMMIT, PAGE_READWRITE);
            std::slice::from_raw_parts_mut(AT.cast_mut().cast::<u8>(), size).fill(7);
            let mut times: Vec<f64> = (0..60)
                .map(|_| {
                    let start = Instant::now();
                    VirtualAllocEx(process, AT, size, MEM_COMMIT, PAGE_READWRITE);
                    let ok = WriteProcessMemory(process, AT, AT, size, std::ptr::null_mut());
                    assert_ne!(ok, 0);
                    SetEvent(go);
                    WaitForSingleObject(done, INFINITE);
                    let time = start.elapsed().as_secs_f64() * 1e6;
                    VirtualFreeEx(process, AT.cast_mut(), size, MEM_DECOMMIT);
                    time
                })
                .collect();
            times.sort_by(f64::total_cmp);
            println!(
                "copy {kilobytes:>6} KB and start: {:>8.0} us  (best {:.0})",
                times[30], times[0]
            );
        }
        VirtualAllocEx(process, AT, 4096, MEM_COMMIT, PAGE_READWRITE);
        SetEvent(go);
    }
    child.wait().unwrap();
}
