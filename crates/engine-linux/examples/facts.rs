//! Measures the facts about Windows that the design of the engine rests on.

use std::arch::{asm, naked_asm};
use std::ffi::c_void;
use std::hint::black_box;
use std::ptr::{null, null_mut};
use std::time::Instant;

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::System::Diagnostics::Debug::{
    AddVectoredExceptionHandler, EXCEPTION_POINTERS,
};
use windows_sys::Win32::System::Memory::*;
use windows_sys::Win32::System::Threading::*;

#[allow(missing_docs, reason = "they are functions of Windows")]
mod ntdll {
    use super::{CloneInfo, HANDLE, c_void};
    windows_link::link!("ntdll.dll" "system" fn RtlCloneUserProcess(flags: u32, process: *const c_void, thread: *const c_void, debug: HANDLE, info: *mut CloneInfo) -> i32);
    windows_link::link!("ntdll.dll" "system" fn NtTerminateProcess(process: HANDLE, status: i32) -> i32);
}
use ntdll::{NtTerminateProcess, RtlCloneUserProcess};

#[repr(C)]
struct CloneInfo {
    length: u32,
    process: HANDLE,
    thread: HANDLE,
    client: [usize; 2],
    image: [u8; 64],
}

unsafe extern "system" fn handler(info: *mut EXCEPTION_POINTERS) -> i32 {
    // SAFETY: Windows passes valid pointers.
    unsafe {
        let context = &mut *(*info).ContextRecord;
        match (*(*info).ExceptionRecord).ExceptionCode as u32 {
            0x8000_0003 => {
                context.Rip += 1;
                -1
            }
            0xC000_0005 => {
                // The only fault made on purpose: a read through fs. Skip `mov rax, fs:[rcx]`.
                context.Rip += 4;
                context.Rax = 0xDEAD;
                -1
            }
            _ => 0,
        }
    }
}

/// Fills the 128 bytes under the stack pointer, traps, and counts how many have changed.
#[unsafe(naked)]
unsafe extern "sysv64" fn red_zone() -> u64 {
    naked_asm!(
        "mov rcx, 16",
        "2: mov rax, 0x5a5a5a5a5a5a5a5a",
        "lea rdx, [rcx*8]",
        "neg rdx",
        "mov [rsp+rdx], rax",
        "dec rcx",
        "jnz 2b",
        "int3",
        "xor eax, eax",
        "mov rcx, 16",
        "3: lea rdx, [rcx*8]",
        "neg rdx",
        "mov r8, 0x5a5a5a5a5a5a5a5a",
        "cmp [rsp+rdx], r8",
        "je 4f",
        "inc rax",
        "4: dec rcx",
        "jnz 3b",
        "ret",
    )
}

fn in_use() -> u32 {
    let (low, _high): (u32, u32);
    // SAFETY: reads a processor register that this processor has.
    unsafe { asm!("xgetbv", in("ecx") 1, out("eax") low, out("edx") _high) };
    low
}

fn each(name: &str, n: u32, mut f: impl FnMut()) {
    let mut times: Vec<f64> = (0..7)
        .map(|_| {
            let start = Instant::now();
            (0..n).for_each(|_| f());
            start.elapsed().as_secs_f64() / f64::from(n) * 1e9
        })
        .collect();
    times.sort_by(f64::total_cmp);
    println!("{name:<52} {:>12.1} ns  (best {:.1})", times[3], times[0]);
}

fn clone_and_wait(touch: &mut [u8]) {
    // SAFETY: the structure has the size it says; the child only ends itself.
    unsafe {
        let mut info: CloneInfo = std::mem::zeroed();
        info.length = size_of::<CloneInfo>() as u32;
        // 2: the child inherits the handles.
        let status = RtlCloneUserProcess(2, null(), null(), null_mut(), &mut info);
        if status == 0x129 {
            touch[0] = 1;
            NtTerminateProcess(-1_isize as HANDLE, 7);
        }
        assert_eq!(status, 0, "clone: {status:x}");
        WaitForSingleObject(info.process, INFINITE);
        let mut code = 0;
        GetExitCodeProcess(info.process, &mut code);
        assert_eq!(code, 7);
        CloseHandle(info.process);
        CloseHandle(info.thread);
    }
}

fn main() {
    // SAFETY: each block is explained by the test it makes.
    unsafe {
        AddVectoredExceptionHandler(1, Some(handler));
        println!(
            "red zone: {} of 16 words changed by an exception",
            red_zone()
        );

        // Whether fs keeps what a program puts in it.
        let base = black_box(Box::new(0x1234_u64));
        let address = &raw const *base as u64;
        let read = || {
            let value: u64;
            asm!("mov rax, fs:[rcx]", "nop", in("rcx") 0_u64, out("rax") value);
            value
        };
        asm!("wrfsbase {}", in(reg) address);
        let mut lost = 0;
        println!("fs: reads {:x}", read());
        let start = Instant::now();
        let mut reads = 0_u64;
        while start.elapsed().as_secs() < 2 {
            for _ in 0..1000 {
                reads += 1;
                if read() != 0x1234 {
                    lost += 1;
                    asm!("wrfsbase {}", in(reg) address);
                }
            }
        }
        println!("fs: lost {lost} times in 2 s of work ({reads} reads)");
        lost = 0;
        for _ in 0..100 {
            Sleep(1);
            if read() != 0x1234 {
                lost += 1;
                asm!("wrfsbase {}", in(reg) address);
            }
        }
        println!("fs: lost {lost} times in 100 waits");

        asm!("vpcmpeqd ymm1, ymm1, ymm1", out("ymm1") _);
        let dirty = in_use();
        asm!("vzeroupper");
        println!(
            "registers in use: {dirty:b} with AVX, {:b} after vzeroupper",
            in_use()
        );
        each("ask which registers are in use", 1_000_000, || {
            black_box(in_use());
        });
        each(
            "write fs",
            1_000_000,
            || asm!("wrfsbase {}", in(reg) address),
        );
        each("trap with int3", 20_000, || asm!("int3"));
        asm!("wrfsbase {}", in(reg) 0_u64);

        let size = 64 << 20;
        let area = VirtualAlloc(null(), size, MEM_RESERVE, PAGE_READWRITE);
        assert!(!area.is_null());
        each("give one page and take it away", 20_000, || {
            assert!(!VirtualAlloc(area, 4096, MEM_COMMIT, PAGE_READWRITE).is_null());
            VirtualFree(area, 4096, MEM_DECOMMIT);
        });
        VirtualAlloc(area, size, MEM_COMMIT, PAGE_READWRITE);
        let memory = std::slice::from_raw_parts_mut(area.cast::<u8>(), size);
        each("clone, end and wait; little memory", 50, || {
            clone_and_wait(&mut memory[..4096]);
        });
        memory.iter_mut().step_by(4096).for_each(|b| *b = 1);
        each("clone, end and wait; 64 MB in use", 50, || {
            clone_and_wait(memory)
        });
    }
}
