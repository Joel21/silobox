//! A thread of the program: how it goes in and out of its code.
//!
//! While the program runs, the processor is in its code and on its stack. A system call jumps to
//! [`enter`], which leaves the registers in the [`Block`] of the thread and goes on in the stack
//! that Windows gave the thread, where Rust can run.

use std::arch::{asm, naked_asm};
use std::mem::offset_of;
use std::sync::OnceLock;

use windows_sys::Win32::Foundation::{EXCEPTION_ACCESS_VIOLATION, EXCEPTION_BREAKPOINT};
use windows_sys::Win32::System::Diagnostics::Debug::{
    AddVectoredExceptionHandler, EXCEPTION_CONTINUE_EXECUTION, EXCEPTION_CONTINUE_SEARCH,
    EXCEPTION_POINTERS,
};
use windows_sys::Win32::System::Threading::{TlsAlloc, TlsGetValue, TlsSetValue};

use crate::{calls, rewrite};

/// What a thread is doing, for the code in this file and for the system calls.
#[repr(C, align(64))]
pub struct Block {
    /// Vector registers, when all of them have to be kept. The processor sets the size: this
    /// is enough up to AVX-512.
    vectors: [u8; 2816],
    /// The ones that Rust may change, when those are enough.
    low_vectors: [[u8; 16]; 6],
    /// Where system calls go. Close to the start of the registers, as detours use it.
    enter: unsafe extern "C" fn(),
    /// The registers of the program: at a system call, where it was.
    pub registers: Registers,
    /// The stack of Windows, to go on from.
    host_stack: u64,
    /// Address of what belongs to the thread, as the program set it.
    pointer: u64,
    /// Not 0 when the program has ended.
    leaving: u64,
}

/// The registers of the program.
#[repr(C)]
#[derive(Debug, Default, Clone)]
#[allow(missing_docs, reason = "they are the ones of the processor")]
pub struct Registers {
    pub rax: u64,
    pub rbx: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub rbp: u64,
    pub rsp: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
}

impl Block {
    /// Ends the program when the current system call is over.
    pub fn leave(&mut self) {
        self.leaving = 1;
    }

    /// Whether the program has ended.
    pub fn is_leaving(&self) -> bool {
        self.leaving != 0
    }

    /// Sets the address of what belongs to the thread. It takes effect on going back.
    pub fn set_pointer(&mut self, address: u64) {
        self.pointer = address;
        // SAFETY: the slot is ours.
        unsafe { TlsSetValue(slots().pointer, address as *const _) };
    }

    /// The address that [`Block::set_pointer`] set.
    pub fn pointer(&self) -> u64 {
        self.pointer
    }
}

struct Slots {
    block: u32,
    pointer: u32,
}

static SLOTS: OnceLock<Slots> = OnceLock::new();

fn slots() -> &'static Slots {
    match SLOTS.get() {
        Some(slots) => slots,
        // Nothing here runs before `prepare`.
        None => std::process::abort(),
    }
}

/// Where a slot is from the start of the segment `gs`. Windows documents 64 there.
const fn place(slot: u32) -> u32 {
    0x1480 + slot * 8
}

/// Where the program finds, in `gs`, what [`Block::set_pointer`] set.
pub fn pointer_slot() -> u32 {
    SLOTS.get().map_or(place(0), |s| place(s.pointer))
}

/// Gets this process ready to run programs.
pub fn prepare() -> Result<(), String> {
    let old = "this processor is too old to run Linux programs";
    if !std::is_x86_feature_detected!("xsavec")
        || !std::is_x86_feature_detected!("avx")
        || std::arch::x86_64::__cpuid_count(7, 0).ebx & 1 == 0
    {
        return Err(old.into());
    }
    let slot = || {
        // SAFETY: takes no arguments.
        let slot = unsafe { TlsAlloc() };
        if slot < 64 {
            Ok(slot)
        } else {
            Err("Windows has no room for the state of the threads".to_owned())
        }
    };
    let slots = Slots {
        block: slot()?,
        pointer: slot()?,
    };
    if SLOTS.set(slots).is_err() {
        return Err("prepared twice".into());
    }
    // SAFETY: the handler stays for as long as the process.
    unsafe { AddVectoredExceptionHandler(1, Some(exception)) };
    Ok(())
}

/// Writes, at the end of `out`, what does the work of a `syscall`. It only changes `rcx` and
/// `r11`, as the instruction does, and does not touch the stack, which may be in use below its
/// end.
pub fn write_call(out: &mut Vec<u8>) {
    const ENTER: usize = offset_of!(Block, enter);
    // mov r11, gs:[SLOT]
    out.extend([0x65, 0x4c, 0x8b, 0x1c, 0x25]);
    out.extend(SLOTS.get().map_or(0, |s| place(s.block)).to_le_bytes());
    // lea rcx, [rip + 7]: right after the jump
    out.extend([0x48, 0x8d, 0x0d, 7, 0, 0, 0]);
    // jmp [r11 + ENTER]
    out.extend([0x41, 0xff, 0xa3]);
    out.extend((ENTER as u32).to_le_bytes());
}

const REGISTERS: usize = offset_of!(Block, registers);

/// Where system calls arrive: `r11` is the block and `rcx` where to go back to.
#[unsafe(naked)]
unsafe extern "C" fn enter() {
    naked_asm!(
        "mov [r11 + {rax}], rax",
        "mov [r11 + {rbx}], rbx",
        "mov [r11 + {rcx}], rcx",
        "mov [r11 + {rdx}], rdx",
        "mov [r11 + {rsi}], rsi",
        "mov [r11 + {rdi}], rdi",
        "mov [r11 + {rbp}], rbp",
        "mov [r11 + {rsp}], rsp",
        "mov [r11 + {r8}], r8",
        "mov [r11 + {r9}], r9",
        "mov [r11 + {r10}], r10",
        "mov [r11 + {r12}], r12",
        "mov [r11 + {r13}], r13",
        "mov [r11 + {r14}], r14",
        "mov [r11 + {r15}], r15",
        "mov rsp, [r11 + {host}]",
        "mov rbx, r11",
        // Which vector registers hold something: seldom more than the low halves, and then Rust
        // keeps all but six.
        "mov ecx, 1",
        "xgetbv",
        "test eax, 0xe4",
        "jnz 5f",
        "movaps [rbx + {low}], xmm0",
        "movaps [rbx + {low} + 16], xmm1",
        "movaps [rbx + {low} + 32], xmm2",
        "movaps [rbx + {low} + 48], xmm3",
        "movaps [rbx + {low} + 64], xmm4",
        "movaps [rbx + {low} + 80], xmm5",
        "mov rcx, rbx",
        "call {serve}",
        "vzeroupper",
        "movaps xmm0, [rbx + {low}]",
        "movaps xmm1, [rbx + {low} + 16]",
        "movaps xmm2, [rbx + {low} + 32]",
        "movaps xmm3, [rbx + {low} + 48]",
        "movaps xmm4, [rbx + {low} + 64]",
        "movaps xmm5, [rbx + {low} + 80]",
        "jmp 6f",
        "5:",
        "mov eax, 0xe6",
        "xor edx, edx",
        "xsavec64 [rbx + {vectors}]",
        "mov rcx, rbx",
        "call {serve}",
        "mov eax, 0xe6",
        "xor edx, edx",
        "xrstor64 [rbx + {vectors}]",
        "6:",
        "cmp qword ptr [rbx + {leaving}], 0",
        "jne {leave}",
        // Windows forgets it when the thread waits.
        "mov rdx, [rbx + {pointer}]",
        "rdfsbase rcx",
        "cmp rcx, rdx",
        "je 7f",
        "wrfsbase rdx",
        "7:",
        "mov r11, rbx",
        "jmp {back}",
        rax = const REGISTERS + offset_of!(Registers, rax),
        rbx = const REGISTERS + offset_of!(Registers, rbx),
        rcx = const REGISTERS + offset_of!(Registers, rcx),
        rdx = const REGISTERS + offset_of!(Registers, rdx),
        rsi = const REGISTERS + offset_of!(Registers, rsi),
        rdi = const REGISTERS + offset_of!(Registers, rdi),
        rbp = const REGISTERS + offset_of!(Registers, rbp),
        rsp = const REGISTERS + offset_of!(Registers, rsp),
        r8 = const REGISTERS + offset_of!(Registers, r8),
        r9 = const REGISTERS + offset_of!(Registers, r9),
        r10 = const REGISTERS + offset_of!(Registers, r10),
        r12 = const REGISTERS + offset_of!(Registers, r12),
        r13 = const REGISTERS + offset_of!(Registers, r13),
        r14 = const REGISTERS + offset_of!(Registers, r14),
        r15 = const REGISTERS + offset_of!(Registers, r15),
        host = const offset_of!(Block, host_stack),
        low = const offset_of!(Block, low_vectors),
        vectors = const offset_of!(Block, vectors),
        leaving = const offset_of!(Block, leaving),
        pointer = const offset_of!(Block, pointer),
        serve = sym calls::serve,
        leave = sym leave,
        back = sym back,
    )
}

/// Goes on in the program, with the registers in the block that `r11` points to.
#[unsafe(naked)]
unsafe extern "C" fn back() {
    naked_asm!(
        "mov rax, [r11 + {rax}]",
        "mov rbx, [r11 + {rbx}]",
        "mov rcx, [r11 + {rcx}]",
        "mov rdx, [r11 + {rdx}]",
        "mov rsi, [r11 + {rsi}]",
        "mov rdi, [r11 + {rdi}]",
        "mov rbp, [r11 + {rbp}]",
        "mov rsp, [r11 + {rsp}]",
        "mov r8, [r11 + {r8}]",
        "mov r9, [r11 + {r9}]",
        "mov r10, [r11 + {r10}]",
        "mov r12, [r11 + {r12}]",
        "mov r13, [r11 + {r13}]",
        "mov r14, [r11 + {r14}]",
        "mov r15, [r11 + {r15}]",
        // The flags, as the instruction leaves them there.
        "mov r11d, 0x202",
        "jmp rcx",
        rax = const REGISTERS + offset_of!(Registers, rax),
        rbx = const REGISTERS + offset_of!(Registers, rbx),
        rcx = const REGISTERS + offset_of!(Registers, rcx),
        rdx = const REGISTERS + offset_of!(Registers, rdx),
        rsi = const REGISTERS + offset_of!(Registers, rsi),
        rdi = const REGISTERS + offset_of!(Registers, rdi),
        rbp = const REGISTERS + offset_of!(Registers, rbp),
        rsp = const REGISTERS + offset_of!(Registers, rsp),
        r8 = const REGISTERS + offset_of!(Registers, r8),
        r9 = const REGISTERS + offset_of!(Registers, r9),
        r10 = const REGISTERS + offset_of!(Registers, r10),
        r12 = const REGISTERS + offset_of!(Registers, r12),
        r13 = const REGISTERS + offset_of!(Registers, r13),
        r14 = const REGISTERS + offset_of!(Registers, r14),
        r15 = const REGISTERS + offset_of!(Registers, r15),
    )
}

/// Room under the registers kept by [`start`]: 32 bytes that functions of Windows expect, and
/// xmm6 to xmm15.
const FRAME: usize = 32 + 160 + 8;

/// Goes into the program, and returns when it has ended.
#[unsafe(naked)]
unsafe extern "win64" fn start(block: *mut Block) {
    naked_asm!(
        "push rbx",
        "push rbp",
        "push rdi",
        "push rsi",
        "push r12",
        "push r13",
        "push r14",
        "push r15",
        "sub rsp, {frame}",
        "movaps [rsp + 32], xmm6",
        "movaps [rsp + 48], xmm7",
        "movaps [rsp + 64], xmm8",
        "movaps [rsp + 80], xmm9",
        "movaps [rsp + 96], xmm10",
        "movaps [rsp + 112], xmm11",
        "movaps [rsp + 128], xmm12",
        "movaps [rsp + 144], xmm13",
        "movaps [rsp + 160], xmm14",
        "movaps [rsp + 176], xmm15",
        "mov [rcx + {host}], rsp",
        "mov r11, rcx",
        "jmp {back}",
        frame = const FRAME,
        host = const offset_of!(Block, host_stack),
        back = sym back,
    )
}

/// The way out of [`start`]. The stack is as it left it.
#[unsafe(naked)]
unsafe extern "C" fn leave() {
    naked_asm!(
        "movaps xmm6, [rsp + 32]",
        "movaps xmm7, [rsp + 48]",
        "movaps xmm8, [rsp + 64]",
        "movaps xmm9, [rsp + 80]",
        "movaps xmm10, [rsp + 96]",
        "movaps xmm11, [rsp + 112]",
        "movaps xmm12, [rsp + 128]",
        "movaps xmm13, [rsp + 144]",
        "movaps xmm14, [rsp + 160]",
        "movaps xmm15, [rsp + 176]",
        "add rsp, {frame}",
        "pop r15",
        "pop r14",
        "pop r13",
        "pop r12",
        "pop rsi",
        "pop rdi",
        "pop rbp",
        "pop rbx",
        "ret",
        frame = const FRAME,
    )
}

/// Runs a program from the given registers, until it ends.
pub fn run(registers: Registers, pointer: u64) -> Result<(), String> {
    let mut block = Box::new(Block {
        vectors: [0; _],
        low_vectors: [[0; 16]; 6],
        enter,
        registers,
        host_stack: 0,
        pointer: 0,
        leaving: 0,
    });
    block.set_pointer(pointer);
    let place = &raw mut *block;
    // SAFETY: the slot is ours, and the block outlives the program, whose code is loaded.
    unsafe {
        if TlsSetValue(slots().block, place.cast()) == 0 {
            return Err("the state of the thread could not be set".into());
        }
        asm!("wrfsbase {}", in(reg) pointer);
        start(place);
        TlsSetValue(slots().block, std::ptr::null());
        asm!("wrfsbase {}", in(reg) 0_u64);
    }
    Ok(())
}

/// The slots, which have to be the same in all the processes of a container, as they are in the
/// code of the programs.
pub fn slot_numbers() -> (u32, u32) {
    let slots = slots();
    (slots.block, slots.pointer)
}

/// Deals with the exceptions of the program that are not its fault.
unsafe extern "system" fn exception(info: *mut EXCEPTION_POINTERS) -> i32 {
    // SAFETY: Windows passes valid pointers.
    let (record, context) = unsafe { (&*(*info).ExceptionRecord, &mut *(*info).ContextRecord) };
    match record.ExceptionCode {
        EXCEPTION_BREAKPOINT => {
            if let Some(detour) = rewrite::trap(context.Rip) {
                context.Rip = detour;
                return EXCEPTION_CONTINUE_EXECUTION;
            }
        }
        EXCEPTION_ACCESS_VIOLATION => {
            // SAFETY: the slot is ours; it is empty in threads that run no program.
            let block = unsafe { TlsGetValue(slots().block) }.cast::<Block>();
            // SAFETY: of this same thread, which is not using it now.
            let pointer = unsafe { block.as_ref() }.map_or(0, |b| b.pointer);
            let current: u64;
            // SAFETY: only reads a register, which `prepare` made sure there is.
            unsafe { asm!("rdfsbase {}", out(reg) current) };
            // Windows forgot it when another thread had its turn. The program tries again.
            if pointer != 0 && current != pointer {
                // SAFETY: Windows does not use this register.
                unsafe { asm!("wrfsbase {}", in(reg) pointer) };
                return EXCEPTION_CONTINUE_EXECUTION;
            }
        }
        _ => {}
    }
    EXCEPTION_CONTINUE_SEARCH
}
