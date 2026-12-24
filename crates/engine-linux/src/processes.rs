//! The system calls about processes: to make them, to change their program, to wait for them...

use std::collections::HashMap;
use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::System::Threading::{
    CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, CreateWaitableTimerExW, INFINITE, OpenProcess,
    PROCESS_QUERY_INFORMATION, PROCESS_TERMINATE, PROCESS_VM_OPERATION, PROCESS_VM_WRITE,
    SetWaitableTimer, TIMER_ALL_ACCESS, TerminateProcess, WaitForMultipleObjects,
    WaitForSingleObject,
};

use crate::errno::Errno;
use crate::kernel::{End, Job, Kernel, Key, Process};
use crate::shared::{self, kernel};
use crate::signals::{Next, PIPE};
use crate::thread::{Block, Registers};
use crate::tree::{Kind, Tree};
use crate::{Answer, elf, memory, rewrite};

/// The process of Linux that this one runs, and the slot it has.
static CURRENT: AtomicU32 = AtomicU32::new(0);
static SLOT: AtomicUsize = AtomicUsize::new(0);
/// Whether there may be signals to deal with. `wait` finds out on its way.
static LOOK: AtomicBool = AtomicBool::new(true);

/// Whether there are signals to deal with.
pub fn has_signals() -> bool {
    LOOK.swap(true, Ordering::Relaxed) && kernel(|k| me(k, |p| p.signals.any()))
}

/// Says which process this one runs from now on.
pub fn set_current(process: u32) {
    CURRENT.store(process, Ordering::Relaxed);
}

/// Says which slot this process has.
pub fn set_slot(slot: usize) {
    SLOT.store(slot, Ordering::Relaxed);
}

/// The number of this process.
pub fn current() -> u32 {
    CURRENT.load(Ordering::Relaxed)
}

/// Does something with the state of this process.
pub fn me<T>(kernel: &mut Kernel, f: impl FnOnce(&mut Process) -> T) -> T {
    match kernel.processes.get_mut(&current()) {
        Some(process) => f(process),
        // It is there until it ends, and then its program does not run.
        None => std::process::abort(),
    }
}

/// Waits until this process is woken, or until the time comes.
pub fn pause(until: Option<Instant>) {
    static TIMER: OnceLock<usize> = OnceLock::new();
    let event = shared::event(SLOT.load(Ordering::Relaxed));
    let Some(until) = until else {
        // SAFETY: the handle is never closed.
        unsafe { WaitForSingleObject(event, INFINITE) };
        return;
    };
    let left = until.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return;
    }
    // SAFETY: takes no pointers. The normal wait is only right to some 15 ms.
    let timer = *TIMER.get_or_init(|| unsafe {
        CreateWaitableTimerExW(
            std::ptr::null(),
            std::ptr::null(),
            CREATE_WAITABLE_TIMER_HIGH_RESOLUTION,
            TIMER_ALL_ACCESS,
        ) as usize
    }) as HANDLE;
    let time = -i64::try_from(left.as_nanos().div_ceil(100)).unwrap_or(i64::MAX);
    // SAFETY: both handles last as long as the process.
    unsafe {
        SetWaitableTimer(timer, &time, 0, None, null_mut(), 0);
        WaitForMultipleObjects(2, [event, timer].as_ptr(), 0, INFINITE);
    }
}

/// Tries something until it does not have to wait, a signal comes or it is too late.
pub fn wait(
    until: Option<Instant>,
    late: Answer,
    mut f: impl FnMut(&mut Kernel) -> Answer,
) -> Answer {
    loop {
        let answer = kernel(|k| {
            let answer = f(k);
            let wakes = me(k, |p| {
                if answer != Err(Errno::WAIT) {
                    p.waits.clear();
                }
                std::mem::take(&mut p.files.wakes)
            });
            if !wakes.is_empty() {
                k.wake(&wakes);
            }
            let signals = me(k, |p| p.signals.any());
            LOOK.store(signals, Ordering::Relaxed);
            if answer == Err(Errno::WAIT) && signals {
                me(k, |p| p.waits.clear());
                return Err(Errno::INTR);
            }
            answer
        });
        if answer != Err(Errno::WAIT) {
            return answer;
        }
        if until.is_some_and(|until| until <= Instant::now()) {
            kernel(|k| me(k, |p| p.waits.clear()));
            return late;
        }
        pause(until);
    }
}

/// Sleeps for some time.
pub fn sleep(time: Duration) -> Answer {
    wait(Some(Instant::now() + time), Ok(0), |_| Err(Errno::WAIT))
}

/// Access to the process of Windows of another slot.
fn open(slot: usize, process: u32) -> Result<HANDLE, Errno> {
    static KNOWN: Mutex<Option<HashMap<usize, (u32, usize)>>> = Mutex::new(None);
    let mut known = KNOWN.lock().unwrap_or_else(PoisonError::into_inner);
    let known = known.get_or_insert_default();
    if let Some(&(number, handle)) = known.get(&slot) {
        if number == process {
            return Ok(handle as HANDLE);
        }
        // SAFETY: only the list had it.
        unsafe { CloseHandle(handle as HANDLE) };
    }
    let rights =
        PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_QUERY_INFORMATION | PROCESS_TERMINATE;
    // SAFETY: takes no pointers.
    let handle = unsafe { OpenProcess(rights, 0, process) };
    if handle.is_null() {
        known.remove(&slot);
        return Err(Errno::AGAIN);
    }
    known.insert(slot, (process, handle as usize));
    Ok(handle)
}

/// `fork`, `vfork`, and `clone` when it makes a process: the memory is copied to a process of
/// Windows that was waiting, at the same addresses, and that one goes on as the child.
pub fn fork(block: &mut Block, number: u64, a: [u64; 6]) -> Answer {
    const SHARE_THREAD: u64 = 0x1_0000;
    const VFORK: u64 = 0x4000;
    const SET_POINTER: u64 = 0x8_0000;
    const PARENT_NUMBER: u64 = 0x10_0000;
    const CHILD_NUMBER: u64 = 0x100_0000;
    let (flags, stack) = match number {
        56 => (a[0], a[1]),
        58 => (VFORK, 0),
        _ => (0, 0),
    };
    if flags & SHARE_THREAD != 0 {
        return Err(Errno::NOSYS);
    }
    let slot = wait(None, Ok(0), |k| match k.take_idle() {
        Some(slot) => Ok(slot as u64),
        None => {
            me(k, |p| p.waits = vec![Key::Worker]);
            Err(Errno::WAIT)
        }
    })? as usize;
    let (parts, process) = kernel(|k| {
        (
            me(k, |p| p.memory.parts(block.registers.rsp)),
            k.slots[slot].process,
        )
    });
    // Outside of the lock: only this thread changes this memory.
    let copied = open(slot, process).and_then(|to| parts.iter().try_for_each(|part| part.copy(to)));
    if let Err(error) = copied {
        // What it has got is of no use. Another will take its place.
        if let Ok(handle) = open(slot, process) {
            // SAFETY: one of ours, that was waiting.
            unsafe { TerminateProcess(handle, 1) };
        }
        return Err(error);
    }
    let mut registers = block.registers.clone();
    registers.rax = 0;
    if stack != 0 {
        registers.rsp = stack;
    }
    let pointer = if flags & SET_POINTER != 0 {
        a[4]
    } else {
        block.pointer()
    };
    let child = kernel(|k| {
        let new = me(k, |p| Process {
            memory: p.memory.clone(),
            files: p.files.fork(),
            signals: p.signals.fork(),
            parent: current(),
            group: p.group,
            session: p.session,
            slot,
            waits: Vec::new(),
            ended: None,
        });
        let child = k.add(new);
        k.slots[slot].job = Some((
            child,
            Job::Go {
                registers: Box::new(registers.clone()),
                pointer,
                traps: rewrite::traps(),
            },
        ));
        child
    });
    if flags & CHILD_NUMBER != 0 {
        let handle = open(slot, process)?;
        memory::write_to(handle, a[3], &child.to_le_bytes())?;
    }
    if flags & PARENT_NUMBER != 0 {
        kernel(|k| me(k, |p| p.memory.put(a[2], &child.to_le_bytes())))?;
    }
    shared::wake(slot);
    if flags & VFORK != 0 {
        // Signals wait too, as on Linux.
        loop {
            let going = kernel(|k| {
                let going = k
                    .processes
                    .get(&child)
                    .is_some_and(|c| c.ended.is_none() && c.files.holds_parent);
                me(k, |p| {
                    p.waits = if going {
                        vec![Key::Released(child)]
                    } else {
                        Vec::new()
                    };
                });
                going
            });
            if !going {
                break;
            }
            pause(None);
        }
    }
    Ok(u64::from(child))
}

/// The program that a file is for: itself, or the one named in its first line.
fn resolve(
    tree: &Tree,
    from: usize,
    path: &str,
    arguments: &mut Vec<String>,
) -> Result<String, Errno> {
    let mut path = path.to_owned();
    for _ in 0..5 {
        let id = tree.find(from, &path, true)?;
        let node = tree.node(id);
        let Kind::File(contents) = &node.kind else {
            return Err(Errno::ACCES);
        };
        if node.mode & 0o111 == 0 {
            return Err(Errno::ACCES);
        }
        let Some(line) = contents.strip_prefix(b"#!") else {
            // From here on it does not depend on the current directory.
            if !path.starts_with('/') {
                path = format!("{}/{path}", tree.path(from));
            }
            return Ok(path);
        };
        let line = line.split(|&b| b == b'\n').next().unwrap_or_default();
        let line = String::from_utf8_lossy(line).into_owned();
        let line = line.trim();
        let (program, argument) = match line.split_once([' ', '\t']) {
            Some((program, argument)) => (program, Some(argument.trim())),
            None => (line, None),
        };
        if program.is_empty() {
            return Err(Errno::NOEXEC);
        }
        let mut new = vec![program.to_owned()];
        new.extend(argument.map(str::to_owned));
        new.push(path);
        new.extend(arguments.drain(..).skip(1));
        *arguments = new;
        path = program.to_owned();
    }
    Err(Errno::LOOP)
}

/// Changes the program of this process. Returns the registers to start with.
pub fn exec(path: &str, arguments: &[String], environment: &[String]) -> Result<Registers, Errno> {
    kernel(|k| {
        let (tree, codes) = (&k.tree, &mut k.codes);
        let Some(process) = k.processes.get_mut(&current()) else {
            return Err(Errno::SRCH);
        };
        let mut arguments = arguments.to_vec();
        let path = resolve(tree, process.files.current, path, &mut arguments)?;
        // Mistakes in the file are to be found while the old program is still there.
        elf::check(tree, &path)?;
        process.memory.clear()?;
        rewrite::set_traps(&[]);
        let start = elf::load(
            &mut process.memory,
            codes,
            tree,
            &path,
            &arguments,
            environment,
        );
        let Ok(start) = start else {
            // There is nothing to go back to.
            process.signals.kill();
            return Err(Errno::NOMEM);
        };
        process.signals.exec();
        process.files.exec(&mut k.tree);
        let mut keys = std::mem::take(&mut process.files.wakes);
        keys.push(Key::Released(current()));
        k.wake(&keys);
        Ok(Registers {
            rcx: start.entry,
            rsp: start.stack,
            ..Registers::default()
        })
    })
}

/// `execve`.
pub fn exec_call(block: &mut Block, a: [u64; 6]) -> Answer {
    let (path, arguments, environment) = kernel(|k| {
        me(k, |p| {
            let list = |mut at: u64| -> Result<Vec<String>, Errno> {
                let mut out = Vec::new();
                while at != 0 {
                    let text = p.memory.number(at)?;
                    if text == 0 {
                        break;
                    }
                    out.push(p.memory.long_text(text)?);
                    at += 8;
                }
                Ok(out)
            };
            Ok::<_, Errno>((p.memory.text(a[0])?, list(a[1])?, list(a[2])?))
        })
    })?;
    block.registers = exec(&path, &arguments, &environment)?;
    block.set_pointer(0);
    Ok(0)
}

/// `wait4`.
fn wait_child(which: i32, status: u64, options: u64) -> Answer {
    const DO_NOT_WAIT: u64 = 1;
    wait(None, Ok(0), |k| {
        let mine = current();
        let group = me(k, |p| p.group);
        let mut any = false;
        let mut found = None;
        for (&number, process) in &k.processes {
            let wanted = match which {
                -1 => true,
                0 => process.group == group,
                1.. => number == which.unsigned_abs(),
                _ => process.group == which.unsigned_abs(),
            };
            if process.parent == mine && number != mine && wanted {
                any = true;
                if let Some(end) = process.ended {
                    found = Some((number, end));
                    break;
                }
            }
        }
        match found {
            Some((number, end)) => {
                if status != 0 {
                    let value = match end {
                        End::Code(code) => u32::from(code) << 8,
                        End::Signal(signal) => signal,
                    };
                    me(k, |p| p.memory.put(status, &value.to_le_bytes()))?;
                }
                k.processes.remove(&number);
                Ok(u64::from(number))
            }
            None if !any => Err(Errno::CHILD),
            None if options & DO_NOT_WAIT != 0 => Ok(0),
            None => {
                me(k, |p| p.waits = vec![Key::Child(mine)]);
                Err(Errno::WAIT)
            }
        }
    })
}

/// Sends a signal to a process.
fn signal(k: &mut Kernel, number: u32, signal: u32) {
    let Some(process) = k.processes.get_mut(&number) else {
        return;
    };
    // The first process only gets the signals it has a handler for.
    if signal == 0 || process.ended.is_some() || number == 1 && process.signals.ends_with(signal) {
        return;
    }
    let slot = process.slot;
    let at_once = process.signals.ends_with(signal) && process.waits.is_empty();
    process.signals.raise(signal);
    if at_once && number != current() {
        // It may be calculating, and never look. As this thread has the lock, that one is not
        // in the middle of a change.
        let windows = k.slots[slot].process;
        if let Ok(handle) = open(slot, windows) {
            // SAFETY: one of ours. The supervisor starts another in its place.
            unsafe { TerminateProcess(handle, 0) };
            shared::wake_lock();
            k.end(number, End::Signal(signal));
        }
    } else {
        shared::wake(slot);
    }
}

fn kill(which: i32, number: u64) -> Answer {
    if number > 64 {
        return Err(Errno::INVAL);
    }
    kernel(|k| {
        let mine = current();
        let group = match which {
            0 => me(k, |p| p.group),
            other => other.unsigned_abs(),
        };
        let targets: Vec<u32> = k
            .processes
            .iter()
            .filter(|&(&n, p)| match which {
                1.. => n == group,
                -1 => n != 1 && n != mine,
                _ => p.group == group,
            })
            .map(|(&n, _)| n)
            .collect();
        if targets.is_empty() {
            return Err(Errno::SRCH);
        }
        for target in targets {
            signal(k, target, number as u32);
        }
        Ok(0)
    })
}

/// Deals with the signals that have come, when a call is over. `call` is its number if a signal
/// interrupted it.
pub fn deal_with_signals(block: &mut Block, call: Option<u64>) {
    let end = kernel(|k| {
        me(k, |p| {
            match p.signals.next() {
                Next::Nothing => None,
                Next::End(signal) => Some(signal),
                Next::Handle(signal) => p
                    .signals
                    .enter(&mut p.memory, &mut block.registers, signal, call)
                    // Without a stack for the handler, the process ends as with a bad access.
                    .err()
                    .map(|_| 11),
            }
        })
    });
    if let Some(signal) = end {
        finish(block, End::Signal(signal));
    }
}

/// Ends this process.
pub fn finish(block: &mut Block, end: End) {
    kernel(|k| k.end(current(), end));
    block.leave();
}

/// Serves the calls of this file, or says that it is another one.
pub fn serve(number: u64, a: [u64; 6]) -> Option<Answer> {
    let answer = match number {
        13 => kernel(|k| me(k, |p| p.signals.action(&mut p.memory, a[0], a[1], a[2]))).map(|()| 0),
        14 => kernel(|k| me(k, |p| p.signals.block(&mut p.memory, a[0], a[1], a[2]))).map(|()| 0),
        // rt_sigsuspend
        130 => {
            let old = kernel(|k| {
                me(k, |p| {
                    let new = p.memory.number(a[0])?;
                    p.signals.suspend(new);
                    Ok::<_, Errno>(())
                })
            });
            match old {
                Ok(()) => wait(None, Ok(0), |_| Err(Errno::WAIT)),
                Err(error) => Err(error),
            }
        }
        // getpid, gettid, set_tid_address
        39 | 186 | 218 => Ok(u64::from(current())),
        110 => kernel(|k| me(k, |p| Ok(u64::from(p.parent)))),
        61 => wait_child(a[0] as i32, a[1], a[2]),
        62 => kill(a[0] as i32, a[1]),
        200 => kill(a[0] as i32, a[1]),
        234 => kill(a[1] as i32, a[2]),
        111 => kernel(|k| me(k, |p| Ok(u64::from(p.group)))),
        // getpgid, getsid
        121 | 124 => kernel(|k| {
            let which = if a[0] == 0 { current() } else { a[0] as u32 };
            let process = k.processes.get(&which).ok_or(Errno::SRCH)?;
            let answer = if number == 121 {
                process.group
            } else {
                process.session
            };
            Ok(u64::from(answer))
        }),
        // setpgid
        109 => kernel(|k| {
            let which = if a[0] == 0 { current() } else { a[0] as u32 };
            let process = k.processes.get_mut(&which).ok_or(Errno::SRCH)?;
            process.group = if a[1] == 0 { which } else { a[1] as u32 };
            Ok(0)
        }),
        // setsid
        112 => kernel(|k| {
            me(k, |p| {
                if p.group == current() {
                    return Err(Errno::PERM);
                }
                (p.group, p.session) = (current(), current());
                Ok(u64::from(current()))
            })
        }),
        _ => return None,
    };
    Some(answer)
}

/// What writing to a pipe without readers brings.
pub fn broken_pipe() {
    kernel(|k| me(k, |p| p.signals.raise(PIPE)));
}
