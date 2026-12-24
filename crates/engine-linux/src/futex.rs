//! `futex`: threads that wait for a word of memory to change.
//!
//! The list of who waits is of this process of Windows, without the lock of the container: this
//! is what threads use to share work, and it has to be quick.

use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use crate::Answer;
use crate::errno::Errno;
use crate::processes;
use crate::shared::{self, kernel};

const LISTS: usize = 256;
const WAITING: u32 = 0;
const WOKEN: u32 = 1;

struct Waiter {
    address: u64,
    bits: u32,
    event: usize,
    /// In the stack of the thread that waits, which stays there until it is out of the list.
    note: *const Note,
}

// SAFETY: the note only has atomics, and is there while the waiter is in a list.
unsafe impl Send for Waiter {}

struct Note {
    state: AtomicU32,
    list: AtomicUsize,
}

static WAITERS: [Mutex<Vec<Waiter>>; LISTS] = [const { Mutex::new(Vec::new()) }; LISTS];

fn place(address: u64) -> usize {
    ((address >> 2 ^ address >> 10) % LISTS as u64) as usize
}

fn list(place: usize) -> MutexGuard<'static, Vec<Waiter>> {
    WAITERS[place]
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

fn word(address: u64) -> Result<&'static AtomicU32, Errno> {
    if !address.is_multiple_of(4) {
        return Err(Errno::INVAL);
    }
    if !kernel(|k| processes::me(k, |p| p.memory.allows(address, 4, false))) {
        return Err(Errno::FAULT);
    }
    // SAFETY: aligned, and the program has it.
    Ok(unsafe { &*(address as *const AtomicU32) })
}

fn wait(address: u64, value: u32, bits: u32, until: Option<Instant>) -> Answer {
    let word = word(address)?;
    if bits == 0 {
        return Err(Errno::INVAL);
    }
    let first = place(address);
    let note = Note {
        state: AtomicU32::new(WAITING),
        list: AtomicUsize::new(first),
    };
    let mut waiters = list(first);
    if word.load(Ordering::SeqCst) != value {
        return Err(Errno::AGAIN);
    }
    waiters.push(Waiter {
        address,
        bits,
        event: processes::event(),
        note: &raw const note,
    });
    drop(waiters);
    // Many times the other is about to finish, and sleeping takes longer.
    for _ in 0..200 {
        if note.state.load(Ordering::Acquire) == WOKEN {
            return Ok(0);
        }
        std::hint::spin_loop();
    }
    loop {
        processes::pause(until);
        if note.state.load(Ordering::Acquire) == WOKEN {
            return Ok(0);
        }
        let error = if processes::has_signals() {
            Errno::INTR
        } else if until.is_some_and(|u| u <= Instant::now()) {
            Errno::TIMEDOUT
        } else {
            continue;
        };
        // Out of the list, which may be another by now.
        loop {
            let at = note.list.load(Ordering::Acquire);
            let mut waiters = list(at);
            if note.state.load(Ordering::Acquire) == WOKEN {
                return Ok(0);
            }
            if note.list.load(Ordering::Acquire) == at {
                waiters.retain(|w| !std::ptr::eq(w.note, &raw const note));
                return Err(error);
            }
        }
    }
}

/// Wakes up to `count` of those that wait for `address`.
pub fn wake(address: u64, count: u32, bits: u32) -> u64 {
    let mut events = [0; 16];
    let mut done = 0;
    let mut left = true;
    while left {
        let mut found = 0;
        left = false;
        let mut waiters = list(place(address));
        waiters.retain(|w| {
            if w.address != address || w.bits & bits == 0 || done >= u64::from(count) {
                return true;
            }
            if found == events.len() {
                left = true;
                return true;
            }
            events[found] = w.event;
            found += 1;
            done += 1;
            // SAFETY: it waits for this, so it is still there.
            unsafe { (*w.note).state.store(WOKEN, Ordering::Release) };
            false
        });
        drop(waiters);
        for &event in &events[..found] {
            shared::wake(event);
        }
    }
    done
}

/// Wakes some, and makes others wait for another address.
fn move_on(from: u64, to: u64, wakes: u32, moves: u32, value: Option<u32>) -> Answer {
    let word = word(from)?;
    let (a, b) = (place(from), place(to));
    let mut first = list(a.min(b));
    let mut second = (a != b).then(|| list(a.max(b)));
    if value.is_some_and(|v| word.load(Ordering::SeqCst) != v) {
        return Err(Errno::AGAIN);
    }
    let (mut woken, mut moved) = (0, Vec::new());
    let mut events = Vec::new();
    let source = if a <= b {
        &mut *first
    } else {
        second.as_mut().map_or(&mut *first, |s| s)
    };
    let mut i = 0;
    while i < source.len() {
        if source[i].address != from {
            i += 1;
        } else if woken < wakes {
            let waiter = source.remove(i);
            woken += 1;
            events.push(waiter.event);
            // SAFETY: as in `wake`.
            unsafe { (*waiter.note).state.store(WOKEN, Ordering::Release) };
        } else if (moved.len() as u32) < moves {
            let waiter = source.remove(i);
            // SAFETY: as in `wake`.
            unsafe { (*waiter.note).list.store(b, Ordering::Release) };
            moved.push(Waiter {
                address: to,
                ..waiter
            });
        } else {
            break;
        }
    }
    let total = u64::from(woken) + moved.len() as u64;
    let target = if b <= a {
        &mut *first
    } else {
        second.as_mut().map_or(&mut *first, |s| s)
    };
    target.append(&mut moved);
    drop((first, second));
    events.into_iter().for_each(shared::wake);
    Ok(total)
}

/// Changes a word, wakes those that wait for another and, if the old value was as told, those
/// that wait for the changed one.
fn wake_after_change(a: [u64; 6]) -> Answer {
    let word = word(a[4])?;
    let what = a[5] as u32;
    let mut value = what >> 12 & 0xfff;
    if what >> 28 & 8 != 0 {
        value = 1_u32.checked_shl(value).unwrap_or(0);
    }
    let old = match what >> 28 & 7 {
        0 => word.swap(value, Ordering::SeqCst),
        1 => word.fetch_add(value, Ordering::SeqCst),
        2 => word.fetch_or(value, Ordering::SeqCst),
        3 => word.fetch_and(!value, Ordering::SeqCst),
        4 => word.fetch_xor(value, Ordering::SeqCst),
        _ => return Err(Errno::NOSYS),
    };
    let (old, with) = (old.cast_signed(), (what & 0xfff).cast_signed());
    let also = match what >> 24 & 0xf {
        0 => old == with,
        1 => old != with,
        2 => old < with,
        3 => old <= with,
        4 => old > with,
        5 => old >= with,
        _ => return Err(Errno::NOSYS),
    };
    let mut done = wake(a[0], a[2] as u32, u32::MAX);
    if also {
        done += wake(a[4], a[3] as u32, u32::MAX);
    }
    Ok(done)
}

/// The system call. `time` tells the one at an address, and `now` the one of a clock.
pub fn serve(
    a: [u64; 6],
    time: impl Fn(u64) -> Result<Duration, Errno>,
    now: impl Fn(u64) -> Result<Duration, Errno>,
) -> Answer {
    const REAL_TIME: u64 = 256;
    let operation = a[1] & 0x7f;
    let (count, value) = (a[2] as u32, a[3] as u32);
    match operation {
        0 | 9 => {
            let until = if a[3] == 0 {
                None
            } else if operation == 0 {
                Some(Instant::now() + time(a[3])?)
            } else {
                let clock = u64::from(a[1] & REAL_TIME == 0);
                Some(Instant::now() + time(a[3])?.saturating_sub(now(clock)?))
            };
            let bits = if operation == 0 {
                u32::MAX
            } else {
                a[5] as u32
            };
            wait(a[0], count, bits, until)
        }
        1 => Ok(wake(a[0], count, u32::MAX)),
        10 => Ok(wake(a[0], count, a[5] as u32)),
        3 => move_on(a[0], a[4], count, value, None),
        4 => move_on(a[0], a[4], count, value, Some(a[5] as u32)),
        5 => wake_after_change(a),
        _ => Err(Errno::NOSYS),
    }
}
