//! Signals.
//!
//! They reach a program when it comes out of a system call. One that is calculating gets them at
//! its next call.

use crate::errno::Errno;
use crate::memory::Memory;
use crate::thread::Registers;

/// The one that a parent gets when a child ends.
pub const CHILD: u32 = 17;
/// The one for writing to a pipe that nobody reads.
pub const PIPE: u32 = 13;
const KILL: u32 = 9;
const STOP: u32 = 19;

const IGNORE: u64 = 1;
const NO_WAIT: u64 = 2;
const RESTART: u64 = 0x1000_0000;
const ONCE: u64 = 0x8000_0000;
const NO_DEFER: u64 = 0x4000_0000;
/// Marks a call to be made again, in a field of the frame that Linux does not use.
const AGAIN: u64 = 0x7369_6c6f_626f_7801;

/// Sizes of what goes to the stack of the program.
const CONTEXT: usize = 304;
const FRAME: usize = 8 + CONTEXT + 128;
/// In the context: the registers, the mark and the blocked signals.
const REGISTERS: usize = 40;
const MARK: usize = REGISTERS + 24 * 8;
const BLOCKED: usize = 296;

/// What to do with a signal: the numbers of `rt_sigaction`.
#[derive(Debug, Default, Clone, Copy)]
struct Action {
    handler: u64,
    flags: u64,
    restorer: u64,
    blocked: u64,
}

/// What a process does with signals.
#[derive(Debug, Clone)]
pub struct Signals {
    actions: [Action; 65],
    /// A bit for each, from signal 1.
    pub blocked: u64,
    pending: u64,
    /// What was blocked before `rt_sigsuspend`.
    before: Option<u64>,
}

/// What comes next.
#[derive(Debug, PartialEq, Eq)]
pub enum Next {
    /// Nothing.
    Nothing,
    /// The process ends.
    End(u32),
    /// The handler of this signal runs.
    Handle(u32),
}

fn bit(signal: u32) -> u64 {
    1 << (signal - 1)
}

impl Default for Signals {
    fn default() -> Self {
        Self {
            actions: [Action::default(); 65],
            blocked: 0,
            pending: 0,
            before: None,
        }
    }
}

impl Signals {
    fn is_ignored(&self, signal: u32) -> bool {
        match self.actions[signal as usize].handler {
            // By default: SIGCHLD, SIGCONT, SIGURG, SIGWINCH, and, until there is a terminal that
            // stops processes, the ones to stop.
            0 => matches!(signal, 17..=23 | 28),
            IGNORE => true,
            _ => false,
        }
    }

    /// Whether the children that end are to be forgotten.
    pub fn forgets_children(&self) -> bool {
        let action = &self.actions[CHILD as usize];
        action.handler == IGNORE || action.flags & NO_WAIT != 0
    }

    /// Leaves a signal for the process.
    pub fn raise(&mut self, signal: u32) {
        if !self.is_ignored(signal) {
            self.pending |= bit(signal);
        }
    }

    /// Whether a signal ends the process at once.
    pub fn ends_with(&self, signal: u32) -> bool {
        signal == KILL
            || self.actions[signal as usize].handler == 0
                && !self.is_ignored(signal)
                && self.blocked & bit(signal) == 0
    }

    /// Whether there is a signal to deal with.
    pub fn any(&self) -> bool {
        self.pending & !self.blocked != 0
    }

    /// Takes the next signal to deal with.
    pub fn next(&mut self) -> Next {
        while self.any() {
            let signal = (self.pending & !self.blocked).trailing_zeros() + 1;
            self.pending &= !bit(signal);
            if self.is_ignored(signal) {
                continue;
            }
            return if self.actions[signal as usize].handler == 0 {
                Next::End(signal)
            } else {
                Next::Handle(signal)
            };
        }
        Next::Nothing
    }

    /// `rt_sigaction`.
    pub fn action(
        &mut self,
        memory: &mut Memory,
        signal: u64,
        new: u64,
        old: u64,
    ) -> Result<(), Errno> {
        if !(1..=64).contains(&signal) {
            return Err(Errno::INVAL);
        }
        let place = signal as usize;
        let before = self.actions[place];
        if new != 0 {
            if signal == u64::from(KILL) || signal == u64::from(STOP) {
                return Err(Errno::INVAL);
            }
            self.actions[place] = Action {
                handler: memory.number(new)?,
                flags: memory.number(new + 8)?,
                restorer: memory.number(new + 16)?,
                blocked: memory.number(new + 24)?,
            };
            if self.is_ignored(signal as u32) {
                self.pending &= !bit(signal as u32);
            }
        }
        if old != 0 {
            let words = [
                before.handler,
                before.flags,
                before.restorer,
                before.blocked,
            ];
            memory.put(old, &words.map(u64::to_le_bytes).concat())?;
        }
        Ok(())
    }

    /// `rt_sigprocmask`.
    pub fn block(
        &mut self,
        memory: &mut Memory,
        how: u64,
        new: u64,
        old: u64,
    ) -> Result<(), Errno> {
        let before = self.blocked;
        if new != 0 {
            let set = memory.number(new)?;
            let all = match how {
                0 => before | set,
                1 => before & !set,
                2 => set,
                _ => return Err(Errno::INVAL),
            };
            self.blocked = all & !(bit(KILL) | bit(STOP));
        }
        if old != 0 {
            memory.put(old, &before.to_le_bytes())?;
        }
        Ok(())
    }

    /// What a child starts with.
    pub fn fork(&self) -> Self {
        Self {
            pending: 0,
            ..self.clone()
        }
    }

    /// Leaves the signal that cannot be avoided.
    pub fn kill(&mut self) {
        self.pending |= bit(KILL);
    }

    /// Changes the blocked signals until one comes.
    pub fn suspend(&mut self, blocked: u64) {
        self.before = Some(self.blocked);
        self.blocked = blocked & !(bit(KILL) | bit(STOP));
    }

    /// What is left for the next program: only what was ignored.
    pub fn exec(&mut self) {
        for action in &mut self.actions {
            *action = Action {
                handler: if action.handler == IGNORE { IGNORE } else { 0 },
                ..Action::default()
            };
        }
    }

    /// Makes the program go to the handler of `signal`. `call` is the number of the call that the
    /// signal interrupted, to make it again if the program wants.
    pub fn enter(
        &mut self,
        memory: &mut Memory,
        registers: &mut Registers,
        signal: u32,
        call: Option<u64>,
    ) -> Result<(), Errno> {
        let action = self.actions[signal as usize];
        let r = registers.clone();
        let again = call.filter(|_| action.flags & RESTART != 0);
        let at = ((r.rsp - 128 - FRAME as u64) & !15) - 8;
        let mut frame = vec![0; FRAME];
        let mut put = |place: usize, value: u64| {
            frame[place..place + 8].copy_from_slice(&value.to_le_bytes());
        };
        put(0, action.restorer);
        let all = [
            r.r8,
            r.r9,
            r.r10,
            0x202,
            r.r12,
            r.r13,
            r.r14,
            r.r15,
            r.rdi,
            r.rsi,
            r.rbp,
            r.rbx,
            r.rdx,
            again.unwrap_or(r.rax),
            r.rcx,
            r.rsp,
            r.rcx,
            0x202,
        ];
        for (i, value) in all.into_iter().enumerate() {
            put(8 + REGISTERS + i * 8, value);
        }
        put(8 + MARK, if again.is_some() { AGAIN } else { 0 });
        put(8 + BLOCKED, self.before.take().unwrap_or(self.blocked));
        put(8 + CONTEXT, u64::from(signal));
        memory.put(at, &frame)?;
        self.blocked |= action.blocked & !(bit(KILL) | bit(STOP));
        if action.flags & NO_DEFER == 0 {
            self.blocked |= bit(signal);
        }
        if action.flags & ONCE != 0 {
            self.actions[signal as usize].handler = 0;
        }
        registers.rdi = u64::from(signal);
        registers.rsi = at + 8 + CONTEXT as u64;
        registers.rdx = at + 8;
        registers.rax = 0;
        registers.rcx = action.handler;
        registers.rsp = at;
        Ok(())
    }

    /// `rt_sigreturn`: goes back to where the signal came. Returns whether the call that was
    /// interrupted has to be made again.
    pub fn leave(&mut self, memory: &Memory, registers: &mut Registers) -> Result<bool, Errno> {
        // The handler took the address of the restorer when it returned.
        let context = registers.rsp;
        let get = |place: usize| memory.number(context + place as u64);
        let word = |i: usize| get(REGISTERS + i * 8);
        *registers = Registers {
            r8: word(0)?,
            r9: word(1)?,
            r10: word(2)?,
            r12: word(4)?,
            r13: word(5)?,
            r14: word(6)?,
            r15: word(7)?,
            rdi: word(8)?,
            rsi: word(9)?,
            rbp: word(10)?,
            rbx: word(11)?,
            rdx: word(12)?,
            rax: word(13)?,
            rsp: word(15)?,
            rcx: word(16)?,
        };
        self.blocked = get(BLOCKED)? & !(bit(KILL) | bit(STOP));
        Ok(get(MARK)? == AGAIN)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocked_signals_wait() {
        let mut signals = Signals {
            blocked: bit(15),
            ..Signals::default()
        };
        signals.raise(15);
        signals.raise(CHILD);
        assert!(!signals.any());
        assert_eq!(signals.next(), Next::Nothing);
        signals.blocked = 0;
        assert_eq!(signals.next(), Next::End(15));
        assert_eq!(signals.next(), Next::Nothing);
    }
}
