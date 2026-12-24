//! The state of a container: its files and its processes.

use std::collections::BTreeMap;

use crate::files::Files;
use crate::memory::Memory;
use crate::rewrite::Codes;
use crate::shared;
use crate::signals::{CHILD, Signals};
use crate::thread::Registers;
use crate::tree::Tree;

/// Process of Windows that start the others.
pub const SUPERVISOR: usize = 0;
/// How many of them wait for something to do, at least.
pub const SPARE: usize = 4;

/// Something that a process may wait for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key {
    /// Something to read or room to write in the pipe at this address.
    Pipe(usize),
    /// A child of this process to end.
    Child(u32),
    /// A process of Windows with nothing to do.
    Worker,
    /// The program of this process, which started with `vfork`, to be another one or to end.
    Released(u32),
}

/// How a process has ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// With this code.
    Code(u8),
    /// Because of a signal.
    Signal(u32),
}

/// What a process of Windows has to do.
#[derive(Debug, Clone)]
pub enum Job {
    /// Start a program.
    Exec {
        /// Its path.
        path: String,
        /// Its arguments.
        arguments: Vec<String>,
        /// Its environment.
        environment: Vec<String>,
    },
    /// Go on from a `fork`. The memory is already there.
    Go {
        /// Where from.
        registers: Box<Registers>,
        /// Address of what belongs to the thread.
        pointer: u64,
        /// Where each `int3` leads.
        traps: Vec<(u64, u64)>,
    },
}

/// A process of Linux.
pub struct Process {
    /// Its memory.
    pub memory: Memory,
    /// What it has open.
    pub files: Files,
    /// What it does with signals.
    pub signals: Signals,
    /// The process that has to know when it ends.
    pub parent: u32,
    /// Its process group.
    pub group: u32,
    /// Its session.
    pub session: u32,
    /// The process of Windows that runs it.
    pub slot: usize,
    /// What it waits for.
    pub waits: Vec<Key>,
    /// Set when it has ended and its parent does not know yet.
    pub ended: Option<End>,
}

/// A process of Windows.
#[derive(Default)]
pub struct Slot {
    /// Its number in Windows. 0 if there is none.
    pub process: u32,
    /// What it has to do next, and as which process of Linux.
    pub job: Option<(u32, Job)>,
    /// The memory of the program that has just ended, to take it back.
    pub left: Option<Memory>,
}

/// The state of a container.
#[derive(Default)]
pub struct Kernel {
    /// The files.
    pub tree: Tree,
    /// The processes.
    pub processes: BTreeMap<u32, Process>,
    /// Code already made ready to run.
    pub codes: Codes,
    /// Processes of Windows.
    pub slots: Vec<Slot>,
    /// Those with nothing to do.
    pub idle: Vec<usize>,
    /// How many are starting.
    pub starting: usize,
    /// What [`crate::thread::slot_numbers`] says in the first process.
    pub thread_slots: (u32, u32),
    /// Last number given to a process.
    pub last: u32,
}

impl Kernel {
    /// Wakes the processes that wait for any of these.
    pub fn wake(&self, keys: &[Key]) {
        for process in self.processes.values() {
            if process.waits.iter().any(|k| keys.contains(k)) {
                shared::wake(process.slot);
            }
        }
    }

    /// Adds a process and returns its number.
    pub fn add(&mut self, process: Process) -> u32 {
        loop {
            self.last = self.last % 0x3f_ffff + 1;
            if !self.processes.contains_key(&self.last) {
                break;
            }
        }
        self.processes.insert(self.last, process);
        self.last
    }

    /// Takes a process of Windows that has nothing to do, and asks for more if few are left.
    pub fn take_idle(&mut self) -> Option<usize> {
        let slot = self.idle.pop();
        if self.idle.len() + self.starting < SPARE {
            shared::wake(SUPERVISOR);
        }
        slot
    }

    /// Ends a process: closes its files, and tells its parent and its children.
    pub fn end(&mut self, number: u32, end: End) {
        let Some(process) = self.processes.get_mut(&number) else {
            return;
        };
        if process.ended.is_some() {
            return;
        }
        process.ended = Some(end);
        process.waits.clear();
        let empty = process.memory.empty();
        self.slots[process.slot].left = Some(std::mem::replace(&mut process.memory, empty));
        process.files.close_all(&mut self.tree);
        let mut keys = std::mem::take(&mut process.files.wakes);
        let parent = process.parent;
        keys.extend([Key::Child(parent), Key::Released(number)]);
        let mut orphans = Vec::new();
        for (&child, process) in &mut self.processes {
            if process.parent == number {
                process.parent = 1;
                if process.ended.is_some() {
                    orphans.push(child);
                }
            }
        }
        if !orphans.is_empty() {
            keys.push(Key::Child(1));
        }
        let ignored = self
            .processes
            .get(&parent)
            .is_none_or(|p| p.ended.is_some() || p.signals.forgets_children());
        if ignored && number != 1 {
            self.processes.remove(&number);
        } else if let Some(parent) = self.processes.get_mut(&parent) {
            parent.signals.raise(CHILD);
            shared::wake(parent.slot);
        }
        self.wake(&keys);
        if number == 1 {
            shared::wake(SUPERVISOR);
        }
    }
}
