//! Runs Linux programs in Windows processes, serving their system calls.
//!
//! The program's code runs directly on the processor. [`rewrite`] changes its `syscall`
//! instructions for jumps to [`thread`], which hands them to [`calls`].

mod calls;
mod elf;
mod errno;
mod files;
mod memory;
mod rewrite;
mod thread;
mod tree;

use std::sync::{Mutex, MutexGuard, PoisonError};

pub use tree::Tree;

use crate::errno::Errno;
use crate::files::Files;
use crate::memory::Memory;

/// What a system call answers: a number, or an error.
type Answer = Result<u64, Errno>;

/// What to run.
#[derive(Debug, Clone, Default)]
pub struct Program {
    /// Path of the program in the tree.
    pub path: String,
    /// Its arguments, from its own name on.
    pub arguments: Vec<String>,
    /// `NAME=value` pairs.
    pub environment: Vec<String>,
}

/// The state of the only process there is yet.
struct Process {
    memory: Memory,
    files: Files,
    tree: Tree,
}

static PROCESS: Mutex<Option<Process>> = Mutex::new(None);

fn process<T>(f: impl FnOnce(&mut Process) -> T) -> T {
    let mut guard: MutexGuard<_> = PROCESS.lock().unwrap_or_else(PoisonError::into_inner);
    match guard.as_mut() {
        Some(process) => f(process),
        // Programs only run after `run` has put it there.
        None => std::process::abort(),
    }
}

/// Runs a program with `tree` as its files, in this process and thread, and returns its exit
/// code. Only once per process.
pub fn run(tree: Tree, program: &Program) -> Result<i32, String> {
    thread::prepare()?;
    let memory = Memory::new()?;
    {
        let mut process = PROCESS.lock().unwrap_or_else(PoisonError::into_inner);
        if process.is_some() {
            return Err("this process has already run a program".into());
        }
        *process = Some(Process {
            memory,
            files: Files::new(),
            tree,
        });
    }
    let start = process(|p| elf::load(&mut p.memory, &p.tree, program))
        .map_err(|e| format!("{}: {e:?}", program.path))?;
    thread::run(start.entry, start.stack)
}
