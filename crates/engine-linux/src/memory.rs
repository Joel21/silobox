//! The memory of the program: which parts of its address space it has, and with what rights.
//!
//! It all comes from two ranges reserved at the start, where Windows gives and takes single
//! pages: a large one, and the low addresses that programs not made to be moved want.

use std::collections::BTreeMap;
use std::ffi::c_void;
use std::ops::Range;

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::System::Diagnostics::Debug::{FlushInstructionCache, WriteProcessMemory};
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_DECOMMIT, MEM_RESERVE, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE_READ,
    PAGE_EXECUTE_READWRITE, PAGE_NOACCESS, PAGE_READONLY, PAGE_READWRITE, VirtualAlloc,
    VirtualAllocEx, VirtualFree, VirtualProtect, VirtualProtectEx, VirtualQuery,
};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

use crate::errno::Errno;
use crate::rewrite::{self, Codes};

/// Size of a page.
pub const PAGE: u64 = 4096;
/// The large range. Always the same, for the processes of a container to agree.
const HIGH: Range<u64> = 0x1000_0000_0000..0x1800_0000_0000;
/// Where programs that cannot be moved go. Windows keeps a page of its own at 0x7ffe0000.
const LOW: Range<u64> = 0x40_0000..0x7000_0000;

/// What the program may do with a page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rights(pub u32);

impl Rights {
    /// Nothing.
    pub const NONE: Self = Self(0);
    /// Read and write.
    pub const WRITE: Self = Self(3);

    fn executes(self) -> bool {
        self.0 & 4 != 0
    }

    fn windows(self) -> u32 {
        match (self.0 & 2 != 0, self.executes()) {
            _ if self.0 & 7 == 0 => PAGE_NOACCESS,
            (false, false) => PAGE_READONLY,
            (true, false) => PAGE_READWRITE,
            (false, true) => PAGE_EXECUTE_READ,
            (true, true) => PAGE_EXECUTE_READWRITE,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct Region {
    end: u64,
    rights: Rights,
    /// What it has besides what the program put.
    kind: Contents,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Contents {
    /// Zeros at first.
    Nothing,
    /// Part of a file.
    File,
    /// Code of this engine.
    Detours,
}

/// The address space.
#[derive(Clone)]
pub struct Memory {
    /// By the address where they start. They do not overlap.
    regions: BTreeMap<u64, Region>,
    /// Start and current end of the heap that `brk` moves.
    heap: Range<u64>,
    stack: Range<u64>,
    low: bool,
}

/// Rounds up to whole pages.
pub fn pages(size: u64) -> Result<u64, Errno> {
    Ok(size.checked_add(PAGE - 1).ok_or(Errno::NOMEM)? & !(PAGE - 1))
}

fn windows(ok: bool) -> Result<(), Errno> {
    // Windows only refuses for lack of memory: the ranges are ours.
    if ok { Ok(()) } else { Err(Errno::NOMEM) }
}

/// Reserves the ranges in this process. Returns whether the low one is there.
pub fn reserve() -> Result<bool, String> {
    let take = |range: Range<u64>| {
        // SAFETY: only takes addresses that nobody has, or fails.
        !unsafe {
            VirtualAlloc(
                range.start as *const c_void,
                length(&range),
                MEM_RESERVE,
                PAGE_NOACCESS,
            )
        }
        .is_null()
    };
    if take(HIGH) {
        Ok(take(LOW))
    } else {
        Err("the addresses for the program are taken".into())
    }
}

/// A piece of memory to copy to a child.
pub struct Part {
    range: Range<u64>,
    /// Where its contents matter from. Before it, it only has to be there.
    from: u64,
    rights: Rights,
}

/// Writes in the memory of another process.
pub fn write_to(process: HANDLE, address: u64, bytes: &[u8]) -> Result<(), Errno> {
    // SAFETY: Windows checks both.
    windows(unsafe {
        WriteProcessMemory(
            process,
            address as *const c_void,
            bytes.as_ptr().cast(),
            bytes.len(),
            std::ptr::null_mut(),
        ) != 0
    })
}

impl Part {
    /// Copies it to the same address of another process, where there is nothing.
    pub fn copy(&self, process: HANDLE) -> Result<(), Errno> {
        if self.rights == Rights::NONE {
            return self.copy_hidden(process);
        }
        let start = self.range.start as *const c_void;
        let size = length(&self.range);
        // SAFETY: the other one has the range reserved, as this one. The program of this one is
        // waiting, so its memory stays as it is.
        unsafe {
            windows(!VirtualAllocEx(process, start, size, MEM_COMMIT, PAGE_READWRITE).is_null())?;
            let bytes = std::slice::from_raw_parts(
                self.from as *const u8,
                (self.range.end - self.from) as usize,
            );
            write_to(process, self.from, bytes)?;
            if self.rights != Rights::WRITE {
                let mut old = 0;
                let rights = self.rights.windows();
                windows(VirtualProtectEx(process, start, size, rights, &mut old) != 0)?;
            }
        }
        Ok(())
    }

    /// Copies what the program had and has now forbidden. Most often there is nothing.
    fn copy_hidden(&self, process: HANDLE) -> Result<(), Errno> {
        let mut at = self.range.start;
        while at < self.range.end {
            let mut found = MEMORY_BASIC_INFORMATION::default();
            // SAFETY: the structure has the size it says.
            let size = unsafe {
                VirtualQuery(
                    at as *const c_void,
                    &mut found,
                    size_of::<MEMORY_BASIC_INFORMATION>(),
                )
            };
            windows(size != 0)?;
            let end = (at + found.RegionSize as u64).min(self.range.end);
            if found.State == MEM_COMMIT {
                let range = at..end;
                set_rights(&range, Rights::WRITE)?;
                let part = Self {
                    range: range.clone(),
                    from: at,
                    rights: Rights::WRITE,
                };
                part.copy(process)?;
                set_rights(&range, Rights::NONE)?;
                let mut old = 0;
                // SAFETY: just committed there.
                windows(unsafe {
                    VirtualProtectEx(
                        process,
                        at as *const c_void,
                        length(&range),
                        PAGE_NOACCESS,
                        &mut old,
                    ) != 0
                })?;
            }
            at = end;
        }
        Ok(())
    }
}

/// Whether an address is where programs are.
pub fn is_of_program(address: u64) -> bool {
    HIGH.contains(&address) || LOW.contains(&address)
}

impl Memory {
    /// Nothing yet. `low` is what [`reserve`] said.
    pub fn new(low: bool) -> Self {
        Self {
            regions: BTreeMap::new(),
            // Everything else is given from the other end.
            heap: HIGH.start..HIGH.start,
            stack: 0..0,
            low,
        }
    }

    /// Another with nothing, for the same process of Windows.
    pub fn empty(&self) -> Self {
        Self::new(self.low)
    }

    /// Takes everything back.
    pub fn clear(&mut self) -> Result<(), Errno> {
        for (&start, region) in &self.regions {
            // SAFETY: the pages are in our ranges and the program that had them has ended.
            windows(unsafe {
                let size = length(&(start..region.end));
                VirtualFree(start as *mut c_void, size, MEM_DECOMMIT) != 0
            })?;
        }
        *self = Self::new(self.low);
        Ok(())
    }

    /// Says where the first stack is.
    pub fn set_stack(&mut self, stack: Range<u64>) {
        self.stack = stack;
    }

    /// What a child needs. What is under `stack`, where the program is in its stack, does not
    /// matter, and is most of it.
    pub fn parts(&self, stack: u64) -> Vec<Part> {
        let used = stack.saturating_sub(128) & !(PAGE - 1);
        let parts = self.regions.iter().map(|(&start, region)| Part {
            range: start..region.end,
            from: if self.stack.contains(&stack) && (start..region.end).contains(&used) {
                used
            } else {
                start
            },
            rights: region.rights,
        });
        parts.collect()
    }

    fn check(&self, range: &Range<u64>) -> Result<(), Errno> {
        let inside = |all: &Range<u64>| all.start <= range.start && range.end <= all.end;
        let ok = range.start < range.end
            && range.start.is_multiple_of(PAGE)
            && range.end.is_multiple_of(PAGE)
            && (inside(&HIGH) || self.low && inside(&LOW));
        if ok { Ok(()) } else { Err(Errno::NOMEM) }
    }

    /// The free place of `size` bytes nearest to the top of the large range.
    fn find(&self, size: u64) -> Result<u64, Errno> {
        let mut top = HIGH.end;
        for (&start, region) in self.regions.range(HIGH).rev() {
            if top - region.end.min(top) >= size {
                break;
            }
            top = start;
        }
        top.checked_sub(size)
            .filter(|&start| start >= HIGH.start)
            .ok_or(Errno::NOMEM)
    }

    /// A free place of `size` bytes within reach of a jump from all of `code`.
    fn find_near(&self, code: &Range<u64>, size: u64) -> Result<u64, Errno> {
        const REACH: u64 = i32::MAX as u64 - (1 << 20);
        let lowest = code.end.saturating_sub(REACH);
        let highest = code.start + REACH;
        let mut candidates = vec![code.end];
        for (&start, region) in self.regions.range(lowest..highest) {
            candidates.push(region.end);
            candidates.extend(start.checked_sub(size));
        }
        candidates.sort_by_key(|c| c.abs_diff(code.start));
        candidates
            .into_iter()
            .find(|&at| {
                let range = at..at + size;
                at >= lowest
                    && range.end <= highest
                    && self.check(&range).is_ok()
                    && self.overlapping(&range).next().is_none()
            })
            .ok_or(Errno::NOMEM)
    }

    fn overlapping(&self, range: &Range<u64>) -> impl Iterator<Item = (u64, Region)> {
        let first = self
            .regions
            .range(..range.start)
            .next_back()
            .filter(|(_, r)| r.end > range.start);
        first
            .into_iter()
            .chain(self.regions.range(range.clone()))
            .map(|(&start, &region)| (start, region))
    }

    /// Takes `range` out of the regions, cutting those that are only partly in it.
    fn cut(&mut self, range: &Range<u64>) {
        let found: Vec<_> = self.overlapping(range).collect();
        for (start, region) in found {
            self.regions.remove(&start);
            if start < range.start {
                let end = range.start;
                self.regions.insert(start, Region { end, ..region });
            }
            if region.end > range.end {
                self.regions.insert(range.end, region);
            }
        }
    }

    /// Gives the program zeroed memory: at `at`, in the place of what was there, or where there
    /// is room.
    pub fn map(&mut self, at: Option<u64>, size: u64, rights: Rights) -> Result<u64, Errno> {
        let size = pages(size)?;
        if size == 0 {
            return Err(Errno::INVAL);
        }
        let start = match at {
            Some(at) => at,
            None => self.find(size)?,
        };
        let range = start..start.checked_add(size).ok_or(Errno::NOMEM)?;
        self.check(&range)?;
        self.unmap(range.clone())?;
        if rights != Rights::NONE {
            commit(&range, rights)?;
        }
        self.regions.insert(
            start,
            Region {
                end: range.end,
                rights,
                kind: Contents::Nothing,
            },
        );
        Ok(start)
    }

    /// Whether an address is in the code that this engine adds to the program.
    pub fn is_detour(&self, address: u64) -> bool {
        self.overlapping(&(address..address + 1))
            .any(|(_, r)| r.kind == Contents::Detours)
    }

    /// Makes memory be zeros again, where it was so at first.
    pub fn renew(&mut self, range: Range<u64>) -> Result<(), Errno> {
        self.check(&range)?;
        for (start, region) in self.overlapping(&range) {
            let part = start.max(range.start)..region.end.min(range.end);
            if region.kind != Contents::Nothing || region.rights == Rights::NONE {
                continue;
            }
            // SAFETY: the program has said that it does not need what is there.
            windows(unsafe {
                VirtualFree(part.start as *mut c_void, length(&part), MEM_DECOMMIT) != 0
            })?;
            commit(&part, region.rights)?;
        }
        Ok(())
    }

    /// Changes the size of a piece of memory, in its place or in another.
    pub fn resize(&mut self, at: u64, old: u64, new: u64, may_move: bool) -> Result<u64, Errno> {
        let (old, new) = (pages(old)?, pages(new)?);
        if !at.is_multiple_of(PAGE) || new == 0 || old == 0 {
            return Err(Errno::INVAL);
        }
        let range = at..at.checked_add(old).ok_or(Errno::FAULT)?;
        self.check(&range).map_err(|_| Errno::FAULT)?;
        let region = self
            .overlapping(&(at..at + 1))
            .next()
            .ok_or(Errno::FAULT)?
            .1;
        if new <= old {
            if new < old {
                self.unmap(at + new..range.end)?;
            }
            return Ok(at);
        }
        if self.is_free(&(range.end..at + new)) {
            self.map(Some(range.end), new - old, region.rights)?;
            return Ok(at);
        }
        if !may_move || region.rights.0 & 1 == 0 {
            return Err(Errno::NOMEM);
        }
        let to = self.map(None, new, Rights::WRITE)?;
        // SAFETY: the old one is there and can be read, and the new one is larger.
        unsafe {
            std::ptr::copy_nonoverlapping(at as *const u8, to as *mut u8, old as usize);
        }
        if region.rights != Rights::WRITE {
            set_rights(&(to..to + new), region.rights)?;
            if let Some(new) = self.regions.get_mut(&to) {
                new.rights = region.rights;
            }
        }
        self.unmap(range)?;
        Ok(to)
    }

    /// Whether all of `range` is free.
    pub fn is_free(&self, range: &Range<u64>) -> bool {
        self.check(range).is_ok() && self.overlapping(range).next().is_none()
    }

    /// The same as [`Memory::map`], with `contents` at its start. Code is made ready to run.
    pub fn map_with(
        &mut self,
        at: Option<u64>,
        size: u64,
        rights: Rights,
        contents: &[u8],
        codes: &mut Codes,
    ) -> Result<u64, Errno> {
        let start = self.map(at, size, Rights::WRITE)?;
        let count = contents.len().min(size as usize);
        // SAFETY: just given, writable, and at least of that size.
        unsafe {
            std::ptr::copy_nonoverlapping(contents.as_ptr(), start as *mut u8, count);
        }
        if let Some(region) = self.regions.get_mut(&start) {
            region.kind = Contents::File;
        }
        self.protect(start..start + pages(size)?, rights, codes)?;
        Ok(start)
    }

    /// What the program has at `address`.
    pub fn read(&self, address: u64, size: u64) -> Result<&[u8], Errno> {
        if size == 0 {
            return Ok(&[]);
        }
        if !self.allows(address, size, false) {
            return Err(Errno::FAULT);
        }
        // SAFETY: the program has it and may read it. Its other threads may change it meanwhile,
        // as on Linux; nothing here depends on it staying the same.
        Ok(unsafe { std::slice::from_raw_parts(address as *const u8, size as usize) })
    }

    /// The same, to write on it.
    pub fn write(&mut self, address: u64, size: u64) -> Result<&mut [u8], Errno> {
        if size == 0 {
            return Ok(&mut []);
        }
        if !self.allows(address, size, true) {
            return Err(Errno::FAULT);
        }
        // SAFETY: as in `read`, and the program may write it.
        Ok(unsafe { std::slice::from_raw_parts_mut(address as *mut u8, size as usize) })
    }

    /// Copies `bytes` to `address`.
    pub fn put(&mut self, address: u64, bytes: &[u8]) -> Result<(), Errno> {
        self.write(address, bytes.len() as u64)?
            .copy_from_slice(bytes);
        Ok(())
    }

    /// A number at `address`.
    pub fn number(&self, address: u64) -> Result<u64, Errno> {
        let bytes = self.read(address, 8)?;
        Ok(bytes
            .iter()
            .rev()
            .fold(0, |all, &byte| all << 8 | u64::from(byte)))
    }

    /// The text at `address`, up to its NUL.
    pub fn text(&self, address: u64) -> Result<String, Errno> {
        self.text_up_to(address, 4096).ok_or(Errno::NAMETOOLONG)?
    }

    /// The same, for the arguments of a program, which may be much longer.
    pub fn long_text(&self, address: u64) -> Result<String, Errno> {
        self.text_up_to(address, 128 << 10).ok_or(Errno::TOOBIG)?
    }

    fn text_up_to(&self, address: u64, most: usize) -> Option<Result<String, Errno>> {
        let mut out = Vec::new();
        let mut at = address;
        while out.len() < most {
            let part = match self.read(at, PAGE - at % PAGE) {
                Ok(part) => part,
                Err(error) => return Some(Err(error)),
            };
            if let Some(end) = part.iter().position(|&b| b == 0) {
                out.extend(&part[..end]);
                return Some(Ok(String::from_utf8_lossy(&out).into_owned()));
            }
            out.extend(part);
            at += part.len() as u64;
        }
        None
    }

    /// Takes memory back. What was not given is not a mistake.
    pub fn unmap(&mut self, range: Range<u64>) -> Result<(), Errno> {
        self.check(&range).map_err(|_| Errno::INVAL)?;
        let found: Vec<_> = self.overlapping(&range).collect();
        self.cut(&range);
        for (start, region) in found {
            let part = start.max(range.start)..region.end.min(range.end);
            // SAFETY: the pages are in our ranges and the program has given them up.
            windows(unsafe {
                VirtualFree(part.start as *mut c_void, length(&part), MEM_DECOMMIT) != 0
            })?;
        }
        Ok(())
    }

    /// Changes the rights of memory, all of which has to be given already.
    pub fn protect(
        &mut self,
        range: Range<u64>,
        rights: Rights,
        codes: &mut Codes,
    ) -> Result<(), Errno> {
        if range.is_empty() {
            return Ok(());
        }
        self.check(&range)?;
        let found: Vec<_> = self.overlapping(&range).collect();
        let mut next = range.start;
        for (start, region) in &found {
            if *start > next {
                return Err(Errno::NOMEM);
            }
            next = region.end;
        }
        if next < range.end {
            return Err(Errno::NOMEM);
        }
        for (start, region) in found {
            let part = start.max(range.start)..region.end.min(range.end);
            if region.rights == rights {
                continue;
            }
            // Memory never used until now may have no pages behind it.
            commit(&part, Rights::WRITE)?;
            if rights.executes() && !region.rights.executes() {
                self.make_runnable(&part, codes)?;
            }
            set_rights(&part, rights)?;
            self.cut(&part);
            self.regions.insert(
                part.start,
                Region {
                    end: part.end,
                    rights,
                    kind: region.kind,
                },
            );
        }
        Ok(())
    }

    /// Changes the code in `range`, which is writable, so that its system calls come here.
    fn make_runnable(&mut self, range: &Range<u64>, codes: &mut Codes) -> Result<(), Errno> {
        // SAFETY: committed and writable, and no other thread knows about it yet.
        let code = unsafe { std::slice::from_raw_parts_mut(range.start as *mut u8, length(range)) };
        let reused = codes.reuse(code, range.start, |at, bytes| {
            let Ok(size) = pages(bytes.len() as u64) else {
                return false;
            };
            self.is_free(&(at..at.saturating_add(size)))
                && self.put_detours(at, size, bytes).is_ok()
        });
        if reused {
            return Ok(());
        }
        let before = code.to_vec();
        let Some(plan) = rewrite::plan(code, range.start) else {
            codes.keep(before, code, range.start, range.start, &[]);
            return Ok(());
        };
        let size = pages(plan.room() as u64)?;
        let at = self.find_near(range, size)?;
        let bytes = plan.apply(code, at).ok_or(Errno::NOEXEC)?;
        // Half of the room is usually too much, but the end has to be the same when reused.
        let size = pages(bytes.len().max(1) as u64)?;
        self.put_detours(at, size, &bytes)?;
        codes.keep(before, code, range.start, at, &bytes);
        Ok(())
    }

    fn put_detours(&mut self, at: u64, size: u64, bytes: &[u8]) -> Result<(), Errno> {
        self.map(Some(at), size, Rights::WRITE)?;
        self.put(at, bytes)?;
        set_rights(&(at..at + size), Rights(5))?;
        if let Some(region) = self.regions.get_mut(&at) {
            region.rights = Rights(5);
            region.kind = Contents::Detours;
        }
        // SAFETY: only takes addresses.
        unsafe {
            FlushInstructionCache(GetCurrentProcess(), at as *const c_void, size as usize);
        }
        Ok(())
    }

    /// Moves the end of the heap and returns it. If it cannot be there, it stays.
    pub fn brk(&mut self, end: u64) -> u64 {
        let Range { start, end: old } = self.heap;
        let (Ok(new_top), Ok(old_top)) = (pages(end), pages(old)) else {
            return old;
        };
        if end < start {
            return old;
        }
        let done = match new_top.cmp(&old_top) {
            std::cmp::Ordering::Equal => Ok(()),
            std::cmp::Ordering::Less => self.unmap(new_top..old_top),
            std::cmp::Ordering::Greater if !self.is_free(&(old_top..new_top)) => Err(Errno::NOMEM),
            std::cmp::Ordering::Greater => self
                .map(Some(old_top), new_top - old_top, Rights::WRITE)
                .map(drop),
        };
        if done.is_ok() {
            self.heap.end = end;
        }
        self.heap.end
    }

    /// Whether the program has all of `size` bytes from `address`, to read or also to write.
    pub fn allows(&self, address: u64, size: u64, write: bool) -> bool {
        let Some(end) = address.checked_add(size) else {
            return false;
        };
        let mut next = address;
        for (start, region) in self.overlapping(&(address..end.max(address + 1))) {
            // On this processor what can be written or run can also be read.
            if start > next || region.rights.0 & 7 == 0 || write && region.rights.0 & 2 == 0 {
                return false;
            }
            next = region.end;
        }
        size == 0 || next >= end
    }
}

fn length(range: &Range<u64>) -> usize {
    (range.end - range.start) as usize
}

fn commit(range: &Range<u64>, rights: Rights) -> Result<(), Errno> {
    // SAFETY: in our ranges. Pages that had contents keep them.
    windows(
        !unsafe {
            VirtualAlloc(
                range.start as *const c_void,
                length(range),
                MEM_COMMIT,
                rights.windows(),
            )
        }
        .is_null(),
    )
}

fn set_rights(range: &Range<u64>, rights: Rights) -> Result<(), Errno> {
    let mut old = 0;
    // SAFETY: in our ranges and committed.
    windows(unsafe {
        VirtualProtect(
            range.start as *const c_void,
            length(range),
            rights.windows(),
            &mut old,
        ) != 0
    })
}
