//! The memory of the program: which parts of its address space it has, and with what rights.
//!
//! It all comes from two ranges reserved at the start, where Windows gives and takes single
//! pages: a large one, and the low addresses that programs not made to be moved want.

use std::collections::BTreeMap;
use std::ffi::c_void;
use std::ops::Range;

use windows_sys::Win32::System::Diagnostics::Debug::FlushInstructionCache;
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_DECOMMIT, MEM_RESERVE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE,
    PAGE_NOACCESS, PAGE_READONLY, PAGE_READWRITE, VirtualAlloc, VirtualFree, VirtualProtect,
};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

use crate::errno::Errno;
use crate::rewrite;

/// Size of a page.
pub const PAGE: u64 = 4096;
/// The large range. Always the same, for the processes of a container to agree.
const HIGH: Range<u64> = 0x1000_0000_0000..0x1040_0000_0000;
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
}

/// The address space.
pub struct Memory {
    /// By the address where they start. They do not overlap.
    regions: BTreeMap<u64, Region>,
    /// Start and current end of the heap that `brk` moves.
    heap: Range<u64>,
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

impl Memory {
    /// Reserves the ranges.
    pub fn new() -> Result<Self, String> {
        let reserve = |range: Range<u64>| {
            // SAFETY: only takes addresses that nobody has, or fails.
            !unsafe {
                VirtualAlloc(
                    range.start as *const c_void,
                    (range.end - range.start) as usize,
                    MEM_RESERVE,
                    PAGE_NOACCESS,
                )
            }
            .is_null()
        };
        if !reserve(HIGH) {
            return Err("the addresses for the program are taken".into());
        }
        Ok(Self {
            regions: BTreeMap::new(),
            // Everything else is given from the other end.
            heap: HIGH.start..HIGH.start,
            low: reserve(LOW),
        })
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
            },
        );
        Ok(start)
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
    ) -> Result<u64, Errno> {
        let start = self.map(at, size, Rights::WRITE)?;
        let count = contents.len().min(size as usize);
        // SAFETY: just given, writable, and at least of that size.
        unsafe {
            std::ptr::copy_nonoverlapping(contents.as_ptr(), start as *mut u8, count);
        }
        self.protect(start..start + pages(size)?, rights)?;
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
        let mut out = Vec::new();
        let mut at = address;
        while out.len() < 4096 {
            let part = self.read(at, PAGE - at % PAGE)?;
            if let Some(end) = part.iter().position(|&b| b == 0) {
                out.extend(&part[..end]);
                return Ok(String::from_utf8_lossy(&out).into_owned());
            }
            out.extend(part);
            at += part.len() as u64;
        }
        Err(Errno::NAMETOOLONG)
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
    pub fn protect(&mut self, range: Range<u64>, rights: Rights) -> Result<(), Errno> {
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
                self.make_runnable(&part)?;
            }
            set_rights(&part, rights)?;
            self.cut(&part);
            self.regions.insert(
                part.start,
                Region {
                    end: part.end,
                    rights,
                },
            );
        }
        Ok(())
    }

    /// Changes the code in `range`, which is writable, so that its system calls come here.
    fn make_runnable(&mut self, range: &Range<u64>) -> Result<(), Errno> {
        // SAFETY: committed and writable, and no other thread knows about it yet.
        let code = unsafe { std::slice::from_raw_parts_mut(range.start as *mut u8, length(range)) };
        let Some(plan) = rewrite::plan(code, range.start) else {
            return Ok(());
        };
        let size = pages(plan.room() as u64)?;
        let at = self.find_near(range, size)?;
        let detours = self.map(Some(at), size, Rights::WRITE)?;
        let bytes = plan.apply(code, detours).ok_or(Errno::NOEXEC)?;
        // SAFETY: `room` is at least the size of what `apply` returns.
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), detours as *mut u8, bytes.len());
        }
        let all = detours..detours + size;
        set_rights(&all, Rights(5))?;
        if let Some(region) = self.regions.get_mut(&detours) {
            region.rights = Rights(5);
        }
        // SAFETY: only takes addresses.
        unsafe {
            FlushInstructionCache(GetCurrentProcess(), detours as *const c_void, size as usize)
        };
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
