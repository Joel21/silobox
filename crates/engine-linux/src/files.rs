//! What the program has open.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;

use windows_sys::Win32::Foundation::{ERROR_BROKEN_PIPE, GetLastError};
use windows_sys::Win32::Security::Cryptography::{
    BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
};
use windows_sys::Win32::Storage::FileSystem::{ReadFile, WriteFile};
use windows_sys::Win32::System::Console::{
    GetStdHandle, STD_ERROR_HANDLE, STD_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
};

use crate::errno::Errno;
use crate::kernel::Key;
use crate::tree::{Device, Id, Kind, ROOT, Tree, now};

/// Most descriptors at once, as `ulimit -n` tells.
pub const MOST: usize = 1024;
/// The largest file, for a mistake of the program not to take all the memory.
const LARGEST: u64 = 1 << 34;

/// Only to write.
pub const WRITE_ONLY: u32 = 1;
/// To read and write.
pub const READ_WRITE: u32 = 2;
/// Make it if it is not there.
pub const CREATE: u32 = 0o100;
/// Fail if it is there.
pub const EXCLUSIVE: u32 = 0o200;
/// Empty it.
pub const TRUNCATE: u32 = 0o1000;
/// Always write at the end.
pub const APPEND: u32 = 0o2000;
/// Fail instead of waiting.
pub const NO_WAIT: u32 = 0o4000;
/// Fail if it is not a directory.
pub const DIRECTORY: u32 = 0o200_000;
/// Fail if it is a link.
pub const NO_FOLLOW: u32 = 0o400_000;
/// Close it when running another program.
pub const CLOSE_ON_EXEC: u32 = 0o2_000_000;

/// What an open file leads to.
#[derive(Debug, Clone)]
pub enum What {
    /// One of the three that silobox was started with.
    Standard(STD_HANDLE),
    /// Something in the tree.
    Node(Id),
    /// The end of a pipe to read.
    Reader(Rc<RefCell<Pipe>>),
    /// The end of a pipe to write.
    Writer(Rc<RefCell<Pipe>>),
}

/// A pipe.
#[derive(Debug)]
pub struct Pipe {
    data: VecDeque<u8>,
    readers: usize,
    writers: usize,
}

/// With this much in a pipe, whoever writes waits.
const PIPE_SIZE: usize = 64 << 10;

/// What tells a pipe from the others.
fn key(pipe: &Rc<RefCell<Pipe>>) -> Key {
    Key::Pipe(Rc::as_ptr(pipe) as usize)
}

/// An open file. Copies of a descriptor share it, and with it the position.
#[derive(Debug)]
pub struct Open {
    /// Where it leads.
    pub what: What,
    /// How it was opened.
    pub flags: u32,
    offset: u64,
    /// Of a directory: its entries when it began to be read.
    listing: Vec<(String, Id)>,
}

#[derive(Debug, Clone)]
struct Descriptor {
    open: Rc<RefCell<Open>>,
    close_on_exec: bool,
}

/// What the program has open, and where it is.
#[derive(Debug, Clone)]
pub struct Files {
    table: Vec<Option<Descriptor>>,
    /// The current directory.
    pub current: Id,
    /// Permissions that new files do not get.
    pub mask: u32,
    /// What the last call has changed, for those who wait for it.
    pub wakes: Vec<Key>,
    /// What the last call has to wait for.
    pub waits: Vec<Key>,
    /// Whether the process that made this one waits for it to run another program.
    pub holds_parent: bool,
}

/// Fills `buffer` with random bytes.
pub fn random(buffer: &mut [u8]) -> Result<(), Errno> {
    for part in buffer.chunks_mut(1 << 20) {
        // SAFETY: the buffer has the size it says.
        let status = unsafe {
            BCryptGenRandom(
                std::ptr::null_mut(),
                part.as_mut_ptr(),
                part.len() as u32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if status != 0 {
            return Err(Errno::IO);
        }
    }
    Ok(())
}

impl Files {
    /// With the three standard ones.
    pub fn new() -> Self {
        let standard = |handle, flags| {
            Some(Descriptor {
                open: Rc::new(RefCell::new(Open {
                    what: What::Standard(handle),
                    flags,
                    offset: 0,
                    listing: Vec::new(),
                })),
                close_on_exec: false,
            })
        };
        Self {
            table: vec![
                standard(STD_INPUT_HANDLE, 0),
                standard(STD_OUTPUT_HANDLE, WRITE_ONLY),
                standard(STD_ERROR_HANDLE, WRITE_ONLY),
            ],
            current: ROOT,
            mask: 0o022,
            wakes: Vec::new(),
            waits: Vec::new(),
            holds_parent: true,
        }
    }

    fn descriptor(&self, number: u64) -> Result<&Descriptor, Errno> {
        // Only the low half counts: programs pass an `int`.
        let entry = self.table.get(number as u32 as usize);
        entry.and_then(Option::as_ref).ok_or(Errno::BADF)
    }

    /// Where a descriptor leads.
    pub fn what(&self, number: u64) -> Result<What, Errno> {
        Ok(self.descriptor(number)?.open.borrow().what.clone())
    }

    /// The node of a descriptor, which has to have one.
    pub fn node(&self, number: u64) -> Result<Id, Errno> {
        match self.what(number)? {
            What::Node(id) => Ok(id),
            _ => Err(Errno::INVAL),
        }
    }

    /// How it was opened.
    pub fn flags(&self, number: u64) -> Result<u32, Errno> {
        Ok(self.descriptor(number)?.open.borrow().flags)
    }

    /// Changes what can be changed of how it was opened.
    pub fn set_flags(&mut self, number: u64, flags: u32) -> Result<(), Errno> {
        const CAN: u32 = APPEND | NO_WAIT;
        let mut open = self.descriptor(number)?.open.borrow_mut();
        open.flags = open.flags & !CAN | flags & CAN;
        Ok(())
    }

    /// Whether it closes when running another program.
    pub fn closes_on_exec(&self, number: u64) -> Result<bool, Errno> {
        Ok(self.descriptor(number)?.close_on_exec)
    }

    /// Changes whether it closes when running another program.
    pub fn set_close_on_exec(&mut self, number: u64, close: bool) -> Result<(), Errno> {
        self.descriptor(number)?;
        if let Some(Some(descriptor)) = self.table.get_mut(number as u32 as usize) {
            descriptor.close_on_exec = close;
        }
        Ok(())
    }

    fn put(&mut self, lowest: usize, descriptor: Descriptor) -> Result<u64, Errno> {
        let free = (lowest..self.table.len()).find(|&n| self.table[n].is_none());
        let number = free.unwrap_or(self.table.len().max(lowest));
        if number >= MOST {
            return Err(Errno::MFILE);
        }
        if number >= self.table.len() {
            self.table.resize(number + 1, None);
        }
        self.table[number] = Some(descriptor);
        Ok(number as u64)
    }

    /// Opens a path from `from`.
    pub fn open(
        &mut self,
        tree: &mut Tree,
        from: Id,
        path: &str,
        flags: u32,
        mode: u32,
    ) -> Result<u64, Errno> {
        let writes = flags & 3 != 0;
        let found = match tree.find(from, path, flags & NO_FOLLOW == 0) {
            Err(Errno::NOENT) if flags & CREATE != 0 => {
                // The name may be a link to something that is not there yet.
                let mut path = path.to_owned();
                let mut from = from;
                while let Ok(link) = tree.find(from, &path, false)
                    && let Kind::Link(target) = &tree.node(link).kind
                {
                    from = tree.place(from, &path)?.0;
                    path.clone_from(target);
                }
                let (directory, name) = tree.place(from, &path)?;
                let node =
                    crate::tree::Node::new(Kind::File(Vec::new()), mode & 0o7777 & !self.mask);
                tree.add(directory, name, node)?
            }
            Ok(_) if flags & CREATE != 0 && flags & EXCLUSIVE != 0 => return Err(Errno::EXIST),
            other => other?,
        };
        match &mut tree.node_mut(found).kind {
            Kind::Directory(..) if writes => return Err(Errno::ISDIR),
            Kind::Directory(..) => {}
            _ if flags & DIRECTORY != 0 => return Err(Errno::NOTDIR),
            Kind::Link(_) => return Err(Errno::LOOP),
            Kind::File(contents) if flags & TRUNCATE != 0 && writes => contents.clear(),
            Kind::File(_) | Kind::Device(_) => {}
        }
        let open = Open {
            what: What::Node(found),
            flags: flags & !(CREATE | EXCLUSIVE | TRUNCATE | CLOSE_ON_EXEC),
            offset: 0,
            listing: Vec::new(),
        };
        let number = self.put(
            0,
            Descriptor {
                open: Rc::new(RefCell::new(open)),
                close_on_exec: flags & CLOSE_ON_EXEC != 0,
            },
        )?;
        tree.hold(found);
        Ok(number)
    }

    /// Closes a descriptor.
    pub fn close(&mut self, tree: &mut Tree, number: u64) -> Result<(), Errno> {
        self.descriptor(number)?;
        if let Some(descriptor) = self.table[number as u32 as usize].take()
            && let Some(open) = Rc::into_inner(descriptor.open)
        {
            match open.into_inner().what {
                What::Standard(_) => {}
                What::Node(id) => tree.release(id),
                What::Reader(pipe) => {
                    pipe.borrow_mut().readers -= 1;
                    self.wakes.push(key(&pipe));
                }
                What::Writer(pipe) => {
                    pipe.borrow_mut().writers -= 1;
                    self.wakes.push(key(&pipe));
                }
            }
        }
        Ok(())
    }

    /// What a child has.
    pub fn fork(&self) -> Self {
        Self {
            holds_parent: true,
            ..self.clone()
        }
    }

    /// Closes everything.
    pub fn close_all(&mut self, tree: &mut Tree) {
        for number in 0..self.table.len() {
            let _ = self.close(tree, number as u64);
        }
    }

    /// Closes what the next program is not to have.
    pub fn exec(&mut self, tree: &mut Tree) {
        self.holds_parent = false;
        for number in 0..self.table.len() {
            if self.table[number].as_ref().is_some_and(|d| d.close_on_exec) {
                let _ = self.close(tree, number as u64);
            }
        }
    }

    /// Makes a pipe, and returns its two ends.
    pub fn pipe(&mut self, tree: &mut Tree, flags: u32) -> Result<(u64, u64), Errno> {
        let pipe = Rc::new(RefCell::new(Pipe {
            data: VecDeque::new(),
            readers: 1,
            writers: 1,
        }));
        let close_on_exec = flags & CLOSE_ON_EXEC != 0;
        let end = |what, way| Descriptor {
            open: Rc::new(RefCell::new(Open {
                what,
                flags: way | flags & NO_WAIT,
                offset: 0,
                listing: Vec::new(),
            })),
            close_on_exec,
        };
        let reader = self.put(0, end(What::Reader(pipe.clone()), 0))?;
        match self.put(0, end(What::Writer(pipe), WRITE_ONLY)) {
            Ok(writer) => Ok((reader, writer)),
            Err(error) => {
                self.close(tree, reader)?;
                Err(error)
            }
        }
    }

    /// Whether reading and writing would not have to wait, and whether the other end is closed.
    pub fn ready(&self, number: u64) -> Result<(bool, bool, bool, Option<Key>), Errno> {
        Ok(match self.what(number)? {
            What::Standard(_) | What::Node(_) => (true, true, false, None),
            What::Reader(pipe) => {
                let p = pipe.borrow();
                (!p.data.is_empty(), false, p.writers == 0, Some(key(&pipe)))
            }
            What::Writer(pipe) => {
                let p = pipe.borrow();
                let room = p.data.len() < PIPE_SIZE;
                (false, room, p.readers == 0, Some(key(&pipe)))
            }
        })
    }

    /// Another descriptor for the same, the first free from `lowest`.
    pub fn copy(&mut self, number: u64, lowest: u64, close_on_exec: bool) -> Result<u64, Errno> {
        if lowest >= MOST as u64 {
            return Err(Errno::INVAL);
        }
        let open = self.descriptor(number)?.open.clone();
        self.put(
            lowest as usize,
            Descriptor {
                open,
                close_on_exec,
            },
        )
    }

    /// Another descriptor for the same, with a given number.
    pub fn copy_to(
        &mut self,
        tree: &mut Tree,
        number: u64,
        to: u64,
        close_on_exec: bool,
    ) -> Result<u64, Errno> {
        self.descriptor(number)?;
        if to >= MOST as u64 {
            return Err(Errno::BADF);
        }
        if number != to {
            let _ = self.close(tree, to);
            self.copy(number, to, close_on_exec)?;
        }
        Ok(to)
    }

    /// Reads at `at`, or where the file goes, which then moves on.
    pub fn read(
        &mut self,
        tree: &Tree,
        number: u64,
        buffer: &mut [u8],
        at: Option<u64>,
    ) -> Result<u64, Errno> {
        let open = self.descriptor(number)?.open.clone();
        let mut open = open.borrow_mut();
        if open.flags & 3 == WRITE_ONLY {
            return Err(Errno::BADF);
        }
        let id = match &open.what {
            What::Node(id) => *id,
            _ if at.is_some() => return Err(Errno::SPIPE),
            What::Standard(_) => return Err(Errno::OUTSIDE),
            What::Writer(_) => return Err(Errno::BADF),
            What::Reader(pipe) => {
                let mut p = pipe.borrow_mut();
                if p.data.is_empty() && !buffer.is_empty() && p.writers > 0 {
                    if open.flags & NO_WAIT != 0 {
                        return Err(Errno::AGAIN);
                    }
                    self.waits.push(key(pipe));
                    return Err(Errno::WAIT);
                }
                let was_full = p.data.len() >= PIPE_SIZE;
                let size = p.data.len().min(buffer.len());
                let (first, second) = p.data.as_slices();
                let cut = size.min(first.len());
                buffer[..cut].copy_from_slice(&first[..cut]);
                buffer[cut..size].copy_from_slice(&second[..size - cut]);
                p.data.drain(..size);
                if was_full {
                    self.wakes.push(key(pipe));
                }
                return Ok(size as u64);
            }
        };
        match &tree.node(id).kind {
            Kind::File(contents) => {
                let start = usize::try_from(at.unwrap_or(open.offset)).unwrap_or(usize::MAX);
                let left = contents.get(start..).unwrap_or_default();
                let size = left.len().min(buffer.len());
                buffer[..size].copy_from_slice(&left[..size]);
                if at.is_none() {
                    open.offset += size as u64;
                }
                Ok(size as u64)
            }
            Kind::Directory(..) => Err(Errno::ISDIR),
            Kind::Link(_) => Err(Errno::INVAL),
            Kind::Device(Device::Null) => Ok(0),
            Kind::Device(Device::Zero) => {
                buffer.fill(0);
                Ok(buffer.len() as u64)
            }
            Kind::Device(Device::Random) => {
                random(buffer)?;
                Ok(buffer.len() as u64)
            }
        }
    }

    /// Writes at `at`, or where the file goes, which then moves on.
    pub fn write(
        &mut self,
        tree: &mut Tree,
        number: u64,
        bytes: &[u8],
        at: Option<u64>,
    ) -> Result<u64, Errno> {
        let open = self.descriptor(number)?.open.clone();
        let mut open = open.borrow_mut();
        if open.flags & 3 == 0 {
            return Err(Errno::BADF);
        }
        let id = match &open.what {
            What::Node(id) => *id,
            _ if at.is_some() => return Err(Errno::SPIPE),
            What::Standard(_) => return Err(Errno::OUTSIDE),
            What::Reader(_) => return Err(Errno::BADF),
            What::Writer(pipe) => {
                let mut p = pipe.borrow_mut();
                if p.readers == 0 {
                    return Err(Errno::PIPE);
                }
                if p.data.len() >= PIPE_SIZE {
                    if open.flags & NO_WAIT != 0 {
                        return Err(Errno::AGAIN);
                    }
                    self.waits.push(key(pipe));
                    return Err(Errno::WAIT);
                }
                // All of it, even if it is more than the size: a part would surprise programs.
                p.data.extend(bytes);
                self.wakes.push(key(pipe));
                return Ok(bytes.len() as u64);
            }
        };
        let node = tree.node_mut(id);
        let Kind::File(contents) = &mut node.kind else {
            // Directories do not open to write, and the devices take everything.
            return Ok(bytes.len() as u64);
        };
        let start = if open.flags & APPEND != 0 {
            contents.len() as u64
        } else {
            at.unwrap_or(open.offset)
        };
        let end = start
            .checked_add(bytes.len() as u64)
            .filter(|&end| end <= LARGEST)
            .ok_or(Errno::FBIG)?;
        if !bytes.is_empty() {
            if contents.len() < end as usize {
                contents.resize(end as usize, 0);
            }
            contents[start as usize..end as usize].copy_from_slice(bytes);
            node.changed = now();
        }
        if at.is_none() {
            open.offset = end;
        }
        Ok(bytes.len() as u64)
    }

    /// Changes the size of an open file.
    pub fn resize(&self, tree: &mut Tree, number: u64, size: u64) -> Result<(), Errno> {
        if self.flags(number)? & 3 == 0 {
            return Err(Errno::INVAL);
        }
        resize(tree, self.node(number)?, size)
    }

    /// Moves the position of an open file.
    pub fn seek(&self, tree: &Tree, number: u64, by: i64, from: u64) -> Result<u64, Errno> {
        let mut open = self.descriptor(number)?.open.borrow_mut();
        let What::Node(id) = open.what else {
            return Err(Errno::SPIPE);
        };
        let start = match (from, &tree.node(id).kind) {
            (0, _) => 0,
            (1, _) => open.offset,
            (2, Kind::File(contents)) => contents.len() as u64,
            (2, _) => 0,
            _ => return Err(Errno::INVAL),
        };
        open.offset = start
            .checked_add_signed(by)
            .filter(|&at| at <= i64::MAX as u64)
            .ok_or(Errno::INVAL)?;
        Ok(open.offset)
    }

    /// The next entries of a directory, for `getdents64`, in at most `size` bytes.
    pub fn list(&self, tree: &Tree, number: u64, size: usize) -> Result<Vec<u8>, Errno> {
        let mut open = self.descriptor(number)?.open.borrow_mut();
        let What::Node(id) = open.what else {
            return Err(Errno::NOTDIR);
        };
        let entries = tree.entries(id)?;
        if open.offset == 0 {
            // Reading goes on from a copy, for nothing to be missed if entries go meanwhile.
            open.listing = [(".".to_owned(), id), ("..".to_owned(), tree.parent(id))]
                .into_iter()
                .chain(entries.iter().map(|(name, &id)| (name.clone(), id)))
                .collect();
        }
        let mut out = Vec::new();
        while let Some((name, id)) = open.listing.get(open.offset as usize) {
            let length = (19 + name.len() + 1).next_multiple_of(8);
            if out.len() + length > size {
                if out.is_empty() {
                    return Err(Errno::INVAL);
                }
                break;
            }
            let end = out.len() + length;
            out.extend((*id as u64 + 1).to_le_bytes());
            out.extend((open.offset + 1).to_le_bytes());
            out.extend((length as u16).to_le_bytes());
            out.push((tree.node(*id).type_bits() >> 12) as u8);
            out.extend(name.as_bytes());
            out.resize(end, 0);
            open.offset += 1;
        }
        Ok(out)
    }
}

/// Changes the size of a file.
pub fn resize(tree: &mut Tree, id: Id, size: u64) -> Result<(), Errno> {
    if size > LARGEST {
        return Err(Errno::FBIG);
    }
    let node = tree.node_mut(id);
    match &mut node.kind {
        Kind::File(contents) => {
            contents.resize(size as usize, 0);
            node.changed = now();
            Ok(())
        }
        Kind::Directory(..) => Err(Errno::ISDIR),
        _ => Err(Errno::INVAL),
    }
}

/// Reads from what silobox was started with. It may wait: not to be called with the lock.
pub fn read_standard(which: STD_HANDLE, buffer: &mut [u8]) -> Result<u64, Errno> {
    let size = u32::try_from(buffer.len()).unwrap_or(1 << 30);
    let mut done = 0;
    // SAFETY: the buffer has at least the size it says, and nothing is left going on.
    let ok = unsafe {
        ReadFile(
            GetStdHandle(which),
            buffer.as_mut_ptr(),
            size,
            &mut done,
            std::ptr::null_mut(),
        )
    };
    // SAFETY: takes no arguments.
    if ok != 0 || unsafe { GetLastError() } == ERROR_BROKEN_PIPE {
        Ok(u64::from(done))
    } else {
        Err(Errno::IO)
    }
}

/// Writes to what silobox was started with, also without the lock.
pub fn write_standard(which: STD_HANDLE, bytes: &[u8]) -> Result<u64, Errno> {
    let size = u32::try_from(bytes.len()).unwrap_or(1 << 30);
    let mut done = 0;
    // SAFETY: as in `read_standard`.
    let ok = unsafe {
        WriteFile(
            GetStdHandle(which),
            bytes.as_ptr(),
            size,
            &mut done,
            std::ptr::null_mut(),
        )
    };
    if ok != 0 {
        Ok(u64::from(done))
    } else {
        Err(std::io::Error::last_os_error().into())
    }
}
