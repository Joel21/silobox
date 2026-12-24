//! Writes files through the Win32 backup interface, which restores what ordinary writes
//! cannot: owner and permissions, extended attributes, reparse points and alternate streams.

use std::ffi::c_void;
use std::fs::File;
use std::io::{self, BufWriter, Read, Write as _};
use std::os::windows::io::AsRawHandle;
use std::ptr::null_mut;

use windows_sys::Win32::Storage::FileSystem::BackupWrite;

pub(crate) const BACKUP_DATA: u32 = 1;
pub(crate) const BACKUP_EA_DATA: u32 = 2;
pub(crate) const BACKUP_SECURITY_DATA: u32 = 3;
pub(crate) const BACKUP_ALTERNATE_DATA: u32 = 4;
pub(crate) const BACKUP_REPARSE_DATA: u32 = 8;
pub(crate) const BACKUP_SPARSE_BLOCK: u32 = 9;

const MOUNT_POINT: u32 = 0xA000_0003;
const SYMLINK: u32 = 0xA000_000C;

/// A file being restored.
struct Restored {
    file: File,
    context: *mut c_void,
    security: bool,
}

enum Sink {
    /// Windows interprets the streams.
    Restore(Restored),
    /// The streams are kept as they are, for `ImportLayer` to interpret.
    Raw(BufWriter<File>),
}

/// Writes one file as a series of backup streams.
pub(crate) struct BackupWriter(Sink);

impl BackupWriter {
    /// Restores into `file`, with its owner and permissions if `security` is set.
    pub(crate) fn restore(file: File, security: bool) -> Self {
        Self(Sink::Restore(Restored {
            file,
            context: null_mut(),
            security,
        }))
    }

    /// Stores the streams in `file` after the attributes, as layers are handed to Windows.
    pub(crate) fn raw(file: File, attributes: u32) -> io::Result<Self> {
        let mut file = BufWriter::with_capacity(1 << 16, file);
        file.write_all(&attributes.to_le_bytes())?;
        Ok(Self(Sink::Raw(file)))
    }

    /// Makes sure everything is written.
    pub(crate) fn finish(self) -> io::Result<()> {
        match self.0 {
            Sink::Restore(_) => Ok(()),
            Sink::Raw(mut file) => file.flush(),
        }
    }

    fn write(&mut self, bytes: &[u8]) -> io::Result<()> {
        match &mut self.0 {
            Sink::Restore(file) => file.write(bytes),
            Sink::Raw(file) => file.write_all(bytes),
        }
    }

    fn small(&mut self, id: u32, data: &[u8]) -> io::Result<()> {
        if !data.is_empty() {
            self.write(&header(id, "", data.len() as u64))?;
            self.write(data)?;
        }
        Ok(())
    }

    pub(crate) fn security(&mut self, descriptor: &[u8]) -> io::Result<()> {
        self.small(BACKUP_SECURITY_DATA, descriptor)
    }

    pub(crate) fn extended_attributes(
        &mut self,
        list: &[(impl AsRef<str>, Vec<u8>)],
    ) -> io::Result<()> {
        self.small(BACKUP_EA_DATA, &encode_attributes(list)?)
    }

    pub(crate) fn reparse_point(&mut self, target: &str, mount_point: bool) -> io::Result<()> {
        self.small(BACKUP_REPARSE_DATA, &encode_reparse(target, mount_point)?)
    }

    /// The contents of the file, `size` bytes long.
    pub(crate) fn data(&mut self, size: u64, source: &mut impl Read) -> io::Result<()> {
        self.stream(BACKUP_DATA, "", size, source)
    }

    /// An alternate stream; `name` is `:name`.
    pub(crate) fn alternate(
        &mut self,
        name: &str,
        size: u64,
        source: &mut impl Read,
    ) -> io::Result<()> {
        self.stream(
            BACKUP_ALTERNATE_DATA,
            &format!("{name}:$DATA"),
            size,
            source,
        )
    }

    fn stream(&mut self, id: u32, name: &str, size: u64, source: &mut impl Read) -> io::Result<()> {
        self.write(&header(id, name, size))?;
        let mut buffer = vec![0; size.min(1 << 18) as usize];
        let mut left = size;
        while left > 0 {
            let part = left.min(buffer.len() as u64) as usize;
            source.read_exact(&mut buffer[..part])?;
            self.write(&buffer[..part])?;
            left -= part as u64;
        }
        Ok(())
    }
}

impl Restored {
    fn write(&mut self, bytes: &[u8]) -> io::Result<()> {
        let mut rest = bytes;
        while !rest.is_empty() {
            let mut written = 0;
            let length = u32::try_from(rest.len()).unwrap_or(u32::MAX);
            // SAFETY: the handle is open, the buffer holds `length` bytes, and `context` is
            // the one this same file has used since it was null.
            let ok = unsafe {
                BackupWrite(
                    self.file.as_raw_handle(),
                    rest.as_ptr(),
                    length,
                    &mut written,
                    0,
                    self.security.into(),
                    &mut self.context,
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            if written == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            rest = &rest[written as usize..];
        }
        Ok(())
    }
}

impl Drop for Restored {
    fn drop(&mut self) {
        if !self.context.is_null() {
            let mut written = 0;
            // SAFETY: the abort flag makes the call free `context` and touch nothing else.
            unsafe {
                BackupWrite(
                    self.file.as_raw_handle(),
                    null_mut(),
                    0,
                    &mut written,
                    1,
                    1,
                    &mut self.context,
                )
            };
        }
    }
}

/// `WIN32_STREAM_ID`, with the name after it.
fn header(id: u32, name: &str, size: u64) -> Vec<u8> {
    let name: Vec<u8> = utf16(name);
    let mut out = Vec::with_capacity(20 + name.len());
    out.extend(id.to_le_bytes());
    out.extend(0u32.to_le_bytes());
    out.extend(size.to_le_bytes());
    out.extend((name.len() as u32).to_le_bytes());
    out.extend(name);
    out
}

fn utf16(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn too_long<T>(_: T) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "a value in the layer is too long",
    )
}

/// A list of `FILE_FULL_EA_INFORMATION`.
fn encode_attributes(list: &[(impl AsRef<str>, Vec<u8>)]) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    for (i, (name, value)) in list.iter().enumerate() {
        let name = name.as_ref();
        let size = 8 + name.len() + 1 + value.len();
        let padded = size.next_multiple_of(4);
        let next = if i + 1 == list.len() { 0 } else { padded };
        out.extend((next as u32).to_le_bytes());
        out.push(0);
        out.push(u8::try_from(name.len()).map_err(too_long)?);
        out.extend(u16::try_from(value.len()).map_err(too_long)?.to_le_bytes());
        out.extend(name.as_bytes());
        out.push(0);
        out.extend(value);
        out.resize(out.len() + padded - size, 0);
    }
    Ok(out)
}

/// `REPARSE_DATA_BUFFER` for a symbolic link or a mount point.
fn encode_reparse(target: &str, mount_point: bool) -> io::Result<Vec<u8>> {
    let drive = target
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphabetic)
        && target.as_bytes().get(1) == Some(&b':');
    let (substitute, relative) = if let Some(rest) = target.strip_prefix(r"\\?\") {
        (format!(r"\??\{rest}"), false)
    } else if let Some(rest) = target.strip_prefix(r"\\") {
        (format!(r"\??\UNC\{rest}"), false)
    } else if drive {
        (format!(r"\??\{target}"), false)
    } else {
        (target.to_owned(), true)
    };
    let (substitute, print) = (utf16(&substitute), utf16(target));
    let flags = if mount_point { 0 } else { 4 };
    let length = 8 + flags + substitute.len() + 2 + print.len() + 2;
    let short = |n: usize| u16::try_from(n).map(u16::to_le_bytes).map_err(too_long);

    let mut out = Vec::with_capacity(8 + length);
    out.extend(if mount_point { MOUNT_POINT } else { SYMLINK }.to_le_bytes());
    out.extend(short(length)?);
    out.extend([0, 0]);
    out.extend(short(0)?);
    out.extend(short(substitute.len())?);
    out.extend(short(substitute.len() + 2)?);
    out.extend(short(print.len())?);
    if !mount_point {
        out.extend(u32::from(relative).to_le_bytes());
    }
    out.extend(substitute);
    out.extend([0, 0]);
    out.extend(print);
    out.extend([0, 0]);
    Ok(out)
}

fn malformed() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "metadata that makes no sense")
}

/// The inverse of [`encode_attributes`].
pub(crate) fn decode_attributes(mut list: &[u8]) -> io::Result<Vec<(String, Vec<u8>)>> {
    let mut out = Vec::new();
    while !list.is_empty() {
        let entry = (|| {
            let next = u32::from_le_bytes(list.get(..4)?.try_into().ok()?) as usize;
            let name_length = usize::from(*list.get(5)?);
            let length = usize::from(u16::from_le_bytes(list.get(6..8)?.try_into().ok()?));
            let name = list.get(8..8 + name_length)?;
            let value = list.get(9 + name_length..9 + name_length + length)?;
            let name = std::str::from_utf8(name).ok()?.to_owned();
            Some((next, (name, value.to_vec())))
        })();
        let (next, attribute) = entry.ok_or_else(malformed)?;
        out.push(attribute);
        if next == 0 {
            break;
        }
        list = list.get(next..).ok_or_else(malformed)?;
    }
    Ok(out)
}

/// Where a `REPARSE_DATA_BUFFER` leads, and whether it is a mount point and not a link.
pub(crate) fn decode_reparse(data: &[u8]) -> io::Result<(String, bool)> {
    let short = |at: usize| {
        data.get(at..at + 2)
            .map(|b| usize::from(u16::from_le_bytes([b[0], b[1]])))
    };
    (|| {
        let tag = u32::from_le_bytes(data.get(..4)?.try_into().ok()?);
        let names = match tag {
            MOUNT_POINT => 16,
            SYMLINK => 20,
            _ => return None,
        };
        let start = names + short(12)?;
        let print = data.get(start..start + short(14)?)?;
        let units = print
            .as_chunks::<2>()
            .0
            .iter()
            .map(|b| u16::from_le_bytes(*b))
            .collect::<Vec<_>>();
        Some((String::from_utf16(&units).ok()?, tag == MOUNT_POINT))
    })()
    .ok_or_else(malformed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attributes_are_chained_and_aligned() {
        let out = encode_attributes(&[("A", vec![1, 2]), ("BC", vec![3])]).unwrap();
        assert_eq!(
            out,
            [
                12, 0, 0, 0, 0, 1, 2, 0, b'A', 0, 1, 2, // 12 bytes, already aligned
                0, 0, 0, 0, 0, 2, 1, 0, b'B', b'C', 0, 3,
            ]
        );
        assert!(encode_attributes(&[("x", vec![0; 70_000])]).is_err());
    }

    #[test]
    fn links_say_whether_they_are_relative() {
        let relative = encode_reparse("a", false).unwrap();
        assert_eq!(relative.len(), 8 + 8 + 4 + 4 + 4);
        assert_eq!(relative[16..20], [1, 0, 0, 0]);
        let absolute = encode_reparse(r"C:\x", false).unwrap();
        assert_eq!(absolute[16..20], [0, 0, 0, 0]);
        assert_eq!(absolute[20..28], utf16(r"\??\")[..]);
        // The announced length is what follows the eight-byte prefix.
        for out in [relative, absolute, encode_reparse(r"C:\x", true).unwrap()] {
            let length = u16::from_le_bytes([out[4], out[5]]);
            assert_eq!(usize::from(length) + 8, out.len());
        }
    }

    #[test]
    fn what_is_encoded_can_be_decoded() {
        let list = vec![("A".to_owned(), vec![1, 2]), ("BC".to_owned(), vec![3])];
        assert_eq!(
            decode_attributes(&encode_attributes(&list).unwrap()).unwrap(),
            list
        );
        assert!(decode_attributes(&[1, 2]).is_err());
        for (target, mount_point) in [("a", false), (r"C:\x", false), (r"C:\x", true)] {
            assert_eq!(
                decode_reparse(&encode_reparse(target, mount_point).unwrap()).unwrap(),
                (target.to_owned(), mount_point)
            );
        }
        assert!(decode_reparse(&[0; 40]).is_err());
    }

    #[test]
    fn a_restored_file_has_its_contents_and_streams() {
        let path = std::env::temp_dir().join(format!("silobox-backup-{}", std::process::id()));
        let mut writer = BackupWriter::restore(File::create(&path).unwrap(), true);
        writer.data(5, &mut &b"hello"[..]).unwrap();
        writer.alternate(":more", 3, &mut &b"abc"[..]).unwrap();
        writer.finish().unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"hello");
        let mut stream = path.clone().into_os_string();
        stream.push(":more");
        assert_eq!(std::fs::read(stream).unwrap(), b"abc");
        std::fs::remove_file(&path).unwrap();
    }
}
