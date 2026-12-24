//! Unpacks a Windows base layer.
//!
//! A layer is a tar whose entries carry the Windows metadata in PAX records. Files are under
//! `Files/`; `UtilityVM/` is a small system for Hyper-V isolation, which silobox does not use
//! and leaves out.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::Read;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::{Component, Path, PathBuf};
use std::ptr::{null, null_mut};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use tar::EntryType;
use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CREATE_NEW, CreateFileW, CreateHardLinkW, FILE_ATTRIBUTE_DIRECTORY, FILE_BASIC_INFO,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ, FileBasicInfo,
    OPEN_EXISTING, SetFileInformationByHandle, WRITE_DAC, WRITE_OWNER,
};

use crate::backup::BackupWriter;
use crate::win::{Error, check, last_error, verbatim, wide};

const ACCESS_SYSTEM_SECURITY: u32 = 0x0100_0000;

windows_link::link!("vmcompute.dll" "system" fn ProcessBaseImage(path: *const u16) -> i32);

/// Unpacks the uncompressed tar `source` into the new directory `target`, and has Windows
/// prepare it as the base of containers. Needs [`crate::enable_layer_privileges`].
pub fn import_base_layer(source: impl Read, target: &Path) -> Result<(), Error> {
    std::fs::create_dir(target)?;
    unpack(source, target)?;
    // SAFETY: the path is NUL-terminated.
    let code = unsafe { ProcessBaseImage(wide(target).as_ptr()) };
    check("ProcessBaseImage", code)
}

fn unpack(source: impl Read, target: &Path) -> Result<(), Error> {
    let root = verbatim(target);
    let mut archive = tar::Archive::new(source);
    let mut directories = Vec::new();
    let mut links = Links::default();
    // The file being written, kept open because its alternate streams are separate entries
    // that come right after it.
    let mut current: Option<(String, BackupWriter)> = None;

    for entry in archive.entries()? {
        let mut entry = entry?;
        let name = text(&entry.path_bytes())?;
        let name = name.trim_end_matches('/').to_owned();
        let kind = entry.header().entry_type();
        if name == "UtilityVM" || name.starts_with("UtilityVM/") {
            current = None;
            continue;
        }
        let size = entry.size();
        if let Some((owner, writer)) = &mut current
            && let Some(stream) = name.strip_prefix(owner.as_str())
            && stream.starts_with(':')
        {
            writer.alternate(stream, size, &mut entry)?;
            continue;
        }
        // Closes the previous file, which may be about to be linked.
        current = None;

        let relative = links.check(&name)?;
        let path = root.join(&relative);
        if kind == EntryType::Link {
            let linked = entry
                .link_name_bytes()
                .ok_or_else(|| Error::Layer(format!("{name}: a link to nothing")))?;
            let existing = root.join(links.check(&text(&linked)?)?);
            // SAFETY: both paths are NUL-terminated.
            let ok =
                unsafe { CreateHardLinkW(wide(&path).as_ptr(), wide(&existing).as_ptr(), null()) };
            if ok == 0 {
                return Err(last_error(format!("link {name}")));
            }
            continue;
        }

        let records = records(&mut entry)?;
        let info = basic_info(&records, entry.header().mtime()?, kind)?;
        let directory = info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0;
        let file = create(&path, directory)?;
        set_basic_info(&file, &info)?;
        if directory {
            directories.push((path, info));
        }
        let mut writer = BackupWriter::new(file);
        let failed = |e| Error::Windows {
            call: format!("write {name}"),
            source: e,
        };
        if let Some(descriptor) = records.get("MSWINDOWS.rawsd") {
            writer.security(&decode(descriptor)?).map_err(failed)?;
        }
        let attributes = records
            .iter()
            .filter_map(|(key, value)| Some((key.strip_prefix("MSWINDOWS.xattr.")?, value)))
            .map(|(key, value)| Ok((key, decode(value)?)))
            .collect::<Result<Vec<_>, Error>>()?;
        writer.extended_attributes(&attributes).map_err(failed)?;
        match kind {
            EntryType::Symlink => {
                let to = entry
                    .link_name_bytes()
                    .ok_or_else(|| Error::Layer(format!("{name}: a link to nothing")))?;
                let to = text(&to)?.replace('/', r"\");
                writer
                    .reparse_point(&to, records.contains_key("MSWINDOWS.mountpoint"))
                    .map_err(failed)?;
                links.add(&relative);
            }
            EntryType::Regular | EntryType::Continuous => {
                writer.data(size, &mut entry).map_err(failed)?;
            }
            EntryType::Directory => {}
            other => return Err(Error::Layer(format!("{name}: entry of kind {other:?}"))),
        }
        current = Some((name, writer));
    }
    drop(current);

    // Creating files changed the times of the directories around them; children first.
    for (path, info) in directories.iter().rev() {
        set_basic_info(&open(path, OPEN_EXISTING)?, info)?;
    }
    Ok(())
}

/// Remembers the links a layer creates, so that a later entry cannot be written through one
/// to somewhere outside the layer.
#[derive(Default)]
struct Links(HashSet<PathBuf>);

impl Links {
    /// The entry's path, once known to stay inside the layer.
    fn check(&self, name: &str) -> Result<PathBuf, Error> {
        let refuse = || Error::Layer(format!("{name}: not a path inside the layer"));
        // In a Windows path a colon names a stream or a drive, and a backslash separates.
        if name.is_empty() || name.contains(['\\', ':', '\0']) {
            return Err(refuse());
        }
        let mut path = PathBuf::new();
        for component in Path::new(name).components() {
            match component {
                Component::Normal(part) => path.push(part),
                Component::CurDir => {}
                _ => return Err(refuse()),
            }
        }
        if path.as_os_str().is_empty()
            || path
                .ancestors()
                .skip(1)
                .any(|a| self.0.contains(&folded(a)))
        {
            return Err(refuse());
        }
        Ok(path)
    }

    fn add(&mut self, path: &Path) {
        self.0.insert(folded(path));
    }
}

fn folded(path: &Path) -> PathBuf {
    path.to_string_lossy().to_lowercase().into()
}

fn text(bytes: &[u8]) -> Result<String, Error> {
    String::from_utf8(bytes.into()).map_err(|_| Error::Layer("a name that is not UTF-8".to_owned()))
}

fn decode(value: &str) -> Result<Vec<u8>, Error> {
    BASE64
        .decode(value)
        .map_err(|e| Error::Layer(format!("bad metadata: {e}")))
}

fn records(entry: &mut tar::Entry<'_, impl Read>) -> Result<HashMap<String, String>, Error> {
    let mut out = HashMap::new();
    if let Some(extensions) = entry.pax_extensions()? {
        for extension in extensions {
            let extension = extension?;
            out.insert(text(extension.key_bytes())?, text(extension.value_bytes())?);
        }
    }
    Ok(out)
}

/// 100 ns intervals from 1601 for a PAX time: seconds from 1970 with an optional fraction.
fn file_time(value: &str) -> Option<i64> {
    const EPOCH: i64 = 11_644_473_600;
    let (seconds, fraction) = value.split_once('.').unwrap_or((value, ""));
    let negative = seconds.starts_with('-');
    if !fraction.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let ticks: i64 = format!("{fraction:0<7.7}").parse().ok()?;
    seconds
        .parse::<i64>()
        .ok()?
        .checked_add(EPOCH)?
        .checked_mul(10_000_000)?
        .checked_add(if negative { -ticks } else { ticks })
}

fn basic_info(
    records: &HashMap<String, String>,
    header_time: u64,
    kind: EntryType,
) -> Result<FILE_BASIC_INFO, Error> {
    let time = |key: &str| match records.get(key) {
        Some(value) => file_time(value)
            .map(Some)
            .ok_or_else(|| Error::Layer(format!("bad time: {value}"))),
        None => Ok(None),
    };
    let modified = match time("mtime")? {
        Some(t) => t,
        None => file_time(&header_time.to_string()).unwrap_or(0),
    };
    let attributes = match records.get("MSWINDOWS.fileattr") {
        Some(value) => value
            .parse()
            .map_err(|_| Error::Layer(format!("bad attributes: {value}")))?,
        None if kind == EntryType::Directory => FILE_ATTRIBUTE_DIRECTORY,
        None => 0,
    };
    Ok(FILE_BASIC_INFO {
        CreationTime: time("LIBARCHIVE.creationtime")?.unwrap_or(modified),
        LastAccessTime: time("atime")?.unwrap_or(modified),
        LastWriteTime: modified,
        ChangeTime: time("ctime")?.unwrap_or(modified),
        FileAttributes: attributes,
    })
}

fn create(path: &Path, directory: bool) -> Result<File, Error> {
    if directory {
        std::fs::create_dir(path).map_err(|e| Error::Windows {
            call: format!("create {}", path.display()),
            source: e,
        })?;
        open(path, OPEN_EXISTING)
    } else {
        open(path, CREATE_NEW)
    }
}

fn open(path: &Path, disposition: u32) -> Result<File, Error> {
    // SAFETY: the path is NUL-terminated; the other pointers may be null.
    let handle = unsafe {
        CreateFileW(
            wide(path).as_ptr(),
            GENERIC_READ | GENERIC_WRITE | WRITE_DAC | WRITE_OWNER | ACCESS_SYSTEM_SECURITY,
            FILE_SHARE_READ,
            null(),
            disposition,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(last_error(format!("open {}", path.display())));
    }
    // SAFETY: the handle was just opened and has no other owner.
    Ok(unsafe { File::from_raw_handle(handle) })
}

fn set_basic_info(file: &File, info: &FILE_BASIC_INFO) -> Result<(), Error> {
    // SAFETY: the handle is open, and the pointer and size describe `info`.
    let ok = unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileBasicInfo,
            std::ptr::from_ref(info).cast(),
            size_of::<FILE_BASIC_INFO>() as u32,
        )
    };
    if ok == 0 {
        return Err(last_error("set file times and attributes"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entries_cannot_leave_the_layer() {
        let mut links = Links::default();
        assert_eq!(
            links.check("Files/Windows").unwrap(),
            Path::new("Files").join("Windows")
        );
        for bad in [
            "../x",
            "Files/../../x",
            "/x",
            "C:/x",
            r"a\..\..\x",
            "a:b",
            "",
        ] {
            assert!(links.check(bad).is_err(), "{bad:?}");
        }
        links.add(Path::new("Files/Link"));
        assert!(links.check("Files/Link").is_ok());
        assert!(links.check("files/LINK/x").is_err());
    }

    #[test]
    fn times_keep_their_fraction() {
        assert_eq!(file_time("0"), Some(116_444_736_000_000_000));
        assert_eq!(file_time("1.5"), Some(116_444_736_015_000_000));
        assert_eq!(file_time("1.123456789"), Some(116_444_736_011_234_567));
        assert_eq!(file_time("-1.5"), Some(116_444_735_985_000_000));
        assert_eq!(file_time("1.x"), None);
    }
}
