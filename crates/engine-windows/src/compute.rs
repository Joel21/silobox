//! Compute systems (containers) and the processes in them.

use std::collections::BTreeMap;
use std::ffi::c_void;
use std::fs::File;
use std::io;
use std::os::windows::io::FromRawHandle;
use std::ptr::null_mut;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::json;
use windows_sys::Win32::Foundation::{HANDLE, HCS_E_CONNECTION_TIMEOUT, HCS_E_OPERATION_TIMEOUT};
use windows_sys::core::PWSTR;

use crate::network::Connection;
use crate::storage::Scratch;
use crate::timing::mark;
use crate::win::{Error, take_local_string, wide};

type Handle = *mut c_void;

#[repr(C)]
struct ProcessInformation {
    process_id: u32,
    reserved: u32,
    stdin: HANDLE,
    stdout: HANDLE,
    stderr: HANDLE,
}

windows_link::link!("computecore.dll" "system" fn HcsCreateOperation(context: *const c_void, callback: *const c_void) -> Handle);
windows_link::link!("computecore.dll" "system" fn HcsCloseOperation(operation: Handle));
windows_link::link!("computecore.dll" "system" fn HcsWaitForOperationResult(operation: Handle, timeout: u32, result: *mut PWSTR) -> i32);
windows_link::link!("computecore.dll" "system" fn HcsWaitForOperationResultAndProcessInfo(operation: Handle, timeout: u32, info: *mut ProcessInformation, result: *mut PWSTR) -> i32);
windows_link::link!("computecore.dll" "system" fn HcsCreateComputeSystem(id: *const u16, configuration: *const u16, operation: Handle, security: *const c_void, system: *mut Handle) -> i32);
windows_link::link!("computecore.dll" "system" fn HcsStartComputeSystem(system: Handle, operation: Handle, options: *const u16) -> i32);
windows_link::link!("computecore.dll" "system" fn HcsTerminateComputeSystem(system: Handle, operation: Handle, options: *const u16) -> i32);
windows_link::link!("computecore.dll" "system" fn HcsCloseComputeSystem(system: Handle));
windows_link::link!("computecore.dll" "system" fn HcsCreateProcess(system: Handle, parameters: *const u16, operation: Handle, security: *const c_void, process: *mut Handle) -> i32);
windows_link::link!("computecore.dll" "system" fn HcsWaitForProcessExit(process: Handle, timeout: u32, result: *mut PWSTR) -> i32);
windows_link::link!("computecore.dll" "system" fn HcsCloseProcess(process: Handle));

/// The ways the service says that a wait ran out of time.
const TIMEOUTS: [i32; 4] = [
    HCS_E_CONNECTION_TIMEOUT,
    HCS_E_OPERATION_TIMEOUT,
    0x8007_0102_u32 as i32, // WAIT_TIMEOUT, the one seen in practice
    0x8007_05B4_u32 as i32, // ERROR_TIMEOUT
];
/// `GUID_DISPLAY_DEVICE_ARRIVAL`: every graphics card of the host, shared with it.
const GPU_CLASS: &str = "5b45201d-f2f2-4f3b-85bb-30ff1f953599";
/// The longest a start or a stop may take before it counts as stuck.
const TIMEOUT_MS: u32 = 4 * 60 * 1000;

/// The service answers through operations: one per call, waited for at once.
struct Operation(Handle);

impl Operation {
    fn new() -> Result<Self, Error> {
        // SAFETY: no context and no callback.
        let handle = unsafe { HcsCreateOperation(null_mut(), null_mut()) };
        if handle.is_null() {
            return Err(crate::win::last_error("HcsCreateOperation"));
        }
        Ok(Self(handle))
    }

    /// Waits for the call that was given this operation and returned `code`.
    fn finish(self, call: &'static str, code: i32) -> Result<String, Error> {
        result(call, code, "")?;
        let mut text: PWSTR = null_mut();
        // SAFETY: the operation is live and `text` is writable.
        let code = unsafe { HcsWaitForOperationResult(self.0, TIMEOUT_MS, &mut text) };
        // SAFETY: the service hands over a string from LocalAlloc, or null.
        let text = unsafe { take_local_string(text) };
        result(call, code, &text)?;
        Ok(text)
    }
}

impl Drop for Operation {
    fn drop(&mut self) {
        // SAFETY: created in `new`, closed once.
        unsafe { HcsCloseOperation(self.0) };
    }
}

fn result(call: &'static str, code: i32, details: &str) -> Result<(), Error> {
    if code < 0 {
        return Err(Error::Compute {
            call,
            source: io::Error::from_raw_os_error(code),
            details: details.into(),
        });
    }
    Ok(())
}

/// A running container. Dropping it stops everything inside.
pub struct System(Handle);

impl System {
    /// Creates the container `id` on `scratch`, with no network unless there is a
    /// `connection`.
    pub fn create(
        id: &str,
        host_name: &str,
        scratch: &Scratch,
        connection: Option<&Connection>,
        folders: &[Folder],
        gpus: bool,
    ) -> Result<Self, Error> {
        let configuration = configuration(
            host_name,
            scratch.volume(),
            scratch
                .parents()
                .map(|(id, path)| json!({"Id": id, "Path": path})),
            connection.map(Connection::namespace),
            folders,
            gpus,
        );
        let mut handle: Handle = null_mut();
        let operation = Operation::new()?;
        // SAFETY: the texts are NUL-terminated, the operation is live, `handle` is writable.
        let code = unsafe {
            HcsCreateComputeSystem(
                wide(id).as_ptr(),
                wide(configuration).as_ptr(),
                operation.0,
                null_mut(),
                &mut handle,
            )
        };
        let created = operation.finish("HcsCreateComputeSystem", code);
        if handle.is_null() {
            created?;
            return Err(Error::Answer("no compute system".into()));
        }
        // From here on, dropping it closes the handle.
        let system = Self(handle);
        created?;
        mark("HcsCreateComputeSystem");
        Ok(system)
    }

    /// Starts it.
    pub fn start(&self) -> Result<(), Error> {
        let operation = Operation::new()?;
        // SAFETY: both handles are live.
        let code = unsafe { HcsStartComputeSystem(self.0, operation.0, null_mut()) };
        operation.finish("HcsStartComputeSystem", code)?;
        mark("HcsStartComputeSystem");
        Ok(())
    }

    /// Starts a process in the container.
    pub fn spawn(&self, spec: &ProcessSpec) -> Result<Process, Error> {
        let parameters = serde_json::to_string(spec).map_err(|e| Error::Answer(e.to_string()))?;
        let operation = Operation::new()?;
        let mut handle: Handle = null_mut();
        // SAFETY: the text is NUL-terminated, both handles are live, `handle` is writable.
        let code = unsafe {
            HcsCreateProcess(
                self.0,
                wide(parameters).as_ptr(),
                operation.0,
                null_mut(),
                &mut handle,
            )
        };
        result("HcsCreateProcess", code, "")?;
        let process = ProcessHandle(handle);
        let mut info = ProcessInformation {
            process_id: 0,
            reserved: 0,
            stdin: null_mut(),
            stdout: null_mut(),
            stderr: null_mut(),
        };
        let mut text: PWSTR = null_mut();
        // SAFETY: the operation is live, `info` and `text` are writable.
        let code = unsafe {
            HcsWaitForOperationResultAndProcessInfo(operation.0, TIMEOUT_MS, &mut info, &mut text)
        };
        // SAFETY: the service hands over a string from LocalAlloc, or null.
        let text = unsafe { take_local_string(text) };
        result("HcsCreateProcess", code, &text)?;
        mark("HcsCreateProcess");
        let pipe = |handle: HANDLE| {
            // SAFETY: the service hands over ownership of each pipe that was asked for.
            (!handle.is_null()).then(|| unsafe { File::from_raw_handle(handle) })
        };
        Ok(Process {
            handle: process,
            id: info.process_id,
            console: Console {
                stdin: pipe(info.stdin),
                stdout: pipe(info.stdout),
                stderr: pipe(info.stderr),
            },
        })
    }
}

impl System {
    /// Stops everything in the container and waits until it has. Nothing happens if it had
    /// already stopped.
    pub fn terminate(&self) {
        if let Ok(operation) = Operation::new() {
            // Fails when the container is already gone, which is fine. Waiting matters: the
            // storage cannot be unmounted before.
            // SAFETY: both handles are live.
            let code = unsafe { HcsTerminateComputeSystem(self.0, operation.0, null_mut()) };
            let _ = operation.finish("HcsTerminateComputeSystem", code);
            mark("HcsTerminateComputeSystem");
        }
    }
}

impl System {
    /// Lets go of the container, which makes Windows stop it, without waiting until it has.
    pub fn leave(self) {
        // SAFETY: closed once, because the destructor will not run.
        unsafe { HcsCloseComputeSystem(self.0) };
        std::mem::forget(self);
    }
}

impl Drop for System {
    fn drop(&mut self) {
        self.terminate();
        // SAFETY: closed once.
        unsafe { HcsCloseComputeSystem(self.0) };
        mark("HcsCloseComputeSystem");
    }
}

fn configuration(
    host_name: &str,
    volume: &str,
    layers: impl Iterator<Item = serde_json::Value>,
    namespace: Option<String>,
    folders: &[Folder],
    gpus: bool,
) -> String {
    let mut document = json!({
        "SchemaVersion": {"Major": 2, "Minor": 1},
        "Owner": "silobox",
        "ShouldTerminateOnLastHandleClosed": true,
        "Container": {
            "GuestOs": {"HostName": host_name},
            "Storage": {
                "Layers": layers.collect::<Vec<_>>(),
                // The service wants the root of the volume, with its backslash.
                "Path": format!(r"{}\", volume.trim_end_matches('\\')),
            },
        },
    });
    if let Some(namespace) = namespace {
        document["Container"]["Networking"] = json!({
            "Namespace": namespace,
            "AllowUnqualifiedDnsQuery": true,
        });
    }
    if !folders.is_empty() {
        document["Container"]["MappedDirectories"] = json!(folders);
    }
    if gpus {
        document["Container"]["AssignedDevices"] = json!([{
            "Type": "ClassGuid",
            "InterfaceClassGuid": GPU_CLASS,
        }]);
    }
    document.to_string()
}

/// A folder of the host that the container sees.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct Folder {
    /// The folder, as an absolute path.
    pub host_path: String,
    /// Where it is seen, as an absolute path.
    pub container_path: String,
    /// Whether the container can only read it.
    pub read_only: bool,
}

/// What to run in a container.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct ProcessSpec {
    /// Whole command line, already quoted.
    pub command_line: String,
    /// User inside the container; empty for the default.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub user: String,
    /// Directory to start in; empty for the default.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub working_directory: String,
    /// Variables added to the container's own.
    pub environment: BTreeMap<String, String>,
    /// Give it a pipe for input.
    pub create_std_in_pipe: bool,
    /// Give it a pipe for output.
    pub create_std_out_pipe: bool,
    /// Give it a pipe for errors.
    pub create_std_err_pipe: bool,
}

struct ProcessHandle(Handle);

impl Drop for ProcessHandle {
    fn drop(&mut self) {
        // SAFETY: closed once.
        unsafe { HcsCloseProcess(self.0) };
    }
}

/// Our ends of the pipes of a process.
pub struct Console {
    /// What we write, it reads.
    pub stdin: Option<File>,
    /// Its output.
    pub stdout: Option<File>,
    /// Its errors.
    pub stderr: Option<File>,
}

/// A process in a container.
pub struct Process {
    handle: ProcessHandle,
    /// Its identifier, the same in the container and on the host.
    pub id: u32,
    /// Its pipes, to be taken.
    pub console: Console,
}

/// How a process ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Exit {
    /// Its exit code.
    pub code: u32,
}

impl Process {
    /// Waits up to `timeout` for the process to end; `None` if it has not. Its output must be
    /// read meanwhile, or it may never end.
    pub fn wait(&self, timeout: Duration) -> Result<Option<Exit>, Error> {
        let timeout = u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX);
        let mut text: PWSTR = null_mut();
        // SAFETY: the process handle is live and `text` is writable.
        let code = unsafe { HcsWaitForProcessExit(self.handle.0, timeout, &mut text) };
        // SAFETY: the service hands over a string from LocalAlloc, or null.
        let text = unsafe { take_local_string(text) };
        if TIMEOUTS.contains(&code) {
            return Ok(None);
        }
        result("HcsWaitForProcessExit", code, &text)?;
        parse_exit(&text).map(Some)
    }
}

fn parse_exit(text: &str) -> Result<Exit, Error> {
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Status {
        #[serde(default)]
        exit_code: u32,
    }
    serde_json::from_str::<Status>(text)
        .map(|s| Exit { code: s.exit_code })
        .map_err(|e| Error::Answer(format!("{e}: {text}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_volume_always_ends_in_one_backslash() {
        for volume in [r"\\?\Volume{x}", r"\\?\Volume{x}\"] {
            let text = configuration("h", volume, std::iter::empty(), None, &[], false);
            let json: serde_json::Value = serde_json::from_str(&text).unwrap();
            assert_eq!(json["Container"]["Storage"]["Path"], r"\\?\Volume{x}\");
        }
    }

    #[test]
    fn folders_and_cards_are_passed_on() {
        let folder = Folder {
            host_path: r"D:\data".into(),
            container_path: r"C:\data".into(),
            read_only: true,
        };
        let text = configuration("h", "v", std::iter::empty(), None, &[folder], true);
        let json: serde_json::Value = serde_json::from_str(&text).unwrap();
        let mapped = &json["Container"]["MappedDirectories"][0];
        assert_eq!(mapped["HostPath"], r"D:\data");
        assert_eq!(mapped["ContainerPath"], r"C:\data");
        assert_eq!(mapped["ReadOnly"], true);
        let devices = &json["Container"]["AssignedDevices"];
        assert_eq!(devices[0]["InterfaceClassGuid"], GPU_CLASS);
    }

    #[test]
    fn empty_settings_are_left_to_the_service() {
        let text = serde_json::to_string(&ProcessSpec {
            command_line: "cmd".into(),
            ..ProcessSpec::default()
        })
        .unwrap();
        assert!(text.contains(r#""CommandLine":"cmd""#));
        assert!(!text.contains("User") && !text.contains("WorkingDirectory"));
    }

    #[test]
    fn exit_codes_are_read() {
        assert_eq!(
            parse_exit(r#"{"ProcessId":4,"Exited":true,"ExitCode":3}"#).unwrap(),
            Exit { code: 3 }
        );
        assert!(parse_exit("").is_err());
    }
}
