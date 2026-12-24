//! Runs programs of Alpine Linux. Needs its root file system: `SILOBOX_ALPINE` tells where the
//! `.tar.gz` is, and without it nothing is checked.

use std::fs::File;
use std::process::{Command, ExitCode};

use silobox_engine_linux::{Program, Tree, run};

/// Each program runs in a process of its own: this same one, started again.
fn guest(path: &str, arguments: Vec<String>) -> Result<i32, String> {
    let file = File::open(path).map_err(|e| e.to_string())?;
    let mut tree = Tree::default();
    tree.add_tar(flate2::read::GzDecoder::new(file))
        .map_err(|e| e.to_string())?;
    tree.add_devices()?;
    let program = Program {
        path: arguments.first().cloned().unwrap_or_default(),
        arguments,
        environment: vec![
            "PATH=/bin:/usr/bin:/sbin:/usr/sbin".into(),
            "HOME=/root".into(),
        ],
    };
    run(tree, &program)
}

fn main() -> ExitCode {
    let mut arguments = std::env::args().skip(1);
    if arguments.next().as_deref() == Some("guest") {
        let path = arguments.next().unwrap_or_default();
        return match guest(&path, arguments.collect()) {
            Ok(code) => ExitCode::from(code as u8),
            Err(error) => {
                eprintln!("silobox: {error}");
                ExitCode::from(125)
            }
        };
    }
    let Ok(alpine) = std::env::var("SILOBOX_ALPINE") else {
        println!("skipped: SILOBOX_ALPINE is not set");
        return ExitCode::SUCCESS;
    };
    let checks: &[(&[&str], i32, &str)] = &[
        (&["/bin/busybox", "uname", "-s"], 0, "Linux\n"),
        (&["/bin/busybox", "false"], 1, ""),
        (&["/bin/cat", "/etc/alpine-release"], 0, "3.22.0\n"),
        (&["/bin/ls", "/media"], 0, "cdrom\nfloppy\nusb\n"),
        (&["/usr/bin/readlink", "/bin/sh"], 0, "/bin/busybox\n"),
        (&["/bin/sh", "-c", "echo $((6*7)); exit 3"], 3, "42\n"),
        (
            &[
                "/bin/sh",
                "-c",
                "cd /tmp; echo one > f; echo two >> f; while read x; do echo \"<$x>\"; done < f; pwd",
            ],
            0,
            "<one>\n<two>\n/tmp\n",
        ),
        (
            &[
                "/bin/sh",
                "-c",
                "i=0; while [ $i -lt 20000 ]; do i=$((i+1)); done; echo $i",
            ],
            0,
            "20000\n",
        ),
    ];
    let me = std::env::current_exe().unwrap_or_default();
    let mut failures = 0;
    for (arguments, code, wanted) in checks {
        let output = Command::new(&me)
            .args(["guest", &alpine])
            .args(*arguments)
            .output();
        let good = output.as_ref().is_ok_and(|o| {
            o.status.code() == Some(*code) && String::from_utf8_lossy(&o.stdout) == *wanted
        });
        println!("{} {arguments:?}", if good { "ok  " } else { "FAIL" });
        if !good {
            println!("{output:?}");
            failures += 1;
        }
    }
    ExitCode::from(u8::from(failures > 0))
}
