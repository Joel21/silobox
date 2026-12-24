# silobox

Containers on Windows without a virtual machine: no Hyper-V, no WSL, no background daemon.
One Rust binary with a command line that will feel familiar to a Docker user.

> **Early work.** silobox can download Windows images, such as Nano Server, Server Core and .NET,
> and run commands in them, with network and published ports. It has only been tried on one PC, which has
> Hyper-V turned on, so running without it is still to be shown.

## The idea

One front end (images, layers, command line) over two engines:

| Engine | Runs | How | State |
|---|---|---|---|
| `windows` | Windows images (Nano Server, Server Core) | process isolation in the Windows kernel, through the Host Compute Service | runs Nano Server, Server Core and .NET |
| `linux` | Linux x86-64 images | the program's code runs directly on the CPU in a Windows process; its system calls are served by silobox | after the first engine |

In both, the program runs on the host's own kernel and CPU. The aims, in order:

1. **Speed**, measured against Docker on native Ubuntu on the same machine.
2. **Hardware access**: GPUs, and network interfaces for traffic analysis.
3. **Compatibility** with OCI images and the Docker command line.

Neither engine is a security boundary as strong as a virtual machine. Do not plan on running
hostile code in them.

## Try it

Requires 64-bit Windows 11 and Rust 1.88 or later.

```powershell
cargo run --release -p silobox -- doctor
```

It reads the Windows build, the `Containers` feature, the host services and the HCS API, and
changes nothing. The exit code is 0 when nothing is missing. Without administrator rights the
HCS API cannot be tested, and `doctor` says so.

Then, from an administrator terminal and with the `Containers` feature on:

```powershell
.\target\release\silobox.exe run nanoserver:ltsc2025 cmd /c echo hello
.\target\release\silobox.exe run -i nanoserver:ltsc2025 cmd
```

Containers reach the network through the computer's own connection, on a NAT network called
`silobox` that lasts until Windows restarts. `--network none` leaves a container without network, and
`-p 8080:80` publishes its port 80 as 8080 on **every** address of the computer.

`-v C:\code:C:\src` shares a folder, and `:ro` at the end makes it read-only. Images such as Nano
Server run as `ContainerUser`, who cannot open folders that belong only to you: choose another user
with `-u ContainerAdministrator`, or allow it on the folder.

`--gpus all` shares the graphics cards, using the driver already installed on the computer; the image
does not need one. CUDA has been tried in Server Core with two NVIDIA cards. It does not work in Nano
Server.

The first run downloads the image (194 MB). The container is deleted when its command ends, in the
background unless it publishes ports, and `run` returns the command's exit code. An image that is
already here is used as it is; `pull` looks for a newer one. With `SILOBOX_TIMINGS` set, `run` prints
how many milliseconds each step takes. Everything is kept in `%ProgramData%\silobox`.

## Roadmap

- [x] `doctor`
- [x] `pull` and `run` for Nano Server through HCS
- [ ] The same on a Windows without Hyper-V
- [x] Images with several layers
- [x] NAT network and published ports
- [x] Shared folders
- [x] Graphics cards, with CUDA
- [ ] `ps`, `exec`, `logs`, `rm`
- [ ] Volumes, published ports, CPU and memory limits
- [ ] GPU and network interface access
- [ ] `build` and Compose
- [ ] The `linux` engine

## Related projects

- [Elfo](https://github.com/erycson/Elfo) runs Linux images on Windows by translating system calls.
- [LiteBox](https://github.com/microsoft/litebox) is a library OS that can run Linux programs on Windows.
- [hcsshim](https://github.com/microsoft/hcsshim) is the Go library containerd and Docker use to reach HCS.

## Windows images

Windows base images come from Microsoft under their own license. silobox does not ship them.
On Windows 11, Microsoft allows process-isolated containers
[for development and testing only](https://learn.microsoft.com/en-us/virtualization/windowscontainers/about/faq).

## License

[GPL-3.0-or-later](LICENSE)
