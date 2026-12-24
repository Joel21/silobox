# silobox

Containers on Windows without a virtual machine: no Hyper-V, no WSL, no background daemon.
One Rust binary with a command line that will feel familiar to a Docker user.

> **Early work.** `doctor` checks whether a Windows installation is ready. `pull` and `run` are
> written for Windows images with a single layer, such as Nano Server, but **no container has been
> started with them yet**.

## The idea

One front end (images, layers, command line) over two engines:

| Engine | Runs | How | State |
|---|---|---|---|
| `windows` | Windows images (Nano Server, Server Core) | process isolation in the Windows kernel, through the Host Compute Service | next |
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

## Roadmap

- [x] `doctor`
- [ ] Start a process in a Nano Server container through HCS, on a Windows without Hyper-V
- [ ] `pull`, `run`, `ps`, `exec`, `logs`, `rm`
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
