# Distribution qualification

Selected results from NX809J running Android 16, kernel 6.12.23 (4 KiB pages).
Each row identifies one tested installation. Results do not extend to other
releases, devices or Linux VMs.

## Reading results

Each cell is Lazy / Base. P means passed, N not run, B blocked, I incomplete and U a confirmed upstream failure. Only P is a pass.

## Containers and virtual machines

Android Shell. Docker and Podman include bridge networking, port publication and guest workloads. Libvirt requires a managed guest lifecycle; QEMU TCG requires a guest boot and clean exit.

| Recipe ID | Docker | Podman | Libvirt + QEMU | QEMU TCG boot |
| --- | --- | --- | --- | --- |
| debian | P/N | P/N | P/N | P/N |
| ubuntu | P/N | P/N | P/N | P/N |
| alpine | P/N | P/N | P/N | P/N |
| fedora | P/N | P/N | P/N | P/N |
| arch | P/N | P/N | P/N | P/N |
| opensuse | P/N | P/N | P/N | P/N |
| openkylin | P/N | P/N | P/N | P/N |
| deepin | P/N | P/N | P/N | P/N |
| manjaro | P/N | P/N | P/N | P/N |
| void | P/N | P/N | P/N | P/N |
| armtix | P/N | P/N | P/N | P/N |
| nixos | P/N | P/N | P/N | P/N |
| steamos | P/N | P/N | B/N | P/N |

## K3s

Shell and app UID are independent observations. A process-level cluster test does not qualify persistence across a distribution reboot.

| Recipe ID | Shell | User |
| --- | --- | --- |
| debian | P/N | P/N |
| ubuntu | N/N | P/N |
| alpine | P/N | P/N |
| fedora | N/N | P/N |
| arch | N/N | P/N |
| opensuse | N/N | P/N |
| openkylin | N/N | P/N |
| deepin | N/N | P/N |
| manjaro | N/N | P/N |
| void | N/N | N/N |
| armtix | N/N | P/N |
| nixos | N/N | P/N |
| steamos | N/N | P/N |

## Linux 5.15 capability profile

These runs restrict the runtime on the Android phone; they are not boots of Linux 5.15.

| Recipe ID | Init/service lifecycle | Containers/system workloads | Browsers | VS Code | Recipe graphics | Portal |
| --- | --- | --- | --- | --- | --- | --- |
| debian | P/P | P/N | I/N | P/N | P/N | P/N |
| ubuntu | N/N | N/N | N/N | N/N | N/N | N/N |
| alpine | P/P | P/N | I/N | P/N | P/N | U/N |
| fedora | P/P | P/N | P/N | P/N | N/N | P/N |
| arch | P/P | P/N | P/N | U/N | N/N | P/N |
| opensuse | N/N | N/N | N/N | N/N | N/N | N/N |
| openkylin | N/N | N/N | N/N | N/N | N/N | N/N |
| deepin | N/N | N/N | N/N | N/N | N/N | N/N |
| manjaro | N/N | N/N | N/N | N/N | N/N | N/N |
| void | N/N | N/N | N/N | N/N | N/N | N/N |
| armtix | N/N | N/N | N/N | N/N | N/N | N/N |
| nixos | N/N | N/N | N/N | N/N | N/N | N/N |
| steamos | N/N | N/N | N/N | N/N | N/N | N/N |
