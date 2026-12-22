# Install the ARM64 host tools

Download the archive for your host, its notices and the release's SHA256SUMS
from the same tag. Check the archive against SHA256SUMS before extracting it
into a fresh directory. Inside the extracted directory, verify the individual
files with `shasum -a 256 -c SHA256SUMS` on macOS or `sha256sum -c SHA256SUMS`
on Linux. Checksums identify bytes; they do not authenticate the publisher.

`bin/vmcrate --version` and `bin/vmicro --version` do not launch a VM.
Set `VMCRATE_MICRO_BIN` to the absolute path of `bin/vmicro`, and
`VMCRATE_MICRO_SHA256` to its exact digest in `PROVENANCE.json`.
On macOS also set `VMICRO_VZ_HELPER` to the absolute path of `bin/vz-micro`.
The helper must be ad hoc signed with the Apple virtualization entitlement.
It is not notarized; do not turn off Gatekeeper globally.

No guest image, kernel, Tart, Firecracker or jailer is included. Prepare
compatible trusted inputs separately and pin the guest image. The release's
`ACCEPTANCE.json` describes which combinations actually ran. A cross-build
or a nested Linux test is not evidence that a Windows Hyper-V or bare-metal
Linux backend was exercised.
