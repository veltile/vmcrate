# UTM on macOS (observation and planning)

UTM is a full-VM tool on the macOS host, separate from the vmicro runtime
and the Windows Hyper-V driver. Open UTM from `/Applications/UTM.app` in
your local desktop session before using this opt-in adapter. macOS may
request Automation permission. The command checks whether UTM is running
before querying; the app can still reopen if it exits between the check
and the Apple Event. The adapter sends no VM start, stop, delete or
configuration event.

```sh
vmcrate ps --driver utm --json
vmcrate utm status --uuid 5D419106-2824-4FED-BFE1-24A7F7E253D8 --json
```

The list returns only UUIDs visible to UTM scripting; JSON labels the source
`provider` and the observation `not_checked`; absence from that
view does not establish that a VM is missing or stopped. The status route verifies the
exact returned UUID and reports UTM's VM state, not guest readiness.
These commands do not persist a binding, adopt an existing VM, expose
a VM name, or enable `--driver utm` for lifecycle or project operations.
Unrecognized or unavailable observations return an error rather than
assuming the VM is stopped. See the [UTM scripting reference](https://docs.getutm.app/scripting/reference/).

## Exact profile

`vmcrate info --driver utm UUID --json` explicitly queries one UTM UUID (not a
name) without opening managed configuration. UTM must be open; the first
query may request macOS Automation permission. A single report contains the
observed VM state and only the configuration fields the reviewed stopped
QEMU adapter reports. Missing fields remain `not_checked`; a running VM,
unsupported backend or unsupported UTM version does not imply a verified
configuration. Clipboard is not reported and custody is unverified. No name,
host paths, virtual disk geometry or guest readiness is inferred.

## Terminal dashboard

Open `vmcrate tui --driver utm` to enter an external-only view without loading
the managed registry or configuration. Use `r` to query, and Esc or `q` to
exit. There is no route from this invocation into the managed registry.

In the standard `vmcrate tui`, press `u` from Machines or Projects to open
the UTM view, or `u`, Tab or Esc to return. In either entry mode the UTM
view never contacts UTM until you press `r`. Its empty inventory is not
proof that any individual VM was deleted. It performs no lifecycle actions.

## Preview creation

```sh
vmcrate utm create windows-lab --iso /Users/me/Downloads/windows-arm64.iso \
  --cpus 4 --memory-mib 8192 --disk-gib 64 --dry-run --json
```

This command validates creation intent for an AArch64 QEMU VM. It does not
open the ISO, start UTM, allocate a disk, or create a VM. The JSON contract
reports `installer_verified: false` and `apply_ready: false`. Its
`apply_blockers` list names unmet requirements of the creation path; it is
not the result of a runtime probe:

- `exact_utm_target`: verify the running UTM instance and address only that process.
- `verified_installer_handoff`: ensure UTM opens the verified file, not a substitute at the same path.
- `observed_vm_profile`: independently read back the exact returned UUID and actual
  configuration, including isolation settings and disk geometry; do not infer them
  from requested values.
- `durable_ownership_receipt`: persist creation intent before dispatch, persist
  verified ownership only after readback, and never replay an ambiguous dispatch.

The initial
profile plans no networking or host folder sharing; it does not verify
clipboard isolation. Omit `--json` for the
same plan in human-readable form.

CLI and the terminal dashboard should use the same typed application
requests, not run one another as subprocesses. The native provider should
use only the [official UTM scripting interface](https://docs.getutm.app/scripting/cheat-sheet/#creating-a-vm);
no third-party wrapper or edits to `.utm/config.plist`. A future create
operation must bind a Bewray-owned generation to the returned exact UTM
UUID and read back the configuration. A timeout after dispatch means
unknown: do not retry, adopt a same-named VM, or delete anything. Host
provider state and guest readiness are separate observations.

A disposable Windows 11 Arm64 guest in UTM can test code running on
**Windows Arm64**, such as diagnostics or NTFS behavior. It does not replace
native x64 Windows CI or establish that nested Hyper-V works. Use the
[official Windows Arm64 images](https://learn.microsoft.com/en-us/windows/arm/iso)
and the [UTM Windows guide](https://docs.getutm.app/guides/windows/) to set up
a dedicated guest separately.
