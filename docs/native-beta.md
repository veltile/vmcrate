# Veltile for Apple Silicon

The launcher pins the bundled runtime and uses `~/.veltile-beta` for new
state. Keep the bundle intact. From its root, check the two-machine demo
without starting either guest.

```sh
shasum -a 256 -c SHA256SUMS
./vmcrate project validate demo/veltile.yaml
./vmcrate project plan -f demo/veltile.yaml
```

To run the demo on a compatible Mac, use the same launcher and manifest.

```sh
./vmcrate project apply -f demo/veltile.yaml
./vmcrate project status -f demo/veltile.yaml
./vmcrate project tui -f demo/veltile.yaml
./vmcrate project stop -f demo/veltile.yaml
```

Press m for guest metrics and q to leave the dashboard. Stopping preserves
the disks. Keep the manifest at its original absolute path. For a project
from a previous bundle, also set VMCRATE_STATE_DIR to its original state
directory and use the original launcher until the project is retired.
