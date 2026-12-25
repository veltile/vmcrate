//! Build app-owned records with the same platform custody as the product.
//! The fake provider's separate engine state is never used as app metadata.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

#[allow(
    clippy::redundant_pub_crate,
    reason = "shared private platform fixture"
)]
pub(super) fn write_record(scope: &Path, name: &str, record: &str) {
    let parent = scope.join(if cfg!(target_os = "linux") {
        "micro-meta"
    } else {
        "micro"
    });
    let slot = parent.join(name);
    fs::create_dir_all(&slot).unwrap();
    for directory in [scope, parent.as_path(), slot.as_path()] {
        fs::set_permissions(directory, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let marker = slot.join("instance.conf");
    fs::write(&marker, record).unwrap();
    fs::set_permissions(marker, fs::Permissions::from_mode(0o600)).unwrap();
}
