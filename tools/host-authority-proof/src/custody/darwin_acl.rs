//! Accept only an explicit descriptor-returned empty/no-ACL filesec shape.
//! An omitted attribute, ambiguous ENOENT or unsupported storage is not evidence.

#[cfg(target_os = "macos")]
use anyhow::Result;
#[cfg(target_os = "macos")]
use anyhow::bail;
#[cfg(target_os = "macos")]
use std::fs::File;

const MAGIC: u32 = 0x012c_c16d;
const FILESEC_NOACL: u32 = u32::MAX;
const ATTR_EXTENDED_SECURITY: u32 = 0x0040_0000;
const ATTR_RETURNED: u32 = 0x8000_0000;

fn u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn proves_empty(data: &[u8]) -> Option<bool> {
    let end = usize::try_from(u32_at(data, 0)?).ok()?;
    let data = data.get(..end)?;
    let mask = u32_at(data, 4)?;
    if mask & (ATTR_RETURNED | ATTR_EXTENDED_SECURITY) != ATTR_RETURNED | ATTR_EXTENDED_SECURITY {
        return None;
    }
    let offset = usize::try_from(u32_at(data, 24)?).ok()?;
    let length = usize::try_from(u32_at(data, 28)?).ok()?;
    let start = 24_usize.checked_add(offset)?;
    let filesec = data.get(start..start.checked_add(length)?)?;
    if start < 32 || length != 44 || u32_at(filesec, 0)? != MAGIC {
        return None;
    }
    Some(matches!(u32_at(filesec, 36)?, 0 | FILESEC_NOACL))
}

#[cfg(target_os = "macos")]
pub(super) fn explicit_no_acl(file: &File) -> Result<()> {
    use std::os::fd::AsRawFd as _;
    let mut req = libc::attrlist {
        bitmapcount: libc::ATTR_BIT_MAP_COUNT,
        reserved: 0,
        commonattr: ATTR_RETURNED | ATTR_EXTENDED_SECURITY,
        volattr: 0,
        dirattr: 0,
        fileattr: 0,
        forkattr: 0,
    };
    let mut bytes = [0_u8; 4096];
    // SAFETY: the held fd identifies the object. attrlist and the output
    // buffer are initialized, writable and bounded by the actual length.
    let rc = unsafe {
        libc::fgetattrlist(
            file.as_raw_fd(),
            (&raw mut req).cast(),
            bytes.as_mut_ptr().cast(),
            bytes.len(),
            0,
        )
    };
    if rc != 0 || proves_empty(&bytes) != Some(true) {
        bail!("APFS ACL proof absent or non-empty; account enrollment remains on HOLD");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::ATTR_EXTENDED_SECURITY;
    use super::ATTR_RETURNED;
    use super::FILESEC_NOACL;
    use super::MAGIC;
    use super::proves_empty;

    fn put(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_ne_bytes());
    }

    #[test]
    fn mac_acl_never_equates_omission_or_malformed_data_to_empty_acl() {
        let mut bytes = [0; 76];
        put(&mut bytes, 0, 76);
        put(&mut bytes, 4, ATTR_RETURNED | ATTR_EXTENDED_SECURITY);
        put(&mut bytes, 24, 8);
        put(&mut bytes, 28, 44);
        put(&mut bytes, 32, MAGIC);
        put(&mut bytes, 68, FILESEC_NOACL);
        assert_eq!(proves_empty(&bytes), Some(true));
        put(&mut bytes, 68, 1);
        assert_eq!(proves_empty(&bytes), Some(false));
        put(&mut bytes, 4, ATTR_RETURNED);
        assert_eq!(proves_empty(&bytes), None);
        put(&mut bytes, 4, ATTR_RETURNED | ATTR_EXTENDED_SECURITY);
        put(&mut bytes, 24, u32::MAX);
        assert_eq!(proves_empty(&bytes), None);
        assert_eq!(proves_empty(&bytes[..10]), None);
    }
}
