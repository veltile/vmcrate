//! Decode the pinned vmicro host result without interpreting guest bytes.

use crate::application::exec::{ExecResult, GuestExit};

const MAGIC: &[u8; 8] = b"VMEX\0\0\0\x01";
const HEADER_LEN: usize = 18;
pub(super) const MAX_RESULT_FRAME: usize = HEADER_LEN + 8 * 1024 * 1024;

pub(super) fn parse(frame: &[u8]) -> Option<ExecResult> {
    if frame.len() > MAX_RESULT_FRAME || !frame.starts_with(MAGIC) {
        return None;
    }
    let exit = match *frame.get(8..10)? {
        [0, code] => GuestExit::Code(i32::from(code)),
        [1, signal @ 1..=127] => GuestExit::Signal(i32::from(signal)),
        _ => return None,
    };
    let stdout = u32::from_be_bytes(frame.get(10..14)?.try_into().ok()?) as usize;
    let stderr = u32::from_be_bytes(frame.get(14..18)?.try_into().ok()?) as usize;
    let stderr_start = HEADER_LEN.checked_add(stdout)?;
    if stderr_start.checked_add(stderr)? != frame.len() {
        return None;
    }
    Some(ExecResult {
        exit,
        stdout: frame[HEADER_LEN..stderr_start].to_vec(),
        stderr: frame[stderr_start..].to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn result_preserves_full_status_and_non_utf8_bytes() {
        let mut frame = *b"VMEX\0\0\0\x01\0\0\0\0\0\x02\0\0\0\x01\xff\0\x80";
        for code in [0, 42, 125, 126, 200, 255] {
            frame[9] = code;
            let outcome = parse(&frame).unwrap();
            assert_eq!(outcome.exit, GuestExit::Code(i32::from(code)));
            assert_eq!(outcome.stdout, [255, 0]);
            assert_eq!(outcome.stderr, [128]);
        }
        frame[8..10].copy_from_slice(&[1, 15]);
        assert_eq!(parse(&frame).unwrap().exit, GuestExit::Signal(15));
        frame[9] = 0;
        assert!(parse(&frame).is_none());
    }

    #[test]
    fn frame_absence_partial_or_trailing_data_is_refused() {
        assert!(parse(b"").is_none());
        let incomplete = b"VMEX\0\0\0\x01\0\x2a\0\0\0\x02\0\0\0\x01";
        assert!(parse(incomplete).is_none());
        let trailing = b"VMEX\0\0\0\x01\0\x2a\0\0\0\0\0\0\0\0!";
        assert!(parse(trailing).is_none());
    }
}
