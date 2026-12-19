//! The actual Apple Event subprocess is compiled only on macOS.

use super::{Observation, run_observer};
use anyhow::{Result, bail};
use std::process::Command;
use std::time::Instant;

const PROFILE_SCRIPT: &str = include_str!("inspect.applescript");

// UTM's documented virtual machine id specifier (not name) and state
// enumeration: https://docs.getutm.app/scripting/cheat-sheet/
// The only argument is "list" or a validated canonical UUID. The running
// check does not make an app exit between the check and the event atomic.
const SCRIPT: &str = r#"
on run argv
    set wanted to item 1 of argv
    if not (application id "com.utmapp.UTM" is running) then return "UTM_NOT_RUNNING_V1"
    with timeout of 5 seconds
        tell application id "com.utmapp.UTM"
            if wanted is "list" then
                if (count virtual machines) > 128 then error "UTM inventory too large"
                set vmIds to id of every virtual machine
                if (count vmIds) > 128 then error "UTM inventory too large"
                set response to "UTM_UUIDS_V1"
                repeat with vmId in vmIds
                    set response to response & linefeed & (contents of vmId)
                end repeat
                return response
            end if
            set targetVm to virtual machine id wanted
            set actualId to id of targetVm
            ignoring case
                if actualId is not wanted then error "UTM UUID mismatch"
            end ignoring
            set vmState to status of targetVm
            if vmState is started then
                set stateText to "running"
            else if vmState is stopped then
                set stateText to "stopped"
            else if vmState is starting then
                set stateText to "starting"
            else if vmState is stopping then
                set stateText to "stopping"
            else if vmState is pausing then
                set stateText to "pausing"
            else if vmState is paused then
                set stateText to "paused"
            else if vmState is resuming then
                set stateText to "resuming"
            else
                error "Unknown UTM VM state"
            end if
            return "UTM_STATUS_V1" & linefeed & actualId & linefeed & stateText
        end tell
    end timeout
end run
"#;

pub(super) fn launch(observation: Observation<'_>, deadline: Instant) -> Result<Vec<u8>> {
    let (script, argument) = match observation {
        Observation::List => (SCRIPT, "list"),
        Observation::Status(uuid) => (SCRIPT, uuid.as_str()),
        Observation::Profile(uuid) => (PROFILE_SCRIPT, uuid.as_str()),
    };
    if !std::path::Path::new("/Applications/UTM.app/Contents/Info.plist").is_file() {
        bail!("UTM is not installed at /Applications/UTM.app");
    }
    let mut command = Command::new("/usr/bin/osascript");
    command.args(["-l", "AppleScript", "-e", script, argument]);
    run_observer(&mut command, deadline)
}
