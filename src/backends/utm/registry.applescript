-- Read-only and independent of the package filesystem. A successful query
-- for the exact ID has a distinct result for no registered matching entry.
on run argv
    if (count argv) is not 1 then error "Expected one exact UUID"
    set wanted to item 1 of argv
    if not (application "/Applications/UTM.app" is running) then error "UTM is not running"
    with timeout of 4 seconds
        tell application "/Applications/UTM.app"
            if UTM version is not "5.0.9" then error "UTM version was not reviewed"
            set scoped to every virtual machine whose id is wanted
            if (count scoped) is 0 then
                set resultText to "absent"
            else if (count scoped) is 1 then
                set targetVm to item 1 of scoped
                if id of targetVm is not wanted then error "UTM UUID mismatch"
                set resultText to "registered"
            else
                error "UTM UUID is duplicated"
            end if
        end tell
    end timeout
    return "VELTILE_UTM_REGISTRY_V1" & linefeed & wanted & linefeed & resultText
end run
