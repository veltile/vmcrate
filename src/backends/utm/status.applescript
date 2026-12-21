-- Read-only. The caller verifies the exact saved UUID and package inode and
-- rejects any absent or duplicated proof. There is no start/import/delete event.
on run argv
    if (count argv) is not 1 then error "Expected one exact UUID"
    set wanted to item 1 of argv
    if not (application "/Applications/UTM.app" is running) then error "UTM is not running"
    with timeout of 4 seconds
        tell application "/Applications/UTM.app"
            if UTM version is not "5.0.9" then error "UTM version was not reviewed"
            set scoped to every virtual machine whose id is wanted
            if (count scoped) is not 1 then error "UTM UUID is absent or duplicated"
            set targetVm to item 1 of scoped
            set actualId to id of targetVm
            if actualId is not wanted then error "UTM UUID mismatch"
            if backend of targetVm is not apple then error "UTM backend mismatch"
            set cfg to configuration of targetVm
            if (count of drives of cfg) is not 0 then error "Expected zero UTM drives"
            if (count of network interfaces of cfg) is not 0 then error "Expected zero UTM network interfaces"
            if (count of directory shares of cfg) is not 0 then error "Expected zero UTM directory shares"
            set recordedFile to get file of targetVm
            set providerStatus to status of targetVm
            if providerStatus is stopped then
                set stateText to "stopped"
            else if providerStatus is started then
                set stateText to "started"
            else if providerStatus is starting or providerStatus is stopping or providerStatus is pausing or providerStatus is paused or providerStatus is resuming then
                set stateText to "transition"
            else
                error "Unknown UTM provider state"
            end if
            if id of targetVm is not wanted then error "UTM UUID changed"
        end tell
    end timeout
    set foundPath to POSIX path of recordedFile
    if foundPath ends with "/" then set foundPath to text 1 thru -2 of foundPath
    return "VELTILE_UTM_STATUS_V1" & linefeed & wanted & linefeed & foundPath & linefeed & "apple_linux" & linefeed & stateText
end run
