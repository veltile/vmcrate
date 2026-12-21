-- One import only. It cannot boot or delete a VM. Rust journals before
-- dispatch and treats every uncertain answer as HOLD with no retry.
on run argv
    if (count argv) is not 2 then error "Expected UUID and staged package"
    set wanted to item 1 of argv
    set sourceRef to (POSIX file (item 2 of argv)) as alias
    if not (application "/Applications/UTM.app" is running) then error "UTM is not running"
    with timeout of 40 seconds
        tell application "/Applications/UTM.app"
            if UTM version is not "5.0.9" then error "UTM version was not reviewed"
            if (count of (every virtual machine whose id is wanted)) is not 0 then error "UTM UUID is not fresh"
            set imported to import new virtual machine from sourceRef
            set actualId to id of imported
            if actualId is not wanted then error "UTM import UUID mismatch"
            if backend of imported is not apple then error "UTM import backend mismatch"
            if status of imported is not stopped then error "UTM import is not stopped"
            set registeredFile to get file of imported
        end tell
    end timeout
    set registeredPath to POSIX path of registeredFile
    if registeredPath ends with "/" then set registeredPath to text 1 thru -2 of registeredPath
    return "VELTILE_UTM_IMPORT_STOPPED_V1" & linefeed & wanted & linefeed & registeredPath
end run
