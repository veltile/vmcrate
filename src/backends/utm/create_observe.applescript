-- Independent exact-ID readback (or pre-dispatch inventory); no mutation.
on run argv
    if not (application "/Applications/UTM.app" is running) then return "UTM_NOT_RUNNING_V1"
    if (count argv) is not in {1, 7} then error "Invalid UTM observation arguments"
    set selector to item 1 of argv
    with timeout of 5 seconds
        tell application "/Applications/UTM.app"
            considering case
                if UTM version is not "5.0.9" then error "Unsupported UTM scripting version"
            end considering
            if (count argv) is 1 then
                if selector is not "inventory" then error "Expected inventory selector"
                if (count virtual machines) > 128 then error "UTM inventory too large"
                set vmIds to id of every virtual machine
                if (count vmIds) > 128 then error "UTM inventory too large"
                set response to "UTM_UUIDS_V1"
                repeat with vmId in vmIds
                    set response to response & linefeed & (contents of vmId)
                end repeat
                return response
            end if
            set targetVM to virtual machine id selector
            set actualId to id of targetVM
            ignoring case
                if actualId is not selector then error "UTM UUID mismatch"
            end ignoring
            if backend of targetVM is not qemu then error "Unexpected UTM backend"
            if status of targetVM is not stopped then error "UTM VM not stopped"
            set config to configuration of targetVM
            considering case
                if name of targetVM is not (item 2 of argv) then error "UTM name mismatch"
                if notes of config is not (item 3 of argv) then error "UTM receipt marker mismatch"
                if architecture of config is not "aarch64" or machine of config is not "virt" then error "Unexpected QEMU architecture"
            end considering
            if cpu cores of config is not ((item 4 of argv) as integer) then error "UTM CPU mismatch"
            if memory of config is not ((item 5 of argv) as integer) then error "UTM RAM mismatch"
            if not (hypervisor of config) or not (uefi of config) or not (tpm of config) then error "Unexpected Windows firmware settings"
            if (count network interfaces of config) is not 0 then error "UTM network is not empty"
            if directory share mode of config is not none then error "UTM shared directories are enabled"
            if (count qemu additional arguments of config) is not 0 then error "Unexpected additional QEMU arguments"
            set diskList to drives of config
            if (count diskList) is not 2 then error "Unexpected UTM drive count"
            if not (removable of item 1 of diskList) or (removable of item 2 of diskList) then error "Unexpected UTM drive types"
            if (source of item 2 of diskList) is missing value then error "UTM fixed disk has no provider path"
            considering case
                if (POSIX path of (source of item 1 of diskList)) is not (item 7 of argv) then error "UTM media path mismatch"
            end considering
            -- 5.0.9 serializeDriveExisting does not return guest size even
            -- though its dictionary defines that field for make/update.
            -- An owned disk capacity proof is a separate admission step.
            if status of targetVM is not stopped then error "UTM state changed during readback"
            return "UTM_CREATE_READBACK_V1" & linefeed & actualId & linefeed & "stopped"
        end tell
    end timeout
end run
