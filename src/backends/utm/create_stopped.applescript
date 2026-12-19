-- Fixed UTM 5.0.9 dictionary. All plan values arrive as argv, never source.
on run argv
    if (count argv) is not 6 then error "Invalid UTM create arguments"
    if not (application "/Applications/UTM.app" is running) then return "UTM_CREATE_NOT_RUNNING_V1"
    set displayName to item 1 of argv
    set marker to item 2 of argv
    set cpuCount to (item 3 of argv) as integer
    set memoryMiB to (item 4 of argv) as integer
    set storageMiB to (item 5 of argv) as integer
    set bootImage to POSIX file (item 6 of argv)
    with timeout of 12 seconds
        tell application "/Applications/UTM.app"
            considering case
                if UTM version is not "5.0.9" then return "UTM_CREATE_UNSUPPORTED_VERSION_V1"
            end considering
            set newVM to make new virtual machine with properties {backend:qemu, configuration:{name:displayName, notes:marker, architecture:"aarch64", machine:"virt", cpu cores:cpuCount, memory:memoryMiB, hypervisor:true, uefi:true, tpm:true, network interfaces:{}, directory share mode:none, qemu additional arguments:{}, drives:{{removable:true, source:bootImage}, {guest size:storageMiB, raw:false}}}}
            set newId to id of newVM
            if status of newVM is not stopped then error "UTM create did not report a stopped VM"
            return "UTM_CREATE_ACCEPTED_V1" & linefeed & newId & linefeed & "stopped"
        end tell
    end timeout
end run
