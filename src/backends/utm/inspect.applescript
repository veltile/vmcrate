-- Fixed, one-ID, stopped-only profile probe. No paths, names or raw records in output.
on run argv
    if (count argv) is not 1 then error "Expected one exact UUID"
    set wanted to item 1 of argv
    if not (application id "com.utmapp.UTM" is running) then return "UTM_NOT_RUNNING_V1"
    with timeout of 5 seconds
        tell application id "com.utmapp.UTM"
            set targetVm to virtual machine id wanted
            set actualId to id of targetVm
            ignoring case
                if actualId is not wanted then error "UTM UUID mismatch"
            end ignoring
            set vmState to status of targetVm
            set prefixText to "UTM_STOPPED_PROFILE_V1" & linefeed & actualId & linefeed
            if vmState is started then
                return prefixText & "running" & linefeed & "not_stopped"
            else if vmState is starting then
                return prefixText & "starting" & linefeed & "not_stopped"
            else if vmState is stopping then
                return prefixText & "stopping" & linefeed & "not_stopped"
            else if vmState is pausing then
                return prefixText & "pausing" & linefeed & "not_stopped"
            else if vmState is paused then
                return prefixText & "paused" & linefeed & "not_stopped"
            else if vmState is resuming then
                return prefixText & "resuming" & linefeed & "not_stopped"
            else if vmState is not stopped then
                error "Unknown UTM VM state"
            end if
            set prefixText to prefixText & "stopped" & linefeed
            considering case
                if UTM version is not "5.0.9" then return prefixText & "unsupported_version"
            end considering
            if backend of targetVm is not qemu then return prefixText & "unsupported_backend"
            set cfg to configuration of targetVm
            set cpuText to "not_checked"
            set memoryText to "not_checked"
            set networksText to "not_checked"
            set directoryText to "not_checked"
            try
                set cpuValue to cpu cores of cfg
                if (class of cpuValue) is integer then set cpuText to cpuValue as text
            end try
            try
                set memoryValue to memory of cfg
                if (class of memoryValue) is integer then set memoryText to memoryValue as text
            end try
            try
                set adapters to network interfaces of cfg
                if (class of adapters) is list then
                    if (count adapters) is 0 then
                        set networksText to "none"
                    else
                        set networksText to "configured"
                    end if
                end if
            end try
            try
                set shareMode to directory share mode of cfg
                if shareMode is none then
                    set directoryText to "none"
                else if shareMode is WebDAV or shareMode is VirtFS then
                    set directoryText to "configured"
                end if
            end try
            if status of targetVm is not stopped then error "UTM state changed during profile observation"
            ignoring case
                if (id of targetVm) is not wanted then error "UTM UUID changed during profile observation"
            end ignoring
            return prefixText & "observed" & linefeed & cpuText & linefeed & memoryText & linefeed & networksText & linefeed & directoryText
        end tell
    end timeout
end run
