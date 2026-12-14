rule EICAR_Test_File {
    meta:
        description = "Standard EICAR antivirus test signature"
        severity = "critical"
        platform = "cross-platform"
    strings:
        $p1 = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$" ascii
        $p2 = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*" ascii
    condition:
        for any i in (1..#p1) : (
            for any j in (1..#p2) : (
                @p2[j] == @p1[i] + 28
            )
        )
}

rule Win_Defender_ShadowCopy_Tampering {
    meta:
        description = "Attempts to disable Windows Defender or delete Volume Shadow Copies"
        severity = "critical"
        platform = "windows"
    strings:
        $mp1 = "DisableRealtimeMonitoring" ascii wide nocase
        $mp2 = "DisableBehaviorMonitoring" ascii wide nocase
        $mp3 = "DisableIOAVProtection" ascii wide nocase
        $ex1 = "Add-MpPreference" ascii wide nocase
        $ex2 = "ExclusionPath" ascii wide nocase
        $vss = "vssadmin delete shadows" ascii wide nocase
        $wba = "wbadmin delete catalog" ascii wide nocase
        $bcd = "recoveryenabled no" ascii wide nocase
    condition:
        any of ($mp*) or ($ex1 and $ex2) or any of ($vss, $wba, $bcd)
}

rule Win_Encoded_PowerShell_Dropper {
    meta:
        description = "Obfuscated or Base64-encoded PowerShell execution / remote cradle"
        severity = "high"
        platform = "windows"
    strings:
        $ps = "powershell" ascii wide nocase
        $enc1 = "-EncodedCommand" ascii wide nocase
        $enc2 = " -enc " ascii wide nocase
        $enc3 = "FromBase64String" ascii wide nocase
        $dl1 = "DownloadString" ascii wide nocase
        $dl2 = "DownloadFile" ascii wide nocase
        $dl3 = "Invoke-WebRequest" ascii wide nocase
        $iex1 = "Invoke-Expression" ascii wide nocase
        $iex2 = "IEX(" ascii wide nocase
        $iex3 = "IEX " ascii wide nocase
    condition:
        ($ps and any of ($enc*)) or (any of ($dl*) and any of ($iex*))
}

rule Win_LNK_Suspicious_Command_Runner {
    meta:
        description = "Windows Shell Link (.lnk) launching scripting engine or command interpreter"
        severity = "critical"
        platform = "windows"
    strings:
        $lnk_magic = { 4C 00 00 00 01 14 02 00 00 00 00 00 C0 00 00 00 00 00 00 46 }
        $c1 = "powershell" ascii wide nocase
        $c2 = "cmd.exe" ascii wide nocase
        $c3 = "mshta" ascii wide nocase
        $c4 = "wscript" ascii wide nocase
        $c5 = "cscript" ascii wide nocase
        $c6 = "rundll32" ascii wide nocase
        $c7 = "certutil" ascii wide nocase
    condition:
        $lnk_magic at 0 and any of ($c*)
}

rule Linux_Pipe_Download_To_Shell_Or_ReverseShell {
    meta:
        description = "Downloads remote payload directly into shell or opens /dev/tcp reverse shell"
        severity = "critical"
        platform = "linux"
    strings:
        $pipe1 = /curl\s+[^\r\n]{1,160}\|\s*(ba|z|da)?sh/ ascii
        $pipe2 = /wget\s+[^\r\n]{1,160}-O\s*-\s*\|\s*(ba|z|da)?sh/ ascii
        $rev1 = "/dev/tcp/" ascii
        $rev2 = "nc -e /bin/" ascii
        $rev3 = "mkfifo /tmp/" ascii
        $preload = "/etc/ld.so.preload" ascii
    condition:
        any of them
}

rule CrossPlatform_Hidden_Service_Or_Autostart_Persistence {
    meta:
        description = "References service registration or startup persistence locations"
        severity = "medium"
        platform = "cross-platform"
    strings:
        $w_run = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" ascii wide nocase
        $w_sc = "sc create " ascii wide nocase
        $w_sch = "schtasks /create" ascii wide nocase
        $l_auto = ".config/autostart" ascii
        $l_sysd = "systemctl enable" ascii
    condition:
        2 of them
}
