rule suspicious_packer_upx
{
    meta:
        author = "sigwatch"
        severity = "low"
    strings:
        $upx1 = "UPX0" ascii
        $upx2 = "UPX1" ascii
        $upx3 = "UPX!" ascii
    condition:
        any of them
}

rule embedded_powershell_downloader
{
    meta:
        severity = "high"
    strings:
        $a = "IEX(New-Object" nocase ascii wide
        $b = "DownloadString" nocase ascii wide
        $c = "-EncodedCommand" nocase ascii wide
    condition:
        2 of them
}

rule suspicious_process_injection_api
{
    meta:
        severity = "medium"
    strings:
        $a = "VirtualAllocEx" ascii
        $b = "WriteProcessMemory" ascii
        $c = "CreateRemoteThread" ascii
    condition:
        all of them
}

rule hardcoded_c2_pattern
{
    meta:
        severity = "medium"
    strings:
        $ip = /\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}:[0-9]{2,5}\b/
        $agent = "Mozilla/5.0" ascii
    condition:
        $ip and $agent
}
