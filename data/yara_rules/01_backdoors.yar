rule Firmware_Known_Vendor_Backdoor_Markers
{
    meta:
        id = "YARA-BD-001"
        category = "backdoor_detection"
        severity = "critical"
        confidence = "0.90"
        version = "1.0.0"
        description = "Detects well-known embedded router/IP-camera vendor backdoor strings (e.g., xmhdipc, Joa, Alpha backdoor headers)."
        recommendation = "Audit the matched binary for undocumented remote management or authentication bypass backdoors and remove before deployment."
    strings:
        $s1 = "xmhdipc" ascii
        $s2 = "xmlset_roodkcableoj28840ybtide" ascii
        $s3 = "enable_backdoor" ascii nocase
        $s4 = "factory_backdoor" ascii nocase
        $s5 = "iotbackdoor" ascii nocase
    condition:
        any of them
}

rule Firmware_Reverse_Shell_Pattern
{
    meta:
        id = "YARA-BD-002"
        category = "backdoor_detection"
        severity = "critical"
        confidence = "0.85"
        version = "1.0.0"
        description = "Detects explicit interactive reverse shell or bind shell shell-invocation patterns."
        recommendation = "Inspect the script or binary for unauthorized remote shell capability and remove suspicious invocations."
    strings:
        $bash_tcp = "/dev/tcp/" ascii
        $nc_exec1 = "nc -e /bin/sh" ascii
        $nc_exec2 = "nc -e /bin/ash" ascii
        $nc_exec3 = "nc -l -p " ascii
        $mkfifo_sh = "mkfifo /tmp/" ascii
        $sh_redir = "0>&1" ascii
        $sh_bin = "/bin/sh" ascii
    condition:
        $nc_exec1 or $nc_exec2 or ($nc_exec3 and $sh_bin) or ($bash_tcp and $sh_redir) or ($mkfifo_sh and $sh_bin)
}
