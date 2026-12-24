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

rule Firmware_Possible_Hidden_Backdoor_Shell_ELF
{
    meta:
        id = "YARA-BD-003"
        category = "backdoor_detection"
        severity = "high"
        confidence = "0.82"
        needs_verification = "true"
        version = "1.0.0"
        description = "Possible hidden backdoor: compact ELF binary combines TCP/IP network socket setup (htons/inet), dup2 stdio redirection, process execution, and an embedded shell path (requires manual verification)."
        recommendation = "Inspect the binary symbols, disassembly, and startup scripts (/etc/init.d, /etc/rc.local) to verify whether this binary provides an undocumented bind or reverse shell, and remove if unauthorized."
    strings:
        $sock = "socket" ascii
        $dup2 = "dup2" ascii
        $bind = "bind" ascii
        $listen = "listen" ascii
        $accept = "accept" ascii
        $connect = "connect" ascii
        $net1 = "htons" ascii
        $net2 = "inet_addr" ascii
        $net3 = "inet_pton" ascii
        $net4 = "getaddrinfo" ascii
        $exec1 = "execve" ascii
        $exec2 = "execl" ascii
        $exec3 = "execlp" ascii
        $sh1 = "/bin/sh" ascii
        $sh2 = "/bin/ash" ascii
        $sh3 = "/bin/bash" ascii
        $sh4 = "/bin/busybox" ascii
    condition:
        uint32(0) == 0x464c457f and filesize < 65536 and $sock and $dup2 and any of ($net*) and any of ($exec*) and (($bind and $listen and $accept) or $connect) and any of ($sh*)
}

