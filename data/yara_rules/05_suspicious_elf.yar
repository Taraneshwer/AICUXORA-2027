rule Firmware_UPX_Packed_ELF
{
    meta:
        id = "YARA-ELF-001"
        category = "suspicious_elf_indicators"
        severity = "medium"
        confidence = "0.85"
        version = "1.0.0"
        description = "Detects UPX-packed ELF binaries, which may conceal embedded functionality or unauthorized implants."
        recommendation = "Unpack and inspect the ELF binary to verify it is a legitimate vendor component rather than an obfuscated implant."
    strings:
        $elf = { 7F 45 4C 46 }
        $upx1 = "UPX!" ascii
        $upx2 = "UPX0" ascii
        $upx3 = "UPX1" ascii
    condition:
        $elf at 0 and 2 of ($upx*)
}

rule Firmware_ELF_LD_Preload_Or_Ptrace_AntiDebug
{
    meta:
        id = "YARA-ELF-002"
        category = "suspicious_elf_indicators"
        severity = "medium"
        confidence = "0.70"
        version = "1.0.0"
        description = "Detects ELF binary referencing both ptrace anti-debugging/injection indicators and /proc/self/mem or LD_PRELOAD."
        recommendation = "Review binary behavior manually to determine whether ptrace/LD_PRELOAD usage is legitimate."
    strings:
        $elf = { 7F 45 4C 46 }
        $p1 = "ptrace" ascii
        $p2 = "LD_PRELOAD" ascii
        $p3 = "/proc/self/mem" ascii
        $p4 = "/etc/ld.so.preload" ascii
    condition:
        $elf at 0 and $p1 and any of ($p2, $p3, $p4)
}
