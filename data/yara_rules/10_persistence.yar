rule Firmware_Suspicious_Cron_Or_Init_Persistence
{
    meta:
        id = "YARA-PERS-001"
        category = "persistence_mechanisms"
        severity = "high"
        confidence = "0.80"
        version = "1.0.0"
        description = "Detects persistence patterns installing hidden startup hooks, LD_PRELOAD entries, or unauthorized SSH keys."
        recommendation = "Audit startup scripts, crontabs, and authorized_keys files to remove unauthorized persistence mechanisms."
    strings:
        $p1 = "/etc/ld.so.preload" ascii
        $p2 = ">> /root/.ssh/authorized_keys" ascii
        $p3 = ">> /etc/dropbear/authorized_keys" ascii
        $p4 = ">> /etc/crontabs/root" ascii
        $p5 = ">> /etc/rc.local" ascii
    condition:
        any of them
}
