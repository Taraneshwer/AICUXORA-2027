rule Firmware_Debug_Server_Enabled
{
    meta:
        id = "YARA-DBG-001"
        category = "debug_interfaces"
        severity = "high"
        confidence = "0.85"
        version = "1.0.0"
        description = "Detects references to gdbserver, strace remote debug hooks, or serial/UART root debug shell enablement."
        recommendation = "Remove gdbserver and factory debug interfaces from production firmware builds."
    strings:
        $d1 = "gdbserver" ascii
        $d2 = "debug_shell_enable" ascii nocase
        $d3 = "telnet_backdoor" ascii nocase
        $d4 = "uart_debug_mode" ascii nocase
    condition:
        any of them
}

rule Firmware_Unauthenticated_Console_Autologin
{
    meta:
        id = "YARA-DBG-002"
        category = "debug_interfaces"
        severity = "high"
        confidence = "0.80"
        version = "1.0.0"
        description = "Detects console/inittab configuration spawning an unauthenticated root shell."
        recommendation = "Require authentication on serial/console TTYs and remove autologin root directives in production."
    strings:
        $a1 = "autologin root" ascii
        $a2 = "::askfirst:-/bin/sh" ascii
        $a3 = "::respawn:-/bin/sh" ascii
        $a4 = "ttyS0::respawn:/bin/sh" ascii
    condition:
        any of them
}
