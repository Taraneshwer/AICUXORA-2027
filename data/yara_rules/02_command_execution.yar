rule Firmware_Curl_Wget_Pipe_Shell
{
    meta:
        id = "YARA-CMD-001"
        category = "suspicious_command_execution"
        severity = "high"
        confidence = "0.85"
        version = "1.0.0"
        description = "Detects remote payload download piped directly into a shell interpreter (curl/wget | sh)."
        recommendation = "Replace remote shell-piped downloads with signed, hash-verified firmware update mechanisms."
    strings:
        $c1 = /wget\s+[^\r\n]{4,160}\|\s*(ba|a|da)?sh/ ascii
        $c2 = /curl\s+[^\r\n]{4,160}\|\s*(ba|a|da)?sh/ ascii
        $c3 = /tftp\s+-g\s+[^\r\n]{4,120};\s*chmod\s+\+x/ ascii
    condition:
        any of them
}

rule Firmware_Dynamic_Eval_Command_Injection
{
    meta:
        id = "YARA-CMD-002"
        category = "suspicious_command_execution"
        severity = "medium"
        confidence = "0.70"
        version = "1.0.0"
        description = "Detects CGI/Lua/Shell scripts passing untrusted query/HTTP variables directly to shell eval or os.execute."
        recommendation = "Validate and sanitize all user-controlled parameters and use parameterized APIs instead of shell interpolation."
    strings:
        $q1 = "QUERY_STRING" ascii
        $q2 = "HTTP_USER_AGENT" ascii
        $q3 = "luci.http.formvalue" ascii
        $e1 = "os.execute(" ascii
        $e2 = "eval " ascii
        $e3 = "io.popen(" ascii
    condition:
        any of ($q*) and any of ($e*)
}
