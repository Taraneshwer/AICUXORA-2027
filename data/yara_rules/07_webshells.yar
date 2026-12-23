rule Firmware_PHP_Webshell_Indicator
{
    meta:
        id = "YARA-WEB-001"
        category = "webshell_indicators"
        severity = "critical"
        confidence = "0.88"
        version = "1.0.0"
        description = "Detects PHP scripts passing HTTP request parameters directly into code/command execution functions."
        recommendation = "Inspect the web script immediately for unauthorized webshell implants and remove if unapproved."
    strings:
        $php = "<?php" ascii nocase
        $req1 = "$_GET[" ascii
        $req2 = "$_POST[" ascii
        $req3 = "$_REQUEST[" ascii
        $exec1 = "system(" ascii
        $exec2 = "shell_exec(" ascii
        $exec3 = "passthru(" ascii
        $exec4 = "eval(base64_decode(" ascii
    condition:
        $php and any of ($req*) and any of ($exec*)
}

rule Firmware_CGI_Shell_Command_Passthrough
{
    meta:
        id = "YARA-WEB-002"
        category = "webshell_indicators"
        severity = "high"
        confidence = "0.78"
        version = "1.0.0"
        description = "Detects CGI shell script executing raw QUERY_STRING input directly."
        recommendation = "Eliminate direct execution of CGI query parameters; validate strictly against an allowlist."
    strings:
        $hdr = "Content-Type:" ascii nocase
        $qs = "$QUERY_STRING" ascii
        $ev1 = "eval \"$QUERY_STRING\"" ascii
        $ev2 = "sh -c \"$QUERY_STRING\"" ascii
        $ev3 = "`$QUERY_STRING`" ascii
    condition:
        $hdr and $qs and any of ($ev*)
}
