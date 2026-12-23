rule Firmware_Hardcoded_Admin_Credential_Pair
{
    meta:
        id = "YARA-CRED-001"
        category = "embedded_credentials"
        severity = "high"
        confidence = "0.80"
        version = "1.1.0"
        description = "Detects explicit hardcoded default administrative credentials in firmware configs or binaries (excluding Unix chown user:group syntax)."
        recommendation = "Eliminate static hardcoded credentials and require unique per-device password provisioning on first boot."
    strings:
        $p1 = "Pa55w0rd" ascii
        $p2 = "iotgoathardcodedpassword" ascii
        $p3 = "admin:admin" ascii
        $p4 = "http://root:root@" ascii
        $p5 = "root:12345" ascii
        $p6 = "support:support" ascii
    condition:
        any of them
}

rule Firmware_Embedded_Database_Connection_URI
{
    meta:
        id = "YARA-CRED-002"
        category = "embedded_credentials"
        severity = "high"
        confidence = "0.80"
        version = "1.0.0"
        description = "Detects connection strings containing embedded cleartext credentials (mysql/postgres/mongodb/amqp)."
        recommendation = "Remove cleartext credentials from connection strings and use secure runtime secret injection."
    strings:
        $uri = /(mysql|postgres|postgresql|mongodb|amqp|redis):\/\/[A-Za-z0-9_.-]+:[^@\s"']{4,64}@/ ascii
    condition:
        $uri
}
