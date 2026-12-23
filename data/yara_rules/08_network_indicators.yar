rule Firmware_Suspicious_Raw_Socket_Beacon
{
    meta:
        id = "YARA-NET-001"
        category = "network_communication_indicators"
        severity = "medium"
        confidence = "0.72"
        version = "1.0.0"
        description = "Detects explicit beacon/C2 endpoint URL patterns or undocumented callback URLs."
        recommendation = "Verify whether the referenced network endpoint is a legitimate vendor service and enforce authenticated TLS."
    strings:
        $b1 = /https?:\/\/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}:\d{2,5}\/(beacon|cmd|shell|callback|c2)/ ascii
        $b2 = ".onion" ascii
    condition:
        any of them
}

rule Firmware_Plaintext_HTTP_Update_Endpoint
{
    meta:
        id = "YARA-NET-002"
        category = "network_communication_indicators"
        severity = "medium"
        confidence = "0.75"
        version = "1.0.0"
        description = "Detects unencrypted HTTP firmware update URLs susceptible to MitM firmware substitution."
        recommendation = "Serve firmware updates exclusively over HTTPS with cryptographic signature verification."
    strings:
        $u1 = /http:\/\/[A-Za-z0-9._-]+\/[A-Za-z0-9_.\/-]*(firmware|upgrade|ota|update)[A-Za-z0-9_.\/-]*\.(bin|img|tar|gz|zip)/ ascii nocase
    condition:
        $u1
}
