rule Firmware_Weak_TLS_Protocol_Configuration
{
    meta:
        id = "YARA-CRYPTO-001"
        category = "cryptographic_weaknesses"
        severity = "medium"
        confidence = "0.85"
        version = "1.1.0"
        description = "Detects deprecated SSLv2, SSLv3, TLS 1.0, or weak cipher suites (RC4, DES, EXPORT, NULL) enabled in non-ELF service configs."
        recommendation = "Enforce TLS 1.2+ with modern AEAD cipher suites (AES-GCM, ChaCha20-Poly1305) and disable SSLv2/SSLv3/RC4/DES."
    strings:
        $ssl2 = "SSLv2" ascii
        $ssl3 = "SSLv3" ascii
        $tls1 = "TLSv1.0" ascii
        $rc4 = "RC4-MD5" ascii
        $des = "DES-CBC3-SHA" ascii
        $cfg1 = "ssl_protocols" ascii
        $cfg2 = "ssl.cipher-list" ascii
        $cfg3 = "SSLCipherSuite" ascii
        $cfg4 = "ssl_ciphers" ascii
    condition:
        not (uint32(0) == 0x464c457f) and any of ($cfg*) and any of ($ssl2, $ssl3, $tls1, $rc4, $des)
}

rule Firmware_Insecure_TLS_Verification_Disabled
{
    meta:
        id = "YARA-CRYPTO-002"
        category = "cryptographic_weaknesses"
        severity = "medium"
        confidence = "0.80"
        version = "1.1.0"
        description = "Detects explicit TLS certificate validation bypass flags in scripts or configs (excluding ELF CLI option tables)."
        recommendation = "Enable strict TLS certificate verification and bundle a maintained CA trust store."
    strings:
        $c1 = "--no-check-certificate" ascii
        $c2 = "curl -k " ascii
        $c3 = "CURLOPT_SSL_VERIFYPEER, 0" ascii
        $c4 = "verify=False" ascii
    condition:
        not (uint32(0) == 0x464c457f) and any of them
}
