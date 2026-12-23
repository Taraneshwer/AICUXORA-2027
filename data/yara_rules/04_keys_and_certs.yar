rule Firmware_Embedded_Private_Key_Block
{
    meta:
        id = "YARA-KEY-001"
        category = "private_keys_and_certificates"
        severity = "critical"
        confidence = "0.95"
        version = "1.1.0"
        description = "Detects complete PEM-encoded private key blocks (header + footer) embedded in non-ELF firmware files."
        recommendation = "Remove static private keys from firmware images; generate device-unique keys during provisioning or store in hardware secure element."
    strings:
        $h_rsa = "-----BEGIN RSA PRIVATE KEY-----" ascii
        $e_rsa = "-----END RSA PRIVATE KEY-----" ascii
        $h_ec = "-----BEGIN EC PRIVATE KEY-----" ascii
        $e_ec = "-----END EC PRIVATE KEY-----" ascii
        $h_pk8 = "-----BEGIN PRIVATE KEY-----" ascii
        $e_pk8 = "-----END PRIVATE KEY-----" ascii
        $h_ssh = "-----BEGIN OPENSSH PRIVATE KEY-----" ascii
        $e_ssh = "-----END OPENSSH PRIVATE KEY-----" ascii
    condition:
        not (uint32(0) == 0x464c457f) and (
            ($h_rsa and $e_rsa) or ($h_ec and $e_ec) or ($h_pk8 and $e_pk8) or ($h_ssh and $e_ssh)
        )
}

rule Firmware_PKCS12_Or_JKS_Keystore
{
    meta:
        id = "YARA-KEY-002"
        category = "private_keys_and_certificates"
        severity = "high"
        confidence = "0.85"
        version = "1.0.0"
        description = "Detects Java KeyStore (JKS) magic header embedded in firmware."
        recommendation = "Inspect embedded keystore for static private keys and default keystore passwords (e.g., changeit)."
    strings:
        $jks_magic = { FE ED FE ED }
    condition:
        $jks_magic at 0 and filesize < 5242880
}
