//! Bit flags of AD attributes.
//!
//! Sources: MS-ADTS 2.2.16 (userAccountControl), MS-KILE 2.2.7
//! (msDS-SupportedEncryptionTypes), MS-ADTS 6.1.6.7.9 (trustAttributes),
//! MS-ADTS 2.2.12 (groupType), MS-SAMR 2.2.1.6 (pwdProperties).

/// userAccountControl
pub mod uac {
    pub const SCRIPT: u32 = 0x0000_0001;
    pub const ACCOUNTDISABLE: u32 = 0x0000_0002;
    pub const HOMEDIR_REQUIRED: u32 = 0x0000_0008;
    pub const LOCKOUT: u32 = 0x0000_0010;
    pub const PASSWD_NOTREQD: u32 = 0x0000_0020;
    pub const PASSWD_CANT_CHANGE: u32 = 0x0000_0040;
    pub const ENCRYPTED_TEXT_PWD_ALLOWED: u32 = 0x0000_0080;
    pub const TEMP_DUPLICATE_ACCOUNT: u32 = 0x0000_0100;
    pub const NORMAL_ACCOUNT: u32 = 0x0000_0200;
    pub const INTERDOMAIN_TRUST_ACCOUNT: u32 = 0x0000_0800;
    pub const WORKSTATION_TRUST_ACCOUNT: u32 = 0x0000_1000;
    pub const SERVER_TRUST_ACCOUNT: u32 = 0x0000_2000;
    pub const DONT_EXPIRE_PASSWORD: u32 = 0x0001_0000;
    pub const MNS_LOGON_ACCOUNT: u32 = 0x0002_0000;
    pub const SMARTCARD_REQUIRED: u32 = 0x0004_0000;
    pub const TRUSTED_FOR_DELEGATION: u32 = 0x0008_0000;
    pub const NOT_DELEGATED: u32 = 0x0010_0000;
    pub const USE_DES_KEY_ONLY: u32 = 0x0020_0000;
    pub const DONT_REQ_PREAUTH: u32 = 0x0040_0000;
    pub const PASSWORD_EXPIRED: u32 = 0x0080_0000;
    pub const TRUSTED_TO_AUTH_FOR_DELEGATION: u32 = 0x0100_0000;
    pub const PARTIAL_SECRETS_ACCOUNT: u32 = 0x0400_0000;
}

/// msDS-SupportedEncryptionTypes
pub mod enc_types {
    pub const DES_CBC_CRC: u32 = 0x01;
    pub const DES_CBC_MD5: u32 = 0x02;
    pub const RC4_HMAC: u32 = 0x04;
    pub const AES128_CTS_HMAC_SHA1_96: u32 = 0x08;
    pub const AES256_CTS_HMAC_SHA1_96: u32 = 0x10;
    pub const DES_ANY: u32 = DES_CBC_CRC | DES_CBC_MD5;
    pub const AES_ANY: u32 = AES128_CTS_HMAC_SHA1_96 | AES256_CTS_HMAC_SHA1_96;
}

/// groupType
pub mod group_type {
    pub const BUILTIN_LOCAL: u32 = 0x0000_0001;
    pub const GLOBAL: u32 = 0x0000_0002;
    pub const DOMAIN_LOCAL: u32 = 0x0000_0004;
    pub const UNIVERSAL: u32 = 0x0000_0008;
    pub const SECURITY_ENABLED: u32 = 0x8000_0000;
}

/// pwdProperties on the domain object
pub mod pwd_properties {
    pub const COMPLEX: u32 = 0x01;
    pub const NO_ANON_CHANGE: u32 = 0x02;
    pub const NO_CLEAR_CHANGE: u32 = 0x04;
    pub const LOCKOUT_ADMINS: u32 = 0x08;
    pub const STORE_CLEARTEXT: u32 = 0x10;
    pub const REFUSE_PASSWORD_CHANGE: u32 = 0x20;
}

/// trustDirection
pub mod trust_direction {
    pub const DISABLED: u32 = 0;
    pub const INBOUND: u32 = 1;
    pub const OUTBOUND: u32 = 2;
    pub const BIDIRECTIONAL: u32 = 3;
}

/// trustType
pub mod trust_type {
    pub const DOWNLEVEL: u32 = 1;
    pub const UPLEVEL: u32 = 2;
    pub const MIT: u32 = 3;
    pub const DCE: u32 = 4;
}

/// trustAttributes
pub mod trust_attributes {
    pub const NON_TRANSITIVE: u32 = 0x0000_0001;
    pub const UPLEVEL_ONLY: u32 = 0x0000_0002;
    /// SID filtering on external trusts ("quarantine").
    pub const QUARANTINED_DOMAIN: u32 = 0x0000_0004;
    pub const FOREST_TRANSITIVE: u32 = 0x0000_0008;
    /// Selective authentication.
    pub const CROSS_ORGANIZATION: u32 = 0x0000_0010;
    pub const WITHIN_FOREST: u32 = 0x0000_0020;
    /// Forest trust treated as external: SID history allowed.
    pub const TREAT_AS_EXTERNAL: u32 = 0x0000_0040;
    pub const USES_RC4_ENCRYPTION: u32 = 0x0000_0080;
    pub const USES_AES_KEYS: u32 = 0x0000_0100;
    pub const CROSS_ORGANIZATION_NO_TGT_DELEGATION: u32 = 0x0000_0200;
    pub const PIM_TRUST: u32 = 0x0000_0400;
    pub const CROSS_ORGANIZATION_ENABLE_TGT_DELEGATION: u32 = 0x0000_0800;
}

/// sAMAccountType values (MS-ADTS 2.2.18) used in the account filter.
pub mod sam_account_type {
    pub const NORMAL_USER: u32 = 0x3000_0000;
    pub const MACHINE_ACCOUNT: u32 = 0x3000_0001;
    pub const TRUST_ACCOUNT: u32 = 0x3000_0002;
}

/// Human-readable functional level (rootDSE *Functionality).
pub fn functional_level_name(level: u32) -> &'static str {
    match level {
        0 => "Windows 2000",
        1 => "Windows Server 2003 interim",
        2 => "Windows Server 2003",
        3 => "Windows Server 2008",
        4 => "Windows Server 2008 R2",
        5 => "Windows Server 2012",
        6 => "Windows Server 2012 R2",
        7 => "Windows Server 2016",
        10 => "Windows Server 2025",
        _ => "unbekannt",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sam_account_type_decimal_values() {
        // Values used verbatim in LDAP filters.
        assert_eq!(sam_account_type::NORMAL_USER, 805_306_368);
        assert_eq!(sam_account_type::MACHINE_ACCOUNT, 805_306_369);
        assert_eq!(sam_account_type::TRUST_ACCOUNT, 805_306_370);
    }

    #[test]
    fn level_names() {
        assert_eq!(functional_level_name(7), "Windows Server 2016");
        assert_eq!(functional_level_name(10), "Windows Server 2025");
        assert_eq!(functional_level_name(8), "unbekannt");
    }
}
