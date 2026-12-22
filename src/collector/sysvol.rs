//! Read-only scan of SYSVOL\<domain> through the Windows SMB client with the
//! current logon session:
//! - Policies: Group Policy Preferences with stored passwords (cpassword,
//!   MS14-025) and GPO scripts,
//! - scripts (= NETLOGON): logon scripts.
//!
//! Nothing is decrypted; neither cpassword values nor script lines are kept.

use std::fs;
use std::io;
use std::path::Path;

use super::sysvol_policy::{self, POLICY_FILES};

use crate::model::pki::CaCert;
use crate::model::{GppPassword, PolData, PolicySetting, PrivilegeRight, ScriptHint, SecuritySetting, Sysvol};

/// User rights that give (near) full control when granted to the wrong principals.
const PRIVILEGE_RIGHTS: &[&str] = &[
    "SeDebugPrivilege",
    "SeTcbPrivilege",
    "SeBackupPrivilege",
    "SeRestorePrivilege",
    "SeTakeOwnershipPrivilege",
    "SeLoadDriverPrivilege",
    "SeEnableDelegationPrivilege",
    "SeSyncAgentPrivilege",
    "SeInteractiveLogonRight",
    "SeRemoteInteractiveLogonRight",
    // GPO-027; restrictions, not grants.
    "SeDenyInteractiveLogonRight",
    "SeDenyRemoteInteractiveLogonRight",
];

/// Security template of a GPO; carries the "Security Options" registry values.
const SECURITY_TEMPLATE: &str = "gpttmpl.inf";

/// Registry values (lower case, as in GptTmpl.inf) that GPO-004 and GPO-026 evaluate,
/// with the short name stored in the snapshot. Everything else is ignored.
const SECURITY_VALUES: &[(&str, &str)] = &[
    ("machine\\system\\currentcontrolset\\control\\lsa\\lmcompatibilitylevel", "LmCompatibilityLevel"),
    ("machine\\system\\currentcontrolset\\control\\lsa\\nolmhash", "NoLMHash"),
    ("machine\\system\\currentcontrolset\\control\\lsa\\restrictanonymous", "RestrictAnonymous"),
    ("machine\\system\\currentcontrolset\\control\\lsa\\restrictanonymoussam", "RestrictAnonymousSAM"),
    ("machine\\system\\currentcontrolset\\control\\lsa\\everyoneincludesanonymous", "EveryoneIncludesAnonymous"),
    ("machine\\system\\currentcontrolset\\services\\lanmanserver\\parameters\\requiresecuritysignature", "SmbServerSigning"),
    ("machine\\system\\currentcontrolset\\services\\ntds\\parameters\\ldapserverintegrity", "LdapServerIntegrity"),
    ("machine\\system\\currentcontrolset\\services\\ntds\\parameters\\ldapenforcechannelbinding", "LdapEnforceChannelBinding"),
    ("machine\\system\\currentcontrolset\\services\\netlogon\\parameters\\fullsecurechannelprotection", "FullSecureChannelProtection"),
    ("machine\\system\\currentcontrolset\\services\\netlogon\\parameters\\requiresignorseal", "RequireSignOrSeal"),
    ("machine\\system\\currentcontrolset\\control\\lsa\\limitblankpassworduse", "LimitBlankPasswordUse"),
    ("machine\\software\\microsoft\\windows nt\\currentversion\\setup\\recoveryconsole\\securitylevel", "RecoveryConsoleAutoLogon"),
    ("machine\\system\\currentcontrolset\\services\\ldap\\ldapclientintegrity", "LdapClientIntegrity"),
];

/// GPP files that can carry a cpassword attribute.
/// GPO files that name scripts or files to fetch from a server.
const PATH_FILES: &[&str] = &["scripts.ini", "psscripts.ini", "files.xml"];

const GPP_FILES: &[&str] = &[
    "groups.xml",
    "services.xml",
    "scheduledtasks.xml",
    "datasources.xml",
    "drives.xml",
    "printers.xml",
];
const REGISTRY_POL: &str = "registry.pol";
const SCRIPT_EXTENSIONS: &[&str] = &["bat", "cmd", "ps1", "psm1", "vbs", "kix"];
/// Policies\{GUID}\Machine\Preferences\Groups\Groups.xml is depth 4; leave room.
const MAX_DEPTH: usize = 8;
/// GPP files and scripts are small; bigger files are skipped, not read.
const MAX_FILE_BYTES: u64 = 10 * 1024 * 1024;

/// Scans `domain_root` (\\<DC>\SYSVOL\<domain>). Err only if the Policies
/// folder itself is not readable; problems below it count as `unreadable`.
pub fn scan(domain_root: &Path) -> io::Result<Sysvol> {
    let mut out = Sysvol { client_policies: true, ..Default::default() };
    let policies = domain_root.join("Policies");
    walk(&policies, &mut out, |out, path, name, bytes| {
        let text = String::from_utf8_lossy(bytes);
        if name == REGISTRY_POL {
            pol_file(out, &policies, path, bytes);
        } else if POLICY_FILES.contains(&name) {
            // GptTmpl.inf feeds both parsers (GPO-004/005 and GPO-013..018).
            if name == SECURITY_TEMPLATE {
                security_file(out, &policies, path, bytes);
            }
            sysvol_policy::policy_file(out, &rel(&policies, path), name, bytes);
        } else if GPP_FILES.contains(&name) {
            if name == "groups.xml" {
                sysvol_policy::groups_xml(out, &rel(&policies, path), &text);
            }
            gpp_file(out, &policies, path, &text);
        } else {
            script_file(out, domain_root, path, &text);
        }
    })?;
    // scripts may be missing (no logon scripts); that is not an error.
    let _ = walk(&domain_root.join("scripts"), &mut out, |out, path, name, bytes| {
        if !GPP_FILES.contains(&name) && !POLICY_FILES.contains(&name) && name != REGISTRY_POL {
            script_file(out, domain_root, path, &String::from_utf8_lossy(bytes));
        }
    });
    out.gpp_passwords.sort_by(|a, b| a.file.cmp(&b.file));
    out.script_hints.sort_by(|a, b| a.file.cmp(&b.file));
    out.policy_settings.sort_by(|a, b| (&a.gpo, &a.key, &a.value).cmp(&(&b.gpo, &b.key, &b.value)));
    Ok(out)
}

/// Depth-limited walk without following links; calls `handle` for GPP files
/// and scripts with (lower-case file name, content).
fn walk(root: &Path, out: &mut Sysvol, mut handle: impl FnMut(&mut Sysvol, &Path, &str, &[u8])) -> io::Result<()> {
    let mut stack = vec![(fs::read_dir(root)?, 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        for entry in dir {
            let Ok(entry) = entry else {
                out.unreadable += 1;
                continue;
            };
            // file_type() does not follow links: symlinks/junctions are skipped.
            let Ok(ft) = entry.file_type() else {
                out.unreadable += 1;
                continue;
            };
            let path = entry.path();
            if ft.is_dir() {
                // Deeper folders are not scanned, so the result is incomplete.
                match fs::read_dir(&path) {
                    Ok(rd) if depth < MAX_DEPTH => stack.push((rd, depth + 1)),
                    _ => out.unreadable += 1,
                }
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            let is_script = name.rsplit_once('.').is_some_and(|(_, ext)| SCRIPT_EXTENSIONS.contains(&ext));
            if !ft.is_file() || !(PATH_FILES.contains(&name.as_str()) || GPP_FILES.contains(&name.as_str()) || POLICY_FILES.contains(&name.as_str()) || name == REGISTRY_POL || is_script) {
                continue;
            }
            let content = match entry.metadata() {
                Ok(m) if m.len() <= MAX_FILE_BYTES => fs::read(&path),
                // Too big to read counts as unreadable so checks do not report "passed".
                Ok(_) => {
                    out.unreadable += 1;
                    continue;
                }
                Err(e) => Err(e),
            };
            let Ok(bytes) = content else {
                out.unreadable += 1;
                continue;
            };
            out.files_scanned += 1;
            if PATH_FILES.contains(&name.as_str()) {
                unc_paths(out, &path, &bytes);
            }
            handle(out, &path, &name, &bytes);
        }
    }
    Ok(())
}

/// Records only GPO folder and server name of every UNC path, never the path itself.
fn unc_paths(out: &mut Sysvol, path: &Path, bytes: &[u8]) {
    let full = path.to_string_lossy();
    let Some(gpo) = full.split(['\\', '/']).find(|p| p.starts_with('{') && p.ends_with('}')) else {
        return;
    };
    for host in unc_hosts(&super::sysvol_policy::decode(bytes)) {
        let entry = (gpo.to_owned(), host);
        if !out.unc_servers.contains(&entry) {
            out.unc_servers.push(entry);
        }
    }
}

/// Server names of `\\server\share` occurrences, lower-case.
pub(super) fn unc_hosts(text: &str) -> Vec<String> {
    text.split("\\\\")
        .skip(1)
        .filter_map(|rest| {
            let (host, _) = rest.split_once('\\')?;
            let ok = !host.is_empty() && host.chars().all(|c| c.is_ascii_alphanumeric() || ".-_".contains(c));
            ok.then(|| host.to_ascii_lowercase())
        })
        .collect()
}

fn rel(base: &Path, path: &Path) -> String {
    path.strip_prefix(base).unwrap_or(path).to_string_lossy().replace('/', "\\")
}

fn gpp_file(out: &mut Sysvol, policies: &Path, path: &Path, text: &str) {
    let entries = attr_values(text, "cpassword").iter().filter(|v| !v.is_empty()).count();
    if entries == 0 {
        return;
    }
    let file = rel(policies, path);
    let gpo = file.split('\\').next().unwrap_or_default().to_owned();
    let mut accounts: Vec<String> = ["userName", "runAs", "accountName"]
        .iter()
        .flat_map(|a| attr_values(text, a))
        .filter(|v| !v.is_empty())
        .map(|v| v.to_owned())
        .collect();
    accounts.sort();
    accounts.dedup();
    out.gpp_passwords.push(GppPassword {
        gpo,
        file,
        entries: u32::try_from(entries).unwrap_or(u32::MAX),
        accounts,
    });
}

// ---- Registry.pol (GPO-006..GPO-012) ----

/// Registry values worth keeping; everything else in a Registry.pol is dropped
/// right after parsing. (key, value) lower-case.
const POL_KEYS: &[(&str, &str)] = &[
    (r"software\policies\microsoft\windows nt\dnsclient", "enablemulticast"),
    (r"software\policies\microsoft\windows\windowsupdate", "wuserver"),
    (r"software\policies\microsoft\windows\windowsupdate", "wustatusserver"),
    (r"software\policies\microsoft\windows\powershell\scriptblocklogging", "enablescriptblocklogging"),
    (r"software\microsoft\windows\currentversion\policies\system\kdc\parameters", "enablecbacandarmor"),
    (r"software\policies\microsoft\windows defender", "disableantispyware"),
    (r"software\policies\microsoft\windows defender\real-time protection", "disablerealtimemonitoring"),
    (r"software\policies\microsoft\windows\lanmanworkstation", "allowinsecureguestauth"),
    (r"software\policies\microsoft\windows\windowsupdate", "setproxybehaviorforupdatedetection"),
    (r"software\policies\microsoft\windows nt\terminal services", "maxdisconnectiontime"),
    (r"software\policies\microsoft\windows nt\terminal services", "maxidletime"),
    (r"software\policies\microsoft\windows nt\terminal services", "fdisablecpm"),
    (r"software\microsoft\windows\currentversion\policies\system\kerberos\parameters", "enablecbacandarmor"),
];
/// Attack surface reduction rules; value names are the rule GUIDs.
const ASR_KEY: &str = r"software\policies\microsoft\windows defender\windows defender exploit guard\asr\rules";
const HARDENED_KEY: &str = r"software\policies\microsoft\windows\networkprovider\hardenedpaths";

const FIREWALL_KEY: &str = r"software\policies\microsoft\windowsfirewall\firewallrules";
/// Script hosts that malware uses to download code (GPO-023).
pub const SCRIPT_HOSTS: &[&str] = &["wscript.exe", "mshta.exe", "cscript.exe", "conhost.exe", "runscripthelper.exe"];

/// Script host blocked by an active outbound rule ("v2.10|Action=Block|Active=TRUE|Dir=Out|App=…").
fn blocked_script_host(rule: &str) -> Option<&'static str> {
    let rule = rule.to_lowercase();
    let fields: Vec<&str> = rule.split('|').collect();
    if !["action=block", "active=true", "dir=out"].iter().all(|f| fields.contains(f)) {
        return None;
    }
    let app = fields.iter().find_map(|f| f.strip_prefix("app="))?;
    let exe = app.rsplit('\\').next()?;
    SCRIPT_HOSTS.iter().copied().find(|h| *h == exe)
}

/// Trust stores filled by the "Public Key Policies" of a GPO: <store>\<thumbprint>, value "Blob".
const CA_STORE_KEYS: &[&str] = &[
    r"software\policies\microsoft\systemcertificates\root\certificates\",
    r"software\policies\microsoft\systemcertificates\ca\certificates\",
];

/// DER certificate in a registry blob: a list of (property id, encoding, size, data), id 32 = certificate.
fn blob_certificate(mut b: &[u8]) -> Option<&[u8]> {
    loop {
        let id = u32::from_le_bytes(b.get(..4)?.try_into().ok()?);
        let size = usize::try_from(u32::from_le_bytes(b.get(8..12)?.try_into().ok()?)).ok()?;
        let data = b.get(12..)?.get(..size)?;
        if id == 32 {
            return Some(data);
        }
        b = &b[12 + size..];
    }
}

fn pol_wanted(key: &str, value: &str) -> bool {
    POL_KEYS.contains(&(key, value))
        || key == ASR_KEY
        // Only the SYSVOL/NETLOGON (or \\*\* wildcard) entries are of interest.
        || (key == HARDENED_KEY && (value.contains("sysvol") || value.contains("netlogon") || value.ends_with("\\*")))
}

fn pol_file(out: &mut Sysvol, policies: &Path, path: &Path, bytes: &[u8]) {
    // Only Policies\{GUID}\Machine\Registry.pol (User\ is irrelevant for HKLM settings).
    let file = rel(policies, path);
    let parts: Vec<&str> = file.split('\\').collect();
    if parts.len() != 3 || !parts[1].eq_ignore_ascii_case("machine") {
        return;
    }
    let Some(entries) = parse_pol(bytes) else {
        out.unreadable += 1;
        return;
    };
    out.pol_files += 1;
    for e in entries {
        let (key, value) = (e.key.to_lowercase(), e.value.to_lowercase());
        if key == FIREWALL_KEY {
            // Only the program name is kept, not the customer's rule.
            if let Some(host) = blocked_script_host(&utf16_z(&e.data)) {
                let data = PolData::Text("block".into());
                out.policy_settings.push(PolicySetting { gpo: parts[0].to_owned(), key, value: host.to_owned(), data });
            }
            continue;
        }
        if value == "blob" && CA_STORE_KEYS.iter().any(|k| key.starts_with(k)) {
            // shortcut: unreadable certificates are skipped silently, count them if that ever happens.
            out.ca_certs.extend(blob_certificate(&e.data).and_then(|der| CaCert::from_der(der, "GPO", parts[0])));
            continue;
        }
        if !pol_wanted(&key, &value) {
            continue;
        }
        let data = match (e.kind, e.data.as_slice()) {
            (4, [a, b, c, d]) => PolData::Dword(u32::from_le_bytes([*a, *b, *c, *d])),
            (1 | 2, d) => PolData::Text(utf16_z(d)),
            _ => continue,
        };
        out.policy_settings.push(PolicySetting { gpo: parts[0].to_owned(), key, value, data });
    }
}

struct PolEntry {
    key: String,
    value: String,
    kind: u32,
    data: Vec<u8>,
}

fn utf16_z(b: &[u8]) -> String {
    let units: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|&u| u != 0).collect();
    String::from_utf16_lossy(&units)
}

/// Parses a PReg file: "PReg" + u32 version 1, then "[key;value;type;size;data]"
/// (all delimiters UTF-16LE, type/size u32 LE). None if the header is wrong or
/// the file is truncated/garbled; entries with value names starting "**"
/// (**del., **DeleteValues …) are directives and skipped.
fn parse_pol(b: &[u8]) -> Option<Vec<PolEntry>> {
    if b.len() < 8 || &b[..4] != b"PReg" || b[4..8] != 1u32.to_le_bytes() {
        return None;
    }
    let mut pos = 8;
    let mut out = Vec::new();
    let unit = |pos: &mut usize| -> Option<u16> {
        let u = u16::from_le_bytes(b.get(*pos..pos.checked_add(2)?)?.try_into().ok()?);
        *pos += 2;
        Some(u)
    };
    let expect = |pos: &mut usize, ch: u8| -> Option<()> { (unit(pos)? == u16::from(ch)).then_some(()) };
    let string = |pos: &mut usize| -> Option<String> {
        let start = *pos;
        while unit(pos)? != 0 {}
        Some(utf16_z(&b[start..*pos]))
    };
    let dword = |pos: &mut usize| -> Option<u32> {
        let v = u32::from_le_bytes(b.get(*pos..pos.checked_add(4)?)?.try_into().ok()?);
        *pos += 4;
        Some(v)
    };
    while pos < b.len() {
        expect(&mut pos, b'[')?;
        let key = string(&mut pos)?;
        expect(&mut pos, b';')?;
        let value = string(&mut pos)?;
        expect(&mut pos, b';')?;
        let kind = dword(&mut pos)?;
        expect(&mut pos, b';')?;
        let size = usize::try_from(dword(&mut pos)?).ok()?;
        expect(&mut pos, b';')?;
        let data = b.get(pos..pos.checked_add(size)?)?.to_vec();
        pos += size;
        expect(&mut pos, b']')?;
        if !value.starts_with("**") {
            out.push(PolEntry { key, value, kind, data });
        }
    }
    Some(out)
}

/// GptTmpl.inf is UTF-16LE with BOM when written by the GPO editor, UTF-8/ANSI otherwise.
fn decode_text(bytes: &[u8]) -> String {
    match bytes {
        [0xFF, 0xFE, rest @ ..] => {
            let units: Vec<u16> = rest.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
            String::from_utf16_lossy(&units)
        }
        _ => String::from_utf8_lossy(bytes).trim_start_matches('\u{feff}').to_owned(),
    }
}

/// Keeps only whitelisted [Registry Values] entries with a numeric value.
fn security_file(out: &mut Sysvol, policies: &Path, path: &Path, bytes: &[u8]) {
    let gpo = rel(policies, path).split('\\').next().unwrap_or_default().to_owned();
    let mut section = String::new();
    for line in decode_text(bytes).lines() {
        let line = line.trim();
        if line.starts_with('[') {
            section = line.to_ascii_lowercase();
            continue;
        }
        let Some((key, val)) = line.split_once('=') else { continue };
        let key = key.trim().to_ascii_lowercase();
        match section.as_str() {
            // MACHINE\…\Name=<REG type>,<data>
            "[registry values]" => {
                let Some((_, name)) = SECURITY_VALUES.iter().find(|(k, _)| *k == key) else { continue };
                let Some(value) = val.split_once(',').and_then(|(_, d)| d.trim().parse::<u32>().ok()) else { continue };
                out.security_settings.push(SecuritySetting { gpo: gpo.clone(), name: (*name).to_owned(), value });
            }
            // SeDebugPrivilege = *S-1-5-32-544,*S-1-5-21-…-1104
            "[privilege rights]" => {
                let Some(right) = PRIVILEGE_RIGHTS.iter().find(|r| r.eq_ignore_ascii_case(&key)) else { continue };
                let principals: Vec<String> =
                    val.split(',').map(|p| p.trim().trim_start_matches('*').to_owned()).filter(|p| !p.is_empty()).collect();
                out.privilege_rights.push(PrivilegeRight { gpo: gpo.clone(), right: (*right).to_owned(), principals });
            }
            _ => {}
        }
    }
}

fn script_file(out: &mut Sysvol, domain_root: &Path, path: &Path, text: &str) {
    let hints = script_hints(text);
    if !hints.is_empty() {
        out.script_hints.push(ScriptHint { file: rel(domain_root, path), hints });
    }
}

/// Labels of password patterns found in a script. Lines are only inspected,
/// never returned. Heuristic: the report asks for a manual review.
fn script_hints(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    for line in text.lines() {
        let l = line.to_ascii_lowercase();
        let l = l.trim_start();
        if l.starts_with("rem ") || l.starts_with("::") || l.starts_with('#') || l.starts_with('\'') {
            continue;
        }
        if l.contains("-asplaintext") {
            found.push("ConvertTo-SecureString -AsPlainText");
        }
        if l.contains("net use") && l.contains("/user:") {
            found.push("net use … /user:");
        }
        if ["password=", "pwd=", "passwd=", "password =", "-password "].iter().any(|p| l.contains(p)) {
            found.push("password=");
        }
    }
    found.sort_unstable();
    found.dedup();
    found.into_iter().map(str::to_owned).collect()
}

/// Values of `name="…"` attributes. Simple scan, no XML parser: GPP files are
/// machine-written with double quotes. The preceding character must not be
/// part of a name, so "cpassword" does not match "xcpassword".
fn attr_values<'a>(text: &'a str, name: &str) -> Vec<&'a str> {
    let needle = format!("{name}=\"");
    text.match_indices(needle.as_str())
        .filter_map(|(i, _)| {
            let before = text[..i].chars().next_back();
            if before.is_some_and(|c| c.is_alphanumeric() || c == '_' || c == '-') {
                return None;
            }
            let rest = &text[i + needle.len()..];
            rest.find('"').map(|end| &rest[..end])
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("woodpecker-test-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        p
    }

    #[test]
    fn finds_cpassword_and_scripts_without_keeping_secrets() {
        let root = tmp("sysvol");
        let gpo = "{AAAAAAAA-1111-2222-3333-444444444444}";
        let groups = root.join("Policies").join(gpo).join("Machine/Preferences/Groups");
        fs::create_dir_all(&groups).unwrap();
        fs::write(
            groups.join("Groups.xml"),
            r#"<?xml version="1.0"?><Groups><User name="Administrator (built-in)"><Properties action="U" newName="" cpassword="j1Uyj3Vx8TY9LtLZil2uAuZkFQA/4latT76ZwgdHdhw" userName="Administrator (built-in)"/></User></Groups>"#,
        )
        .unwrap();
        // Empty cpassword (password removed) and unrelated files do not count.
        let tasks = root.join("Policies/{BBBB}/User/Preferences/ScheduledTasks");
        fs::create_dir_all(&tasks).unwrap();
        fs::write(tasks.join("ScheduledTasks.xml"), r#"<Task runAs="svc" cpassword="" />"#).unwrap();
        fs::write(root.join("Policies/{BBBB}/GPT.INI"), "cpassword=\"x\"").unwrap();
        // Logon script with a plaintext password, one harmless script.
        fs::create_dir_all(root.join("scripts")).unwrap();
        fs::write(root.join("scripts/logon.bat"), "@echo off\r\nnet use S: \\\\srv\\share /user:CORP\\svc Geheim123\r\n").unwrap();
        fs::write(root.join("scripts/clean.ps1"), "# password=commented\r\nGet-ChildItem\r\n").unwrap();

        let s = scan(&root).unwrap();
        fs::remove_dir_all(&root).unwrap();
        assert_eq!(s.files_scanned, 4);
        assert_eq!(s.gpp_passwords.len(), 1);
        let f = &s.gpp_passwords[0];
        assert_eq!(f.gpo, gpo);
        assert!(f.file.ends_with("Groups\\Groups.xml"));
        assert_eq!(f.entries, 1);
        assert_eq!(f.accounts, vec!["Administrator (built-in)"]);
        assert_eq!(s.script_hints.len(), 1);
        assert_eq!(s.script_hints[0].file, "scripts\\logon.bat");
        let json = serde_json::to_string(&s).unwrap();
        assert!(!json.contains("j1Uyj3") && !json.contains("Geheim123"));
    }

    #[test]
    fn security_options_from_utf16_template() {
        let root = tmp("gpttmpl");
        let dir = root.join("Policies/{AAAA}/Machine/Microsoft/Windows NT/SecEdit");
        fs::create_dir_all(&dir).unwrap();
        let ini = "[Unicode]\r\nUnicode=yes\r\n[System Access]\r\nMinimumPasswordLength=3\r\n[Registry Values]\r\n\
                   MACHINE\\System\\CurrentControlSet\\Control\\Lsa\\LmCompatibilityLevel=4,1\r\n\
                   MACHINE\\System\\CurrentControlSet\\Control\\Lsa\\NoLMHash=4,0\r\n\
                   MACHINE\\Software\\Other\\Value=4,0\r\n\
                   [Privilege Rights]\r\n\
                   SeDebugPrivilege = *S-1-5-32-544,*S-1-5-21-1-2-3-1104\r\n\
                   SeShutdownPrivilege = *S-1-5-32-544\r\n";
        let mut bytes = vec![0xFF, 0xFE];
        bytes.extend(ini.encode_utf16().flat_map(u16::to_le_bytes));
        fs::write(dir.join("GptTmpl.inf"), bytes).unwrap();
        let s = scan(&root).unwrap();
        fs::remove_dir_all(&root).unwrap();
        let got: Vec<_> = s.security_settings.iter().map(|x| (x.gpo.as_str(), x.name.as_str(), x.value)).collect();
        assert_eq!(got, vec![("{AAAA}", "LmCompatibilityLevel", 1), ("{AAAA}", "NoLMHash", 0)]);
        assert_eq!(s.privilege_rights.len(), 1);
        assert_eq!(s.gpo_settings.len(), 1, "GPO-013..018 parser must see GptTmpl.inf too");
        assert_eq!(s.privilege_rights[0].principals, vec!["S-1-5-32-544", "S-1-5-21-1-2-3-1104"]);
    }

    /// Hand-built PReg blob: entries (key, value, type, data).
    fn pol_blob(entries: &[(&str, &str, u32, Vec<u8>)]) -> Vec<u8> {
        let u = |s: &str| s.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect::<Vec<u8>>();
        let mut b = b"PReg".to_vec();
        b.extend(1u32.to_le_bytes());
        for (k, v, t, d) in entries {
            b.extend([b'[', 0]);
            b.extend(u(k));
            b.extend([b';', 0]);
            b.extend(u(v));
            b.extend([b';', 0]);
            b.extend(t.to_le_bytes());
            b.extend([b';', 0]);
            b.extend((d.len() as u32).to_le_bytes());
            b.extend([b';', 0]);
            b.extend(d);
            b.extend([b']', 0]);
        }
        b
    }

    #[test]
    fn pol_parser_and_whitelist() {
        let dword = |n: u32| n.to_le_bytes().to_vec();
        let text = |s: &str| s.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect::<Vec<u8>>();
        let blob = pol_blob(&[
            (r"Software\Policies\Microsoft\Windows NT\DNSClient", "EnableMulticast", 4, dword(0)),
            (r"Software\Policies\Microsoft\Windows\WindowsUpdate", "WUServer", 1, text("http://wsus:8530")),
            (r"Software\Policies\Microsoft\Windows\WindowsUpdate", "**del.WUStatusServer", 1, text(" ")),
            (r"Software\Policies\Other", "Secret", 1, text("geheim")),
            (r"Software\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths", r"\\*\SYSVOL", 1, text("RequireMutualAuthentication=0")),
            (r"Software\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths", r"\\*\Share", 1, text("x")),
        ]);
        assert_eq!(parse_pol(&blob).unwrap().len(), 5); // **del. directive skipped
        let root = tmp("pol");
        let m = root.join("Policies/{G}/Machine");
        fs::create_dir_all(&m).unwrap();
        fs::write(m.join("Registry.pol"), &blob).unwrap();
        // A User\ pol is ignored, a truncated one counts as unreadable.
        fs::create_dir_all(root.join("Policies/{G}/User")).unwrap();
        fs::write(root.join("Policies/{G}/User/Registry.pol"), &blob).unwrap();
        fs::create_dir_all(root.join("Policies/{H}/Machine")).unwrap();
        fs::write(root.join("Policies/{H}/Machine/Registry.pol"), &blob[..blob.len() - 3]).unwrap();
        let s = scan(&root).unwrap();
        fs::remove_dir_all(&root).unwrap();
        assert_eq!(s.pol_files, 1);
        assert_eq!(s.unreadable, 1);
        assert_eq!(s.policy_settings.len(), 3);
        assert!(s.policy_settings.iter().any(|p| p.value == "enablemulticast" && p.data == PolData::Dword(0)));
        assert!(!serde_json::to_string(&s).unwrap().contains("geheim"));
    }

    #[test]
    fn ca_certificates_from_pol() {
        use crate::model::x509::fixture::{SHA1_RSA, rsa_cert};
        let prop = |id: u32, d: &[u8]| [&id.to_le_bytes()[..], &1u32.to_le_bytes(), &(d.len() as u32).to_le_bytes(), d].concat();
        let der = rsa_cert("Alte CA", "Alte CA", 2048, &[1, 0, 1], &SHA1_RSA, "350101000000Z");
        let blob = [prop(3, &[7; 20]), prop(32, &der)].concat();
        assert!(blob_certificate(&blob[..blob.len() - 1]).is_none());
        assert!(blob_certificate(&prop(3, &[7; 20])).is_none());
        let pol = pol_blob(&[
            (r"Software\Policies\Microsoft\SystemCertificates\Root\Certificates\AB12", "Blob", 3, blob.clone()),
            (r"Software\Policies\Microsoft\SystemCertificates\Disallowed\Certificates\AA", "Blob", 3, blob),
        ]);
        let mut out = Sysvol::default();
        pol_file(&mut out, Path::new("P"), &Path::new("P").join("{G}").join("Machine").join("Registry.pol"), &pol);
        assert_eq!(out.ca_certs.len(), 1);
        let c = &out.ca_certs[0];
        assert_eq!((c.dn.as_str(), c.subject_cn.as_str(), c.sig_hash.as_str(), c.is_root), ("{G}", "Alte CA", "SHA-1", true));
    }

    #[test]
    fn pol_parser_rejects_garbage() {
        assert!(parse_pol(b"").is_none());
        assert!(parse_pol(b"PReg\x02\0\0\0").is_none());
        assert!(parse_pol(b"PReg\x01\0\0\0[\0a\0").is_none());
        // size field larger than the file must not panic
        let mut b = pol_blob(&[("k", "v", 3, vec![1, 2])]);
        let at = b.len() - 2 - 2 - 2 - 4;
        b[at..at + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(parse_pol(&b).is_none());
        assert_eq!(parse_pol(b"PReg\x01\0\0\0").unwrap().len(), 0);
    }

    #[test]
    fn missing_policies_is_error() {
        assert!(scan(&tmp("missing")).is_err());
    }

    #[test]
    fn attr_needs_boundary() {
        assert_eq!(attr_values(r#"xcpassword="a" cpassword="b""#, "cpassword"), vec!["b"]);
    }

    #[test]
    fn script_patterns() {
        let h = script_hints("$p = ConvertTo-SecureString 'x' -AsPlainText -Force\nconn.Open \"Server=db;Password=abc\"");
        assert_eq!(h, vec!["ConvertTo-SecureString -AsPlainText", "password="]);
        assert!(script_hints("REM password=old\nnet use S: \\\\srv\\share").is_empty());
    }

    #[test]
    fn firewall_rule_for_script_hosts() {
        let app = r"App=%SystemRoot%\System32\WScript.exe";
        let rule = |a: &str, on: &str, dir: &str| format!("v2.10|Action={a}|Active={on}|Dir={dir}|{app}|Name=x|");
        assert_eq!(blocked_script_host(&rule("Block", "TRUE", "Out")), Some("wscript.exe"));
        assert_eq!(blocked_script_host(&rule("Allow", "TRUE", "Out")), None);
        assert_eq!(blocked_script_host(&rule("Block", "FALSE", "Out")), None);
        assert_eq!(blocked_script_host(&rule("Block", "TRUE", "In")), None);
    }
}
