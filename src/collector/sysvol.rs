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

use crate::model::{GppPassword, PolData, PolicySetting, ScriptHint, Sysvol};

/// GPP files that can carry a cpassword attribute.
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
    let mut out = Sysvol::default();
    let policies = domain_root.join("Policies");
    walk(&policies, &mut out, |out, path, name, bytes| {
        let text = String::from_utf8_lossy(bytes);
        if name == REGISTRY_POL {
            pol_file(out, &policies, path, bytes);
        } else if GPP_FILES.contains(&name) {
            gpp_file(out, &policies, path, &text);
        } else {
            script_file(out, domain_root, path, &text);
        }
    })?;
    // scripts may be missing (no logon scripts); that is not an error.
    let _ = walk(&domain_root.join("scripts"), &mut out, |out, path, name, bytes| {
        if !GPP_FILES.contains(&name) && name != REGISTRY_POL {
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
                if depth < MAX_DEPTH {
                    match fs::read_dir(&path) {
                        Ok(rd) => stack.push((rd, depth + 1)),
                        Err(_) => out.unreadable += 1,
                    }
                }
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            let is_script = name.rsplit_once('.').is_some_and(|(_, ext)| SCRIPT_EXTENSIONS.contains(&ext));
            if !ft.is_file() || !(GPP_FILES.contains(&name.as_str()) || is_script || name == REGISTRY_POL) {
                continue;
            }
            let content = match entry.metadata() {
                Ok(m) if m.len() <= MAX_FILE_BYTES => fs::read(&path),
                Ok(_) => continue,
                Err(e) => Err(e),
            };
            let Ok(bytes) = content else {
                out.unreadable += 1;
                continue;
            };
            out.files_scanned += 1;
            handle(out, &path, &name, &bytes);
        }
    }
    Ok(())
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
];
const HARDENED_KEY: &str = r"software\policies\microsoft\windows\networkprovider\hardenedpaths";

fn pol_wanted(key: &str, value: &str) -> bool {
    POL_KEYS.contains(&(key, value))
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
}
