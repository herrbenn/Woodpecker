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
use crate::model::{GppPassword, ScriptHint, Sysvol};

/// GPP files that can carry a cpassword attribute.
const GPP_FILES: &[&str] = &[
    "groups.xml",
    "services.xml",
    "scheduledtasks.xml",
    "datasources.xml",
    "drives.xml",
    "printers.xml",
];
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
        if POLICY_FILES.contains(&name) {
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
        if !GPP_FILES.contains(&name) && !POLICY_FILES.contains(&name) {
            script_file(out, domain_root, path, &String::from_utf8_lossy(bytes));
        }
    });
    out.gpp_passwords.sort_by(|a, b| a.file.cmp(&b.file));
    out.script_hints.sort_by(|a, b| a.file.cmp(&b.file));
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
            if !ft.is_file() || !(GPP_FILES.contains(&name.as_str()) || POLICY_FILES.contains(&name.as_str()) || is_script) {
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
