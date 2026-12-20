//! Read-only scan of the SYSVOL Policies folder for Group Policy Preferences
//! with stored passwords (cpassword, MS14-025). Plain file access through the
//! Windows SMB client with the current logon session; nothing is decrypted
//! and the cpassword value is never kept.

use std::fs;
use std::io;
use std::path::Path;

use crate::model::{GppPassword, Sysvol};

/// GPP files that can carry a cpassword attribute.
const GPP_FILES: &[&str] = &[
    "groups.xml",
    "services.xml",
    "scheduledtasks.xml",
    "datasources.xml",
    "drives.xml",
    "printers.xml",
];
/// Policies\{GUID}\Machine\Preferences\Groups\Groups.xml is depth 4; leave room.
const MAX_DEPTH: usize = 8;
/// GPP files are small; anything bigger is skipped rather than read into memory.
const MAX_FILE_BYTES: u64 = 10 * 1024 * 1024;

/// Scans `policies` (\\<DC>\SYSVOL\<domain>\Policies). Err only if the root
/// itself is not readable; problems below it are counted in `unreadable`.
pub fn scan(policies: &Path) -> io::Result<Sysvol> {
    let mut out = Sysvol::default();
    let mut stack = vec![(fs::read_dir(policies)?, 0usize)];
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
            if !ft.is_file() || !GPP_FILES.contains(&name.as_str()) {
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
            let text = String::from_utf8_lossy(&bytes);
            let entries = attr_values(&text, "cpassword").iter().filter(|v| !v.is_empty()).count();
            if entries == 0 {
                continue;
            }
            let rel = path.strip_prefix(policies).unwrap_or(&path);
            let gpo = rel.components().next().map(|c| c.as_os_str().to_string_lossy().into_owned()).unwrap_or_default();
            let mut accounts: Vec<String> = ["userName", "runAs", "accountName"]
                .iter()
                .flat_map(|a| attr_values(&text, a))
                .filter(|v| !v.is_empty())
                .map(|v| v.to_owned())
                .collect();
            accounts.sort();
            accounts.dedup();
            out.gpp_passwords.push(GppPassword {
                gpo,
                file: rel.to_string_lossy().replace('/', "\\"),
                entries: u32::try_from(entries).unwrap_or(u32::MAX),
                accounts,
            });
        }
    }
    out.gpp_passwords.sort_by(|a, b| a.file.cmp(&b.file));
    Ok(out)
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
    fn finds_cpassword_without_keeping_it() {
        let root = tmp("sysvol");
        let gpo = "{AAAAAAAA-1111-2222-3333-444444444444}";
        let groups = root.join(gpo).join("Machine/Preferences/Groups");
        fs::create_dir_all(&groups).unwrap();
        fs::write(
            groups.join("Groups.xml"),
            r#"<?xml version="1.0"?><Groups><User name="Administrator (built-in)"><Properties action="U" newName="" cpassword="j1Uyj3Vx8TY9LtLZil2uAuZkFQA/4latT76ZwgdHdhw" userName="Administrator (built-in)"/></User></Groups>"#,
        )
        .unwrap();
        // Empty cpassword (password removed) and unrelated files do not count.
        let tasks = root.join("{BBBB}").join("User/Preferences/ScheduledTasks");
        fs::create_dir_all(&tasks).unwrap();
        fs::write(tasks.join("ScheduledTasks.xml"), r#"<Task runAs="svc" cpassword="" />"#).unwrap();
        fs::write(root.join("{BBBB}").join("GPT.INI"), "cpassword=\"x\"").unwrap();

        let s = scan(&root).unwrap();
        fs::remove_dir_all(&root).unwrap();
        assert_eq!(s.files_scanned, 2);
        assert_eq!(s.gpp_passwords.len(), 1);
        let f = &s.gpp_passwords[0];
        assert_eq!(f.gpo, gpo);
        assert!(f.file.ends_with("Groups\\Groups.xml"));
        assert_eq!(f.entries, 1);
        assert_eq!(f.accounts, vec!["Administrator (built-in)"]);
        assert!(!serde_json::to_string(&s).unwrap().contains("j1Uyj3"));
    }

    #[test]
    fn missing_root_is_error() {
        assert!(scan(&tmp("missing")).is_err());
    }

    #[test]
    fn attr_needs_boundary() {
        assert_eq!(attr_values(r#"xcpassword="a" cpassword="b""#, "cpassword"), vec!["b"]);
    }
}
