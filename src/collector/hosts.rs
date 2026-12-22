//! Facts that are not in AD or SYSVOL policy files: settings read from each DC
//! (remote registry, print spooler pipe, kernel file date) and the file
//! permissions of SYSVOL scripts. Read-only; uses the Windows logon session.
//!
//! `unsafe` is forbidden, so the remote registry and ACLs are read with the
//! Windows tools `reg.exe` and PowerShell, always by their System32 path.

use std::fs;
use std::io;
use std::path::PathBuf;
use std::process::Command;
use std::time::UNIX_EPOCH;

use crate::model::Bytes;
use crate::model::misc::{DcHost, RegValue};

pub const CURRENT_VERSION: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
pub const SCHANNEL: &str = r"SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols";
pub const LANMAN: &str = r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters";
pub const MRXSMB10: &str = r"SYSTEM\CurrentControlSet\Services\mrxsmb10";
pub const NETBT: &str = r"SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces";
pub const DNS_ZONES: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\DNS Server\Zones";

/// `RegValue::data` of a key that exists but could not be read (empty name).
pub const UNREADABLE: &str = "unreadable";

/// (key, value name or None for all, recursive)
const QUERIES: &[(&str, Option<&str>, bool)] = &[
    (CURRENT_VERSION, Some("CurrentBuildNumber"), false),
    (CURRENT_VERSION, Some("UBR"), false),
    (SCHANNEL, None, true),
    (LANMAN, Some("SMB1"), false),
    (MRXSMB10, Some("Start"), false),
    (NETBT, Some("NetbiosOptions"), true),
    (DNS_ZONES, Some("SecureSecondaries"), true),
];

fn system32(tool: &str) -> PathBuf {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    PathBuf::from(root).join("System32").join(tool)
}

/// `host` must already be validated as a DNS name of the domain.
pub fn dc(host: &str) -> DcHost {
    let registry = reg_query(host, CURRENT_VERSION, Some("CurrentBuildNumber"), false).map(|_| {
        QUERIES
            .iter()
            .flat_map(|&(k, v, rec)| {
                reg_query(host, k, v, rec).unwrap_or_else(|| {
                    // reg.exe fails alike for "absent" and "denied" (messages are localized).
                    // shortcut: reg.exe may skip a denied subkey and still succeed; checking that needs a real DC.
                    if reg_raw(host, k, None, rec).is_some() || key_exists(host, k) == Some(false) {
                        Vec::new()
                    } else {
                        vec![RegValue { key: k.to_owned(), name: String::new(), data: UNREADABLE.to_owned() }]
                    }
                })
            })
            .collect()
    });
    let kernel_date = fs::metadata(format!(r"\\{host}\ADMIN$\System32\ntoskrnl.exe"))
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .and_then(|d| i64::try_from(d.as_secs()).ok());
    DcHost { host: host.to_owned(), spooler: spooler(host), kernel_date, registry }
}

/// Opening the spooler's named pipe tells whether the service runs.
fn spooler(host: &str) -> Option<bool> {
    match fs::File::open(format!(r"\\{host}\pipe\spoolss")) {
        Ok(_) => Some(true),
        // 231 = all pipe instances busy, so the pipe exists.
        Err(e) if e.raw_os_error() == Some(231) || e.kind() == io::ErrorKind::PermissionDenied => Some(true),
        // 2 = file not found: host reachable, no spooler pipe.
        Err(e) if e.raw_os_error() == Some(2) => Some(false),
        Err(_) => None,
    }
}

fn reg_query(host: &str, key: &str, value: Option<&str>, recursive: bool) -> Option<Vec<RegValue>> {
    reg_raw(host, key, value, recursive).map(|t| parse_reg(&t))
}

/// Whether a key exists, asked via its parent; None = cannot tell.
fn key_exists(host: &str, key: &str) -> Option<bool> {
    if reg_raw(host, key, None, false).is_some() {
        return Some(true);
    }
    let (parent, child) = key.rsplit_once('\\')?;
    match reg_raw(host, parent, None, false) {
        // Listed but not readable = unknown.
        Some(list) => (!has_subkey(&list, child)).then_some(false),
        None => key_exists(host, parent).filter(|&e| !e),
    }
}

fn has_subkey(listing: &str, child: &str) -> bool {
    listing
        .lines()
        .filter_map(|l| l.trim_end().rsplit_once('\\'))
        .any(|(head, name)| head.starts_with("HKEY_") && name.eq_ignore_ascii_case(child))
}

fn reg_raw(host: &str, key: &str, value: Option<&str>, recursive: bool) -> Option<String> {
    let mut cmd = Command::new(system32("reg.exe"));
    cmd.arg("query").arg(format!(r"\\{host}\HKLM\{key}"));
    if let Some(v) = value {
        cmd.args(["/v", v]);
    }
    if recursive {
        cmd.arg("/s");
    }
    let out = cmd.output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

/// `reg query` output: a key line, then "    name    REG_TYPE    data" lines.
fn parse_reg(text: &str) -> Vec<RegValue> {
    let mut key = String::new();
    let mut out = Vec::new();
    for line in text.lines() {
        if let Some(k) = line.strip_prefix(r"HKEY_LOCAL_MACHINE\") {
            key = k.trim_end().to_owned();
        } else if let Some(rest) = line.strip_prefix("    ") {
            let mut parts = rest.split("    ");
            if let (Some(name), Some(kind), Some(data)) = (parts.next(), parts.next(), parts.next())
                && kind.starts_with("REG_")
            {
                out.push(RegValue { key: key.clone(), name: name.to_owned(), data: data.trim().to_owned() });
            }
        }
    }
    out
}

/// Scripts and program files in SYSVOL with their security descriptors.
const ACL_SCRIPT: &str = r"
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$roots = (Join-Path $env:WP_ROOT 'scripts'), (Join-Path $env:WP_ROOT 'Policies')
$items = @(Get-Item -LiteralPath $roots[0] -ErrorAction SilentlyContinue)
$items += Get-ChildItem -LiteralPath $roots -Recurse -File -Force -ErrorAction SilentlyContinue -ErrorVariable failed |
  Where-Object { $_.Extension -match '^\.(bat|cmd|ps1|psm1|vbs|kix|exe|dll|msi)$' }
foreach ($i in $items) {
  try {
    $sd = (Get-Acl -LiteralPath $i.FullName -ErrorAction Stop).GetSecurityDescriptorBinaryForm()
    '{0}|{1}' -f $i.FullName, ([BitConverter]::ToString($sd) -replace '-')
  } catch { '{0}|' -f $i.FullName }
}
# An empty descriptor marks an unreadable item; the check must not pass then.
foreach ($e in $failed) { '{0}|' -f $e.TargetObject }
";

pub fn sysvol_acls(root: &str) -> io::Result<Vec<(String, Bytes)>> {
    let out = Command::new(system32(r"WindowsPowerShell\v1.0\powershell.exe"))
        .args(["-NoProfile", "-NonInteractive", "-Command", ACL_SCRIPT])
        // The path goes through the environment, never into the script text.
        .env("WP_ROOT", root)
        .env_remove("PSModulePath")
        .output()?;
    let list = parse_acls(&String::from_utf8_lossy(&out.stdout), root);
    if list.is_empty() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(io::Error::other(err.lines().next().unwrap_or("keine Dateien gelesen").to_owned()));
    }
    Ok(list)
}

fn parse_acls(text: &str, root: &str) -> Vec<(String, Bytes)> {
    text.lines()
        .filter_map(|l| {
            let (path, hex) = l.trim().rsplit_once('|')?;
            let sd = Bytes::from_hex(hex).unwrap_or(Bytes(Vec::new()));
            Some((path.strip_prefix(root).unwrap_or(path).trim_start_matches('\\').to_owned(), sd))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_reg_and_acl_output() {
        let text = "\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\X\\Server\r\n    Enabled    REG_DWORD    0x0\r\n\r\nEnd of search: 1 match(es) found.\r\n";
        let v = parse_reg(text);
        assert_eq!(v, vec![RegValue { key: r"SYSTEM\X\Server".into(), name: "Enabled".into(), data: "0x0".into() }]);

        let lines = "\\\\dc\\SYSVOL\\d\\scripts\\a.bat|01AB\r\n\\\\dc\\SYSVOL\\d\\scripts\\locked.bat|\r\n";
        let acls = parse_acls(lines, r"\\dc\SYSVOL\d");
        assert_eq!(
            acls,
            vec![(r"scripts\a.bat".to_owned(), Bytes(vec![1, 0xab])), (r"scripts\locked.bat".to_owned(), Bytes(vec![]))]
        );
    }
}
