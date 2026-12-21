//! Whitelisted settings from GPO policy files (GptTmpl.inf, audit.csv, GPP
//! Groups.xml / FolderOptions.xml) for GPO-013..GPO-018. Only derived values
//! are stored (audit flags, group names/members, a few registry values).

use crate::model::{GpoSettings, GroupAdd, Sysvol};

/// Lower-case file names handled here (in addition to groups.xml).
pub const POLICY_FILES: &[&str] = &["gpttmpl.inf", "audit.csv", "folderoptions.xml"];

const REG_REFUSE: &str = "machine\\system\\currentcontrolset\\services\\netlogon\\parameters\\refusepasswordchange";
const REG_SESSION: &str = "machine\\system\\currentcontrolset\\services\\lanmanserver\\defaultsecurity\\srvsvcsessioninfo";
const WATCHED_RIGHTS: &[&str] = &[
    "seloaddriverprivilege",
    "setcbprivilege",
    "sedebugprivilege",
    "serestoreprivilege",
    "sebackupprivilege",
    "setakeownershipprivilege",
    "secreatetokenprivilege",
    "seimpersonateprivilege",
    "seassignprimarytokenprivilege",
    "sesecurityprivilege",
    "semanagevolumeprivilege",
    "seinteractivelogonright",
    "seremoteinteractivelogonright",
    "setrustedcredmanaccessprivilege",
];

/// UTF-16 (with BOM, as written by the security editor) or UTF-8.
pub fn decode(bytes: &[u8]) -> String {
    let utf16 = |b: &[u8], le: bool| {
        let units: Vec<u16> = b
            .chunks_exact(2)
            .map(|c| if le { u16::from_le_bytes([c[0], c[1]]) } else { u16::from_be_bytes([c[0], c[1]]) })
            .collect();
        String::from_utf16_lossy(&units)
    };
    match bytes {
        [0xFF, 0xFE, rest @ ..] => utf16(rest, true),
        [0xFE, 0xFF, rest @ ..] => utf16(rest, false),
        [0xEF, 0xBB, 0xBF, rest @ ..] => String::from_utf8_lossy(rest).into_owned(),
        _ => String::from_utf8_lossy(bytes).into_owned(),
    }
}

fn gpo_entry<'a>(out: &'a mut Sysvol, gpo: &str) -> &'a mut GpoSettings {
    let i = out.gpo_settings.iter().position(|g| g.gpo == gpo).unwrap_or_else(|| {
        out.gpo_settings.push(GpoSettings { gpo: gpo.to_owned(), ..Default::default() });
        out.gpo_settings.len() - 1
    });
    &mut out.gpo_settings[i]
}

/// `rel` = path relative to Policies, `name` = lower-case file name.
pub fn policy_file(out: &mut Sysvol, rel: &str, name: &str, bytes: &[u8]) {
    // Machine settings only: user-side GptTmpl/audit files do not exist, and
    // the checks are about computers.
    let gpo = rel.split('\\').next().unwrap_or_default();
    let text = decode(bytes);
    let g = gpo_entry(out, gpo);
    match name {
        "gpttmpl.inf" => gpttmpl(g, &text),
        "audit.csv" => audit_csv(g, &text),
        _ => folder_options(g, &text),
    }
}

fn gpttmpl(g: &mut GpoSettings, text: &str) {
    let mut section = String::new();
    for line in text.lines() {
        let line = line.trim().trim_start_matches('\u{feff}');
        if let Some(s) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            section = s.trim().to_ascii_lowercase();
            continue;
        }
        let Some((k, v)) = line.split_once('=') else { continue };
        let (k, v) = (k.trim(), v.trim());
        let kl = k.to_ascii_lowercase();
        match section.as_str() {
            "event audit" => {
                if let Ok(n) = v.parse::<u32>() {
                    g.event_audit.push((k.to_owned(), n));
                }
            }
            "registry values" => {
                let kl = kl.trim_matches('"');
                if kl == REG_REFUSE || kl == REG_SESSION {
                    g.registry.push((kl.to_owned(), v.chars().take(200).collect()));
                }
            }
            "privilege rights" if WATCHED_RIGHTS.contains(&kl.as_str()) => {
                g.privileges.push((k.to_owned(), principals(v)));
            }
            "group membership" => {
                if let Some(group) = kl.strip_suffix("__members") {
                    let group = k[..group.len()].trim_start_matches('*').to_owned();
                    g.group_adds.push(GroupAdd { group, members: principals(v), source: "GptTmpl.inf".into() });
                }
            }
            _ => {}
        }
    }
}

fn principals(v: &str) -> Vec<String> {
    v.split(',').map(|p| p.trim().trim_start_matches('*').to_owned()).filter(|p| !p.is_empty()).collect()
}

/// Columns: Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion
/// Setting,Exclusion Setting,Setting Value. Fixed positions: the header is
/// not localized.
fn audit_csv(g: &mut GpoSettings, text: &str) {
    for line in text.lines().skip(1) {
        let cols: Vec<&str> = line.split(',').collect();
        if cols.len() < 7 {
            continue;
        }
        let guid = cols[3].trim();
        if let (true, Ok(v)) = (guid.starts_with('{'), cols[6].trim().parse::<u32>()) {
            g.advanced_audit.push((guid.to_ascii_uppercase(), v));
        }
    }
}

/// `<Properties … fileExtension="vbs" applicationPath="…\notepad.exe" …>`
fn folder_options(g: &mut GpoSettings, text: &str) {
    for tag in text.split("<Properties ").skip(1) {
        let tag = &tag[..tag.find('>').unwrap_or(tag.len())];
        let (ext, app) = (attr(tag, "fileExtension"), attr(tag, "applicationPath"));
        let deleted = attr(tag, "action").is_some_and(|a| a.eq_ignore_ascii_case("D"));
        if let (Some(ext), Some(app), false) = (ext, app, deleted) {
            if app.to_ascii_lowercase().contains("notepad") {
                g.notepad_extensions.push(ext.trim_start_matches('.').to_ascii_lowercase());
            }
        }
    }
}

/// GPP Groups.xml: `<Group …><Properties groupSid="…" groupName="…"/><Members><Member name=".." action="ADD" sid=".."/>`.
/// Machine side only.
pub fn groups_xml(out: &mut Sysvol, rel: &str, text: &str) {
    if !rel.split('\\').nth(1).is_some_and(|p| p.eq_ignore_ascii_case("machine")) {
        return;
    }
    let mut adds = Vec::new();
    for chunk in text.split("<Group ").skip(1) {
        let group = attr(chunk, "groupSid")
            .filter(|s| !s.is_empty())
            .or_else(|| attr(chunk, "groupName"))
            .or_else(|| attr(chunk, "name"))
            .unwrap_or_default();
        let members: Vec<String> = chunk
            .split("<Member ")
            .skip(1)
            .filter_map(|m| {
                let m = &m[..m.find('>').unwrap_or(m.len())];
                if !attr(m, "action").is_none_or(|a| a.eq_ignore_ascii_case("ADD")) {
                    return None;
                }
                attr(m, "sid").filter(|s| !s.is_empty()).or_else(|| attr(m, "name")).map(str::to_owned)
            })
            .collect();
        if !group.is_empty() && !members.is_empty() {
            adds.push(GroupAdd { group: group.to_owned(), members, source: "Groups.xml".into() });
        }
    }
    if !adds.is_empty() {
        let gpo = rel.split('\\').next().unwrap_or_default();
        gpo_entry(out, gpo).group_adds.extend(adds);
    }
}

/// First `name="…"` in `s` whose name is not the tail of a longer one.
fn attr<'a>(s: &'a str, name: &str) -> Option<&'a str> {
    let needle = format!("{name}=\"");
    s.match_indices(needle.as_str()).find_map(|(i, _)| {
        if s[..i].chars().next_back().is_some_and(|c| c.is_alphanumeric() || c == '_') {
            return None;
        }
        let rest = &s[i + needle.len()..];
        rest.find('"').map(|e| &rest[..e])
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utf16(s: &str) -> Vec<u8> {
        let mut v = vec![0xFF, 0xFE];
        v.extend(s.encode_utf16().flat_map(u16::to_le_bytes));
        v
    }

    #[test]
    fn parses_gpttmpl_utf16() {
        let inf = "[Unicode]\r\nUnicode=yes\r\n[Event Audit]\r\nAuditLogonEvents = 3\r\n\
            [Registry Values]\r\nMACHINE\\System\\CurrentControlSet\\Services\\Netlogon\\Parameters\\RefusePasswordChange=4,1\r\n\
            MACHINE\\Software\\Other=4,5\r\n\
            [Privilege Rights]\r\nSeDebugPrivilege = *S-1-1-0,*S-1-5-32-544\r\nSeShutdownPrivilege = *S-1-1-0\r\n\
            [Group Membership]\r\n*S-1-5-32-544__Members = *S-1-5-11\r\n*S-1-5-32-544__Memberof =\r\n";
        let mut out = Sysvol::default();
        policy_file(&mut out, "{G}\\MACHINE\\Microsoft\\Windows NT\\SecEdit\\GptTmpl.inf", "gpttmpl.inf", &utf16(inf));
        let g = &out.gpo_settings[0];
        assert_eq!(g.gpo, "{G}");
        assert_eq!(g.event_audit, vec![("AuditLogonEvents".to_owned(), 3)]);
        assert_eq!(g.registry.len(), 1);
        assert_eq!(g.registry[0].1, "4,1");
        assert_eq!(g.privileges, vec![("SeDebugPrivilege".to_owned(), vec!["S-1-1-0".to_owned(), "S-1-5-32-544".to_owned()])]);
        assert_eq!(g.group_adds[0].group, "S-1-5-32-544");
        assert_eq!(g.group_adds[0].members, vec!["S-1-5-11"]);
    }

    #[test]
    fn parses_audit_csv_and_folder_options() {
        let csv = "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value\r\n\
            ,System,Logon,{0cce9215-69ae-11d9-bed3-505054503030},Success and Failure,,3\r\n";
        let mut out = Sysvol::default();
        policy_file(&mut out, "{G}\\Machine\\Microsoft\\Windows NT\\Audit\\audit.csv", "audit.csv", csv.as_bytes());
        assert_eq!(out.gpo_settings[0].advanced_audit, vec![("{0CCE9215-69AE-11D9-BED3-505054503030}".to_owned(), 3)]);
        let xml = r#"<FolderOptions><OpenWith name=".vbs"><Properties action="U" fileExtension="VBS" applicationPath="C:\Windows\notepad.exe" default="1"/></OpenWith><OpenWith><Properties action="U" fileExtension="js" applicationPath="C:\x\wscript.exe"/></OpenWith></FolderOptions>"#;
        policy_file(&mut out, "{G}\\User\\Preferences\\FolderOptions\\FolderOptions.xml", "folderoptions.xml", xml.as_bytes());
        assert_eq!(out.gpo_settings[0].notepad_extensions, vec!["vbs"]);
    }

    #[test]
    fn parses_groups_xml_adds_only() {
        let xml = r#"<Groups><Group name="Administrators (built-in)"><Properties action="U" groupName="Administrators (built-in)" groupSid="S-1-5-32-544"><Members><Member name="CORP\Domain Users" action="ADD" sid="S-1-5-21-1-2-3-513"/><Member name="CORP\x" action="REMOVE" sid="S-1-5-21-1-2-3-9"/></Members></Properties></Group></Groups>"#;
        let mut out = Sysvol::default();
        groups_xml(&mut out, "{G}\\Machine\\Preferences\\Groups\\Groups.xml", xml);
        assert_eq!(out.gpo_settings[0].group_adds[0].group, "S-1-5-32-544");
        assert_eq!(out.gpo_settings[0].group_adds[0].members, vec!["S-1-5-21-1-2-3-513"]);
        groups_xml(&mut out, "{H}\\User\\Preferences\\Groups\\Groups.xml", xml);
        assert_eq!(out.gpo_settings.len(), 1);
    }

    #[test]
    fn groups_xml_folder_case_is_ignored() {
        let xml = r#"<Group name="x"><Properties groupSid="S-1-5-32-544"><Members><Member name="Everyone" action="ADD" sid="S-1-1-0"/></Members></Properties></Group>"#;
        let mut lower = Sysvol::default();
        groups_xml(&mut lower, r"{A}\MACHINE\Preferences\Groups\Groups.xml", xml);
        let mut user = Sysvol::default();
        groups_xml(&mut user, r"{A}\User\Preferences\Groups\Groups.xml", xml);
        assert_eq!((lower.gpo_settings.len(), user.gpo_settings.len()), (1, 0));
    }
}
