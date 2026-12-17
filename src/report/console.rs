//! Short console summary ("Kurzfazit").

use super::Report;
use crate::checks::Severity;
use crate::model::flags::functional_level_name;
use crate::model::time::format_datetime;

pub fn print(r: &Report) {
    let d = &r.domain;
    let level = |l: Option<u32>| l.map_or("unbekannt", functional_level_name);
    let c = &d.counts;

    println!();
    println!("== Woodpecker {} – {} ==", r.tool_version, d.dns_name);
    println!(
        "NetBIOS: {}   DC: {}   Erfasst: {}   als: {}",
        d.netbios_name.as_deref().unwrap_or("?"),
        d.server,
        format_datetime(d.collected_at),
        d.collected_as
    );
    println!(
        "Funktionsebene Domäne/Forest: {} / {}",
        level(d.domain_functional_level),
        level(d.forest_functional_level)
    );
    println!(
        "Benutzer {} ({} aktiv) | Computer {} ({} aktiv, {} DCs) | Dienstkonten {} | Gruppen {} | Trusts {}",
        c.users,
        c.users_enabled,
        c.computers,
        c.computers_enabled,
        c.domain_controllers,
        c.service_accounts,
        c.groups,
        c.trusts
    );

    println!();
    println!("Bewertung je Kategorie (100 = keine Befunde):");
    for cat in &r.summary.categories {
        match cat.score {
            Some(s) => println!(
                "  {:<26} {:>3}   ({} Befunde / {} Checks)",
                cat.label, s, cat.findings, cat.checks
            ),
            None => println!("  {:<26}   –   (nicht geprüft, keine Daten)", cat.label),
        }
    }

    let sev = &r.summary.by_severity;
    println!();
    println!(
        "Befunde: {} Kritisch, {} Hoch, {} Mittel, {} Niedrig, {} Info",
        sev.get(Severity::Critical),
        sev.get(Severity::High),
        sev.get(Severity::Medium),
        sev.get(Severity::Low),
        sev.get(Severity::Info)
    );
    for f in r.findings() {
        let label = f.severity.map_or("?", Severity::label);
        println!(
            "  [{label:<8}] {:<9} {} ({} Objekte)",
            f.id,
            f.title,
            f.affected.len()
        );
    }
    if !r.collection_warnings.is_empty() {
        println!();
        println!("Hinweise zur Datenerfassung ({}):", r.collection_warnings.len());
        for w in &r.collection_warnings {
            println!("  - {w}");
        }
    }
}
