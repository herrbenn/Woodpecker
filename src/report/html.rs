//! Self-contained HTML report: one file, inline CSS/JS, no external resources,
//! printable. Rendered from the same [`Report`] as the JSON export.

use super::Report;
use crate::checks::{CheckResult, Severity, Status};
use crate::model::flags::functional_level_name;
use crate::model::time::{format_date, format_datetime};

/// Escapes text for HTML element content and attribute values.
pub fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            _ => o.push(c),
        }
    }
    o
}

fn sev_class(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "crit",
        Severity::High => "high",
        Severity::Medium => "med",
        Severity::Low => "low",
        Severity::Info => "info",
    }
}

fn score_class(score: u32) -> &'static str {
    match score {
        80.. => "good",
        50..=79 => "warn",
        _ => "bad",
    }
}

fn badge(s: Severity) -> String {
    format!(
        "<span class=\"badge {}\">{}</span>",
        sev_class(s),
        s.label()
    )
}

fn reference(r: &str) -> String {
    if r.starts_with("https://") {
        format!("<a href=\"{0}\" rel=\"noreferrer\">{0}</a>", esc(r))
    } else {
        esc(r)
    }
}

const CSS: &str = r#"
:root{--crit:#7f1d1d;--high:#c2410c;--med:#b45309;--low:#1d4ed8;--info:#4b5563;--good:#15803d;--warn:#b45309;--bad:#b91c1c;--line:#d1d5db;--bg:#f9fafb}
*{box-sizing:border-box}
body{font-family:"Segoe UI",Arial,sans-serif;font-size:14px;line-height:1.45;color:#111827;margin:0;background:#fff}
main{max-width:1150px;margin:0 auto;padding:24px}
header{border-bottom:3px solid #111827;margin-bottom:20px;padding-bottom:10px}
h1{font-size:24px;margin:0}
h2{font-size:18px;border-bottom:1px solid var(--line);padding-bottom:4px;margin-top:32px}
.sub{color:#4b5563;margin:4px 0 0}
table{border-collapse:collapse;width:100%}
th,td{text-align:left;vertical-align:top;padding:5px 8px;border-bottom:1px solid var(--line)}
th{background:var(--bg);font-weight:600}
table.meta th{width:220px}
.cards{display:flex;gap:10px;flex-wrap:wrap;margin:12px 0}
.card{flex:1;min-width:110px;border:1px solid var(--line);border-radius:6px;padding:10px;text-align:center}
.card .n{font-size:26px;font-weight:700}
.card.crit .n{color:var(--crit)}.card.high .n{color:var(--high)}.card.med .n{color:var(--med)}.card.low .n{color:var(--low)}.card.info .n{color:var(--info)}
.overall{font-size:40px;font-weight:700}
.overall.good,.score.good{color:var(--good)}.overall.warn,.score.warn{color:var(--warn)}.overall.bad,.score.bad{color:var(--bad)}
.bar{background:#e5e7eb;border-radius:4px;height:12px;width:100%;min-width:120px}
.bar div{height:12px;border-radius:4px}
.bar .good{background:var(--good)}.bar .warn{background:var(--warn)}.bar .bad{background:var(--bad)}
.badge{display:inline-block;min-width:68px;text-align:center;color:#fff;border-radius:4px;padding:1px 6px;font-size:12px;font-weight:600}
.badge.crit{background:var(--crit)}.badge.high{background:var(--high)}.badge.med{background:var(--med)}.badge.low{background:var(--low)}.badge.info{background:var(--info)}
details.finding{border:1px solid var(--line);border-left:6px solid var(--info);border-radius:6px;margin:10px 0;break-inside:avoid-page}
details.finding.crit{border-left-color:var(--crit)}details.finding.high{border-left-color:var(--high)}details.finding.med{border-left-color:var(--med)}details.finding.low{border-left-color:var(--low)}
details.finding>summary{cursor:pointer;padding:8px 12px;font-weight:600;list-style-position:outside}
details.finding>.body{padding:0 14px 12px}
.id{font-family:Consolas,monospace;color:#374151;margin:0 6px}
.count{color:#6b7280;font-weight:400}
.label{font-weight:600;margin:10px 0 2px}
details.objects{margin-top:10px}
details.objects>summary{cursor:pointer;font-weight:600}
details.objects td.dn{font-family:Consolas,monospace;font-size:12px;color:#4b5563;word-break:break-all}
.toolbar button{font:inherit;padding:4px 10px;margin-right:6px;border:1px solid var(--line);background:var(--bg);border-radius:4px;cursor:pointer}
.muted{color:#6b7280}
footer{margin-top:40px;border-top:1px solid var(--line);padding-top:8px;color:#6b7280;font-size:12px}
@page{size:A4;margin:15mm}
@media print{main{max-width:none;padding:0}.toolbar{display:none}a{color:inherit;text-decoration:none}h2{break-after:avoid}details.finding>summary{list-style:none}}
"#;

const SCRIPT: &str = r#"
function expandAll(open){document.querySelectorAll('details').forEach(function(d){d.open=open;});}
window.addEventListener('beforeprint',function(){expandAll(true);});
"#;

pub fn render(r: &Report) -> String {
    let d = &r.domain;
    let mut h = String::with_capacity(64 * 1024);
    let title = format!(
        "AD-Sicherheitsprüfung {} – {}",
        d.dns_name,
        format_date(d.collected_at)
    );

    h.push_str("<!DOCTYPE html>\n<html lang=\"de\">\n<head>\n<meta charset=\"utf-8\">\n");
    h.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
    h.push_str("<meta name=\"robots\" content=\"noindex\">\n");
    h.push_str(&format!("<title>{}</title>\n<style>{CSS}</style>\n</head>\n<body>\n<main>\n", esc(&title)));

    // Header
    h.push_str(&format!(
        "<header><h1>Active-Directory-Sicherheitsprüfung</h1><p class=\"sub\">{} ({}) · Datenstand {} · vertraulich</p></header>\n",
        esc(&d.dns_name),
        esc(d.netbios_name.as_deref().unwrap_or("?")),
        esc(&format_datetime(d.collected_at))
    ));

    render_summary(&mut h, r);
    render_findings(&mut h, r);
    render_other_results(&mut h, r);
    render_environment(&mut h, r);

    h.push_str(&format!(
        "<footer>Erstellt mit Woodpecker {} am {}. Rein lesende Prüfung: Es wurden keine Änderungen im Active Directory vorgenommen, keine Kennwörter ausprobiert und keine Kerberos-Tickets angefordert. Der Bericht enthält vertrauliche Informationen über die IT-Infrastruktur.</footer>\n",
        esc(&r.tool_version),
        esc(&format_datetime(r.generated_at))
    ));
    h.push_str(&format!("</main>\n<script>{SCRIPT}</script>\n</body>\n</html>\n"));
    h
}

fn render_summary(h: &mut String, r: &Report) {
    h.push_str("<section><h2>Zusammenfassung</h2>\n");
    if let Some(s) = r.summary.overall_score {
        h.push_str(&format!(
            "<p>Gesamtbewertung (schwächste Kategorie): <span class=\"overall {}\">{s}</span> / 100</p>\n",
            score_class(s)
        ));
    }
    h.push_str("<div class=\"cards\">");
    for s in Severity::ALL {
        h.push_str(&format!(
            "<div class=\"card {}\"><div class=\"n\">{}</div>{}</div>",
            sev_class(s),
            r.summary.by_severity.get(s),
            s.label()
        ));
    }
    h.push_str("</div>\n");

    h.push_str("<table><tr><th>Kategorie</th><th>Bewertung</th><th style=\"width:40%\"></th><th>Befunde</th><th>Checks</th></tr>\n");
    for c in &r.summary.categories {
        match c.score {
            Some(s) => h.push_str(&format!(
                "<tr><td>{}</td><td class=\"score {cls}\"><strong>{s}</strong></td><td><div class=\"bar\"><div class=\"{cls}\" style=\"width:{s}%\"></div></div></td><td>{}</td><td>{}</td></tr>\n",
                esc(&c.label),
                c.findings,
                c.checks,
                cls = score_class(s)
            )),
            None => h.push_str(&format!(
                "<tr><td>{}</td><td class=\"muted\">–</td><td class=\"muted\">nicht geprüft (keine Daten)</td><td>–</td><td>0</td></tr>\n",
                esc(&c.label)
            )),
        }
    }
    h.push_str("</table>\n<p class=\"muted\">Bewertung je Kategorie: 100 Punkte abzüglich 40 (Kritisch), 20 (Hoch), 10 (Mittel), 3 (Niedrig) je Befund.</p>\n");

    let findings: Vec<&CheckResult> = r.findings().collect();
    if !findings.is_empty() {
        h.push_str("<table><tr><th>Schweregrad</th><th>ID</th><th>Befund</th><th>Objekte</th></tr>\n");
        for f in &findings {
            h.push_str(&format!(
                "<tr><td>{}</td><td class=\"id\"><a href=\"#{id}\">{id}</a></td><td>{}</td><td>{}</td></tr>\n",
                f.severity.map(badge).unwrap_or_default(),
                esc(&f.title),
                f.affected.len(),
                id = esc(&f.id)
            ));
        }
        h.push_str("</table>\n");
    }
    h.push_str("</section>\n");
}

fn render_findings(h: &mut String, r: &Report) {
    h.push_str("<section><h2>Befunde</h2>\n<div class=\"toolbar\"><button type=\"button\" onclick=\"expandAll(true)\">Alle aufklappen</button><button type=\"button\" onclick=\"expandAll(false)\">Alle zuklappen</button></div>\n");
    let mut any = false;
    for f in r.findings() {
        any = true;
        let sev = f.severity.unwrap_or(Severity::Info);
        h.push_str(&format!(
            "<details class=\"finding {}\" id=\"{}\"><summary>{} <span class=\"id\">{}</span>{} <span class=\"count\">({} Objekte)</span></summary>\n<div class=\"body\">\n",
            sev_class(sev),
            esc(&f.id),
            badge(sev),
            esc(&f.id),
            esc(&f.title),
            f.affected.len()
        ));
        h.push_str(&format!("<p class=\"label\">Befund</p><p>{}</p>\n", esc(&f.summary)));
        h.push_str(&format!("<p class=\"label\">Warum ist das riskant?</p><p>{}</p>\n", esc(&f.rationale)));
        h.push_str(&format!("<p class=\"label\">Empfehlung</p><p>{}</p>\n", esc(&f.recommendation)));
        if !f.references.is_empty() {
            h.push_str("<p class=\"label\">Referenzen</p><ul>");
            for rf in &f.references {
                h.push_str(&format!("<li>{}</li>", reference(rf)));
            }
            h.push_str("</ul>\n");
        }
        if !f.affected.is_empty() {
            // Small lists open by default; long lists collapsed.
            let open = if f.affected.len() <= 10 { " open" } else { "" };
            h.push_str(&format!(
                "<details class=\"objects\"{open}><summary>Betroffene Objekte ({})</summary>\n<table><tr><th>Name</th><th>Details</th><th>Distinguished Name</th></tr>\n",
                f.affected.len()
            ));
            for a in &f.affected {
                h.push_str(&format!(
                    "<tr><td>{}</td><td>{}</td><td class=\"dn\">{}</td></tr>\n",
                    esc(&a.name),
                    esc(&a.detail),
                    esc(&a.dn)
                ));
            }
            h.push_str("</table></details>\n");
        }
        h.push_str("</div></details>\n");
    }
    if !any {
        h.push_str("<p>Keine Befunde.</p>\n");
    }
    h.push_str("</section>\n");
}

fn render_other_results(h: &mut String, r: &Report) {
    let others: Vec<&CheckResult> = r
        .results
        .iter()
        .filter(|c| c.status != Status::Finding)
        .collect();
    if others.is_empty() {
        return;
    }
    h.push_str("<section><h2>Geprüft ohne Befund</h2>\n<table><tr><th>ID</th><th>Check</th><th>Ergebnis</th></tr>\n");
    for c in others {
        let res = match c.status {
            Status::Passed => "bestanden".to_owned(),
            _ => format!("nicht anwendbar: {}", c.summary),
        };
        h.push_str(&format!(
            "<tr><td class=\"id\">{}</td><td>{}</td><td>{}</td></tr>\n",
            esc(&c.id),
            esc(&c.title),
            esc(&res)
        ));
    }
    h.push_str("</table></section>\n");
}

fn render_environment(h: &mut String, r: &Report) {
    let d = &r.domain;
    let c = &d.counts;
    let level = |l: Option<u32>| {
        l.map_or_else(|| "unbekannt".to_owned(), |l| format!("{} ({l})", functional_level_name(l)))
    };
    let t = &r.thresholds;
    h.push_str("<section><h2>Umgebung und Parameter</h2>\n<table class=\"meta\">\n");
    let rows: [(&str, String); 11] = [
        ("Domäne", format!("{} ({})", d.dns_name, d.netbios_name.as_deref().unwrap_or("?"))),
        ("Domänen-SID", d.sid.clone()),
        ("Gesamtstruktur (Root)", d.forest_root.clone()),
        ("Funktionsebene Domäne / Gesamtstruktur", format!("{} / {}", level(d.domain_functional_level), level(d.forest_functional_level))),
        ("Abgefragter Domain Controller", d.server.clone()),
        ("Erfasst als", d.collected_as.clone()),
        ("Datenstand", format_datetime(d.collected_at)),
        ("Benutzer", format!("{} (davon {} aktiviert)", c.users, c.users_enabled)),
        ("Computer", format!("{} (davon {} aktiviert, {} Domain Controller)", c.computers, c.computers_enabled, c.domain_controllers)),
        ("Gruppen / Dienstkonten / Trusts", format!("{} / {} / {}", c.groups, c.service_accounts, c.trusts)),
        ("Schwellenwerte", format!(
            "inaktiv nach {} + {} Tagen; Kennwortalter privilegiert {} Tage; krbtgt {} Tage; Sicherung {} Tage",
            t.inactive_days, t.replication_slack_days, t.privileged_password_max_age_days, t.krbtgt_password_max_age_days,
            t.backup_max_age_days
        )),
    ];
    for (k, v) in rows {
        h.push_str(&format!("<tr><th>{}</th><td>{}</td></tr>\n", esc(k), esc(&v)));
    }
    h.push_str("</table>\n");
    if !r.collection_warnings.is_empty() {
        h.push_str("<p class=\"label\">Hinweise zur Datenerfassung</p><ul>");
        for w in &r.collection_warnings {
            h.push_str(&format!("<li>{}</li>", esc(w)));
        }
        h.push_str("</ul>\n");
    }
    h.push_str("</section>\n");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::testutil::*;
    use crate::checks::{Context, registry, run_all};
    use crate::config::Thresholds;
    use crate::model::flags::uac;

    fn sample() -> Report {
        let mut snap = base();
        let mut a = user("<script>alert(1)</script>", 2100);
        a.uac |= uac::DONT_REQ_PREAUTH;
        snap.accounts.push(a);
        snap.domain.machine_account_quota = Some(10);
        snap.warnings.push("Warnung & Hinweis".into());
        let t = Thresholds::default();
        let results = run_all(&Context::new(&snap, &t), &registry());
        super::super::build(&snap, &t, results, NOW + 60)
    }

    #[test]
    fn escaping() {
        assert_eq!(esc("a<b>&\"c'"), "a&lt;b&gt;&amp;&quot;c&#39;");
    }

    #[test]
    fn report_is_self_contained_and_escaped() {
        let html = render(&sample());
        assert!(html.starts_with("<!DOCTYPE html>"));
        assert!(html.contains("lang=\"de\""));
        // No external resources.
        assert!(!html.contains("<script src"));
        assert!(!html.contains("<link"));
        assert!(!html.contains("@import"));
        // Untrusted AD data is escaped.
        assert!(!html.contains("<script>alert(1)"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(html.contains("Warnung &amp; Hinweis"));
    }

    #[test]
    fn report_structure() {
        let r = sample();
        let html = render(&r);
        for f in r.findings() {
            assert!(html.contains(&format!("id=\"{}\"", f.id)), "{} fehlt", f.id);
        }
        // Findings sorted: KRB-003 (Hoch) before DOM-003 (Mittel).
        let krb = html.find("id=\"KRB-003\"").unwrap();
        let dom = html.find("id=\"DOM-003\"").unwrap();
        assert!(krb < dom);
        assert!(html.contains("Geprüft ohne Befund"));
        assert!(html.contains("nicht geprüft (keine Daten)")); // ACL: fixture has no SDs
        assert!(html.contains("beforeprint"));
        assert!(html.ends_with("</html>\n"));
    }
}
