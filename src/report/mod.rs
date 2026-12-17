//! Report model, shared by JSON (M2), console and HTML (M3). JSON and HTML are
//! rendered from the same [`Report`], so both always contain identical data.

pub mod console;
pub mod html;

use std::fs::File;
use std::io::{BufReader, BufWriter, Write as _};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::checks::{Category, CheckResult, Severity, Status};
use crate::config::Thresholds;
use crate::error::{AdqError, Result};
use crate::model::{AccountKind, Snapshot};

pub const REPORT_FORMAT_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Report {
    pub format_version: u32,
    pub tool_version: String,
    /// Unix seconds (UTC) of the analysis run.
    pub generated_at: i64,
    pub domain: ReportDomain,
    pub thresholds: Thresholds,
    pub summary: Summary,
    pub results: Vec<CheckResult>,
    #[serde(default)]
    pub collection_warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReportDomain {
    pub dns_name: String,
    pub netbios_name: Option<String>,
    pub sid: String,
    pub server: String,
    pub collected_at: i64,
    pub collected_as: String,
    pub domain_functional_level: Option<u32>,
    pub forest_functional_level: Option<u32>,
    pub forest_root: String,
    pub counts: ObjectCounts,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectCounts {
    pub users: usize,
    pub users_enabled: usize,
    pub computers: usize,
    pub computers_enabled: usize,
    pub domain_controllers: usize,
    pub service_accounts: usize,
    pub groups: usize,
    pub trusts: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeverityCounts {
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub info: usize,
}

impl SeverityCounts {
    fn slot(&mut self, s: Severity) -> &mut usize {
        match s {
            Severity::Critical => &mut self.critical,
            Severity::High => &mut self.high,
            Severity::Medium => &mut self.medium,
            Severity::Low => &mut self.low,
            Severity::Info => &mut self.info,
        }
    }

    pub fn get(&self, s: Severity) -> usize {
        match s {
            Severity::Critical => self.critical,
            Severity::High => self.high,
            Severity::Medium => self.medium,
            Severity::Low => self.low,
            Severity::Info => self.info,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CategoryScore {
    pub category: Category,
    pub label: String,
    /// 0–100 (100 = keine Befunde); None = keine Checks in dieser Kategorie.
    pub score: Option<u32>,
    pub checks: usize,
    pub findings: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Summary {
    pub by_severity: SeverityCounts,
    pub categories: Vec<CategoryScore>,
    /// Lowest category score.
    pub overall_score: Option<u32>,
}

/// 100 minus the penalties of all findings in the category, floored at 0.
pub fn category_score(results: &[CheckResult], cat: Category) -> Option<u32> {
    let mut any = false;
    let mut penalty = 0u32;
    // Not-applicable checks do not count as "checked" (e.g. no SDs collected).
    for r in results
        .iter()
        .filter(|r| r.category == cat && r.status != Status::NotApplicable)
    {
        any = true;
        if let (Status::Finding, Some(s)) = (r.status, r.severity) {
            penalty = penalty.saturating_add(s.penalty());
        }
    }
    any.then(|| 100u32.saturating_sub(penalty))
}

pub fn build(
    snap: &Snapshot,
    thresholds: &Thresholds,
    results: Vec<CheckResult>,
    generated_at: i64,
) -> Report {
    let mut by_severity = SeverityCounts::default();
    for r in &results {
        if let (Status::Finding, Some(s)) = (r.status, r.severity) {
            *by_severity.slot(s) += 1;
        }
    }
    let categories: Vec<CategoryScore> = Category::ALL
        .iter()
        .map(|&c| CategoryScore {
            category: c,
            label: c.label().to_owned(),
            score: category_score(&results, c),
            checks: results.iter().filter(|r| r.category == c).count(),
            findings: results
                .iter()
                .filter(|r| r.category == c && r.status == Status::Finding)
                .count(),
        })
        .collect();
    let overall_score = categories.iter().filter_map(|c| c.score).min();

    let kind_count = |k: AccountKind| snap.accounts.iter().filter(|a| a.kind == k).count();
    let enabled_count = |k: AccountKind| {
        snap.accounts
            .iter()
            .filter(|a| a.kind == k && a.is_enabled())
            .count()
    };
    let counts = ObjectCounts {
        users: kind_count(AccountKind::User),
        users_enabled: enabled_count(AccountKind::User),
        computers: kind_count(AccountKind::Computer),
        computers_enabled: enabled_count(AccountKind::Computer),
        domain_controllers: snap
            .accounts
            .iter()
            .filter(|a| a.is_domain_controller())
            .count(),
        service_accounts: kind_count(AccountKind::GroupManagedServiceAccount)
            + kind_count(AccountKind::ManagedServiceAccount)
            + kind_count(AccountKind::DelegatedManagedServiceAccount),
        // Without the forest-root groups added from the GC in a child domain.
        groups: snap
            .groups
            .iter()
            .filter(|g| snap.forest.root_domain_sid.as_ref().is_none_or(|r| !g.sid.is_in_domain(r)))
            .count(),
        trusts: snap.trusts.len(),
    };

    Report {
        format_version: REPORT_FORMAT_VERSION,
        tool_version: env!("CARGO_PKG_VERSION").to_owned(),
        generated_at,
        domain: ReportDomain {
            dns_name: snap.domain.dns_name.clone(),
            netbios_name: snap.domain.netbios_name.clone(),
            sid: snap.domain.sid.to_string(),
            server: snap.server.clone(),
            collected_at: snap.collected_at,
            collected_as: snap.collected_as.clone(),
            domain_functional_level: snap.domain.functional_level,
            forest_functional_level: snap.forest.functional_level,
            forest_root: snap.forest.root_domain_dns.clone(),
            counts,
        },
        thresholds: thresholds.clone(),
        summary: Summary {
            by_severity,
            categories,
            overall_score,
        },
        results,
        collection_warnings: snap.warnings.clone(),
    }
}

impl Report {
    pub fn save_json(&self, path: &Path) -> Result<()> {
        let mut w = BufWriter::new(File::create(path)?);
        serde_json::to_writer_pretty(&mut w, self)?;
        w.flush()?;
        Ok(())
    }

    pub fn load_json(path: &Path) -> Result<Self> {
        let r: Report = serde_json::from_reader(BufReader::new(File::open(path)?))?;
        if r.format_version > REPORT_FORMAT_VERSION {
            return Err(AdqError::Snapshot(format!(
                "Report-Formatversion {} ist neuer als unterstützt ({REPORT_FORMAT_VERSION})",
                r.format_version
            )));
        }
        Ok(r)
    }

    pub fn findings(&self) -> impl Iterator<Item = &CheckResult> {
        self.results.iter().filter(|r| r.status == Status::Finding)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::testutil::*;
    use crate::checks::{Context, registry, run_all};
    use crate::model::flags::uac;

    fn report_with_asrep() -> Report {
        let mut snap = base();
        let mut a = user("legacy", 2100);
        a.uac |= uac::DONT_REQ_PREAUTH;
        snap.accounts.push(a);
        snap.warnings.push("Testwarnung".into());
        let t = Thresholds::default();
        let results = run_all(&Context::new(&snap, &t), &registry());
        build(&snap, &t, results, NOW + 60)
    }

    #[test]
    fn summary_and_scores() {
        let r = report_with_asrep();
        assert_eq!(r.summary.by_severity.high, 1);
        assert_eq!(r.domain.counts.users, 4);
        assert_eq!(r.domain.counts.users_enabled, 2);
        assert_eq!(r.collection_warnings, vec!["Testwarnung"]);

        let kerb = r
            .summary
            .categories
            .iter()
            .find(|c| c.category == Category::KerberosDelegation)
            .unwrap();
        assert_eq!(kerb.score, Some(80));
        assert_eq!(kerb.findings, 1);
        // No ACL checks in M2 yet.
        let acl = r
            .summary
            .categories
            .iter()
            .find(|c| c.category == Category::Acl)
            .unwrap();
        assert_eq!(acl.score, None);
        assert!(r.summary.overall_score.is_some_and(|s| s <= 80));
    }

    #[test]
    fn score_floors_at_zero() {
        let r = CheckResult {
            id: "X".into(),
            title: String::new(),
            category: Category::AccountHygiene,
            status: Status::Finding,
            severity: Some(Severity::Critical),
            summary: String::new(),
            affected: vec![],
            rationale: String::new(),
            recommendation: String::new(),
            references: vec![],
        };
        let many = vec![r; 5];
        assert_eq!(category_score(&many, Category::AccountHygiene), Some(0));
    }

    #[test]
    fn json_file_roundtrip() {
        let r = report_with_asrep();
        let dir = std::env::temp_dir().join(format!("Woodpecker-report-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("r.json");
        r.save_json(&path).unwrap();
        assert_eq!(Report::load_json(&path).unwrap(), r);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("\"id\": \"KRB-003\""));
        assert!(text.contains("\"severity\": \"high\""));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
