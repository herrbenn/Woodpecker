use std::path::PathBuf;

use clap::Parser;

/// Lesender Active-Directory-Security-Quickcheck.
///
/// Ohne Argumente: Domäne des angemeldeten Benutzers, DC automatisch,
/// Kerberos mit dem aktuellen Anmeldekontext.
#[derive(Debug, Default, Parser)]
#[command(name = "Woodpecker", version)]
pub struct Cli {
    /// Pfad zur config.toml (Standard: config.toml neben der Binary, falls vorhanden)
    #[arg(long, value_name = "DATEI")]
    pub config: Option<PathBuf>,

    /// DNS-Name der Zieldomäne (Standard: Domäne des angemeldeten Benutzers)
    #[arg(long)]
    pub domain: Option<String>,

    /// Domain Controller (FQDN) statt automatischer Auswahl
    #[arg(long, value_name = "FQDN")]
    pub server: Option<String>,

    /// LDAPS (636) statt LDAP 389 mit Kerberos-Verschlüsselung
    #[arg(long)]
    pub ldaps: bool,

    /// Simple Bind über LDAPS mit interaktiver Kennwortabfrage statt Kerberos
    #[arg(long)]
    pub simple_bind: bool,

    /// Benutzer für Simple Bind (UPN oder DOMÄNE\Benutzer). Das Kennwort wird immer interaktiv abgefragt.
    #[arg(long)]
    pub user: Option<String>,

    /// TLS-Zertifikat nicht prüfen (nur für Tests)
    #[arg(long)]
    pub insecure_tls: bool,

    /// Ausgabeverzeichnis (Standard: aktuelles Verzeichnis)
    #[arg(long, short = 'o', value_name = "VERZ")]
    pub out_dir: Option<PathBuf>,

    /// Gesammelte Daten zusätzlich als Snapshot-JSON speichern (für spätere Offline-Auswertung)
    #[arg(long)]
    pub save_snapshot: bool,

    /// Keine LDAP-Abfrage: vorhandenen Snapshot offline auswerten
    #[arg(
        long,
        value_name = "DATEI",
        conflicts_with_all = ["domain", "server", "ldaps", "simple_bind", "user", "insecure_tls", "save_snapshot"]
    )]
    pub from_snapshot: Option<PathBuf>,

    /// Inaktivitätsschwelle in Tagen (überschreibt config.toml)
    #[arg(long, value_name = "TAGE")]
    pub inactive_days: Option<u32>,
}
