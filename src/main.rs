use std::io::IsTerminal as _;
use std::process::ExitCode;

use anyhow::Context as _;
use clap::Parser as _;

use woodpecker::app;
use woodpecker::checks::{self, Context};
use woodpecker::cli::Cli;
use woodpecker::config::{self, Settings};
use woodpecker::model::Snapshot;
use woodpecker::model::time::now_unix;
use woodpecker::report;

fn main() -> ExitCode {
    let code = match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Fehler: {e:#}");
            ExitCode::FAILURE
        }
    };
    // Double-click start (no arguments, interactive console): keep the window
    // open so the result is readable. Scripts redirect stdin and are not affected.
    // shortcut: a bare `Woodpecker` in a terminal also waits for Enter; detecting the
    // Explorer launch exactly needs GetConsoleProcessList (unsafe FFI, forbidden here).
    if std::env::args_os().len() == 1 && std::io::stdin().is_terminal() {
        eprintln!();
        eprintln!("Enter drücken zum Beenden …");
        let _ = std::io::stdin().read_line(&mut String::new());
    }
    code
}

fn run() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let (file_cfg, cfg_path) = config::load(cli.config.as_deref())?;
    if let Some(p) = &cfg_path {
        eprintln!("Konfiguration: {}", p.display());
    }
    let settings = Settings::merge(&cli, file_cfg)?;
    let mut progress = |msg: &str| eprintln!("{msg}");

    let snapshot = match &cli.from_snapshot {
        Some(path) => {
            progress(&format!("Lese Snapshot {}", path.display()));
            Snapshot::load(path).with_context(|| format!("Snapshot {}", path.display()))?
        }
        None => {
            if settings.insecure_tls {
                eprintln!("WARNUNG: TLS-Zertifikatsprüfung ist deaktiviert (--insecure-tls).");
            }
            app::collect_live(&settings, &mut progress)?
        }
    };

    std::fs::create_dir_all(&settings.output_dir)
        .with_context(|| format!("Ausgabeverzeichnis {}", settings.output_dir.display()))?;
    if settings.save_snapshot && cli.from_snapshot.is_none() {
        let path = app::output_path(&settings.output_dir, &snapshot, "snapshot.json");
        snapshot
            .save(&path)
            .with_context(|| format!("Snapshot schreiben nach {}", path.display()))?;
        eprintln!("Snapshot gespeichert: {}", path.display());
    }

    progress("Führe Checks aus …");
    let registry = checks::registry();
    let ctx = Context::new(&snapshot, &settings.thresholds);
    let results = checks::run_all(&ctx, &registry);
    let rep = report::build(&snapshot, &settings.thresholds, results, now_unix());

    let json_path = app::output_path(&settings.output_dir, &snapshot, "json");
    rep.save_json(&json_path)
        .with_context(|| format!("Report schreiben nach {}", json_path.display()))?;

    let html_path = app::output_path(&settings.output_dir, &snapshot, "html");
    std::fs::write(&html_path, report::html::render(&rep))
        .with_context(|| format!("Report schreiben nach {}", html_path.display()))?;

    report::console::print(&rep);
    println!();
    println!("HTML-Report: {}", html_path.display());
    println!("JSON-Report: {}", json_path.display());
    println!("Beide Dateien enthalten vertrauliche Kundendaten.");
    Ok(())
}
