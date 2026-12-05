//! Offline tool for the firewall executor's profile file. Never runs iptables.
//!
//! ```text
//! phantom-firewall-profiles validate <config.json>
//! phantom-firewall-profiles plan <config.json> <asset_id> <profile_id> <version>
//! phantom-firewall-profiles db-rows <config.json>
//! ```
//!
//! `validate` loads the file exactly as the worker does (including the
//! permission check), reports required profiles that are missing, and plans every
//! profile for every compatible asset. `plan` prints the iptables rules one
//! action would install. `db-rows` prints the `firewall_profiles` rows the file
//! implies, as JSON, for review (decision D5); it writes nothing.

use std::path::Path;
use std::process::ExitCode;

use phantom_firewall_executor::ExecutorConfig;
use phantom_firewall_executor::iptables::{DISPATCH, HOOK, plan};

fn usage() -> ExitCode {
    eprintln!(
        "usage:\n  phantom-firewall-profiles validate <config.json>\n  phantom-firewall-profiles plan <config.json> <asset_id> <profile_id> <version>\n  phantom-firewall-profiles db-rows <config.json>"
    );
    ExitCode::from(2)
}

fn load(path: &str) -> Result<ExecutorConfig, ExitCode> {
    ExecutorConfig::load(Path::new(path)).map_err(|e| {
        eprintln!("error: {e}");
        ExitCode::FAILURE
    })
}

fn print_plan(
    cfg: &ExecutorConfig,
    asset: &str,
    profile: &str,
    version: i32,
) -> Result<(), String> {
    let p = plan(cfg, asset, profile, version)?;
    println!("# {profile} v{version} on {asset} ({})", p.address);
    println!("#   hook: iptables -I {HOOK} <after BlackSpider's BS_EGRESS_* jumps> -j {DISPATCH}");
    println!("#   chain: {}_A or {}_B (generation swap)", p.base, p.base);
    for r in &p.rules {
        println!("iptables -A {}_<gen> {}", p.base, r.join(" "));
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["validate", path] => {
            let cfg = match load(path) {
                Ok(c) => c,
                Err(code) => return code,
            };
            let mut failed = false;
            let missing = cfg.missing_required_profiles();
            if missing.is_empty() {
                println!("ok    required profiles present: baseline, isolate-host, expose-decoy");
            } else {
                println!("FAIL  required profiles missing: {}", missing.join(", "));
                failed = true;
            }
            println!(
                "ok    {} telemetry path(s) exempted in every profile",
                cfg.telemetry.len()
            );
            for (asset_id, asset) in &cfg.assets {
                for p in cfg
                    .profiles
                    .iter()
                    .filter(|p| p.target_kind == asset.target_kind)
                {
                    match plan(&cfg, asset_id, &p.id, p.version) {
                        Ok(pl) => println!(
                            "ok    {} v{} on {asset_id}: {} rules",
                            p.id,
                            p.version,
                            pl.rules.len()
                        ),
                        Err(e) => println!(
                            "note  {} v{} on {asset_id}: not executable here: {e}",
                            p.id, p.version
                        ),
                    }
                }
            }
            if failed {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            }
        }
        ["plan", path, asset, profile, version] => {
            let Ok(version) = version.parse::<i32>() else {
                eprintln!("error: version must be an integer");
                return ExitCode::from(2);
            };
            let cfg = match load(path) {
                Ok(c) => c,
                Err(code) => return code,
            };
            match print_plan(&cfg, asset, profile, version) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        ["db-rows", path] => {
            let cfg = match load(path) {
                Ok(c) => c,
                Err(code) => return code,
            };
            match serde_json::to_string_pretty(&cfg.db_rows()) {
                Ok(s) => {
                    println!("{s}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        _ => usage(),
    }
}
