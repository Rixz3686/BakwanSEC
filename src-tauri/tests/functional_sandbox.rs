use bakwansec_lib::collectors::{
    ai_tools, cleaner, debloat, device, firewall, inventory, memory, network, network_tools,
    optimize, persistence, policies, posture, processes, services, system_tweaks,
};
use bakwansec_lib::db::Database;
use bakwansec_lib::engine::orphan::run_audit_scan;
use bakwansec_lib::os::windows::WindowsPermissionProvider;
use std::fs;
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

struct SandboxDir(PathBuf);

impl SandboxDir {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("bakwansec_{prefix}_{nanos}"));
        fs::create_dir_all(&dir).expect("create sandbox dir");
        Self(dir)
    }
}

impl Drop for SandboxDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn sandbox_sqlite_db_and_audit_scan() {
    let sandbox = SandboxDir::new("db_audit");
    let db_path = sandbox.0.join("sandbox.db");
    let db = Database::open(&db_path).expect("open sandbox sqlite db");
    let provider = WindowsPermissionProvider;

    let report = run_audit_scan(&db, &provider).expect("run_audit_scan");
    let perms = db.list_permissions().expect("list_permissions");
    let logs = db.list_audit_logs(100).expect("list_audit_logs");
    let settings = db.get_all_settings().expect("get_all_settings");
    let incidents = db.list_incidents().expect("list_incidents");
    let mem_snap = memory::get_memory_snapshot(&db, false);

    assert!(settings.default_ttl_minutes > 0);
    assert!(mem_snap.physical_total_bytes > 0);
    println!(
        "[SANDBOX DB] scan_discovered={}, perms={}, logs={}, incidents={}, mem_used_pct={}%",
        report.len(),
        perms.len(),
        logs.len(),
        incidents.len(),
        mem_snap.physical_percent
    );
}

#[test]
fn functional_live_telemetry_and_device_cache() {
    let m1 = device::get_live_system_metrics();
    thread::sleep(Duration::from_millis(200));
    let m2 = device::get_live_system_metrics();

    assert!((0.0..=100.0).contains(&m2.cpu_usage_pct));
    assert!((0.0..=100.0).contains(&m2.ram_usage_pct));
    assert!((0.0..=100.0).contains(&m2.disk_usage_pct));
    assert!(m2.ram_total_gb > 0.0);
    assert!(m2.net_up_mbps >= 0.0);
    assert!(m2.net_down_mbps >= 0.0);
    assert!(m2.uptime_seconds >= m1.uptime_seconds);

    let t1 = Instant::now();
    let d1 = device::get_device_details();
    let d1_ms = t1.elapsed().as_millis();

    let t2 = Instant::now();
    let d2 = device::get_device_details();
    let d2_ms = t2.elapsed().as_millis();

    assert!(!d1.hostname.is_empty());
    assert!(!d1.cpu_brand.is_empty());
    assert!(d1.cpu_cores > 0);
    assert!(d1.total_memory_mb > 0);
    assert_eq!(d1.hostname, d2.hostname);
    assert!(
        d2_ms < 50,
        "cached get_device_details took {d2_ms}ms (expected < 50ms)"
    );
    println!(
        "[TELEMETRY] cpu={:.1}%, ram={:.1}/{:.1}GB, disk={:.1}%, gpus={}, storage={}, bat_present={}, bat_design={:?}, bat_full={:?}, bat_health={:?}, bat_chem={}, bat_cycles={:?}, bat_status={}, d1={}ms, d2_cached={}ms",
        m2.cpu_usage_pct,
        m2.ram_used_gb,
        m2.ram_total_gb,
        m2.disk_usage_pct,
        d1.gpus.len(),
        d1.storage.len(),
        d1.battery.present,
        d1.battery.design_capacity_mwh,
        d1.battery.full_charge_capacity_mwh,
        d1.battery.health_percent,
        d1.battery.chemistry,
        d1.battery.cycle_count,
        d1.battery.status,
        d1_ms,
        d2_ms
    );
}

#[test]
fn functional_security_posture_and_inventory() {
    let inv = posture::collect_system_inventory();
    let checks = posture::collect_security_posture();

    assert!(!inv.hostname.is_empty());
    assert!(inv.total_memory_mb > 0);
    assert!(checks.len() >= 10, "expected >= 10 posture checks, got {}", checks.len());
    println!(
        "[POSTURE] host={}, os={}, checks={}",
        inv.hostname,
        inv.os_version,
        checks.len()
    );
}

#[test]
fn functional_processes_network_firewall_persistence() {
    let procs = processes::collect_processes();
    let net_mon = network::collect_network_monitor_snapshot();
    let net_tools = network_tools::get_network_tools_snapshot(false);
    let fw = firewall::collect_firewall_snapshot();
    let persist = persistence::collect_persistence();

    assert!(!procs.is_empty(), "expected non-empty processes");
    assert_eq!(net_tools.tweaks.len(), 9, "expected 9 network tweaks");
    assert_eq!(fw.profiles.len(), 3, "expected 3 firewall profiles");
    assert!(!persist.is_empty(), "expected persistence entries");
    println!(
        "[MONITOR] procs={}, conns={}, adapters={}, net_tweaks={}, fw_rules={}, persistence={}",
        procs.len(),
        net_mon.connections.len(),
        net_tools.adapters.len(),
        net_tools.tweaks.len(),
        fw.rules.len(),
        persist.len()
    );
}

#[test]
fn functional_system_tweaks_and_optimize_controls() {
    let privacy = system_tweaks::list_system_tweaks("privacy").expect("list privacy tweaks");
    let features = system_tweaks::list_system_tweaks("features").expect("list features tweaks");
    let opt_tweaks = system_tweaks::list_system_tweaks("optimize").expect("list optimize tweaks");
    let opt_ctrl = optimize::get_optimize_controls();

    assert_eq!(privacy.len(), 34, "expected 34 privacy tweaks");
    assert_eq!(features.len(), 40, "expected 40 features tweaks");
    assert_eq!(opt_tweaks.len(), 40, "expected 40 optimize tweaks");
    assert!(!opt_ctrl.power_plans.is_empty(), "expected >= 1 power plan");
    assert!(!opt_ctrl.windows_update_mode.is_empty());
    println!(
        "[TWEAKS/OPT] privacy={}, features={}, optimize={}, power_plans={}, wu_mode={}",
        privacy.len(),
        features.len(),
        opt_tweaks.len(),
        opt_ctrl.power_plans.len(),
        opt_ctrl.windows_update_mode
    );
}

#[test]
fn functional_services_policies_apps_aitools() {
    let svcs = services::list_windows_services().expect("list_windows_services");
    let pols = policies::list_windows_policies().expect("list_windows_policies");
    let apps = inventory::collect_applications();
    let ai = ai_tools::collect_ai_tools();

    assert!(svcs.len() > 20, "expected > 20 services, got {}", svcs.len());
    println!(
        "[SYSTEM] services={}, policies={}, installed_apps={}, ai_tools={}",
        svcs.len(),
        pols.len(),
        apps.len(),
        ai.len()
    );
}

#[test]
fn functional_debloat_dry_run_and_deep_clean() {
    let sandbox = SandboxDir::new("debloat_dry");
    let snap = debloat::get_debloat_snapshot(&sandbox.0, false);
    assert!(!snap.tweaks.is_empty());

    let first_id = snap.tweaks[0].id.clone();
    let dry = debloat::apply_debloat_tweaks(&sandbox.0, &[first_id], true, false)
        .expect("dry_run apply_debloat_tweaks");
    assert!(dry.dry_run);
    assert!(!dry.logs.is_empty());

    let clean = cleaner::get_deep_clean_overview(false, false);
    assert!(!clean.drives.is_empty(), "expected >= 1 drive");
    assert!(!clean.tasks.is_empty(), "expected >= 1 deep clean task");
    println!(
        "[DRYRUN/CLEAN] debloat_tweaks={}, dry_logs={}, drives={}, clean_tasks={}",
        snap.tweaks.len(),
        dry.logs.len(),
        clean.drives.len(),
        clean.tasks.len()
    );
}
