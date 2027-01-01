use chrono::Local;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use sysinfo::{Disks, Networks, System};

#[cfg(windows)]
use crate::collectors::{hidden_command, run_hidden_cmd};
#[cfg(windows)]
use crate::collectors::winreg_util::{open_key, read_dword, read_string};
#[cfg(windows)]
use windows::Win32::System::Registry::HKEY_LOCAL_MACHINE;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GpuInfo {
    pub name: String,
    pub driver_version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageDeviceInfo {
    pub model: String,
    pub media_type: String,
    pub size_gb: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetAdapterSummary {
    pub name: String,
    pub description: String,
    pub mac_address: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct BatteryInfo {
    pub present: bool,
    pub name: String,
    pub device_id: String,
    pub manufacturer: String,
    pub status: String,
    pub chemistry: String,
    pub charge_percent: Option<u32>,
    pub remaining_capacity_mwh: Option<u32>,
    pub design_capacity_mwh: Option<u32>,
    pub full_charge_capacity_mwh: Option<u32>,
    pub health_percent: Option<u32>,
    pub cycle_count: Option<u32>,
    pub design_voltage_mv: Option<u32>,
    pub estimated_runtime_min: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceDetails {
    pub hostname: String,
    pub os_name: String,
    pub os_version: String,
    pub os_build: String,
    pub architecture: String,
    pub cpu_brand: String,
    pub cpu_cores: usize,
    pub total_memory_mb: u64,
    pub motherboard: String,
    pub bios_version: String,
    pub gpus: Vec<GpuInfo>,
    pub storage: Vec<StorageDeviceInfo>,
    pub network_adapters: Vec<NetAdapterSummary>,
    pub battery: BatteryInfo,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriverBackupResult {
    pub destination_folder: String,
    pub exported_inf_count: usize,
    pub output: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveSystemMetrics {
    pub cpu_usage_pct: f32,
    pub cpu_cores: usize,
    pub ram_usage_pct: f32,
    pub ram_used_gb: f64,
    pub ram_total_gb: f64,
    pub disk_usage_pct: f32,
    pub disk_used_gb: f64,
    pub disk_total_gb: f64,
    pub net_up_mbps: f64,
    pub net_down_mbps: f64,
    pub uptime_seconds: u64,
}

struct LiveTelemetryState {
    sys: System,
    networks: Networks,
    disks: Disks,
    last_tick: Instant,
    last_disk_refresh: Instant,
}

static LIVE_TELEMETRY: OnceLock<Mutex<LiveTelemetryState>> = OnceLock::new();
static DEVICE_DETAILS_CACHE: OnceLock<Mutex<Option<(Instant, DeviceDetails)>>> = OnceLock::new();

pub fn get_live_system_metrics() -> LiveSystemMetrics {
    let lock = LIVE_TELEMETRY.get_or_init(|| {
        let mut sys = System::new();
        sys.refresh_cpu_usage();
        sys.refresh_memory();
        let now = Instant::now();
        Mutex::new(LiveTelemetryState {
            sys,
            networks: Networks::new_with_refreshed_list(),
            disks: Disks::new_with_refreshed_list(),
            last_tick: now,
            last_disk_refresh: now,
        })
    });

    let mut state = match lock.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };

    let elapsed = state.last_tick.elapsed().as_secs_f64().max(0.1);
    state.last_tick = Instant::now();

    state.sys.refresh_cpu_usage();
    state.sys.refresh_memory();
    state.networks.refresh(true);
    if state.last_disk_refresh.elapsed() >= Duration::from_secs(10) {
        state.disks.refresh(true);
        state.last_disk_refresh = Instant::now();
    }

    let cpu_usage_pct = state.sys.global_cpu_usage().clamp(0.0, 100.0);
    let cpu_cores = state.sys.cpus().len();

    let total_mem = state.sys.total_memory();
    let used_mem = state.sys.used_memory();
    let ram_total_gb = total_mem as f64 / 1_073_741_824.0;
    let ram_used_gb = used_mem as f64 / 1_073_741_824.0;
    let ram_usage_pct = if total_mem > 0 {
        ((used_mem as f64 / total_mem as f64) * 100.0).clamp(0.0, 100.0) as f32
    } else {
        0.0
    };

    let mut seen_mounts = HashSet::new();
    let mut disk_total_bytes = 0u64;
    let mut disk_avail_bytes = 0u64;
    for disk in state.disks.iter() {
        let mount = disk.mount_point().to_string_lossy().into_owned();
        if seen_mounts.insert(mount) {
            disk_total_bytes = disk_total_bytes.saturating_add(disk.total_space());
            disk_avail_bytes = disk_avail_bytes.saturating_add(disk.available_space());
        }
    }
    let disk_used_bytes = disk_total_bytes.saturating_sub(disk_avail_bytes);
    let disk_total_gb = disk_total_bytes as f64 / 1_073_741_824.0;
    let disk_used_gb = disk_used_bytes as f64 / 1_073_741_824.0;
    let disk_usage_pct = if disk_total_bytes > 0 {
        ((disk_used_bytes as f64 / disk_total_bytes as f64) * 100.0).clamp(0.0, 100.0) as f32
    } else {
        0.0
    };

    let mut rx_bytes = 0u64;
    let mut tx_bytes = 0u64;
    for data in state.networks.values() {
        rx_bytes = rx_bytes.saturating_add(data.received());
        tx_bytes = tx_bytes.saturating_add(data.transmitted());
    }
    let net_down_mbps = (rx_bytes as f64 * 8.0) / (elapsed * 1_000_000.0);
    let net_up_mbps = (tx_bytes as f64 * 8.0) / (elapsed * 1_000_000.0);

    LiveSystemMetrics {
        cpu_usage_pct,
        cpu_cores,
        ram_usage_pct,
        ram_used_gb,
        ram_total_gb,
        disk_usage_pct,
        disk_used_gb,
        disk_total_gb,
        net_up_mbps,
        net_down_mbps,
        uptime_seconds: System::uptime(),
    }
}

pub fn reset_device_cache() {
    if let Some(cache) = DEVICE_DETAILS_CACHE.get() {
        if let Ok(mut guard) = cache.lock() {
            *guard = None;
        }
    }
    if let Some(lock) = LIVE_TELEMETRY.get() {
        if let Ok(mut state) = lock.lock() {
            state.sys = System::new();
            state.networks = Networks::new();
            state.disks = Disks::new();
        }
    }
}

#[derive(Deserialize, Default)]
struct CimBatch {
    motherboard: Option<String>,
    bios: Option<String>,
    #[serde(default)]
    gpus: Vec<GpuInfo>,
    #[serde(default)]
    storage: Vec<StorageDeviceInfo>,
    #[serde(default)]
    network_adapters: Vec<NetAdapterSummary>,
    #[serde(default)]
    battery: BatteryInfo,
}

#[cfg(windows)]
fn query_cim_batch() -> CimBatch {
    let ps = r#"
$bb = Get-CimInstance Win32_BaseBoard -ErrorAction SilentlyContinue | Select-Object -First 1
$bios = Get-CimInstance Win32_BIOS -ErrorAction SilentlyContinue | Select-Object -First 1
$gpus = @(Get-CimInstance Win32_VideoController -ErrorAction SilentlyContinue | Where-Object { $_.Name -notlike '*Basic Render*' } | ForEach-Object { @{ name = [string]$_.Name; driver_version = [string]$_.DriverVersion } })
$disks = @(Get-CimInstance Win32_DiskDrive -ErrorAction SilentlyContinue | ForEach-Object { @{ model = [string]$_.Model; media_type = [string]$_.MediaType; size_gb = [uint64]([math]::Floor($_.Size / 1GB)) } })
$nics = @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue | ForEach-Object { @{ name = [string]$_.Name; description = [string]$_.InterfaceDescription; mac_address = [string]$_.MacAddress } })
$bat = Get-CimInstance Win32_Battery -ErrorAction SilentlyContinue | Select-Object -First 1
$batObj = if ($bat) {
  $st = switch ([int]$bat.BatteryStatus) { 1 { 'Discharging' } 2 { 'AC Power / Charging' } 3 { 'Fully Charged' } 6 { 'Charging' } default { 'Active' } }
  $chem = switch ([int]$bat.Chemistry) { 1 { 'Other' } 3 { 'Lead Acid' } 4 { 'NiCd' } 5 { 'NiMH' } 6 { 'Lithium-Ion' } 7 { 'Zinc Air' } 8 { 'Li-Poly' } default { 'Unknown' } }
  $bStatic = Get-CimInstance -Namespace root\wmi -ClassName BatteryStaticData -ErrorAction SilentlyContinue | Select-Object -First 1
  $bFull = Get-CimInstance -Namespace root\wmi -ClassName BatteryFullChargedCapacity -ErrorAction SilentlyContinue | Select-Object -First 1
  $bCycle = Get-CimInstance -Namespace root\wmi -ClassName BatteryCycleCount -ErrorAction SilentlyContinue | Select-Object -First 1
  $bStatus = Get-CimInstance -Namespace root\wmi -ClassName BatteryStatus -ErrorAction SilentlyContinue | Select-Object -First 1
  $designCap = if ($bStatic -and $bStatic.DesignedCapacity -gt 0) { [uint32]$bStatic.DesignedCapacity } else { $null }
  $fullCap = if ($bFull -and $bFull.FullChargedCapacity -gt 0) { [uint32]$bFull.FullChargedCapacity } else { $null }
  $cycles = if ($bCycle -and $null -ne $bCycle.CycleCount) { [uint32]$bCycle.CycleCount } else { $null }
  $remCap = if ($bStatus -and $null -ne $bStatus.RemainingCapacity -and $bStatus.RemainingCapacity -gt 0) { [uint32]$bStatus.RemainingCapacity } else { $null }
  $mfg = if ($bStatic -and $bStatic.ManufactureName) { [string]$bStatic.ManufactureName } else { '' }
  if ($bStatus) {
    if ($bStatus.Charging) { $st = 'Charging' }
    elseif ($bStatus.Discharging) { $st = 'Discharging' }
    elseif ($bStatus.PowerOnline) {
      if ($bat.EstimatedChargeRemaining -ge 99) { $st = 'Fully Charged' } else { $st = 'Plugged In (Not Charging)' }
    }
  }
  if ($null -eq $designCap -or $chem -eq 'Unknown' -or $null -eq $cycles) {
    $repPath = Join-Path $env:TEMP ("bakwan_bat_" + [guid]::NewGuid().ToString('N') + ".xml")
    try {
      & powercfg.exe /batteryreport /xml /output $repPath *> $null
      if (Test-Path $repPath) {
        [xml]$repXml = Get-Content $repPath -Raw -ErrorAction SilentlyContinue
        $repBat = $repXml.BatteryReport.Batteries.Battery | Select-Object -First 1
        if ($repBat) {
          if ($null -eq $designCap -and [uint32]$repBat.DesignCapacity -gt 0) { $designCap = [uint32]$repBat.DesignCapacity }
          if ($null -eq $fullCap -and [uint32]$repBat.FullChargeCapacity -gt 0) { $fullCap = [uint32]$repBat.FullChargeCapacity }
          if ($null -eq $cycles -and $null -ne $repBat.CycleCount) { $cycles = [uint32]$repBat.CycleCount }
          if (-not $mfg -and $repBat.Manufacturer) { $mfg = [string]$repBat.Manufacturer }
          if ($chem -eq 'Unknown' -and $repBat.Chemistry) {
            $chem = switch ([string]$repBat.Chemistry) {
              'LiP' { 'Li-Polymer' }
              'LION' { 'Lithium-Ion' }
              'NiMH' { 'NiMH' }
              'NiCd' { 'NiCd' }
              'PbAc' { 'Lead Acid' }
              default { [string]$repBat.Chemistry }
            }
          }
        }
      }
    } catch {} finally {
      if (Test-Path $repPath) { Remove-Item $repPath -Force -ErrorAction SilentlyContinue }
    }
  }
  $health = if ($designCap -and $fullCap) { [uint32][math]::Min(100, [math]::Round(($fullCap / $designCap) * 100)) } else { $null }
  $volt = if ($bat.DesignVoltage -gt 0) { [uint32]$bat.DesignVoltage } elseif ($bStatus -and $bStatus.Voltage -gt 0) { [uint32]$bStatus.Voltage } else { $null }
  $rt = if ($null -ne $bat.EstimatedRunTime -and [uint64]$bat.EstimatedRunTime -lt 71582788) { [uint32]$bat.EstimatedRunTime } else { $null }
  @{
    present = $true
    name = [string]$bat.Name
    device_id = [string]$bat.DeviceID
    manufacturer = $mfg.Trim()
    status = $st
    chemistry = $chem
    charge_percent = if ($null -ne $bat.EstimatedChargeRemaining) { [uint32]$bat.EstimatedChargeRemaining } else { $null }
    remaining_capacity_mwh = $remCap
    design_capacity_mwh = $designCap
    full_charge_capacity_mwh = $fullCap
    health_percent = $health
    cycle_count = $cycles
    design_voltage_mv = $volt
    estimated_runtime_min = $rt
  }
} else {
  @{
    present = $false
    name = 'No battery detected'
    device_id = ''
    manufacturer = ''
    status = 'AC / Desktop'
    chemistry = 'N/A'
    charge_percent = $null
    remaining_capacity_mwh = $null
    design_capacity_mwh = $null
    full_charge_capacity_mwh = $null
    health_percent = $null
    cycle_count = $null
    design_voltage_mv = $null
    estimated_runtime_min = $null
  }
}
[PSCustomObject]@{
  motherboard = if ($bb) { "$($bb.Manufacturer) $($bb.Product)".Trim() } else { "Unknown" }
  bios = if ($bios) { "$($bios.SMBIOSBIOSVersion)".Trim() } else { "Unknown" }
  gpus = $gpus
  storage = $disks
  network_adapters = $nics
  battery = $batObj
} | ConvertTo-Json -Compress -Depth 4
"#;
    let Ok((0, out)) = run_hidden_cmd(
        "powershell.exe",
        &["-NoProfile", "-NonInteractive", "-Command", ps],
    ) else {
        return CimBatch::default();
    };
    serde_json::from_str::<CimBatch>(out.trim()).unwrap_or_default()
}

#[cfg(not(windows))]
fn query_cim_batch() -> CimBatch {
    CimBatch::default()
}

pub fn get_device_details() -> DeviceDetails {
    let cache = DEVICE_DETAILS_CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(guard) = cache.lock() {
        if let Some((ts, ref cached)) = *guard {
            if ts.elapsed() < Duration::from_secs(60) {
                return cached.clone();
            }
        }
    }

    let mut sys = System::new();
    sys.refresh_cpu_list(sysinfo::CpuRefreshKind::everything());
    sys.refresh_memory();

    let cpu_brand = sys
        .cpus()
        .first()
        .map(|c| c.brand().trim().to_string())
        .unwrap_or_else(|| "Unknown CPU".to_string());

    #[cfg(windows)]
    let os_build = open_key(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
    )
    .and_then(|k| {
        let build = read_string(k.0, "CurrentBuildNumber")?;
        let ubr = read_dword(k.0, "UBR").unwrap_or(0);
        Some(format!("{build}.{ubr}"))
    })
    .unwrap_or_else(|| System::os_version().unwrap_or_else(|| "Unknown".to_string()));

    #[cfg(not(windows))]
    let os_build = System::os_version().unwrap_or_else(|| "Unknown".to_string());

    let cim = query_cim_batch();

    let details = DeviceDetails {
        hostname: System::host_name().unwrap_or_else(|| "Unknown".to_string()),
        os_name: System::name().unwrap_or_else(|| "Windows".to_string()),
        os_version: System::long_os_version().unwrap_or_else(|| "Windows".to_string()),
        os_build,
        architecture: std::env::consts::ARCH.to_string(),
        cpu_brand,
        cpu_cores: sys.cpus().len(),
        total_memory_mb: sys.total_memory() / (1024 * 1024),
        motherboard: cim.motherboard.unwrap_or_else(|| "Unknown".to_string()),
        bios_version: cim.bios.unwrap_or_else(|| "Unknown".to_string()),
        gpus: cim.gpus,
        storage: cim.storage,
        network_adapters: cim.network_adapters,
        battery: cim.battery,
    };

    if let Ok(mut guard) = cache.lock() {
        *guard = Some((Instant::now(), details.clone()));
    }
    details
}

#[cfg(windows)]
pub fn pick_folder_dialog() -> Result<Option<String>, String> {
    let ps = r#"
Add-Type -AssemblyName System.Windows.Forms
$dlg = New-Object System.Windows.Forms.FolderBrowserDialog
$dlg.Description = 'Select folder for driver backup'
if ($dlg.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
  Write-Output $dlg.SelectedPath
}
"#;
    let output = hidden_command("powershell.exe")
        .args(["-NoProfile", "-STA", "-NonInteractive", "-Command", ps])
        .output()
        .map_err(|e| e.to_string())?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("Folder picker failed: {}", stderr.trim()));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        Ok(None)
    } else {
        Ok(Some(trimmed.to_string()))
    }
}

#[cfg(not(windows))]
pub fn pick_folder_dialog() -> Result<Option<String>, String> {
    Err("Windows only".to_string())
}

pub fn validate_backup_root(destination_root: &str) -> Result<PathBuf, String> {
    let trimmed = destination_root.trim();
    if trimmed.is_empty() {
        return Err("Select a destination folder first".to_string());
    }
    let p = PathBuf::from(trimmed);
    if !p.exists() || !p.is_dir() {
        return Err(format!("Destination folder does not exist: {trimmed}"));
    }
    Ok(p)
}

fn count_inf_files(dir: &Path) -> usize {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut count = 0;
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            count += count_inf_files(&p);
        } else if p
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("inf"))
        {
            count += 1;
        }
    }
    count
}

#[cfg(windows)]
pub fn export_drivers_backup(destination_root: &str) -> Result<DriverBackupResult, String> {
    let root = validate_backup_root(destination_root)?;
    let date_tag = Local::now().format("%Y-%m-%d");
    let target = root.join(format!("BakwanSEC_Drivers_{date_tag}"));
    std::fs::create_dir_all(&target)
        .map_err(|e| format!("Failed to create driver backup directory: {e}"))?;

    let dest_arg = format!("/destination:{}", target.display());
    let (code, output) = run_hidden_cmd("dism.exe", &["/online", "/export-driver", &dest_arg])?;
    if code != 0 {
        return Err(format!("DISM export-driver failed (exit {code}): {output}"));
    }

    let exported_inf_count = count_inf_files(&target);
    Ok(DriverBackupResult {
        destination_folder: target.to_string_lossy().into_owned(),
        exported_inf_count,
        output,
    })
}

#[cfg(not(windows))]
pub fn export_drivers_backup(_destination_root: &str) -> Result<DriverBackupResult, String> {
    Err("Windows only".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_backup_root_paths() {
        assert!(validate_backup_root("").is_err());
        assert!(validate_backup_root("   ").is_err());
        let tmp = std::env::temp_dir();
        assert!(validate_backup_root(&tmp.to_string_lossy()).is_ok());
    }

    #[test]
    fn live_system_metrics_returns_valid_ranges() {
        let m = get_live_system_metrics();
        assert!((0.0..=100.0).contains(&m.cpu_usage_pct));
        assert!((0.0..=100.0).contains(&m.ram_usage_pct));
        assert!((0.0..=100.0).contains(&m.disk_usage_pct));
        assert!(m.net_up_mbps >= 0.0);
        assert!(m.net_down_mbps >= 0.0);
    }
}
