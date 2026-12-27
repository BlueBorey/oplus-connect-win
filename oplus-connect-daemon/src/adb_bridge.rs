//! Modular Native-TCP Wireless ADB Bridge (`native-tcp` on fixed port 45555).
//! Keeps `adb_wifi_enabled = 0` so roaming across Wi-Fi APs never triggers
//! Android's per-network Wireless Debugging trust prompt.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
#[cfg(not(test))]
use tracing::debug;
use tracing::{info, warn};

pub const DEFAULT_FIXED_TCP_PORT: u16 = 45555;
pub const DEFAULT_COOLDOWN_SECS: u64 = 15;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrustedAdbDevice {
    #[serde(default)]
    pub oppo_device_id: Option<String>,
    #[serde(default)]
    pub android_id_sha256: Option<String>,
    #[serde(default)]
    pub usb_serial: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub last_ip: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdbBridgeConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_adb_path")]
    pub adb_path: String,
    #[serde(default = "default_fixed_port")]
    pub fixed_tcp_port: u16,
    #[serde(default = "default_cooldown_secs")]
    pub cooldown_secs: u64,
    #[serde(default)]
    pub devices: Vec<TrustedAdbDevice>,
}

fn default_true() -> bool { true }
fn default_fixed_port() -> u16 { DEFAULT_FIXED_TCP_PORT }
fn default_cooldown_secs() -> u64 { DEFAULT_COOLDOWN_SECS }

fn default_adb_path() -> String {
    if let Ok(p) = std::env::var("OPLUS_ADB_PATH") {
        let t = p.trim();
        if !t.is_empty() { return t.to_string(); }
    }
    #[cfg(windows)]
    {
        let common = Path::new(r"D:\AndroidTools\adb.exe");
        if common.is_file() { return common.to_string_lossy().into_owned(); }
        return "adb.exe".to_string();
    }
    #[cfg(not(windows))]
    { "adb".to_string() }
}

impl Default for AdbBridgeConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            adb_path: default_adb_path(),
            fixed_tcp_port: DEFAULT_FIXED_TCP_PORT,
            cooldown_secs: DEFAULT_COOLDOWN_SECS,
            devices: Vec::new(),
        }
    }
}

pub fn config_path() -> PathBuf {
    if let Ok(p) = std::env::var("OPLUS_ADB_BRIDGE_CONFIG") {
        let t = p.trim();
        if !t.is_empty() { return PathBuf::from(t); }
    }
    #[cfg(windows)]
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        return PathBuf::from(local).join("OPlusConnect").join("adb-bridge.json");
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home).join(".local").join("share").join("oplus-connect").join("adb-bridge.json");
    }
    PathBuf::from("adb-bridge.json")
}

pub fn is_private_lan_ipv4(ip: &str) -> bool {
    let Ok(addr) = ip.trim().parse::<Ipv4Addr>() else { return false };
    addr.is_private() && !addr.is_loopback() && !addr.is_link_local()
}

pub fn known_peer_ips() -> Vec<Ipv4Addr> {
    let cfg = load_or_init_config();
    cfg.devices
        .into_iter()
        .filter_map(|d| d.last_ip)
        .filter(|ip| is_private_lan_ipv4(ip))
        .filter_map(|ip| ip.trim().parse::<Ipv4Addr>().ok())
        .collect()
}

pub fn sha256_upper_hex(input: &str) -> String {
    let digest = Sha256::digest(input.trim().as_bytes());
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02X}");
    }
    out
}

pub fn load_or_init_config() -> AdbBridgeConfig {
    let path = config_path();
    if let Ok(raw) = std::fs::read_to_string(&path)
        && let Ok(cfg) = serde_json::from_str::<AdbBridgeConfig>(&raw)
    {
        return cfg;
    }
    let mut cfg = AdbBridgeConfig::default();
    #[cfg(windows)]
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        let legacy = PathBuf::from(local).join("Borey").join("OppoLanLink").join("trusted-device.json");
        if let Ok(raw) = std::fs::read_to_string(&legacy)
            && let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw)
        {
            if let Some(adb) = v.get("AdbPath").and_then(|x| x.as_str()) { cfg.adb_path = adb.to_string(); }
            if let Some(port) = v.get("FixedTlsPort").and_then(|x| x.as_u64()) && (1024..=65535).contains(&port) {
                cfg.fixed_tcp_port = port as u16;
            }
            let dev = TrustedAdbDevice {
                oppo_device_id: v.get("OppoDeviceId").and_then(|x| x.as_str()).map(|s| s.to_ascii_uppercase()),
                android_id_sha256: v.get("AndroidIdSha256").and_then(|x| x.as_str()).map(|s| s.to_ascii_uppercase()),
                usb_serial: v.get("UsbSerial").and_then(|x| x.as_str()).map(|s| s.to_string()),
                model: None,
                last_ip: v.get("LastIp").and_then(|x| x.as_str()).map(|s| s.to_string()),
            };
            if dev.oppo_device_id.is_some() || dev.android_id_sha256.is_some() { cfg.devices.push(dev); }
            let _ = save_config(&path, &cfg);
        }
    }
    cfg
}

pub fn save_config(path: &Path, cfg: &AdbBridgeConfig) -> std::io::Result<()> {
    if let Some(parent) = path.parent() { std::fs::create_dir_all(parent)?; }
    let json = serde_json::to_string_pretty(cfg)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    std::fs::write(path, json)
}

fn should_attempt(key: &str, cooldown: Duration) -> bool {
    static LAST_ATTEMPT: OnceLock<Mutex<HashMap<String, Instant>>> = OnceLock::new();
    let map = LAST_ATTEMPT.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = map.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let now = Instant::now();
    if let Some(prev) = guard.get(key) && now.duration_since(*prev) < cooldown { return false; }
    guard.insert(key.to_string(), now);
    true
}

fn run_adb(adb_path: &str, args: &[&str]) -> Result<String, String> {
    let mut cmd = Command::new(adb_path);
    cmd.args(args);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let out = cmd.output().map_err(|e| format!("failed to run {adb_path}: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    if out.status.success() { Ok(stdout) } else { Err(if stderr.is_empty() { stdout } else { stderr }) }
}

pub fn notify_device_connected(oppo_device_id: &str, ip: &str) {
    #[cfg(test)]
    { let _ = (oppo_device_id, ip); return; }
    #[cfg(not(test))]
    {
        if !is_private_lan_ipv4(ip) { return; }
        let cfg = load_or_init_config();
        if !cfg.enabled || cfg.fixed_tcp_port == 0 { return; }
        let endpoint = format!("{}:{}", ip.trim(), cfg.fixed_tcp_port);
        if !should_attempt(&endpoint, Duration::from_secs(cfg.cooldown_secs)) {
            debug!("adb_bridge: skipping {endpoint} (cooldown)");
            return;
        }
        let device_id = oppo_device_id.to_ascii_uppercase();
        let ip_owned = ip.trim().to_string();
        let _ = std::thread::Builder::new().name("oplus-adb-bridge".into()).spawn(move || {
            connect_and_verify(&cfg, &device_id, &ip_owned, &endpoint);
        });
    }
}

#[cfg(not(test))]
fn connect_and_verify(cfg: &AdbBridgeConfig, oppo_device_id: &str, ip: &str, endpoint: &str) {
    let expected_hash = cfg.devices.iter()
        .find(|d| d.oppo_device_id.as_deref().is_some_and(|id| id.eq_ignore_ascii_case(oppo_device_id)))
        .and_then(|d| d.android_id_sha256.as_deref());
    match run_adb(&cfg.adb_path, &["connect", endpoint]) {
        Ok(out) if out.starts_with("connected to") || out.starts_with("already connected to") => {}
        Ok(out) => { warn!("adb_bridge: connect {endpoint} returned: {out}"); return; }
        Err(err) => { warn!("adb_bridge: connect {endpoint} failed: {err}"); return; }
    }
    if let Some(expected) = expected_hash {
        match run_adb(&cfg.adb_path, &["-s", endpoint, "shell", "settings", "get", "secure", "android_id"]) {
            Ok(aid) if sha256_upper_hex(&aid).eq_ignore_ascii_case(expected) => {}
            Ok(_) => {
                warn!("adb_bridge: identity mismatch on {endpoint}; disconnecting");
                let _ = run_adb(&cfg.adb_path, &["disconnect", endpoint]);
                return;
            }
            Err(err) => { warn!("adb_bridge: android_id check failed on {endpoint}: {err}"); return; }
        }
    }
    if let Ok(w) = run_adb(&cfg.adb_path, &["-s", endpoint, "shell", "settings", "get", "global", "adb_wifi_enabled"])
        && w.trim() == "1"
    {
        warn!("adb_bridge: disabling adb_wifi_enabled=1 on {endpoint} to prevent per-AP trust prompts");
        let _ = run_adb(&cfg.adb_path, &["-s", endpoint, "shell", "settings", "put", "global", "adb_wifi_enabled", "0"]);
    }
    info!("adb_bridge: native-tcp ADB ready on {endpoint} (device {oppo_device_id})");
    let mut updated = cfg.clone();
    if let Some(dev) = updated.devices.iter_mut()
        .find(|d| d.oppo_device_id.as_deref().is_some_and(|id| id.eq_ignore_ascii_case(oppo_device_id)))
        && dev.last_ip.as_deref() != Some(ip)
    {
        dev.last_ip = Some(ip.to_string());
        let _ = save_config(&config_path(), &updated);
    }
}

pub fn onboard_usb_device(usb_serial: Option<&str>, oppo_device_id: Option<&str>) -> Result<TrustedAdbDevice, String> {
    let mut cfg = load_or_init_config();
    let serial = match usb_serial {
        Some(s) if !s.trim().is_empty() => s.trim().to_string(),
        _ => run_adb(&cfg.adb_path, &["devices"])?.lines().skip(1).filter_map(|line| {
            let mut p = line.split_whitespace();
            let (s, st) = (p.next()?, p.next()?);
            if st == "device" && !s.contains(':') { Some(s.to_string()) } else { None }
        }).next().ok_or_else(|| "no USB-attached Android device found; plug in USB first".to_string())?,
    };
    let android_id = run_adb(&cfg.adb_path, &["-s", &serial, "shell", "settings", "get", "secure", "android_id"])?;
    let model = run_adb(&cfg.adb_path, &["-s", &serial, "shell", "getprop", "ro.product.model"]).ok();
    let _ = run_adb(&cfg.adb_path, &["-s", &serial, "shell", "settings", "put", "global", "adb_wifi_enabled", "0"])?;
    let port_str = cfg.fixed_tcp_port.to_string();
    let _ = run_adb(&cfg.adb_path, &["-s", &serial, "tcpip", &port_str])?;
    let _ = run_adb(&cfg.adb_path, &["-s", &serial, "wait-for-device"]);
    let android_hash = sha256_upper_hex(&android_id);
    let dev = TrustedAdbDevice {
        oppo_device_id: oppo_device_id.map(|s| s.trim().to_ascii_uppercase()),
        android_id_sha256: Some(android_hash.clone()),
        usb_serial: Some(serial),
        model,
        last_ip: None,
    };
    let mut dev = dev;
    if let Some(ex) = cfg.devices.iter_mut().find(|d| d.android_id_sha256.as_deref() == Some(android_hash.as_str())
        || (dev.oppo_device_id.is_some() && d.oppo_device_id == dev.oppo_device_id)) { if dev.last_ip.is_none() { dev.last_ip = ex.last_ip.clone(); } *ex = dev.clone(); }
    else { cfg.devices.push(dev.clone()); }
    save_config(&config_path(), &cfg).map_err(|e| format!("failed to save adb-bridge.json: {e}"))?;
    Ok(dev)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn private_lan_ipv4_filter_works() {
        assert!(is_private_lan_ipv4("10.0.0.5"));
        assert!(is_private_lan_ipv4("192.168.1.50"));
        assert!(!is_private_lan_ipv4("127.0.0.1"));
        assert!(!is_private_lan_ipv4("8.8.8.8"));
    }
    #[test]
    fn sha256_and_config_roundtrip() {
        assert_eq!(sha256_upper_hex("abc\n"), "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD");
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("adb-bridge.json");
        let mut cfg = AdbBridgeConfig::default();
        cfg.devices.push(TrustedAdbDevice { oppo_device_id: Some("DEVICE_SERIAL_PLACEHOLDER".into()), android_id_sha256: Some("AA".into()), usb_serial: Some("USB_SERIAL_PLACEHOLDER".into()), model: Some("TEST_MODEL".into()), last_ip: Some("10.0.0.5".into()) });
        save_config(&path, &cfg).unwrap();
        let loaded: AdbBridgeConfig = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(loaded.fixed_tcp_port, 45555);
        assert_eq!(loaded.devices, cfg.devices);
    }
    #[test]
    fn cooldown_deduplicates_retries() {
        assert!(should_attempt("t:45555", Duration::from_secs(60)));
        assert!(!should_attempt("t:45555", Duration::from_secs(60)));
        assert!(should_attempt("t:45555", Duration::from_secs(0)));
    }
}
