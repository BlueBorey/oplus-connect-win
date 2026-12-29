//! Self-contained Windows personal daemon runtime helpers:
//! config defaults, single-instance guard, rotating file logger,
//! parent console attachment for CLI flags, and native Registry autostart.

use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tracing_subscriber::fmt::MakeWriter;
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ALREADY_EXISTS, ERROR_SUCCESS, GetLastError, HANDLE,
};
use windows_sys::Win32::System::Console::{ATTACH_PARENT_PROCESS, AttachConsole};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_SZ, RegCloseKey,
    RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
};
use windows_sys::Win32::System::Threading::CreateMutexW;

const SINGLE_INSTANCE_MUTEX: &str = "Local\\OPlusConnectDaemon";
const RUN_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const AUTOSTART_VALUE_NAME: &str = "OPlusConnect";
const MAX_LOG_BYTES: u64 = 2 * 1024 * 1024;
const MIN_KEEPALIVE_SECS: u64 = 10;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WinDaemonConfig {
    #[serde(default = "default_true")]
    pub auto_accept: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pdid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default = "default_log_level")]
    pub log_level: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_dir: Option<String>,
    #[serde(default = "default_adb_keepalive_secs")]
    pub adb_keepalive_secs: u64,
}

fn default_true() -> bool {
    true
}

fn default_log_level() -> String {
    "info".to_string()
}

fn default_adb_keepalive_secs() -> u64 {
    30
}

impl Default for WinDaemonConfig {
    fn default() -> Self {
        Self {
            auto_accept: true,
            pdid: None,
            account_digest: None,
            display_name: None,
            log_level: default_log_level(),
            download_dir: None,
            adb_keepalive_secs: default_adb_keepalive_secs(),
        }
    }
}

impl WinDaemonConfig {
    pub fn effective_adb_keepalive_secs(&self) -> u64 {
        if self.adb_keepalive_secs == 0 {
            0
        } else {
            self.adb_keepalive_secs.max(MIN_KEEPALIVE_SECS)
        }
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn app_data_dir() -> PathBuf {
    std::env::var_os("LOCALAPPDATA")
        .filter(|v| !v.is_empty())
        .map(|local| PathBuf::from(local).join("OPlusConnect"))
        .unwrap_or_else(|| PathBuf::from("."))
}

pub fn config_path() -> PathBuf {
    if let Some(custom) = std::env::var_os("OPLUS_CONFIG_PATH").filter(|v| !v.is_empty()) {
        return PathBuf::from(custom);
    }
    app_data_dir().join("config.json")
}

pub fn log_path() -> PathBuf {
    app_data_dir().join("daemon.log")
}

pub fn load_or_init_config() -> WinDaemonConfig {
    load_or_init_config_at(&config_path())
}

fn load_or_init_config_at(path: &Path) -> WinDaemonConfig {
    if let Ok(raw) = fs::read_to_string(path)
        && let Ok(cfg) = serde_json::from_str::<WinDaemonConfig>(&raw)
    {
        return cfg;
    }
    let cfg = WinDaemonConfig::default();
    if !path.exists() {
        let _ = save_config(path, &cfg);
    }
    cfg
}

fn save_config(path: &Path, cfg: &WinDaemonConfig) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_string_pretty(cfg)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    fs::write(path, json)
}

/// Applies local config values as environment defaults when not already set.
///
/// # Safety
/// Must be called strictly while the process is still single-threaded,
/// before initializing the Tokio runtime or spawning background threads.
pub unsafe fn apply_config_defaults_single_threaded(cfg: &WinDaemonConfig) {
    let set_if_absent = |key: &str, value: &str| {
        if std::env::var_os(key).is_none() {
            // SAFETY: caller guarantees single-threaded execution.
            unsafe { std::env::set_var(key, value) };
        }
    };
    set_if_absent("OPLUS_AUTO_ACCEPT", if cfg.auto_accept { "1" } else { "0" });
    if let Some(pdid) = cfg.pdid.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        set_if_absent("OPLUS_PDID", pdid);
    }
    if let Some(ad) = cfg
        .account_digest
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        set_if_absent("OPLUS_AD", ad);
    }
    if let Some(dn) = cfg
        .display_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        set_if_absent("OPLUS_DN", dn);
    }
    if !cfg.log_level.trim().is_empty() {
        set_if_absent("OPLUS_CONNECT_LOG", cfg.log_level.trim());
    }
    if let Some(dl) = cfg
        .download_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        set_if_absent("OPLUS_DOWNLOAD_DIR", dl);
    }
}

pub struct SingleInstanceGuard(HANDLE);

unsafe impl Send for SingleInstanceGuard {}
unsafe impl Sync for SingleInstanceGuard {}

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CloseHandle(self.0) };
        }
    }
}

/// Acquires the per-session named mutex for the daemon.
/// Returns `None` when another instance already owns the mutex (caller exits cleanly).
/// If mutex creation itself unexpectedly fails, returns `Some(null guard)` so startup continues.
pub fn acquire_single_instance() -> Option<SingleInstanceGuard> {
    let name = wide(SINGLE_INSTANCE_MUTEX);
    let handle = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
    if handle.is_null() {
        return Some(SingleInstanceGuard(std::ptr::null_mut()));
    }
    let last_err = unsafe { GetLastError() };
    if last_err == ERROR_ALREADY_EXISTS {
        unsafe { CloseHandle(handle) };
        return None;
    }
    Some(SingleInstanceGuard(handle))
}

/// Attaches stdout/stderr to the parent terminal when invoked with CLI flags.
pub fn attach_parent_console_if_available() {
    unsafe {
        let _ = AttachConsole(ATTACH_PARENT_PROCESS);
    }
}

#[derive(Clone)]
pub struct FileLogMakeWriter {
    file: Arc<Mutex<File>>,
}

pub struct LockedFileWriter {
    file: Arc<Mutex<File>>,
}

impl Write for LockedFileWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut guard = self
            .file
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        let mut guard = self
            .file
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.flush()
    }
}

impl<'a> MakeWriter<'a> for FileLogMakeWriter {
    type Writer = LockedFileWriter;

    fn make_writer(&'a self) -> Self::Writer {
        LockedFileWriter {
            file: Arc::clone(&self.file),
        }
    }
}

/// Opens `%LOCALAPPDATA%\OPlusConnect\daemon.log`, rotating once past 2 MB.
pub fn make_file_log_writer() -> io::Result<FileLogMakeWriter> {
    let path = log_path();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    if let Ok(meta) = fs::metadata(&path)
        && meta.len() > MAX_LOG_BYTES
    {
        let backup = path.with_file_name("daemon.log.old");
        let _ = fs::remove_file(&backup);
        let _ = fs::rename(&path, &backup);
    }
    let file = OpenOptions::new().create(true).append(true).open(&path)?;
    Ok(FileLogMakeWriter {
        file: Arc::new(Mutex::new(file)),
    })
}

fn normalized_exe_path(raw: &str) -> String {
    raw.trim().trim_matches('"').to_ascii_lowercase()
}

pub fn is_autostart_enabled() -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let expected = normalized_exe_path(&exe.to_string_lossy());
    let subkey = wide(RUN_SUBKEY);
    let value_name = wide(AUTOSTART_VALUE_NAME);
    let mut hkey: HKEY = std::ptr::null_mut();
    let status = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_QUERY_VALUE, &mut hkey) };
    if status != ERROR_SUCCESS || hkey.is_null() {
        return false;
    }
    let mut value_type: u32 = 0;
    let mut byte_len: u32 = 0;
    let query_size = unsafe {
        RegQueryValueExW(
            hkey,
            value_name.as_ptr(),
            std::ptr::null_mut(),
            &mut value_type,
            std::ptr::null_mut(),
            &mut byte_len,
        )
    };
    if query_size != ERROR_SUCCESS || value_type != REG_SZ || byte_len < 2 {
        unsafe { RegCloseKey(hkey) };
        return false;
    }
    let mut buf = vec![0u16; (byte_len as usize).div_ceil(2)];
    let query_data = unsafe {
        RegQueryValueExW(
            hkey,
            value_name.as_ptr(),
            std::ptr::null_mut(),
            &mut value_type,
            buf.as_mut_ptr().cast::<u8>(),
            &mut byte_len,
        )
    };
    unsafe { RegCloseKey(hkey) };
    if query_data != ERROR_SUCCESS || value_type != REG_SZ {
        return false;
    }
    let units = (byte_len as usize / 2).min(buf.len());
    let end = buf[..units]
        .iter()
        .position(|&ch| ch == 0)
        .unwrap_or(units);
    let stored = String::from_utf16_lossy(&buf[..end]);
    !stored.trim().is_empty() && normalized_exe_path(&stored) == expected
}

pub fn set_autostart_enabled(enabled: bool) -> Result<(), String> {
    let subkey = wide(RUN_SUBKEY);
    let value_name = wide(AUTOSTART_VALUE_NAME);
    let mut hkey: HKEY = std::ptr::null_mut();
    let status =
        unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_SET_VALUE, &mut hkey) };
    if status != ERROR_SUCCESS || hkey.is_null() {
        return Err(format!("RegOpenKeyExW failed with code {status}"));
    }
    let res = if enabled {
        let exe = std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
        let quoted = format!("\"{}\"", exe.to_string_lossy());
        let data = wide(&quoted);
        let byte_len = (data.len() * std::mem::size_of::<u16>()) as u32;
        let rc = unsafe {
            RegSetValueExW(
                hkey,
                value_name.as_ptr(),
                0,
                REG_SZ,
                data.as_ptr().cast::<u8>(),
                byte_len,
            )
        };
        if rc == ERROR_SUCCESS {
            Ok(())
        } else {
            Err(format!("RegSetValueExW failed with code {rc}"))
        }
    } else {
        let rc = unsafe { RegDeleteValueW(hkey, value_name.as_ptr()) };
        if rc == ERROR_SUCCESS || rc == 2 {
            // ERROR_FILE_NOT_FOUND (2) means already absent.
            Ok(())
        } else {
            Err(format!("RegDeleteValueW failed with code {rc}"))
        }
    };
    unsafe { RegCloseKey(hkey) };
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn win_daemon_config_defaults_and_roundtrip() {
        let def = WinDaemonConfig::default();
        assert!(def.auto_accept);
        assert_eq!(def.log_level, "info");
        assert_eq!(def.adb_keepalive_secs, 30);
        assert_eq!(def.effective_adb_keepalive_secs(), 30);

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        let loaded = load_or_init_config_at(&path);
        assert_eq!(loaded, def);
        assert!(path.exists());

        let custom = WinDaemonConfig {
            auto_accept: false,
            pdid: Some("TESTPDID0001".into()),
            account_digest: Some("ABCDEF".into()),
            display_name: Some("Test PC".into()),
            log_level: "debug".into(),
            download_dir: Some(r"C:\Temp\OPlusTest".into()),
            adb_keepalive_secs: 5,
        };
        save_config(&path, &custom).unwrap();
        let roundtrip = load_or_init_config_at(&path);
        assert_eq!(roundtrip, custom);
        assert_eq!(roundtrip.effective_adb_keepalive_secs(), MIN_KEEPALIVE_SECS);
    }

    #[test]
    fn win_daemon_config_keepalive_zero_disables() {
        let cfg = WinDaemonConfig {
            adb_keepalive_secs: 0,
            ..WinDaemonConfig::default()
        };
        assert_eq!(cfg.effective_adb_keepalive_secs(), 0);
    }
}
