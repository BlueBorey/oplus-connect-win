use std::collections::HashSet;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;
use tracing::{debug, info, warn};
use winrt_toast_reborn::content::action::Action;
use winrt_toast_reborn::content::image::ImagePlacement;
use winrt_toast_reborn::{Image, Toast, ToastManager};
use crate::sms_otp::OtpMatch;
use crate::state::AppState;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
static LATEST_MEDIA: OnceLock<Mutex<Option<PathBuf>>> = OnceLock::new();
static LATEST_OTP: OnceLock<Mutex<Option<OtpMatch>>> = OnceLock::new();

pub fn latest_media_path() -> Option<PathBuf> {
    LATEST_MEDIA.get_or_init(|| Mutex::new(None)).lock().ok().and_then(|g| g.clone())
}
pub fn set_latest_media_path(path: PathBuf) {
    if let Ok(mut g) = LATEST_MEDIA.get_or_init(|| Mutex::new(None)).lock() { *g = Some(path); }
}
pub fn latest_otp() -> Option<OtpMatch> {
    LATEST_OTP.get_or_init(|| Mutex::new(None)).lock().ok().and_then(|g| g.clone())
}
pub fn set_latest_otp(otp: OtpMatch) {
    if let Ok(mut g) = LATEST_OTP.get_or_init(|| Mutex::new(None)).lock() { *g = Some(otp); }
}
pub fn downloads_dir() -> PathBuf {
    crate::file_share::receive::download_dir()
}
fn is_image_file(path: &Path) -> bool {
    matches!(path.extension().and_then(|e| e.to_str()).map(|s| s.to_ascii_lowercase()).as_deref(), Some("png"|"jpg"|"jpeg"|"bmp"|"webp"))
}
pub fn copy_path_to_clipboard(path: &Path) {
    let p = path.to_string_lossy().replace('\'', "''");
    let ps = if is_image_file(path) {
        format!("Add-Type -AssemblyName System.Windows.Forms,System.Drawing;$i=[System.Drawing.Image]::FromFile('{p}');[System.Windows.Forms.Clipboard]::SetImage($i);$i.Dispose()")
    } else {
        format!("Set-Clipboard -Path '{p}'")
    };
    let _ = Command::new("powershell.exe").args(["-NoProfile","-STA","-WindowStyle","Hidden","-Command",&ps]).creation_flags(CREATE_NO_WINDOW).output();
    info!("win_media_toast: copied to clipboard: {}", path.display());
}
pub fn copy_text_to_clipboard(text: &str) {
    if let Ok(mut cb) = arboard::Clipboard::new()
        && cb.set_text(text.to_string()).is_ok()
    {
        info!("win_media_toast: copied OTP text to clipboard (len={})", text.len());
        return;
    }
    let escaped = text.replace('\'', "''");
    let ps = format!("Set-Clipboard -Value '{escaped}'");
    let _ = Command::new("powershell.exe")
        .args(["-NoProfile", "-STA", "-WindowStyle", "Hidden", "-Command", &ps])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    info!("win_media_toast: copied OTP text to clipboard via PowerShell (len={})", text.len());
}
pub fn open_in_explorer(path: &Path) {
    let _ = Command::new("explorer.exe").arg(format!("/select,{}", path.display())).creation_flags(CREATE_NO_WINDOW).spawn();
}
pub fn show_file_toast(path: &Path, title: &str, subtitle: &str) {
    set_latest_media_path(path.to_path_buf());
    let is_img = is_image_file(path);
    let mut toast = Toast::new();
    toast.text1(title).text2(subtitle);
    if is_img { if let Ok(hero) = Image::new_local(path) { toast.image(1, hero.with_placement(ImagePlacement::Hero)); } }
    toast.action(Action::new(if is_img { "复制图片" } else { "复制文件" }, "copy", ""));
    toast.action(Action::new("打开位置", "open", ""));
    let p_cb = path.to_path_buf();
    let mgr = ToastManager::new(ToastManager::POWERSHELL_AUM_ID).on_activated(None, move |act| {
        if act.map(|a| a.arg).unwrap_or_default() == "copy" { copy_path_to_clipboard(&p_cb); } else { open_in_explorer(&p_cb); }
    });
    if let Err(e) = mgr.show(&toast) { warn!("win_media_toast: toast failed: {e}"); }
    else { info!("win_media_toast: interactive toast shown for {}", path.display()); }
}
pub fn show_otp_toast(otp: &OtpMatch) {
    set_latest_otp(otp.clone());
    let title = format!("验证码 {} · {}", otp.code, otp.sender);
    let mut toast = Toast::new();
    toast.text1(&title).text2(&otp.snippet);
    toast.action(Action::new("复制验证码", "copy_otp", ""));
    toast.action(Action::new("忽略", "dismiss", ""));
    let code_cb = otp.code.clone();
    let mgr = ToastManager::new(ToastManager::POWERSHELL_AUM_ID).on_activated(None, move |act| {
        let arg = act.map(|a| a.arg).unwrap_or_default();
        if arg != "dismiss" {
            copy_text_to_clipboard(&code_cb);
        }
    });
    if let Err(e) = mgr.show(&toast) {
        warn!("win_media_toast: OTP toast failed: {e}");
    } else {
        info!(
            "win_media_toast: OTP toast shown (sender={}, len={}, rule={})",
            otp.sender,
            otp.code.len(),
            otp.rule_source
        );
    }
}
fn adb_out(adb: &str, args: &[&str]) -> Option<String> {
    let o = Command::new(adb).args(args).creation_flags(CREATE_NO_WINDOW).output().ok()?;
    o.status.success().then(|| String::from_utf8_lossy(&o.stdout).into_owned())
}
fn resolve_adb_endpoint(state: &AppState, fixed_tcp_port: u16) -> Option<String> {
    if let Some(ip) = state
        .devices
        .try_read()
        .ok()
        .and_then(|d| {
            d.values()
                .find(|x| x.is_connected && x.ip_address.is_some())
                .and_then(|x| x.ip_address.clone())
        })
    {
        return Some(format!("{ip}:{fixed_tcp_port}"));
    }
    crate::adb_bridge::current_ready_endpoint()
}
pub fn spawn_phone_media_watcher(state: AppState) {
    std::thread::spawn(move || {
        let mut seen: HashSet<String> = HashSet::new();
        let mut seeded = false;
        let save_dir = downloads_dir().join("Screenshots");
        let _ = std::fs::create_dir_all(&save_dir);
        loop {
            std::thread::sleep(Duration::from_secs(3));
            let cfg = crate::adb_bridge::load_or_init_config();
            if !cfg.enabled { continue; }
            let Some(ep) = resolve_adb_endpoint(&state, cfg.fixed_tcp_port) else { continue; };
            let Some(listing) = adb_out(&cfg.adb_path, &["-s", &ep, "shell", "ls -1t /sdcard/Pictures/Screenshots 2>/dev/null | head -n 8"]) else { continue; };
            let files: Vec<String> = listing.lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty() && !l.starts_with('.')).collect();
            if !seeded {
                for f in &files { seen.insert(f.clone()); }
                seeded = true;
                debug!("win_media_toast: seeded {} phone screenshots", seen.len());
                continue;
            }
            for fname in files.into_iter().rev() {
                if !seen.insert(fname.clone()) { continue; }
                let local = save_dir.join(&fname);
                if adb_out(&cfg.adb_path, &["-s", &ep, "pull", &format!("/sdcard/Pictures/Screenshots/{fname}"), &local.to_string_lossy()]).is_some() && local.exists() {
                    info!("win_media_toast: pulled new phone screenshot -> {}", local.display());
                    show_file_toast(&local, "手机新增截图（已自动保存）", &fname);
                }
            }
        }
    });
}
pub fn spawn_phone_otp_watcher(state: AppState) {
    std::thread::spawn(move || {
        let mut last_seen_id: Option<u64> = None;
        loop {
            std::thread::sleep(Duration::from_secs(2));
            let cfg = crate::adb_bridge::load_or_init_config();
            if !cfg.enabled {
                continue;
            }
            let Some(ep) = resolve_adb_endpoint(&state, cfg.fixed_tcp_port) else {
                continue;
            };
            let shell_cmd = match last_seen_id {
                None => {
                    "content query --uri content://sms/inbox --projection _id:date:address:body --sort \"date DESC\" | head -n 20".to_string()
                }
                Some(max_id) => {
                    format!(
                        "content query --uri content://sms/inbox --projection _id:date:address:body --where \"_id>{max_id}\" --sort \"_id ASC\""
                    )
                }
            };
            let Some(raw) = adb_out(&cfg.adb_path, &["-s", &ep, "shell", &shell_cmd]) else {
                continue;
            };
            let rows = crate::sms_otp::parse_content_query_rows(&raw);
            if last_seen_id.is_none() {
                if let Some(max_id) = rows.iter().map(|r| r.id).max() {
                    last_seen_id = Some(max_id);
                    // Silently populate tray's latest OTP if a recent SMS is a verification code.
                    if let Some(otp) = rows.iter().find_map(crate::sms_otp::extract_otp) {
                        set_latest_otp(otp);
                    }
                    debug!("win_media_toast: seeded SMS OTP watcher at _id={max_id}");
                }
                continue;
            }
            for msg in rows {
                if last_seen_id.is_some_and(|prev| msg.id <= prev) {
                    continue;
                }
                last_seen_id = Some(msg.id);
                if let Some(otp) = crate::sms_otp::extract_otp(&msg) {
                    show_otp_toast(&otp);
                }
            }
        }
    });
}
