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
const MAX_TEMP_CACHE_FILES: usize = 10;

static LATEST_MEDIA: OnceLock<Mutex<Option<PathBuf>>> = OnceLock::new();
static LATEST_REMOTE_MEDIA: OnceLock<Mutex<Option<PhoneMediaItem>>> = OnceLock::new();
static LATEST_OTP: OnceLock<Mutex<Option<OtpMatch>>> = OnceLock::new();

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhoneMediaItem {
    pub id: u64,
    pub display_name: String,
    pub size_bytes: u64,
    pub mime_type: String,
    pub remote_path: String,
    pub relative_path: String,
    pub adb_endpoint: String,
    pub adb_path: String,
}

impl PhoneMediaItem {
    pub fn is_image(&self) -> bool {
        self.mime_type.starts_with("image/") || is_image_name(&self.display_name)
    }

    pub fn is_video(&self) -> bool {
        self.mime_type.starts_with("video/")
    }

    pub fn category_label(&self) -> &'static str {
        let rel = self.relative_path.trim().to_ascii_lowercase();
        if rel.starts_with("pictures/screenshots") {
            "手机新增截图"
        } else if rel.starts_with("dcim/camera") {
            if self.is_video() {
                "手机新增视频"
            } else {
                "手机新增照片"
            }
        } else if rel.starts_with("download") {
            "手机新增下载"
        } else if rel.starts_with("documents") {
            "手机新增文档"
        } else if self.is_image() {
            "手机新增图片"
        } else if self.is_video() {
            "手机新增视频"
        } else {
            "手机新增文件"
        }
    }
}

pub fn latest_media_path() -> Option<PathBuf> {
    LATEST_MEDIA.get_or_init(|| Mutex::new(None)).lock().ok().and_then(|g| g.clone())
}
pub fn set_latest_media_path(path: PathBuf) {
    if let Ok(mut g) = LATEST_MEDIA.get_or_init(|| Mutex::new(None)).lock() { *g = Some(path); }
}
pub fn latest_remote_media() -> Option<PhoneMediaItem> {
    LATEST_REMOTE_MEDIA.get_or_init(|| Mutex::new(None)).lock().ok().and_then(|g| g.clone())
}
pub fn set_latest_remote_media(item: PhoneMediaItem) {
    if let Ok(mut g) = LATEST_REMOTE_MEDIA.get_or_init(|| Mutex::new(None)).lock() { *g = Some(item); }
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
fn temp_cache_dir() -> PathBuf {
    std::env::temp_dir().join("OPlusConnect").join("clipboard-cache")
}
fn is_image_name(name: &str) -> bool {
    matches!(
        Path::new(name)
            .extension()
            .and_then(|e| e.to_str())
            .map(|s| s.to_ascii_lowercase())
            .as_deref(),
        Some("png" | "jpg" | "jpeg" | "bmp" | "webp")
    )
}
fn is_image_file(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(is_image_name)
}
pub fn format_size(bytes: u64) -> String {
    if bytes >= 1024 * 1024 * 1024 {
        format!("{:.2} GB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    } else if bytes >= 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{} KB", bytes / 1024)
    } else {
        format!("{bytes} B")
    }
}
fn sanitize_filename(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| match c {
            '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|' => '_',
            _ => c,
        })
        .collect();
    if cleaned.trim().is_empty() {
        "phone_file.bin".to_string()
    } else {
        cleaned
    }
}
fn prune_temp_cache(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut files: Vec<(std::time::SystemTime, PathBuf)> = entries
        .flatten()
        .filter_map(|e| {
            let meta = e.metadata().ok()?;
            if !meta.is_file() {
                return None;
            }
            let modified = meta.modified().unwrap_or(std::time::UNIX_EPOCH);
            Some((modified, e.path()))
        })
        .collect();
    if files.len() <= MAX_TEMP_CACHE_FILES {
        return;
    }
    files.sort_by_key(|(t, _)| *t);
    let remove_count = files.len() - MAX_TEMP_CACHE_FILES;
    for (_, path) in files.into_iter().take(remove_count) {
        let _ = std::fs::remove_file(path);
    }
}
fn pull_remote_item(item: &PhoneMediaItem, dest_dir: &Path) -> Option<PathBuf> {
    let _ = std::fs::create_dir_all(dest_dir);
    let local = dest_dir.join(sanitize_filename(&item.display_name));
    let out = adb_out(
        &item.adb_path,
        &[
            "-s",
            &item.adb_endpoint,
            "pull",
            &item.remote_path,
            &local.to_string_lossy(),
        ],
    );
    if out.is_some() && local.exists() {
        info!(
            "win_media_toast: pulled on demand {} -> {}",
            item.remote_path,
            local.display()
        );
        Some(local)
    } else {
        warn!("win_media_toast: on-demand pull failed for {}", item.remote_path);
        None
    }
}
pub fn copy_remote_item_on_demand(item: &PhoneMediaItem) {
    let cache_dir = temp_cache_dir();
    if let Some(local) = pull_remote_item(item, &cache_dir) {
        copy_path_to_clipboard(&local);
        prune_temp_cache(&cache_dir);
    }
}
pub fn save_remote_item_on_demand(item: &PhoneMediaItem) {
    let save_dir = downloads_dir();
    if let Some(local) = pull_remote_item(item, &save_dir) {
        set_latest_media_path(local.clone());
        open_in_explorer(&local);
    }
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
pub fn show_remote_media_toast(item: PhoneMediaItem) {
    set_latest_remote_media(item.clone());
    let title = format!("{} · {}", item.category_label(), format_size(item.size_bytes));
    let folder = item.relative_path.trim().trim_end_matches('/');
    let subtitle = if folder.is_empty() {
        item.display_name.clone()
    } else {
        format!("{} ({folder})", item.display_name)
    };
    let mut toast = Toast::new();
    toast.text1(&title).text2(&subtitle);
    if item.is_image() {
        toast.action(Action::new("复制图片", "copy", ""));
        toast.action(Action::new("保存到电脑", "save", ""));
    } else {
        toast.action(Action::new("保存到电脑", "save", ""));
        toast.action(Action::new("复制文件", "copy", ""));
    }
    let item_cb = item.clone();
    let mgr = ToastManager::new(ToastManager::POWERSHELL_AUM_ID).on_activated(None, move |act| {
        let arg = act.map(|a| a.arg).unwrap_or_default();
        let item_run = item_cb.clone();
        std::thread::spawn(move || {
            if arg == "copy" {
                copy_remote_item_on_demand(&item_run);
            } else {
                save_remote_item_on_demand(&item_run);
            }
        });
    });
    if let Err(e) = mgr.show(&toast) {
        warn!("win_media_toast: remote media toast failed: {e}");
    } else {
        info!(
            "win_media_toast: notify-first toast shown for {} ({}, 0 bytes pre-transferred)",
            item.display_name,
            format_size(item.size_bytes)
        );
    }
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
fn is_watched_user_path(relative_path: &str, display_name: &str) -> bool {
    let name = display_name.trim();
    if name.is_empty()
        || name.starts_with('.')
        || name.starts_with(".trashed-")
        || name.starts_with(".pending-")
    {
        return false;
    }
    let rel_trimmed = relative_path.trim();
    let rel = rel_trimmed.to_ascii_lowercase();
    if rel.contains("/.") || rel.starts_with('.') || rel.starts_with("android/") {
        return false;
    }
    rel.starts_with("pictures/screenshots/")
        || rel.starts_with("dcim/camera/")
        || rel.starts_with("download/")
        || rel.starts_with("documents/")
        || rel.starts_with("pictures/weixin/")
        || rel.starts_with("pictures/wechat/")
        || rel.starts_with("pictures/qq/")
        || rel_trimmed.starts_with("我的文件/")
}
fn parse_media_query_rows(output: &str, adb_endpoint: &str, adb_path: &str) -> Vec<PhoneMediaItem> {
    let mut out = Vec::new();
    for line in output.lines() {
        if !line.starts_with("Row: ") {
            continue;
        }
        let Some(id_pos) = line.find("_id=") else { continue; };
        let rest = &line[id_pos + 4..];
        let Some(name_sep) = rest.find(", _display_name=") else { continue; };
        let Ok(id) = rest[..name_sep].trim().parse::<u64>() else { continue; };
        let rest = &rest[name_sep + 16..];
        let Some(size_sep) = rest.find(", _size=") else { continue; };
        let display_name = rest[..size_sep].trim().to_string();
        let rest = &rest[size_sep + 8..];
        let Some(mime_sep) = rest.find(", mime_type=") else { continue; };
        let Ok(size_bytes) = rest[..mime_sep].trim().parse::<u64>() else { continue; };
        let rest = &rest[mime_sep + 12..];
        let Some(data_sep) = rest.find(", _data=") else { continue; };
        let mime_type = rest[..data_sep].trim().to_string();
        let rest = &rest[data_sep + 8..];
        let Some(rel_sep) = rest.find(", relative_path=") else { continue; };
        let remote_path = rest[..rel_sep].to_string();
        let rest = &rest[rel_sep + 16..];
        let relative_path = rest
            .find(", is_pending=")
            .map(|i| &rest[..i])
            .unwrap_or(rest)
            .to_string();
        out.push(PhoneMediaItem {
            id,
            display_name,
            size_bytes,
            mime_type,
            remote_path,
            relative_path,
            adb_endpoint: adb_endpoint.to_string(),
            adb_path: adb_path.to_string(),
        });
    }
    out
}
pub fn spawn_phone_media_watcher(state: AppState) {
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
                    "content query --uri content://media/external/file --projection _id:_display_name:_size:mime_type:_data:relative_path:is_pending --where 'is_pending=0 AND _size>0' --sort '_id DESC' | head -n 12".to_string()
                }
                Some(max_id) => {
                    format!(
                        "content query --uri content://media/external/file --projection _id:_display_name:_size:mime_type:_data:relative_path:is_pending --where '_id>{max_id} AND is_pending=0 AND _size>0' --sort '_id ASC'"
                    )
                }
            };
            let Some(raw) = adb_out(&cfg.adb_path, &["-s", &ep, "shell", &shell_cmd]) else {
                continue;
            };
            let rows = parse_media_query_rows(&raw, &ep, &cfg.adb_path);
            if last_seen_id.is_none() {
                if let Some(max_id) = rows.iter().map(|r| r.id).max() {
                    last_seen_id = Some(max_id);
                    if let Some(latest) = rows
                        .into_iter()
                        .find(|r| is_watched_user_path(&r.relative_path, &r.display_name))
                    {
                        set_latest_remote_media(latest);
                    }
                    debug!("win_media_toast: seeded notify-first media watcher at _id={max_id}");
                }
                continue;
            }
            for item in rows {
                if last_seen_id.is_some_and(|prev| item.id <= prev) {
                    continue;
                }
                last_seen_id = Some(item.id);
                if !is_watched_user_path(&item.relative_path, &item.display_name) {
                    continue;
                }
                show_remote_media_toast(item);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_real_coloros_media_rows() {
        let sample = "Row: 0 _id=14477, _display_name=Screenshot_2026.jpg, _size=2216919, mime_type=image/jpeg, _data=/storage/emulated/0/Pictures/Screenshots/Screenshot_2026.jpg, relative_path=Pictures/Screenshots/, is_pending=0\nRow: 1 _id=14473, _display_name=doc.pdf, _size=813080, mime_type=application/pdf, _data=/storage/emulated/0/ 我的文件/doc.pdf, relative_path= 我的文件/, is_pending=0";
        let rows = parse_media_query_rows(sample, "10.163.40.3:45555", "adb");
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].category_label(), "手机新增截图");
        assert!(is_watched_user_path(&rows[0].relative_path, &rows[0].display_name));
        assert_eq!(rows[1].remote_path, "/storage/emulated/0/ 我的文件/doc.pdf");
        assert_eq!(rows[1].category_label(), "手机新增文件");
        assert!(is_watched_user_path(&rows[1].relative_path, &rows[1].display_name));
    }

    #[test]
    fn filters_hidden_and_android_cache_paths() {
        assert!(!is_watched_user_path("Android/data/com.foo/cache/", "x.jpg"));
        assert!(!is_watched_user_path("Pictures/Screenshots/", ".trashed-123.jpg"));
        assert!(is_watched_user_path("Download/", "report.pdf"));
    }
}
