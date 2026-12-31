//! Lightweight native Win32 system tray icon for OPLUS Connect.
use crate::state::AppState;
use std::os::windows::process::CommandExt;
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, OnceLock};
use tokio::sync::Notify;
use tracing::{info, warn};
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Shell::{
    NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW,
    Shell_NotifyIconW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreateIcon, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu,
    DispatchMessageW, GetCursorPos, GetMessageW, HICON, MB_ICONERROR, MB_OK, MF_CHECKED, MF_GRAYED,
    MF_SEPARATOR, MF_STRING, MF_UNCHECKED, MSG, MessageBoxW, PostQuitMessage, RegisterClassW,
    RegisterWindowMessageW, SetForegroundWindow, SetTimer, TPM_BOTTOMALIGN, TPM_LEFTALIGN,
    TrackPopupMenu, TranslateMessage, WM_APP, WM_COMMAND, WM_DESTROY, WM_LBUTTONUP,
    WM_POWERBROADCAST, WM_RBUTTONUP, WM_TIMER, WNDCLASSW,
};

const WM_TRAY: u32 = WM_APP + 1;
const PBT_APMRESUMESUSPEND: usize = 0x0007;
const PBT_APMRESUMEAUTOMATIC: usize = 0x0012;
const TIMER_REFRESH: usize = 1;
const ID_STATUS: usize = 1000;
const ID_RECONNECT: usize = 1001;
const ID_COPY_LATEST: usize = 1002;
const ID_OPEN_DIR: usize = 1003;
const ID_OPEN_LOG: usize = 1004;
const ID_AUTOSTART: usize = 1005;
const ID_EXIT: usize = 1006;
const ID_COPY_LATEST_OTP: usize = 1007;
const ID_SAVE_LATEST: usize = 1008;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

static TRAY_STATE: OnceLock<AppState> = OnceLock::new();
static RECONNECT_NOTIFY: OnceLock<Arc<Notify>> = OnceLock::new();
static TASKBAR_CREATED_MSG: AtomicU32 = AtomicU32::new(0);

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn fill_tip(buf: &mut [u16; 128], text: &str) {
    buf.fill(0);
    for (dst, ch) in buf.iter_mut().take(127).zip(text.encode_utf16()) {
        *dst = ch;
    }
}

fn status_summary() -> String {
    let adb_ep = crate::adb_bridge::current_ready_endpoint();
    let Some(st) = TRAY_STATE.get() else {
        return "OPLUS Connect · 启动中".into();
    };
    if let Ok(devs) = st.devices.try_read()
        && let Some(d) = devs.values().find(|d| d.is_connected)
    {
        let ip = d.ip_address.as_deref().unwrap_or("LAN");
        if adb_ep.is_some() {
            return format!("OPLUS Connect · {} ({} · ADB 已就绪)", d.device_name, ip);
        }
        return format!("OPLUS Connect · {} ({} · ADB 未就绪)", d.device_name, ip);
    }
    if crate::cloud_discovery::cloud_auth_error().is_some() {
        return "OPLUS Connect · 云端登录态失效，请重登官方 O+Connect".into();
    }
    if let Some(ep) = adb_ep {
        return format!("OPLUS Connect · 等待互联 (ADB {ep})");
    }
    "OPLUS Connect · 等待手机连接".into()
}

pub fn show_port_conflict_error(port: u16, err: &std::io::Error) {
    let title = wide("OPLUS Connect 启动失败");
    let body = wide(&format!(
        "端口 {} 已被其他程序占用（常见原因：官方 O+Connect 仍在后台运行）。\n\n\
         请先完全退出官方 O+Connect 或占用该端口的进程，再重新启动 OPLUS Connect。\n\n\
         详细错误: {}",
        port, err
    ));
    unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            body.as_ptr(),
            title.as_ptr(),
            MB_OK | MB_ICONERROR,
        );
    }
}

unsafe fn create_oplus_icon() -> HICON {
    let mut bgra = [0u8; 16 * 16 * 4];
    let mut mask = [0u8; 16 * 2];
    for y in 0..16i32 {
        for x in 0..16i32 {
            let dx = x * 2 - 15;
            let dy = y * 2 - 15;
            let r2 = dx * dx + dy * dy;
            let idx = ((y * 16 + x) * 4) as usize;
            if r2 <= 210 {
                let is_plus = ((x - 7).abs() <= 1 && (y - 7).abs() <= 4)
                    || ((y - 7).abs() <= 1 && (x - 7).abs() <= 4);
                if is_plus {
                    bgra[idx..idx + 4].copy_from_slice(&[255, 255, 255, 255]);
                } else {
                    bgra[idx..idx + 4].copy_from_slice(&[110, 195, 25, 255]);
                }
            } else {
                mask[(y * 2 + x / 8) as usize] |= 1 << (7 - (x % 8));
            }
        }
    }
    unsafe { CreateIcon(std::ptr::null_mut(), 16, 16, 1, 32, mask.as_ptr(), bgra.as_ptr()) }
}

unsafe fn add_tray_icon(hwnd: HWND) {
    let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
    nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
    nid.hWnd = hwnd;
    nid.uID = 1;
    nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
    nid.uCallbackMessage = WM_TRAY;
    nid.hIcon = unsafe { create_oplus_icon() };
    fill_tip(&mut nid.szTip, &status_summary());
    unsafe { Shell_NotifyIconW(NIM_ADD, &nid) };
}

unsafe extern "system" fn wnd_proc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    let taskbar_msg = TASKBAR_CREATED_MSG.load(Ordering::Acquire);
    if taskbar_msg != 0 && msg == taskbar_msg {
        unsafe { add_tray_icon(hwnd) };
        info!("win_tray: re-registered tray icon after TaskbarCreated");
        return 0;
    }

    match msg {
        WM_TRAY if matches!(lparam as u32, WM_RBUTTONUP | WM_LBUTTONUP) => unsafe {
            let menu = CreatePopupMenu();
            let s0 = wide(&status_summary());
            let s_reconnect = wide("立即重连手机与 ADB");
            let latest_remote = crate::win_media_toast::latest_remote_media();
            let (copy_label, copy_flag) = match &latest_remote {
                Some(item) => (
                    format!(
                        "复制最新{} ({})",
                        if item.is_image() { "截图/图片" } else { "手机文件" },
                        crate::win_media_toast::format_size(item.size_bytes)
                    ),
                    MF_STRING,
                ),
                None if crate::win_media_toast::latest_media_path().is_some() => {
                    ("复制最新接收文件".to_string(), MF_STRING)
                }
                None => ("复制最新手机文件 (暂无)".to_string(), MF_STRING | MF_GRAYED),
            };
            let s_copy = wide(&copy_label);
            let save_flag = if latest_remote.is_some() {
                MF_STRING
            } else {
                MF_STRING | MF_GRAYED
            };
            let s_save = wide("保存最新手机文件到电脑");
            let latest_otp = crate::win_media_toast::latest_otp();
            let (otp_label, otp_flag) = match &latest_otp {
                Some(otp) => (
                    format!("复制最新验证码 ({} · {})", otp.code, otp.sender),
                    MF_STRING,
                ),
                None => ("复制最新验证码 (暂无)".to_string(), MF_STRING | MF_GRAYED),
            };
            let s_copy_otp = wide(&otp_label);
            let s_dir = wide("打开接收目录");
            let s_log = wide("查看运行日志");
            let s_auto = wide("开机自动启动");
            let s_exit = wide("退出 OPLUS Connect");
            let auto_flag = if crate::win_runtime::is_autostart_enabled() {
                MF_CHECKED
            } else {
                MF_UNCHECKED
            };

            AppendMenuW(menu, MF_STRING | MF_GRAYED, ID_STATUS, s0.as_ptr());
            AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());
            AppendMenuW(menu, MF_STRING, ID_RECONNECT, s_reconnect.as_ptr());
            AppendMenuW(menu, copy_flag, ID_COPY_LATEST, s_copy.as_ptr());
            AppendMenuW(menu, save_flag, ID_SAVE_LATEST, s_save.as_ptr());
            AppendMenuW(menu, otp_flag, ID_COPY_LATEST_OTP, s_copy_otp.as_ptr());
            AppendMenuW(menu, MF_STRING, ID_OPEN_DIR, s_dir.as_ptr());
            AppendMenuW(menu, MF_STRING, ID_OPEN_LOG, s_log.as_ptr());
            AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());
            AppendMenuW(menu, MF_STRING | auto_flag, ID_AUTOSTART, s_auto.as_ptr());
            AppendMenuW(menu, MF_STRING, ID_EXIT, s_exit.as_ptr());

            let mut pt = POINT { x: 0, y: 0 };
            GetCursorPos(&mut pt);
            SetForegroundWindow(hwnd);
            TrackPopupMenu(
                menu,
                TPM_LEFTALIGN | TPM_BOTTOMALIGN,
                pt.x,
                pt.y,
                0,
                hwnd,
                std::ptr::null(),
            );
            DestroyMenu(menu);
            0
        },
        WM_COMMAND => {
            match wparam & 0xffff {
                ID_RECONNECT => {
                    if let Some(notify) = RECONNECT_NOTIFY.get() {
                        notify.notify_one();
                    }
                    if let Some(st) = TRAY_STATE.get() {
                        crate::adb_bridge::trigger_reconnect_now(st);
                    }
                    info!("win_tray: manual reconnect requested");
                }
                ID_COPY_LATEST => {
                    if let Some(item) = crate::win_media_toast::latest_remote_media() {
                        std::thread::spawn(move || {
                            crate::win_media_toast::copy_remote_item_on_demand(&item)
                        });
                    } else if let Some(p) = crate::win_media_toast::latest_media_path() {
                        std::thread::spawn(move || {
                            crate::win_media_toast::copy_path_to_clipboard(&p)
                        });
                    }
                }
                ID_SAVE_LATEST => {
                    if let Some(item) = crate::win_media_toast::latest_remote_media() {
                        std::thread::spawn(move || {
                            crate::win_media_toast::save_remote_item_on_demand(&item)
                        });
                    }
                }
                ID_COPY_LATEST_OTP => {
                    if let Some(otp) = crate::win_media_toast::latest_otp() {
                        std::thread::spawn(move || {
                            crate::win_media_toast::copy_text_to_clipboard(&otp.code)
                        });
                    }
                }
                ID_OPEN_DIR => {
                    let d = crate::win_media_toast::downloads_dir();
                    let _ = std::fs::create_dir_all(&d);
                    let _ = Command::new("explorer.exe")
                        .arg(d)
                        .creation_flags(CREATE_NO_WINDOW)
                        .spawn();
                }
                ID_OPEN_LOG => {
                    let log = crate::win_runtime::log_path();
                    let _ = Command::new("notepad.exe").arg(log).spawn();
                }
                ID_AUTOSTART => {
                    let next = !crate::win_runtime::is_autostart_enabled();
                    match crate::win_runtime::set_autostart_enabled(next) {
                        Ok(()) => info!("win_tray: autostart set to {next}"),
                        Err(e) => warn!("win_tray: failed to toggle autostart: {e}"),
                    }
                }
                ID_EXIT => unsafe {
                    let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
                    nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
                    nid.hWnd = hwnd;
                    nid.uID = 1;
                    Shell_NotifyIconW(NIM_DELETE, &nid);
                    PostQuitMessage(0);
                    std::process::exit(0);
                },
                _ => {}
            }
            0
        }
        WM_POWERBROADCAST if matches!(wparam, PBT_APMRESUMEAUTOMATIC | PBT_APMRESUMESUSPEND) => {
            info!(
                "win_tray: system resumed from sleep/hibernate (wparam={:#x}); triggering reconnect",
                wparam
            );
            if let Some(notify) = RECONNECT_NOTIFY.get() {
                notify.notify_one();
            }
            if let Some(st) = TRAY_STATE.get() {
                crate::adb_bridge::trigger_reconnect_now(st);
            }
            1
        }
        WM_TIMER if wparam == TIMER_REFRESH => unsafe {
            let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
            nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
            nid.hWnd = hwnd;
            nid.uID = 1;
            nid.uFlags = NIF_TIP;
            fill_tip(&mut nid.szTip, &status_summary());
            Shell_NotifyIconW(NIM_MODIFY, &nid);
            0
        },
        WM_DESTROY => unsafe {
            PostQuitMessage(0);
            0
        },
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

pub fn spawn_tray(state: AppState, reconnect_notify: Arc<Notify>) {
    let _ = TRAY_STATE.set(state);
    let _ = RECONNECT_NOTIFY.set(reconnect_notify);
    std::thread::spawn(|| unsafe {
        let hinst = GetModuleHandleW(std::ptr::null());
        let cls = wide("OPlusConnectTrayWnd");
        let wc = WNDCLASSW {
            lpfnWndProc: Some(wnd_proc),
            hInstance: hinst,
            lpszClassName: cls.as_ptr(),
            ..std::mem::zeroed()
        };
        RegisterClassW(&wc);
        let taskbar_created = RegisterWindowMessageW(wide("TaskbarCreated").as_ptr());
        TASKBAR_CREATED_MSG.store(taskbar_created, Ordering::Release);
        let hwnd = CreateWindowExW(
            0,
            cls.as_ptr(),
            cls.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            hinst,
            std::ptr::null(),
        );
        if hwnd.is_null() {
            return;
        }
        add_tray_icon(hwnd);
        SetTimer(hwnd, TIMER_REFRESH, 3000, None);
        info!("win_tray: system tray icon active");
        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    });
}
