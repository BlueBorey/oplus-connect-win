//! Lightweight native Win32 system tray icon for OPLUS Connect.
use std::os::windows::process::CommandExt;
use std::process::Command;
use std::sync::OnceLock;
use tracing::info;
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Shell::{
    NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW,
    Shell_NotifyIconW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreateIcon, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu,
    DispatchMessageW, GetCursorPos, GetMessageW, HICON, MF_GRAYED, MF_SEPARATOR, MF_STRING,
    MSG, PostQuitMessage, RegisterClassW, SetForegroundWindow, SetTimer, TPM_BOTTOMALIGN,
    TPM_LEFTALIGN, TrackPopupMenu, TranslateMessage, WM_APP, WM_COMMAND, WM_DESTROY,
    WM_RBUTTONUP, WM_TIMER, WNDCLASSW,
};
use crate::state::AppState;

const WM_TRAY: u32 = WM_APP + 1;
const TIMER_REFRESH: usize = 1;
const ID_STATUS: usize = 1000;
const ID_COPY_LATEST: usize = 1001;
const ID_OPEN_DIR: usize = 1002;
const ID_OPEN_LOG: usize = 1003;
const ID_EXIT: usize = 1004;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

static TRAY_STATE: OnceLock<AppState> = OnceLock::new();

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
    let Some(st) = TRAY_STATE.get() else { return "OPLUS Connect · 启动中".into(); };
    if let Ok(devs) = st.devices.try_read() {
        if let Some(d) = devs.values().find(|d| d.is_connected) {
            let ip = d.ip_address.as_deref().unwrap_or("LAN");
            return format!("OPLUS Connect · {} ({} · ADB 45555)", d.device_name, ip);
        }
    }
    "OPLUS Connect · 等待手机连接".into()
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
unsafe extern "system" fn wnd_proc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    match msg {
        WM_TRAY if lparam as u32 == WM_RBUTTONUP => unsafe {
            let menu = CreatePopupMenu();
            let (s0, s1, s2, s3, s4) = (wide(&status_summary()), wide("复制最新截图"), wide("打开接收目录"), wide("查看运行日志"), wide("退出 OPLUS Connect"));
            AppendMenuW(menu, MF_STRING | MF_GRAYED, ID_STATUS, s0.as_ptr());
            AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());
            AppendMenuW(menu, MF_STRING, ID_COPY_LATEST, s1.as_ptr());
            AppendMenuW(menu, MF_STRING, ID_OPEN_DIR, s2.as_ptr());
            AppendMenuW(menu, MF_STRING, ID_OPEN_LOG, s3.as_ptr());
            AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());
            AppendMenuW(menu, MF_STRING, ID_EXIT, s4.as_ptr());
            let mut pt = POINT { x: 0, y: 0 };
            GetCursorPos(&mut pt);
            SetForegroundWindow(hwnd);
            TrackPopupMenu(menu, TPM_LEFTALIGN | TPM_BOTTOMALIGN, pt.x, pt.y, 0, hwnd, std::ptr::null());
            DestroyMenu(menu);
            0
        },
        WM_COMMAND => {
            match wparam & 0xffff {
                ID_COPY_LATEST => if let Some(p) = crate::win_media_toast::latest_media_path() { std::thread::spawn(move || crate::win_media_toast::copy_path_to_clipboard(&p)); },
                ID_OPEN_DIR => { let d = crate::win_media_toast::downloads_dir(); let _ = std::fs::create_dir_all(&d); let _ = Command::new("explorer.exe").arg(d).creation_flags(CREATE_NO_WINDOW).spawn(); }
                ID_OPEN_LOG => if let Some(l) = std::env::var_os("LOCALAPPDATA") { let _ = Command::new("notepad.exe").arg(std::path::PathBuf::from(l).join("OPlusConnect").join("daemon.log")).spawn(); },
                ID_EXIT => unsafe {
                    let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
                    nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32; nid.hWnd = hwnd; nid.uID = 1;
                    Shell_NotifyIconW(NIM_DELETE, &nid); PostQuitMessage(0); std::process::exit(0);
                },
                _ => {}
            }
            0
        }
        WM_TIMER if wparam == TIMER_REFRESH => unsafe {
            let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
            nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32; nid.hWnd = hwnd; nid.uID = 1; nid.uFlags = NIF_TIP;
            fill_tip(&mut nid.szTip, &status_summary());
            Shell_NotifyIconW(NIM_MODIFY, &nid);
            0
        },
        WM_DESTROY => unsafe { PostQuitMessage(0); 0 },
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}
pub fn spawn_tray(state: AppState) {
    let _ = TRAY_STATE.set(state);
    std::thread::spawn(|| unsafe {
        let hinst = GetModuleHandleW(std::ptr::null());
        let cls = wide("OPlusConnectTrayWnd");
        let wc = WNDCLASSW { lpfnWndProc: Some(wnd_proc), hInstance: hinst, lpszClassName: cls.as_ptr(), ..std::mem::zeroed() };
        RegisterClassW(&wc);
        let hwnd = CreateWindowExW(0, cls.as_ptr(), cls.as_ptr(), 0, 0, 0, 0, 0, std::ptr::null_mut(), std::ptr::null_mut(), hinst, std::ptr::null());
        if hwnd.is_null() { return; }
        let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
        nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32; nid.hWnd = hwnd; nid.uID = 1;
        nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP; nid.uCallbackMessage = WM_TRAY; nid.hIcon = create_oplus_icon();
        fill_tip(&mut nid.szTip, &status_summary());
        Shell_NotifyIconW(NIM_ADD, &nid);
        SetTimer(hwnd, TIMER_REFRESH, 3000, None);
        info!("win_tray: system tray icon active");
        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 { TranslateMessage(&msg); DispatchMessageW(&msg); }
    });
}
