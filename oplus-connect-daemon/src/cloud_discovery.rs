//! Cross-subnet mobile IP discovery via OPPO Cloud NSDP REST API.
//!
//! When the PC (e.g. wired Ethernet) and phone (e.g. campus Wi-Fi) are on
//! different L2 broadcast domains, UDP multicast (`239.255.255.250:10150`)
//! cannot cross routers. If official `O+Connect` is installed and signed in
//! locally, this module reads its local session credentials at runtime (with
//! zero hardcoded keys or device identifiers), registers the PC's current LAN
//! IP via `/remote-desktop/pc/nsdp/v1/register` (`pushToClient: true`) to wake
//! the phone, and queries `/remote-desktop/pc/nsdp/v1/devices-list` to obtain
//! the phone's live IPv4 address for direct Panta KSC (`46888`) and SDP
//! unicast reconnection.

use aws_lc_rs::cipher::{
    AES_256, DecryptionContext, EncryptionContext, PaddedBlockDecryptingKey,
    PaddedBlockEncryptingKey, UnboundCipherKey,
};
use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::hmac::{HMAC_SHA256, Key as HmacKey, sign as hmac_sign};
use aws_lc_rs::pbkdf2::{PBKDF2_HMAC_SHA512, derive as pbkdf2_derive};
use aws_lc_rs::rand::fill as rand_fill;
use aws_lc_rs::rsa::{OAEP_SHA1_MGF1SHA1, OaepPublicEncryptingKey, PublicEncryptingKey};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::Ipv4Addr;
use std::num::NonZeroU32;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tracing::{debug, info, warn};

static CLOUD_AUTH_ERROR: OnceLock<Mutex<Option<String>>> = OnceLock::new();

pub fn cloud_auth_error() -> Option<String> {
    CLOUD_AUTH_ERROR
        .get()
        .and_then(|m| m.lock().ok())
        .and_then(|g| g.clone())
}

fn set_cloud_auth_error(err: Option<String>) {
    let lock = CLOUD_AUTH_ERROR.get_or_init(|| Mutex::new(None));
    if let Ok(mut g) = lock.lock() {
        *g = err;
    }
}

fn detect_auth_rejection(resp: &Value) -> Option<String> {
    let code_str = match resp.get("code") {
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::String(s)) => s.trim().to_string(),
        _ => return None,
    };
    if code_str == "200" || code_str == "0" || code_str.is_empty() {
        return None;
    }
    let msg = resp
        .get("message")
        .or_else(|| resp.get("msg"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let msg_lower = msg.to_ascii_lowercase();
    let is_auth = matches!(
        code_str.as_str(),
        "401" | "403" | "1001" | "1002" | "10001" | "20001" | "40001"
    ) || msg_lower.contains("token")
        || msg_lower.contains("auth")
        || msg_lower.contains("login")
        || msg_lower.contains("expire")
        || msg_lower.contains("unauthorized")
        || msg.contains("登录")
        || msg.contains("过期")
        || msg.contains("失效");
    if is_auth {
        Some(format!(
            "云端登录态失效 (code={code_str}{})，请打开官方 O+Connect 重新登录",
            if msg.is_empty() {
                String::new()
            } else {
                format!(", {msg}")
            }
        ))
    } else {
        None
    }
}

const PBKDF2_ITERATIONS: u32 = 10_000;
const REGISTER_PATH: &str = "/remote-desktop/pc/nsdp/v1/register";
const DEVICES_LIST_PATH: &str = "/remote-desktop/pc/nsdp/v1/devices-list";
const DEFAULT_API_HOST: &str = "remotedesktop-api-cn.allawntech.com";
const DEFAULT_APP_VERSION: &str = "17.100.15";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloudPeer {
    pub pdid: String,
    pub device_name: String,
    pub device_type: String,
    pub ip: Ipv4Addr,
    pub update_timestamp_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AsarConstants {
    rsa_pub_der: Vec<u8>,
    app_key: String,
    app_secret: String,
    store_passphrase: String,
}

#[derive(Debug, Clone)]
struct CloudContext {
    api_host: String,
    api_port: u16,
    use_https: bool,
    access_token: String,
    brand: String,
    header_client_id: String,
    dsp_client_id: String,
    pc_pdid: String,
    pc_name: String,
    known_device_ids: HashSet<String>,
    consts: AsarConstants,
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn random_hex(num_bytes: usize) -> Result<String, String> {
    let mut buf = vec![0u8; num_bytes];
    rand_fill(&mut buf).map_err(|_| "random fill failed".to_string())?;
    Ok(hex_lower(&buf))
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn aes_256_cbc_pkcs7_decrypt(key: &[u8], iv: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, String> {
    if key.len() != 32 || iv.len() != 16 {
        return Err("invalid AES-256-CBC key or IV length".to_string());
    }
    let iv_arr: [u8; 16] = iv.try_into().map_err(|_| "invalid IV".to_string())?;
    let unbound = UnboundCipherKey::new(&AES_256, key)
        .map_err(|_| "AES-256 key init failed".to_string())?;
    let dec_key = PaddedBlockDecryptingKey::cbc_pkcs7(unbound)
        .map_err(|_| "AES-256-CBC decrypt key init failed".to_string())?;
    let mut buf = ciphertext.to_vec();
    let plain = dec_key
        .decrypt(&mut buf, DecryptionContext::Iv128(iv_arr.into()))
        .map_err(|_| "AES-256-CBC decrypt failed".to_string())?;
    Ok(plain.to_vec())
}

fn aes_256_cbc_pkcs7_encrypt(key: &[u8], iv: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, String> {
    if key.len() != 32 || iv.len() != 16 {
        return Err("invalid AES-256-CBC key or IV length".to_string());
    }
    let iv_arr: [u8; 16] = iv.try_into().map_err(|_| "invalid IV".to_string())?;
    let unbound = UnboundCipherKey::new(&AES_256, key)
        .map_err(|_| "AES-256 key init failed".to_string())?;
    let enc_key = PaddedBlockEncryptingKey::cbc_pkcs7(unbound)
        .map_err(|_| "AES-256-CBC encrypt key init failed".to_string())?;
    let mut buf = plaintext.to_vec();
    enc_key
        .less_safe_encrypt(&mut buf, EncryptionContext::Iv128(iv_arr.into()))
        .map_err(|_| "AES-256-CBC encrypt failed".to_string())?;
    Ok(buf)
}

fn decrypt_electron_conf(raw: &[u8], passphrase: &str) -> Result<Value, String> {
    if raw.len() < 18 || raw[16] != b':' {
        return Err("unexpected encrypted store format".to_string());
    }
    let iv = &raw[..16];
    let ct = &raw[17..];
    // Matches Node.js `Buffer.prototype.toString('utf8')` replacement behavior on raw IV bytes.
    let salt = String::from_utf8_lossy(iv).into_owned();
    let mut key = [0u8; 32];
    pbkdf2_derive(
        PBKDF2_HMAC_SHA512,
        NonZeroU32::new(PBKDF2_ITERATIONS).unwrap(),
        salt.as_bytes(),
        passphrase.as_bytes(),
        &mut key,
    );
    let plain = aes_256_cbc_pkcs7_decrypt(&key, iv, ct)?;
    serde_json::from_slice(&plain).map_err(|e| format!("store json parse failed: {e}"))
}

fn derive_userinfo_aes_key(wmi_serial: &str) -> [u8; 32] {
    let transformed: String = wmi_serial
        .chars()
        .map(|c| char::from_u32((c as u32) ^ 119).unwrap_or(c))
        .rev()
        .collect();
    let hash_hex = hex_lower(digest(&SHA256, transformed.as_bytes()).as_ref());
    let mut out = [0u8; 32];
    out.copy_from_slice(&hash_hex.as_bytes()[..32]);
    out
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn extract_prod_string_after(asar: &[u8], anchor: &[u8]) -> Option<String> {
    let idx = find_subslice(asar, anchor)?;
    let end = (idx + 900).min(asar.len());
    let window = String::from_utf8_lossy(&asar[idx..end]);
    let marker = "isProduction()?\"";
    let start = window.find(marker)? + marker.len();
    let rest = &window[start..];
    let close = rest.find('"')?;
    Some(rest[..close].to_string())
}

fn extract_store_passphrase(asar: &[u8]) -> Option<String> {
    let anchor = br#"name:"login_info",fileExtension:"dat",encryptionKey"#;
    let idx = find_subslice(asar, anchor)?;
    let start = idx.saturating_sub(120);
    let window = String::from_utf8_lossy(&asar[start..idx]);
    // Matches `x="<passphrase>",V=new ...`
    let eq_quote = window.rfind("=\"")?;
    let rest = &window[eq_quote + 2..];
    let close = rest.find('"')?;
    let val = &rest[..close];
    if val.len() >= 8 {
        Some(val.to_string())
    } else {
        None
    }
}

fn extract_asar_constants(asar: &[u8]) -> Result<AsarConstants, String> {
    let rsa_b64 = extract_prod_string_after(asar, b"getRsaPublicKey()")
        .ok_or_else(|| "RSA public key not found in app.asar".to_string())?;
    let rsa_pub_der = BASE64
        .decode(rsa_b64.trim())
        .map_err(|e| format!("invalid RSA base64: {e}"))?;
    let app_key = extract_prod_string_after(asar, b"getAppKey()")
        .ok_or_else(|| "appKey not found in app.asar".to_string())?;
    let app_secret = extract_prod_string_after(asar, b"getSecret()")
        .ok_or_else(|| "appSecret not found in app.asar".to_string())?;
    let store_passphrase = extract_store_passphrase(asar)
        .ok_or_else(|| "store passphrase not found in app.asar".to_string())?;
    Ok(AsarConstants {
        rsa_pub_der,
        app_key,
        app_secret,
        store_passphrase,
    })
}

fn parse_api_url(url: &str) -> (String, u16, bool) {
    let trimmed = url.trim();
    let (use_https, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, r)
    } else {
        return (DEFAULT_API_HOST.to_string(), 443, true);
    };
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() {
        return (DEFAULT_API_HOST.to_string(), 443, true);
    }
    if let Some((host, port_str)) = authority.rsplit_once(':')
        && let Ok(port) = port_str.parse::<u16>()
    {
        return (host.to_string(), port, use_https);
    }
    (
        authority.to_string(),
        if use_https { 443 } else { 80 },
        use_https,
    )
}

fn default_oconnect_data_dir() -> Option<PathBuf> {
    if let Some(custom) = std::env::var_os("OPLUS_OCONNECT_DATA_DIR").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(custom));
    }
    std::env::var_os("APPDATA")
        .filter(|v| !v.is_empty())
        .map(|d| PathBuf::from(d).join("O+Connect"))
}

fn default_oconnect_asar_path() -> Option<PathBuf> {
    if let Some(custom) = std::env::var_os("OPLUS_OCONNECT_ASAR").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(custom));
    }
    for env_key in ["ProgramFiles", "ProgramFiles(x86)"] {
        if let Some(base) = std::env::var_os(env_key).filter(|v| !v.is_empty()) {
            let candidate = PathBuf::from(base)
                .join("Oppo Connect")
                .join("resources")
                .join("app.asar");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

fn load_cloud_context() -> Result<CloudContext, String> {
    let data_dir =
        default_oconnect_data_dir().ok_or_else(|| "O+Connect data dir unavailable".to_string())?;
    let cfg_path = data_dir.join("config.json");
    let dkc_path = data_dir.join("device_key_cache.dat");
    let li_path = data_dir.join("login_info.dat");
    if !cfg_path.is_file() || !dkc_path.is_file() || !li_path.is_file() {
        return Err("O+Connect local session files not present".to_string());
    }
    let asar_path =
        default_oconnect_asar_path().ok_or_else(|| "O+Connect app.asar not found".to_string())?;
    let asar_bytes = fs::read(&asar_path).map_err(|e| format!("read app.asar failed: {e}"))?;
    let consts = extract_asar_constants(&asar_bytes)?;

    let cfg: Value = serde_json::from_str(
        &fs::read_to_string(&cfg_path).map_err(|e| format!("read config.json failed: {e}"))?,
    )
    .map_err(|e| format!("parse config.json failed: {e}"))?;

    let dkc = decrypt_electron_conf(
        &fs::read(&dkc_path).map_err(|e| format!("read device_key_cache.dat failed: {e}"))?,
        &consts.store_passphrase,
    )?;
    let li = decrypt_electron_conf(
        &fs::read(&li_path).map_err(|e| format!("read login_info.dat failed: {e}"))?,
        &consts.store_passphrase,
    )?;

    let wmi_serial = dkc
        .get("win_wmi_serial_cache")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "win_wmi_serial_cache missing".to_string())?;
    let login_blob = li
        .get("login_userinfo")
        .and_then(Value::as_str)
        .ok_or_else(|| "login_userinfo missing".to_string())?;
    let (iv_b64, ct_b64) = login_blob
        .split_once(':')
        .ok_or_else(|| "invalid login_userinfo format".to_string())?;
    let uiv = BASE64
        .decode(iv_b64.trim())
        .map_err(|e| format!("invalid userinfo iv: {e}"))?;
    let uct = BASE64
        .decode(ct_b64.trim())
        .map_err(|e| format!("invalid userinfo ct: {e}"))?;
    let ukey = derive_userinfo_aes_key(wmi_serial);
    let uinfo_plain = aes_256_cbc_pkcs7_decrypt(&ukey, &uiv, &uct)?;
    let uinfo: Value =
        serde_json::from_slice(&uinfo_plain).map_err(|e| format!("parse userinfo failed: {e}"))?;

    let access_token = uinfo
        .pointer("/token/value")
        .or_else(|| uinfo.pointer("/userInfo/token/value"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "HeyTap access token missing".to_string())?
        .to_string();
    let brand = uinfo
        .get("brand")
        .or_else(|| uinfo.pointer("/userInfo/brand"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("Heytap")
        .to_string();

    let (api_host, api_port, use_https) = cfg
        .pointer("/serverInfo/url")
        .and_then(Value::as_str)
        .map(parse_api_url)
        .unwrap_or_else(|| (DEFAULT_API_HOST.to_string(), 443, true));

    let header_client_id = cfg
        .pointer("/devicePublicData/deviceClientId")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "devicePublicData.deviceClientId missing".to_string())?
        .to_string();
    let dsp_client_id = cfg
        .pointer("/localDeviceInfo/deviceClientId")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(&header_client_id)
        .to_string();
    let pc_pdid = cfg
        .pointer("/localDeviceInfo/oafDeviceId")
        .or_else(|| cfg.pointer("/devicePublicData/oafDeviceId"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_uppercase())
        .unwrap_or_else(crate::net_utils::pdid);
    let pc_name = cfg
        .pointer("/devicePublicData/deviceName")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(crate::net_utils::hostname);

    let mut known_device_ids = HashSet::new();
    if let Some(list) = cfg.get("devicesList").and_then(Value::as_array) {
        for item in list {
            if let Some(id) = item.get("deviceId").and_then(Value::as_str) {
                let norm = id.trim().to_ascii_uppercase();
                if !norm.is_empty() {
                    known_device_ids.insert(norm);
                }
            }
        }
    }

    Ok(CloudContext {
        api_host,
        api_port,
        use_https,
        access_token,
        brand,
        header_client_id,
        dsp_client_id,
        pc_pdid,
        pc_name,
        known_device_ids,
        consts,
    })
}

fn build_signed_request(
    ctx: &CloudContext,
    path: &str,
    body_obj: &Value,
) -> Result<(String, Vec<(String, String)>, String), String> {
    let ts = now_ms().to_string();
    let nonce = random_hex(3)?;
    let aes_key = random_hex(16)?;
    let iv = random_hex(8)?;

    let pub_key = PublicEncryptingKey::from_der(&ctx.consts.rsa_pub_der)
        .map_err(|_| "invalid RSA public key DER".to_string())?;
    let oaep = OaepPublicEncryptingKey::new(pub_key)
        .map_err(|_| "RSA-OAEP key init failed".to_string())?;
    let mut enc_key_buf = vec![0u8; oaep.ciphertext_size()];
    let enc_key_slice = oaep
        .encrypt(&OAEP_SHA1_MGF1SHA1, aes_key.as_bytes(), &mut enc_key_buf, None)
        .map_err(|_| "RSA-OAEP encrypt failed".to_string())?;
    let enc_key_b64 = BASE64.encode(enc_key_slice);

    let plain_json =
        serde_json::to_string(body_obj).map_err(|e| format!("serialize body failed: {e}"))?;
    let enc_body = aes_256_cbc_pkcs7_encrypt(
        aes_key.as_bytes(),
        iv.as_bytes(),
        plain_json.as_bytes(),
    )?;
    let enc_data_b64 = BASE64.encode(&enc_body);

    let payload = serde_json::to_string(&json!({
        "key": enc_key_b64,
        "iv": iv,
        "encryptContent": enc_data_b64,
    }))
    .map_err(|e| format!("serialize envelope failed: {e}"))?;

    let sign_input = format!(
        "{}&{}&{}&{}&{}&null&{}",
        ctx.consts.app_key, ts, nonce, path, payload, ctx.consts.app_secret
    );
    let hmac_key = HmacKey::new(HMAC_SHA256, ctx.consts.app_secret.as_bytes());
    let sig = hmac_sign(&hmac_key, sign_input.as_bytes());
    let sign_hex = hex_lower(sig.as_ref());

    let headers = vec![
        ("Content-Type".to_string(), "application/json".to_string()),
        ("appKey".to_string(), ctx.consts.app_key.clone()),
        ("sign".to_string(), sign_hex),
        ("timestamp".to_string(), ts),
        ("nonce".to_string(), nonce),
        ("os".to_string(), "win".to_string()),
        ("appVersion".to_string(), DEFAULT_APP_VERSION.to_string()),
        (
            "connectAccessToken".to_string(),
            ctx.access_token.clone(),
        ),
        ("connectBrand".to_string(), ctx.brand.clone()),
        ("clientId".to_string(), ctx.header_client_id.clone()),
    ];
    Ok((payload, headers, aes_key))
}

fn decrypt_api_response(raw_body: &[u8], aes_key: &str) -> Result<Value, String> {
    let outer: Value =
        serde_json::from_slice(raw_body).map_err(|e| format!("parse api response failed: {e}"))?;
    if let Some(data) = outer.get("data").and_then(Value::as_object)
        && let (Some(iv), Some(enc_content)) = (
            data.get("iv").and_then(Value::as_str),
            data.get("encryptContent").and_then(Value::as_str),
        )
    {
        let ct = BASE64
            .decode(enc_content.trim())
            .map_err(|e| format!("invalid encryptContent base64: {e}"))?;
        let plain = aes_256_cbc_pkcs7_decrypt(aes_key.as_bytes(), iv.as_bytes(), &ct)?;
        return serde_json::from_slice(&plain)
            .map_err(|e| format!("parse decrypted api response failed: {e}"));
    }
    Ok(outer)
}

#[cfg(windows)]
fn winhttp_post(
    host: &str,
    port: u16,
    use_https: bool,
    path: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> Result<Vec<u8>, String> {
    use std::ffi::c_void;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Networking::WinHttp::{
        WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_ADDREQ_FLAG_ADD,
        WINHTTP_ADDREQ_FLAG_REPLACE, WINHTTP_FLAG_SECURE, WinHttpAddRequestHeaders,
        WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest, WinHttpQueryDataAvailable,
        WinHttpReadData, WinHttpReceiveResponse, WinHttpSendRequest, WinHttpSetTimeouts,
    };

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    struct HandleGuard(*mut c_void);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    WinHttpCloseHandle(self.0);
                }
            }
        }
    }

    let ua = to_wide("OPlusConnect/1.1");
    let session = HandleGuard(unsafe {
        WinHttpOpen(
            ua.as_ptr(),
            WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
            null(),
            null(),
            0,
        )
    });
    if session.0.is_null() {
        return Err("WinHttpOpen failed".to_string());
    }
    unsafe {
        WinHttpSetTimeouts(session.0, 4000, 4000, 8000, 8000);
    }

    let host_w = to_wide(host);
    let conn = HandleGuard(unsafe { WinHttpConnect(session.0, host_w.as_ptr(), port, 0) });
    if conn.0.is_null() {
        return Err("WinHttpConnect failed".to_string());
    }

    let verb_w = to_wide("POST");
    let path_w = to_wide(path);
    let flags = if use_https { WINHTTP_FLAG_SECURE } else { 0 };
    let req = HandleGuard(unsafe {
        WinHttpOpenRequest(
            conn.0,
            verb_w.as_ptr(),
            path_w.as_ptr(),
            null(),
            null(),
            null(),
            flags,
        )
    });
    if req.0.is_null() {
        return Err("WinHttpOpenRequest failed".to_string());
    }

    let mut header_block = String::new();
    for (k, v) in headers {
        header_block.push_str(k);
        header_block.push_str(": ");
        header_block.push_str(v);
        header_block.push_str("\r\n");
    }
    let header_w = to_wide(&header_block);
    let ok_hdr = unsafe {
        WinHttpAddRequestHeaders(
            req.0,
            header_w.as_ptr(),
            u32::MAX,
            WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE,
        )
    };
    if ok_hdr == 0 {
        return Err("WinHttpAddRequestHeaders failed".to_string());
    }

    let ok_send = unsafe {
        WinHttpSendRequest(
            req.0,
            null(),
            0,
            body.as_ptr() as *const c_void,
            body.len() as u32,
            body.len() as u32,
            0,
        )
    };
    if ok_send == 0 {
        return Err("WinHttpSendRequest failed".to_string());
    }
    let ok_recv = unsafe { WinHttpReceiveResponse(req.0, null_mut()) };
    if ok_recv == 0 {
        return Err("WinHttpReceiveResponse failed".to_string());
    }

    let mut out = Vec::new();
    loop {
        let mut avail: u32 = 0;
        let ok_avail = unsafe { WinHttpQueryDataAvailable(req.0, &mut avail) };
        if ok_avail == 0 {
            return Err("WinHttpQueryDataAvailable failed".to_string());
        }
        if avail == 0 {
            break;
        }
        let mut chunk = vec![0u8; avail as usize];
        let mut read_len: u32 = 0;
        let ok_read = unsafe {
            WinHttpReadData(
                req.0,
                chunk.as_mut_ptr() as *mut c_void,
                avail,
                &mut read_len,
            )
        };
        if ok_read == 0 {
            return Err("WinHttpReadData failed".to_string());
        }
        out.extend_from_slice(&chunk[..read_len as usize]);
        if out.len() > 2 * 1024 * 1024 {
            return Err("cloud response too large".to_string());
        }
    }
    Ok(out)
}

#[cfg(not(windows))]
fn winhttp_post(
    _host: &str,
    _port: u16,
    _use_https: bool,
    _path: &str,
    _headers: &[(String, String)],
    _body: &[u8],
) -> Result<Vec<u8>, String> {
    Err("cloud discovery HTTP transport is only implemented on Windows".to_string())
}

fn call_nsdp_api(ctx: &CloudContext, path: &str, body_obj: &Value) -> Result<Value, String> {
    let (payload, headers, aes_key) = build_signed_request(ctx, path, body_obj)?;
    let raw = winhttp_post(
        &ctx.api_host,
        ctx.api_port,
        ctx.use_https,
        path,
        &headers,
        payload.as_bytes(),
    )?;
    let resp = decrypt_api_response(&raw, &aes_key)?;
    if let Some(auth_err) = detect_auth_rejection(&resp) {
        warn!("Cloud NSDP auth rejected on {path}: {auth_err}");
        set_cloud_auth_error(Some(auth_err.clone()));
        return Err(auth_err);
    }
    set_cloud_auth_error(None);
    Ok(resp)
}

fn parse_devices_list_response(
    resp: &Value,
    preferred_pdids: &HashSet<String>,
) -> Vec<CloudPeer> {
    let Some(devices) = resp.pointer("/data/devices").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut by_pdid: HashMap<String, CloudPeer> = HashMap::new();
    for dev in devices {
        let dev_type = dev.get("deviceType").and_then(Value::as_str).unwrap_or("");
        let extra = match dev.get("extraInfoData").and_then(Value::as_object) {
            Some(m) => m,
            None => continue,
        };
        let dt = extra.get("dt").and_then(Value::as_u64).unwrap_or(0);
        let is_mobile = dev_type.eq_ignore_ascii_case("mobile") || dt == 8 || dt == 10;
        if !is_mobile {
            continue;
        }
        let pdid = match extra.get("pdid").and_then(Value::as_str) {
            Some(s) if !s.trim().is_empty() => s.trim().to_ascii_uppercase(),
            _ => continue,
        };
        let raw_ip = match extra.get("ipv4").and_then(Value::as_str) {
            Some(s) => s.split(':').next().unwrap_or("").trim(),
            None => continue,
        };
        let Ok(ip) = raw_ip.parse::<Ipv4Addr>() else {
            continue;
        };
        if !crate::adb_bridge::is_private_lan_ipv4(&ip.to_string()) {
            continue;
        }
        let device_name = extra
            .get("dn")
            .and_then(Value::as_str)
            .or_else(|| dev.get("deviceName").and_then(Value::as_str))
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("OPPO Phone")
            .to_string();
        let update_timestamp_ms = dev
            .get("updateTimeStamp")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let peer = CloudPeer {
            pdid: pdid.clone(),
            device_name,
            device_type: crate::state::device_type_name(if dt == 0 { 8 } else { dt }).to_string(),
            ip,
            update_timestamp_ms,
        };
        match by_pdid.get(&pdid) {
            Some(existing) if existing.update_timestamp_ms >= peer.update_timestamp_ms => {}
            _ => {
                by_pdid.insert(pdid, peer);
            }
        }
    }
    let mut peers: Vec<CloudPeer> = by_pdid.into_values().collect();
    peers.sort_by(|a, b| {
        let a_pref = preferred_pdids.contains(&a.pdid);
        let b_pref = preferred_pdids.contains(&b.pdid);
        b_pref
            .cmp(&a_pref)
            .then_with(|| b.update_timestamp_ms.cmp(&a.update_timestamp_ms))
    });
    peers
}

fn is_windows_hotspot_ip(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 192 && o[1] == 168 && o[2] == 137
}

/// Synchronously triggers OPPO Cloud NSDP wake (`register` with `pushToClient: true`)
/// and fetches live mobile peer IPs (`devices-list`). Safe to run inside
/// `tokio::task::spawn_blocking`.
pub fn discover_cloud_peers_blocking(preferred_pdids: &HashSet<String>) -> Vec<CloudPeer> {
    if std::env::var("OPLUS_DISABLE_CLOUD_DISCOVERY").as_deref() == Ok("1") {
        return Vec::new();
    }
    let ctx = match load_cloud_context() {
        Ok(c) => c,
        Err(e) => {
            debug!("Cloud NSDP discovery unavailable: {e}");
            return Vec::new();
        }
    };

    let route_probe_ip = crate::net_utils::last_lan_peer(Duration::from_secs(86400))
        .filter(|ip| !is_windows_hotspot_ip(*ip))
        .or_else(|| {
            crate::adb_bridge::known_peer_ips()
                .into_iter()
                .find(|ip| !is_windows_hotspot_ip(*ip))
        });
    let local_ip = route_probe_ip
        .and_then(|ip| crate::net_utils::local_ip_for(Some(&ip.to_string())))
        .or_else(|| crate::net_utils::local_ip_for(Some("114.114.114.114")))
        .or_else(|| crate::net_utils::local_ip_for(None))
        .or_else(|| {
            crate::net_utils::private_interface_ips()
                .into_iter()
                .next()
                .map(|ip| ip.to_string())
        })
        .unwrap_or_default();
    let account_digest = std::env::var("OPLUS_AD")
        .or_else(|_| std::env::var("OPLUS_ACCOUNT_DIGEST"))
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let daemon_pdid = crate::net_utils::pdid();
    let reg_pdid = if !daemon_pdid.trim().is_empty() {
        daemon_pdid.trim().to_ascii_uppercase()
    } else {
        ctx.pc_pdid.clone()
    };

    if !local_ip.is_empty() && !account_digest.is_empty() {
        let reg_body = json!({
            "version": "1.1.1",
            "deviceType": "windows",
            "deviceName": ctx.pc_name,
            "deviceClientId": ctx.dsp_client_id,
            "extraInfoData": {
                "pdid": reg_pdid,
                "dt": 6,
                "ad": account_digest,
                "dn": ctx.pc_name,
                "ipv4": local_ip,
                "flag": "SYN",
            },
            "pushToClient": true,
            "supportPgy": false,
        });
        match call_nsdp_api(&ctx, REGISTER_PATH, &reg_body) {
            Ok(_) => {
                info!("Cloud NSDP register wake sent (pc_ip={local_ip}, pdid={reg_pdid})");
                // Give the phone a brief window to receive the cloud push and upload its live IP.
                std::thread::sleep(Duration::from_millis(2500));
            }
            Err(e) => {
                warn!("Cloud NSDP register failed: {e}");
            }
        }
    }

    let resp = match call_nsdp_api(&ctx, DEVICES_LIST_PATH, &json!({})) {
        Ok(v) => v,
        Err(e) => {
            warn!("Cloud NSDP devices-list failed: {e}");
            return Vec::new();
        }
    };

    let mut all_preferred = ctx.known_device_ids.clone();
    for id in preferred_pdids {
        all_preferred.insert(id.trim().to_ascii_uppercase());
    }
    let peers = parse_devices_list_response(&resp, &all_preferred);
    if !peers.is_empty() {
        info!(
            "Cloud NSDP discovered {} mobile peer(s): {}",
            peers.len(),
            peers
                .iter()
                .map(|p| format!("{}@{}", p.pdid, p.ip))
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    peers
}

/// Async wrapper that discovers cloud peers and seeds `AppState` + `net_utils::remember_lan_peer`.
pub async fn refresh_cloud_peers(state: &crate::state::AppState) -> Vec<CloudPeer> {
    let mut preferred = HashSet::new();
    let adb_cfg = crate::adb_bridge::load_or_init_config();
    for dev in adb_cfg.devices {
        if let Some(id) = dev.oppo_device_id {
            let norm = id.trim().to_ascii_uppercase();
            if !norm.is_empty() {
                preferred.insert(norm);
            }
        }
    }
    let trusted_pdids = preferred.clone();
    let peers = tokio::task::spawn_blocking(move || discover_cloud_peers_blocking(&preferred))
        .await
        .unwrap_or_default();

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let preferred_peer = peers
        .iter()
        .find(|p| trusted_pdids.contains(&p.pdid))
        .or_else(|| {
            if trusted_pdids.is_empty() {
                peers.iter().find(|p| !is_windows_hotspot_ip(p.ip))
            } else {
                None
            }
        });
    if let Some(best) = preferred_peer {
        crate::net_utils::remember_lan_peer(best.ip);
    }
    for peer in &peers {
        state.upsert_discovered_device(crate::state::DiscoveredDevice {
            device_id: peer.pdid.clone(),
            device_name: peer.device_name.clone(),
            device_type: peer.device_type.clone(),
            ip_address: peer.ip.to_string(),
            port: 10150,
            last_seen: now_secs,
        });
        if trusted_pdids.contains(&peer.pdid) {
            crate::adb_bridge::notify_device_connected(&peer.pdid, &peer.ip.to_string());
        }
    }
    peers
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes_256_cbc_pkcs7_roundtrip() {
        let key = b"0123456789abcdef0123456789abcdef";
        let iv = b"abcdef0123456789";
        let msg = br#"{"hello":"world","n":42}"#;
        let ct = aes_256_cbc_pkcs7_encrypt(key, iv, msg).expect("encrypt");
        let pt = aes_256_cbc_pkcs7_decrypt(key, iv, &ct).expect("decrypt");
        assert_eq!(pt, msg);
    }

    #[test]
    fn extract_asar_constants_from_synthetic_bundle() {
        let fake_der = b"fake-der-key-bytes";
        let fake_b64 = BASE64.encode(fake_der);
        let bundle = format!(
            concat!(
                r#"getRsaPublicKey(){{return this.isTest()?"TEST":this.isProduction()?"{}":void 0}}"#,
                r#"getAppKey(){{return this.isTest()?"t_k":this.isProduction()?"prod_k":void 0}}"#,
                r#"getSecret(){{return this.isTest()?"t_s":this.isProduction()?"prod_s":void 0}}"#,
                r#"x="mockpassphrase16",V=new S.a({{name:"login_info",fileExtension:"dat",encryptionKey:x}})"#,
            ),
            fake_b64
        );
        let c = extract_asar_constants(bundle.as_bytes()).expect("extract");
        assert_eq!(c.rsa_pub_der, fake_der);
        assert_eq!(c.app_key, "prod_k");
        assert_eq!(c.app_secret, "prod_s");
        assert_eq!(c.store_passphrase, "mockpassphrase16");
    }

    #[test]
    fn parse_devices_list_prefers_known_and_freshest_private_mobile() {
        let resp = json!({
            "code": "0",
            "data": {
                "devices": [
                    {
                        "deviceType": "windows",
                        "deviceName": "PC",
                        "updateTimeStamp": 9999,
                        "extraInfoData": {"pdid": "PC0001", "dt": 6, "ipv4": "10.10.0.1"}
                    },
                    {
                        "deviceType": "mobile",
                        "deviceName": "Other Phone",
                        "updateTimeStamp": 5000,
                        "extraInfoData": {"pdid": "BBBBBBBBBBBB", "dt": 8, "dn": "Other Phone", "ipv4": "10.20.30.41"}
                    },
                    {
                        "deviceType": "mobile",
                        "deviceName": "My Phone",
                        "updateTimeStamp": 3000,
                        "extraInfoData": {"pdid": "aaaaaaaaaaaa", "dt": 8, "dn": "My Phone", "ipv4": "10.20.30.40"}
                    },
                    {
                        "deviceType": "mobile",
                        "deviceName": "Public IP Ignored",
                        "updateTimeStamp": 8000,
                        "extraInfoData": {"pdid": "CCCCCCCCCCCC", "dt": 8, "ipv4": "8.8.8.8"}
                    }
                ]
            }
        });
        let mut pref = HashSet::new();
        pref.insert("AAAAAAAAAAAA".to_string());
        let peers = parse_devices_list_response(&resp, &pref);
        assert_eq!(peers.len(), 2);
        assert_eq!(peers[0].pdid, "AAAAAAAAAAAA");
        assert_eq!(peers[0].ip, Ipv4Addr::new(10, 20, 30, 40));
        assert_eq!(peers[1].pdid, "BBBBBBBBBBBB");
    }

    #[test]
    fn parse_api_url_handles_https_and_port() {
        assert_eq!(
            parse_api_url("https://example.invalid"),
            ("example.invalid".to_string(), 443, true)
        );
        assert_eq!(
            parse_api_url("http://127.0.0.1:8080/api"),
            ("127.0.0.1".to_string(), 8080, false)
        );
    }
}
