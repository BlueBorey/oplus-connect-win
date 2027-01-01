//! Oobkey same-account LAN reconnect ("senseless") using the cached session key.
//!
//! Protocol recovered from the official daemon (O+Connect 17.100.15) and verified
//! against captured traffic:
//!
//! ```text
//! SCP Hello -> Sync (key_type = 2)
//! msg_type 5  {"op":0,"ver":[512]}                  ClientVersion
//! msg_type 6  {"ver":512,"op":1}                    ServerVersion
//! msg_type 6  op 200 ClientHello  (id/salt 32B b64)
//! msg_type 6  op 201 ServerHello  (id/salt/ets)
//! msg_type 6  op 204 ClientHandshakeFinished (ets)
//! msg_type 7  12 random bytes                       SCP AES-GCM nonce
//! ```
//!
//! With a cached session key the key-exchange messages (op 202/203) are skipped.
//! The `ets` value is AES-256-GCM(key = session key, nonce = sha256(csalt||ssalt)[..12],
//! plaintext = big-endian timestamp). The server's ets decrypts to
//! `client_ts + 1h`; our finished ets encrypts `client_ts + 2h`.
//!
//! After the handshake both sides rotate:
//! `next = HKDF-SHA256(ikm = old key, salt = csalt||ssalt, info = ssalt||csalt)`.

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// One-hour step added for each `ets` field in the handshake.
pub const ETS_STEP_MS: u64 = 3_600_000;

fn official_ndsf_db_path() -> PathBuf {
    if let Some(custom) = std::env::var_os("OPLUS_NDSF_DB").filter(|v| !v.is_empty()) {
        return PathBuf::from(custom);
    }
    #[cfg(windows)]
    {
        if let Some(appdata) = std::env::var_os("APPDATA").filter(|v| !v.is_empty()) {
            return PathBuf::from(appdata).join("O+Connect").join("ndsf.db");
        }
        PathBuf::from(r"C:\ProgramData\O+Connect\ndsf.db")
    }
    #[cfg(not(windows))]
    {
        PathBuf::from("/Library/Application Support/O+Connect/ndsf.db")
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct SessionStore {
    pub peer_key_id: String,
    pub sso_id: String,
    pub session_key_b64: String,
    #[serde(default)]
    pub local_key_id: Option<String>,
}

pub fn store_path() -> PathBuf {
    crate::net_utils::config_dir()
        .join("oppo-connect")
        .join("oobkey-session.json")
}

impl SessionStore {
    /// Loads the cached session key from our own data file, or bootstraps it
    /// once from the official daemon's `ndsf.db` (only `session_key` table).
    pub fn load_or_import() -> io::Result<Self> {
        let path = store_path();
        match Self::load_from(&path) {
            Ok(store) => return Ok(store),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        let store = Self::import_from_official()?;
        store.save_to(&path)?;
        Ok(store)
    }

    /// Forces a fresh import from the official `ndsf.db` and updates our local
    /// `oobkey-session.json` (used when a cached key is rejected/stale).
    pub fn refresh_from_official() -> io::Result<Self> {
        let store = Self::import_from_official()?;
        store.save_to(&store_path())?;
        Ok(store)
    }

    fn load_from(path: &Path) -> io::Result<Self> {
        let text = std::fs::read_to_string(path)?;
        let store: Self = serde_json::from_str(&text)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        store.key_bytes()?;
        Ok(store)
    }

    #[cfg(windows)]
    fn import_from_official() -> io::Result<Self> {
        let db_path = official_ndsf_db_path();
        if !db_path.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("official ndsf.db not found at {}", db_path.display()),
            ));
        }
        let line = win_sqlite_query_single_text(
            &db_path,
            "SELECT session_id || '|' || session_key FROM session_key LIMIT 1;",
        )?
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("no cached Oobkey session in {}", db_path.display()),
            )
        })?;
        let local_key_id = win_sqlite_query_single_text(
            &db_path,
            "SELECT key_id FROM user_key_info LIMIT 1;",
        )
        .ok()
        .flatten()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
        Self::parse_session_row(&line, local_key_id)
    }

    #[cfg(not(windows))]
    fn import_from_official() -> io::Result<Self> {
        let db_path = official_ndsf_db_path();
        let db_str = db_path.to_string_lossy();
        let output = std::process::Command::new("/usr/bin/sqlite3")
            .args([
                "-readonly",
                db_str.as_ref(),
                "SELECT session_id || '|' || session_key FROM session_key LIMIT 1;",
            ])
            .output()
            .map_err(|e| {
                io::Error::new(io::ErrorKind::NotFound, format!("sqlite3 unavailable: {e}"))
            })?;
        if !output.status.success() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "no cached Oobkey session in {}: {}",
                    db_path.display(),
                    String::from_utf8_lossy(&output.stderr).trim()
                ),
            ));
        }
        let text = String::from_utf8_lossy(&output.stdout);
        let line = text.lines().next().unwrap_or("").trim();
        let local_key_id = std::process::Command::new("/usr/bin/sqlite3")
            .args([
                "-readonly",
                db_str.as_ref(),
                "SELECT key_id FROM user_key_info LIMIT 1;",
            ])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .and_then(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .next()
                    .map(|s| s.trim().to_string())
            })
            .filter(|s| !s.is_empty());
        Self::parse_session_row(line, local_key_id)
    }

    fn parse_session_row(line: &str, local_key_id: Option<String>) -> io::Result<Self> {
        let (session_id, key) = line.trim().split_once('|').ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "ndsf.db session_key row malformed",
            )
        })?;
        let (peer_key_id, sso_id) = session_id.rsplit_once('-').ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "ndsf.db session_id malformed")
        })?;
        let store = Self {
            peer_key_id: peer_key_id.trim().to_string(),
            sso_id: sso_id.trim().to_string(),
            session_key_b64: key.trim().to_string(),
            local_key_id,
        };
        store.key_bytes()?;
        Ok(store)
    }

    fn save_to(&self, path: &Path) -> io::Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
            }
        }
        let json =
            serde_json::to_vec(self).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let mut options = OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(path)?;
        file.write_all(&json)?;
        file.sync_all()
    }

    pub fn key_bytes(&self) -> io::Result<[u8; 32]> {
        let raw = STANDARD
            .decode(self.session_key_b64.trim())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        if raw.len() != 32 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("session key must be 32 bytes, got {}", raw.len()),
            ));
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&raw);
        Ok(key)
    }

    /// Derives and persists the session key for the next handshake.
    pub fn rotate_and_save(
        &mut self,
        client_salt_b64: &str,
        server_salt_b64: &str,
    ) -> io::Result<()> {
        let next = derive_next_session_key(&self.key_bytes()?, client_salt_b64, server_salt_b64)?;
        self.session_key_b64 = STANDARD.encode(next);
        self.save_to(&store_path())?;
        self.sync_official_db();
        Ok(())
    }

    /// Best-effort mirror into the official daemon's `session_key` table so the
    /// two clients keep the same rotating key.
    #[cfg(windows)]
    fn sync_official_db(&self) {
        let db_path = official_ndsf_db_path();
        if !db_path.is_file() {
            return;
        }
        let session_id = format!("{}-{}", self.peer_key_id, self.sso_id);
        let sql = format!(
            "UPDATE session_key SET session_key='{}' WHERE session_id='{}';",
            self.session_key_b64.replace('\'', "''"),
            session_id.replace('\'', "''")
        );
        if let Err(e) = win_sqlite_exec(&db_path, &sql) {
            tracing::debug!("oobkey: official ndsf.db sync failed: {e}");
        }
    }

    #[cfg(not(windows))]
    fn sync_official_db(&self) {
        use std::io::Write as _;
        use std::process::{Command, Stdio};
        let db_path = official_ndsf_db_path();
        let session_id = format!("{}-{}", self.peer_key_id, self.sso_id);
        // The directory holding ndsf.db is root-owned and not writable, so a
        // normal rollback journal cannot be created there; journal_mode=MEMORY
        // keeps the journal in memory and only writes the (world-writable) db.
        let sql = format!(
            "PRAGMA journal_mode=MEMORY; UPDATE session_key SET session_key='{}' WHERE session_id='{}';",
            self.session_key_b64.replace("'", "''"),
            session_id.replace("'", "''")
        );
        let Ok(mut child) = Command::new("/usr/bin/sqlite3")
            .arg(&db_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
        else {
            return;
        };
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(sql.as_bytes());
        }
        if let Ok(output) = child.wait_with_output() {
            if !output.status.success() {
                tracing::debug!(
                    "oobkey: official ndsf.db sync failed: {}",
                    String::from_utf8_lossy(&output.stderr).trim()
                );
            }
        }
    }
}

#[cfg(windows)]
fn load_winsqlite3() -> io::Result<windows_sys::Win32::Foundation::HMODULE> {
    use windows_sys::Win32::System::LibraryLoader::LoadLibraryW;
    let wide: Vec<u16> = "winsqlite3.dll\0".encode_utf16().collect();
    let h = unsafe { LoadLibraryW(wide.as_ptr()) };
    if h.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "winsqlite3.dll unavailable",
        ));
    }
    Ok(h)
}

#[cfg(windows)]
fn win_sqlite_query_single_text(db_path: &Path, sql: &str) -> io::Result<Option<String>> {
    use std::ffi::{CStr, CString, c_char, c_int, c_void};
    use windows_sys::Win32::Foundation::FreeLibrary;
    use windows_sys::Win32::System::LibraryLoader::GetProcAddress;

    type OpenV2 = unsafe extern "C" fn(*const c_char, *mut *mut c_void, c_int, *const c_char) -> c_int;
    type PrepareV2 = unsafe extern "C" fn(
        *mut c_void,
        *const c_char,
        c_int,
        *mut *mut c_void,
        *mut *const c_char,
    ) -> c_int;
    type Step = unsafe extern "C" fn(*mut c_void) -> c_int;
    type ColumnText = unsafe extern "C" fn(*mut c_void, c_int) -> *const c_char;
    type Finalize = unsafe extern "C" fn(*mut c_void) -> c_int;
    type Close = unsafe extern "C" fn(*mut c_void) -> c_int;

    let h = load_winsqlite3()?;
    struct LibGuard(windows_sys::Win32::Foundation::HMODULE);
    impl Drop for LibGuard {
        fn drop(&mut self) {
            unsafe {
                FreeLibrary(self.0);
            }
        }
    }
    let _guard = LibGuard(h);

    unsafe {
        let open_v2: OpenV2 = std::mem::transmute(
            GetProcAddress(h, b"sqlite3_open_v2\0".as_ptr())
                .ok_or_else(|| io::Error::other("sqlite3_open_v2 missing"))?,
        );
        let prepare_v2: PrepareV2 = std::mem::transmute(
            GetProcAddress(h, b"sqlite3_prepare_v2\0".as_ptr())
                .ok_or_else(|| io::Error::other("sqlite3_prepare_v2 missing"))?,
        );
        let step: Step = std::mem::transmute(
            GetProcAddress(h, b"sqlite3_step\0".as_ptr())
                .ok_or_else(|| io::Error::other("sqlite3_step missing"))?,
        );
        let column_text: ColumnText = std::mem::transmute(
            GetProcAddress(h, b"sqlite3_column_text\0".as_ptr())
                .ok_or_else(|| io::Error::other("sqlite3_column_text missing"))?,
        );
        let finalize: Finalize = std::mem::transmute(
            GetProcAddress(h, b"sqlite3_finalize\0".as_ptr())
                .ok_or_else(|| io::Error::other("sqlite3_finalize missing"))?,
        );
        let close: Close = std::mem::transmute(
            GetProcAddress(h, b"sqlite3_close\0".as_ptr())
                .ok_or_else(|| io::Error::other("sqlite3_close missing"))?,
        );

        let db_c = CString::new(db_path.to_string_lossy().as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid db path"))?;
        let sql_c = CString::new(sql)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid sql"))?;

        let mut db: *mut c_void = std::ptr::null_mut();
        // SQLITE_OPEN_READONLY = 1
        let rc = open_v2(db_c.as_ptr(), &mut db, 1, std::ptr::null());
        if rc != 0 || db.is_null() {
            if !db.is_null() {
                close(db);
            }
            return Err(io::Error::other(format!("sqlite3_open_v2 rc={rc}")));
        }
        let mut stmt: *mut c_void = std::ptr::null_mut();
        let rc = prepare_v2(db, sql_c.as_ptr(), -1, &mut stmt, std::ptr::null_mut());
        if rc != 0 || stmt.is_null() {
            close(db);
            return Err(io::Error::other(format!("sqlite3_prepare_v2 rc={rc}")));
        }
        let mut out = None;
        // SQLITE_ROW = 100
        if step(stmt) == 100 {
            let ptr = column_text(stmt, 0);
            if !ptr.is_null() {
                out = Some(CStr::from_ptr(ptr).to_string_lossy().into_owned());
            }
        }
        finalize(stmt);
        close(db);
        Ok(out)
    }
}

#[cfg(windows)]
fn win_sqlite_exec(db_path: &Path, sql: &str) -> io::Result<()> {
    use std::ffi::{CString, c_char, c_int, c_void};
    use windows_sys::Win32::Foundation::FreeLibrary;
    use windows_sys::Win32::System::LibraryLoader::GetProcAddress;

    type OpenV2 = unsafe extern "C" fn(*const c_char, *mut *mut c_void, c_int, *const c_char) -> c_int;
    type Exec = unsafe extern "C" fn(
        *mut c_void,
        *const c_char,
        *const c_void,
        *mut c_void,
        *mut *mut c_char,
    ) -> c_int;
    type Free = unsafe extern "C" fn(*mut c_void);
    type Close = unsafe extern "C" fn(*mut c_void) -> c_int;

    let h = load_winsqlite3()?;
    struct LibGuard(windows_sys::Win32::Foundation::HMODULE);
    impl Drop for LibGuard {
        fn drop(&mut self) {
            unsafe {
                FreeLibrary(self.0);
            }
        }
    }
    let _guard = LibGuard(h);

    unsafe {
        let open_v2: OpenV2 = std::mem::transmute(
            GetProcAddress(h, b"sqlite3_open_v2\0".as_ptr())
                .ok_or_else(|| io::Error::other("sqlite3_open_v2 missing"))?,
        );
        let exec: Exec = std::mem::transmute(
            GetProcAddress(h, b"sqlite3_exec\0".as_ptr())
                .ok_or_else(|| io::Error::other("sqlite3_exec missing"))?,
        );
        let free: Free = std::mem::transmute(
            GetProcAddress(h, b"sqlite3_free\0".as_ptr())
                .ok_or_else(|| io::Error::other("sqlite3_free missing"))?,
        );
        let close: Close = std::mem::transmute(
            GetProcAddress(h, b"sqlite3_close\0".as_ptr())
                .ok_or_else(|| io::Error::other("sqlite3_close missing"))?,
        );

        let db_c = CString::new(db_path.to_string_lossy().as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid db path"))?;
        let sql_c = CString::new(sql)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid sql"))?;

        let mut db: *mut c_void = std::ptr::null_mut();
        // SQLITE_OPEN_READWRITE = 2
        let rc = open_v2(db_c.as_ptr(), &mut db, 2, std::ptr::null());
        if rc != 0 || db.is_null() {
            if !db.is_null() {
                close(db);
            }
            return Err(io::Error::other(format!("sqlite3_open_v2 rw rc={rc}")));
        }
        let mut err_ptr: *mut c_char = std::ptr::null_mut();
        let rc = exec(
            db,
            sql_c.as_ptr(),
            std::ptr::null(),
            std::ptr::null_mut(),
            &mut err_ptr,
        );
        if !err_ptr.is_null() {
            free(err_ptr as *mut c_void);
        }
        close(db);
        if rc != 0 {
            return Err(io::Error::other(format!("sqlite3_exec rc={rc}")));
        }
        Ok(())
    }
}

/// `HKDF-SHA256(ikm = old key, salt = csalt||ssalt, info = ssalt||csalt)`
pub fn derive_next_session_key(
    old_key: &[u8; 32],
    client_salt_b64: &str,
    server_salt_b64: &str,
) -> io::Result<[u8; 32]> {
    let mut salt = Vec::with_capacity(client_salt_b64.len() + server_salt_b64.len());
    salt.extend_from_slice(client_salt_b64.as_bytes());
    salt.extend_from_slice(server_salt_b64.as_bytes());
    let mut info = Vec::with_capacity(salt.len());
    info.extend_from_slice(server_salt_b64.as_bytes());
    info.extend_from_slice(client_salt_b64.as_bytes());
    let mut next = [0u8; 32];
    Hkdf::<Sha256>::new(Some(&salt), old_key)
        .expand(&info, &mut next)
        .map_err(|_| io::Error::other("hkdf expand failed"))?;
    Ok(next)
}

pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Generates the random salt and the account proof `id` required by the
/// phone's V2ClientHello check: `id = base64(sha256(sso_id || salt_bytes))`.
pub fn new_client_salt_and_id(sso_id: &str) -> io::Result<(String, String)> {
    let mut salt = [0u8; 32];
    getrandom::fill(&mut salt).map_err(io::Error::other)?;
    let mut hasher = Sha256::new();
    hasher.update(sso_id.as_bytes());
    hasher.update(salt);
    Ok((STANDARD.encode(salt), STANDARD.encode(hasher.finalize())))
}

/// `sha256(client_salt_b64 || server_salt_b64)[..12]`
pub fn ets_nonce(client_salt_b64: &str, server_salt_b64: &str) -> [u8; 12] {
    let mut hasher = Sha256::new();
    hasher.update(client_salt_b64.as_bytes());
    hasher.update(server_salt_b64.as_bytes());
    let digest = hasher.finalize();
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&digest[..12]);
    nonce
}

pub fn ets_encrypt(key: &[u8; 32], nonce: &[u8; 12], ts_ms: u64) -> io::Result<String> {
    let cipher = Aes256Gcm::new(key.into());
    let ciphertext = cipher
        .encrypt(&Nonce::from(*nonce), ts_ms.to_be_bytes().as_ref())
        .map_err(|_| io::Error::other("ets encrypt failed"))?;
    Ok(STANDARD.encode(ciphertext))
}

pub fn ets_decrypt(key: &[u8; 32], nonce: &[u8; 12], ets_b64: &str) -> io::Result<u64> {
    let ciphertext = STANDARD
        .decode(ets_b64.trim())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let cipher = Aes256Gcm::new(key.into());
    let plaintext = cipher
        .decrypt(&Nonce::from(*nonce), ciphertext.as_ref())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "ets authentication failed"))?;
    if plaintext.len() != 8 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ets plaintext must be 8 bytes",
        ));
    }
    Ok(u64::from_be_bytes(plaintext[..8].try_into().unwrap()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_id_is_sha256_of_sso_id_and_salt() {
        let (salt_b64, id_b64) = new_client_salt_and_id("1234567890").unwrap();
        let salt = STANDARD.decode(salt_b64).unwrap();
        let mut expected = Sha256::new();
        expected.update(b"1234567890");
        expected.update(&salt);
        assert_eq!(id_b64, STANDARD.encode(expected.finalize()));
        assert_eq!(STANDARD.decode(&id_b64).unwrap().len(), 32);
        // Changing the sso id changes the proof for the same salt.
        let mut other = Sha256::new();
        other.update(b"999");
        other.update(&salt);
        assert_ne!(id_b64, STANDARD.encode(other.finalize()));
    }

    #[test]
    fn ets_round_trip_and_rejects_wrong_key() {
        let key = [7u8; 32];
        let nonce = ets_nonce("AAAA", "BBBB");
        let ts = 1_798_293_534_521u64;
        let ets = ets_encrypt(&key, &nonce, ts).unwrap();
        assert_eq!(STANDARD.decode(&ets).unwrap().len(), 24);
        assert_eq!(ets_decrypt(&key, &nonce, &ets).unwrap(), ts);
        assert!(ets_decrypt(&[8u8; 32], &nonce, &ets).is_err());
        assert_ne!(ets_nonce("AAAA", "BBBB"), ets_nonce("BBBB", "AAAA"));
    }

    #[test]
    fn rotation_uses_salt_and_reversed_info() {
        let old = [3u8; 32];
        let next = derive_next_session_key(&old, "csalt", "ssalt").unwrap();
        // Manual HKDF over salt = csalt||ssalt, info = ssalt||csalt.
        let mut expected = [0u8; 32];
        Hkdf::<Sha256>::new(Some(b"csaltssalt"), &old)
            .expand(b"ssaltcsalt", &mut expected)
            .unwrap();
        assert_eq!(next, expected);
        // Argument order matters.
        assert_ne!(
            next,
            derive_next_session_key(&old, "ssalt", "csalt").unwrap()
        );
    }
}
