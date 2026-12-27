# Native-TCP Wireless ADB Bridge (`adb_bridge`)

Architectural contract for `oplus-connect-daemon/src/adb_bridge.rs`. Future phone swaps and AI sessions must preserve these invariants.

## 1. Core Principle: `native-tcp` vs Android Wireless Debugging

Android 11+ Wireless Debugging (`adb_wifi_enabled = 1`) uses a random TLS port via mDNS and triggers an interactive "Allow wireless debugging on this network?" dialog on every new Wi-Fi AP/SSID, breaking unattended roaming.

`native-tcp` eliminates those prompts:
- `adb_wifi_enabled` stays `0` (Wireless Debugging OFF).
- `adbd` listens on fixed TCP port `45555` (`service.adb.tcp.port=45555` + `persist.adb.tcp.port=45555`), enabled once over USB (`adb tcpip 45555`).
- Auth uses standard ADB RSA keys (`%USERPROFILE%\.android\adbkey.pub` -> `/data/misc/adb/adb_keys`), which is SSID/AP-agnostic and never pops network trust dialogs.
- When `oplus-connect-daemon` discovers the phone's current LAN IP (via LAN SDP or PR #11 zero-click `SENSELESS` multicast), it calls `adb_bridge` to run `adb connect <lan_ip>:45555`.

## 2. Module Contract & Hooks

- **Standalone module**: `oplus-connect-daemon/src/adb_bridge.rs` (zero coupling to SCP/UKEY2/Panta).
- **Single hook**: `AppState::upsert_device` (`oplus-connect-daemon/src/state.rs`) invokes `crate::adb_bridge::notify_device_connected(&adb_id, &ip)` when `device.is_connected && device.ip_address.is_some()`.
- **Config**: `%LOCALAPPDATA%\OPlusConnect\adb-bridge.json`.
  - Auto-migrates `%LOCALAPPDATA%\Borey\OppoLanLink\trusted-device.json` on first run if missing.
  - Supports multiple phones in `devices[]`, keyed by `oppo_device_id` and verified by `android_id_sha256` (uppercase SHA-256 hex of `settings get secure android_id`).
- **Windows File-Received Toast**: `oplus-connect-daemon/src/file_share/receive.rs` adds `#[cfg(windows)]` in `notify_received` calling `crate::panta::show_desktop_notification` so received phone files appear in Windows Notification Center.

## 3. Security & Reliability Invariants

1. **Private LAN Only**: `is_private_lan_ipv4` allows only RFC1918 (`10/8`, `172.16/12`, `192.168/16`).
2. **Identity Check**: After `adb connect`, reads `settings get secure android_id`, compares SHA-256 against `android_id_sha256`, and immediately runs `adb disconnect` on mismatch.
3. **Self-Healing `adb_wifi_enabled = 0`**: If `enforce_disable_wireless_debug` is true (default), resets `adb_wifi_enabled` from `1` back to `0`.
4. **Non-Blocking & Throttled**: Runs on a detached thread with per-device cooldown (`cooldown_secs`, default `15`).
5. **Test Isolation**: `notify_device_connected` is a `#[cfg(test)]` no-op.

## 4. Onboarding a New Phone

Plug in the new phone via USB (USB Debugging ON, RSA key trusted) and run:
```powershell
.\target\release\oplus-connect-daemon.exe --onboard-adb
# Optional explicit args:
.\target\release\oplus-connect-daemon.exe --onboard-adb <usb_serial> <oppo_device_id>
```
This runs `adb tcpip 45555`, sets `persist.adb.tcp.port 45555` (best effort), sets `adb_wifi_enabled 0`, hashes `android_id`, and upserts `adb-bridge.json`. On non-root phones after a full reboot, re-plug USB once and run `adb tcpip 45555`.

## 5. Non-Negotiable Rules for Future AI Sessions

- NEVER switch back to `adb_wifi_enabled=1` / `adb pair` / mDNS TLS debugging.
- NEVER scatter ADB logic into `scp/`, `discovery/`, or `panta/`; keep the single hook in `state.rs` so upstream `YuKongA/oplus-connect` merges stay conflict-free.
- NEVER remove the `#[cfg(windows)]` toast branch in `file_share/receive.rs`.
- Upstream PR #11 `scp/oobkey.rs` checks macOS `/Library/Application Support/O+Connect/ndsf.db`; on Windows it cleanly falls back to `None`.
