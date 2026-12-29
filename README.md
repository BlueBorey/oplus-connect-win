# OPLUS Connect (Windows Personal All-in-One Edition)

面向 OPPO / OnePlus / realme 设备的 **Windows 个人自用一体化版本**（基于 `YuKongA/oplus-connect` 分叉维护）。编译为单个零黑框 Windows 原生可执行文件（`oplus-connect-daemon.exe`），无需 VBS、PowerShell 包装脚本或独立无线 ADB 启动项。

## 核心一体化能力

- **零弹窗单进程运行**：Release 版本使用 `windows_subsystem = "windows"`，双击或开机自启直接常驻，无任何控制台黑框。
- **单实例互斥锁与自动日志轮转**：内置 Win32 命名互斥锁防止重复多开；日志写入 `%LOCALAPPDATA%\OPlusConnect\daemon.log`（无 ANSI 转义符，超过 2 MB 自动轮转为 `daemon.log.old`）。
- **局域网发现与零点击自动重连**：支持 SDP 发现、PC 主动 KSC 重连（TCP `46888`）、TCP 保活、剪贴板双向同步与文件互传。
- **内置 `native-tcp` 无线 ADB 自愈**：默认保持 `adb_wifi_enabled = 0`，固定端口 `45555` + RSA 密钥鉴权，周期性自愈重连并在断线/离线时自动清理重建（详见 [docs/NATIVE_ADB_BRIDGE.md](docs/NATIVE_ADB_BRIDGE.md)）。
- **原生 Win32 托盘与手机截图通知**：绿底白加号托盘图标（兼容 Explorer 重启自动恢复），左/右键弹出菜单：实时互联与 ADB 状态、立即重连、复制最新截图、打开接收目录、查看运行日志、**开机自动启动**（直写 `HKCU\...\Run\OPlusConnect`）、退出；新截图自动拉取并弹出含「复制图片 / 打开位置」按钮的 Windows 通知。

## 构建与部署

需要 Rust `stable-x86_64-pc-windows-gnullvm` 工具链与 LLVM-MinGW UCRT：

```powershell
# 仅跑测试与构建 release 二进制
.\scripts\build-deploy-win.ps1

# 测试、构建、部署到 %LOCALAPPDATA%\OPlusConnect、写入自启并拉起
.\scripts\build-deploy-win.ps1 -Deploy
```

### CLI 工具模式

```powershell
# 将 USB 连接的新手机接入 native-tcp 45555 并写入 adb-bridge.json
.\oplus-connect-daemon.exe --onboard-adb [usb_serial] [oppo_device_id]

.\oplus-connect-daemon.exe --version
.\oplus-connect-daemon.exe --help
```

## 本地配置（仅存本机，勿提交进仓库）

### `%LOCALAPPDATA%\OPlusConnect\config.json`

首次启动若不存在会自动生成默认文件：

```json
{
  "auto_accept": true,
  "pdid": "YOUR_PDID",
  "account_digest": "YOUR_ACCOUNT_DIGEST",
  "log_level": "info",
  "adb_keepalive_secs": 30
}
```

- `pdid` / `account_digest` / `display_name` / `download_dir` 均为可选字段；仅在对应环境变量未设置时作为默认值生效。
- `adb_keepalive_secs`：周期性检查并自愈 `native-tcp` 无线 ADB 的间隔秒数（设为 `0` 关闭，开启时最小 `10` 秒）。

### `%LOCALAPPDATA%\OPlusConnect\adb-bridge.json`

```json
{
  "enabled": true,
  "adb_path": "adb.exe",
  "fixed_tcp_port": 45555,
  "cooldown_secs": 15,
  "devices": [
    {
      "oppo_device_id": "DEVICE_SERIAL_PLACEHOLDER",
      "android_id_sha256": "ANDROID_ID_SHA256_PLACEHOLDER",
      "usb_serial": "USB_SERIAL_PLACEHOLDER",
      "model": "TEST_MODEL",
      "last_ip": "10.0.0.5"
    }
  ]
}
```

## 目录与上游说明

```text
oplus-connect-daemon/   # 协议守护、Windows 运行时、托盘、截图通知与 ADB 桥接
oplus-connect-gui/      # 上游 Linux（Wayland）/ macOS 14+ 原生桌面客户端
scripts/                # Windows 构建部署脚本与上游打包脚本
docs/                   # 跨端协议规范与 native-tcp ADB 桥接契约
```

- 上游协议与跨端细节见 [docs/oplus-connect-protocol.md](docs/oplus-connect-protocol.md) 与 [docs/NATIVE_ADB_BRIDGE.md](docs/NATIVE_ADB_BRIDGE.md)。
- 许可证：[MIT](LICENSE)
