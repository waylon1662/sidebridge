# BridgeHelper 签名助手（Tauri 版）

Windows 桌面助手：登录自托管 SignBridge 服务器，管设备/账号/应用/队列/设置，
USB 向导配对。界面 `src/index.html`，后端 `src-tauri/src/main.rs` + `legacy/`。

## 自动更新

- 助手内置 Tauri updater，endpoint 固定读 GitHub 滚动 prerelease
  `helper-latest` 的 `latest.json`；设置里「检查更新」发现新版一键
  下载、验签、安装、重启，登录进首页也会静默检查一次。
- 更新包用 minisign 密钥签名（与 Windows 代码签名/SmartScreen 无关）：
  公钥在 `src-tauri/tauri.conf.json`，私钥在 Nolan 家里电脑
  `D:\software\sidebridge-helper\updater\bridgehelper.key`，
  密码在同目录上一层 `updater-key-password.txt`，
  加密私钥另备份在服务器 `/opt/bridgehelper-updater/`（600）。
  私钥丢了已装用户就收不到更新，绝不进仓库。

## 发版

1. 版本号四处同步 bump：`src-tauri/tauri.conf.json`、`src-tauri/Cargo.toml`、
   `package.json`、`src/index.html`（搜旧版本号）。
2. 本地构建上传，不开自动构建（2026-12-31 Nolan 定）：在家里电脑
   本目录跑 `release-local.ps1`，本地打 NSIS 安装包、签名、生成
   `latest.json`（直链地址），用 `gh release upload --clobber`
   传到 `helper-latest`。前置：Node 在 `D:\software\node`，
   `gh auth login` 登录有效。
3. 旧版助手点检查更新验证能升到新版。
