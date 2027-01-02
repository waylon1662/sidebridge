# BridgeHelper-桥助手 / BridgeHelper

English: BridgeHelper is the desktop part of the SideBridge trio. Sign in to
your server, then run the first-time setup wizard: it pairs over USB, uploads
pairing files, signs in to Apple ID, registers, signs, and installs the
server-signed SideBridge over USB. The sign-in is remembered (token in the
system credential store, never the password).

SideBridge 三件套之一（电脑端）。手机端与本助手同在 [waylon1662/sidebridge](https://github.com/waylon1662/sidebridge)，服务器端在 [waylon1662/signbridge](https://github.com/waylon1662/signbridge)。

电脑端小工具：打开先连接你的服务器（地址 + 管理员密码），连通进主页
（服务器状态 / Apple ID 状态 / 设备列表）；点「首次接入」（已有设备时
「添加设备」）走六步向导一条龙：插线检测信任 → 建会话上传双配对
（lockdown 直连 + RPPairing 回环）→ Apple ID 登录/验证码（已登录可跳过）
→ 注册 team → 设备令牌（可复制）→ 证书状态 + 风险勾选确认 → 签名 →
下载已签包、数据线安装 SideBridge，再把两份配对写进 SideBridge 的
Documents，全新装机后直连和回环都能直接读到。手机全程别拔线。
完成后如提示未受信任的开发者，到手机「设置 → 通用 → VPN 与设备管理」点信任。

网页管理已并入小助手：登录后主页/设备/账号/应用/日志/设置页直接管
服务器——看设备/账号（Apple ID 脱敏）/应用到期/续签队列与日志，
续签单个应用或整台设备、开关自动续签、改设备 IP、改 Anisette 地址；
删除设备/账号/应用与撤销设备令牌是破坏性操作，弹窗确认后还要输
管理员密码复核（初始密码未改时服务端拒绝，先去门户改密）。
旧服务端不支持时界面会明说升级服务端，不编造数据。

记住登录态：服务器地址和界面语言存普通配置（用户配置目录），
管理员令牌存系统凭据库（Windows 凭据管理器 / macOS 钥匙串），
不存明文密码。打开自动用存的令牌连接，连通直接进主页；
连不上或登录过期回连接页，可重试、重新登录或换服务器。
主页「退出并忘记此服务器」会吊销令牌并清掉凭据库与配置。
Apple ID 密码只发给你的服务器，不保存在这台电脑。

## 用法

1. Windows 先装经典版 iTunes（apple.com 下载，含 Apple Mobile Device Support）；
   微软商店版可能不行。macOS 不用装。
2. 双击 BridgeHelper-桥助手：填服务器地址和管理员密码，点「登录并记住」。
3. 主页点「首次接入」，数据线连手机（解锁停主屏幕，弹窗点「信任此电脑」），
   照向导走完登录、验证码、令牌、证书确认；窗口别关、手机别拔线。
4. 看到「全部完成」再拔线，打开手机上的 SideBridge 即可。

命令行旧用法保留：带参数运行（`--cli`/`--pair-only`/服务器地址）走 CLI 版——
先在浏览器打开服务器向导页（`/onboard`）拿一次性配对码，小助手输码上传双配对，
回网页走完登录、注册、签名，小助手等签好后数据线安装。
只想上传配对、不等签名安装时加 `--pair-only`（签名后在网页点安装链接装机，
配对文件需手动导入）。

要求 iOS / iPadOS 17.4+（配对最低版本，预检按真机版本判断；26.4 以下只走回环刷新）。配对文件含设备凭证，只经 HTTPS 上传
或数据线写入手机，不落盘、不打印。
服务器必须自建，不要共用别人的服务器（Apple ID 登录态和私钥都在服务器上）。

## 开发

Rust + idevice 库（MIT），版本锁死 =0.1.69，与服务端一致，
两端一起升级。管理员令牌用 keyring crate 存系统凭据库。
GitHub Actions 出 Windows 单 exe（静态 CRT）、macOS 通用二进制，
并在 Linux（x86_64）跑单测+构建出二进制（x11 后端，
Wayland 桌面走 XWayland；Linux 非发布目标，记住登录不持久化）。
未签名：Windows 可能弹 SmartScreen、macOS 可能被 Gatekeeper 拦，
右键打开或去隐私设置放行。

## 构建钉版

- Rust toolchain 钉 1.89.0（`rust-toolchain.toml` 与 CI
  `.github/workflows/helper-build.yml` 两处一起改）。
- 依赖以仓库内 `Cargo.lock` 为准（2026-12-29 由 CI 产物
  核验后提交钉版），CI 测试/构建一律 `--locked`，lock 缺失
  即 fail-closed 拒绝生成放行；各 job 与 test job 的 lock
  哈希逐字节比对（防测试/构建依赖分叉）。改
  `Cargo.toml` 后须重新生成 lock 一并提交，否则
  `--locked` 会失败。
- `.cargo/config.toml` 设 resolver fallback：生成 lock 时
  优先选 `rust-version <= 1.89` 的依赖版本，避免解析到
  要求更高 rustc 的最新版。
