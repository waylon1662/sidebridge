# SideBridge

## 中文

SideBridge 是三件套的手机端（iOS/iPadOS）。**手机端已重做，不再 fork SideStore**：
`redo-app/` 是自有 SwiftUI 代码，只借 SideStore 的四栏布局（我的应用 / 软件源 /
队列 / 设置）与软件源格式，不再给旧 fork 打补丁。

签名放在自建服务器端，手机上不用登 Apple ID，私钥不下服务器。打开直接进主界面，
不选配对、不登 Apple ID；配对与设备令牌由签名助手首次接入时注入，之后手机自己
管理续签与安装。界面全中文（中/英双语）。

| 组件 | 仓库 | 作用 |
| --- | --- | --- |
| 手机端 SideBridge | 本仓库 `redo-app` 分支 [`redo-app/`](redo-app/README.md) | 我的应用续签、软件源安装、队列、设置；服务器签名、手机本地安装 |
| 服务器端 SignBridge | [waylon1662/signbridge](https://github.com/waylon1662/signbridge) | 自建 VPS，Apple ID 登录态与证书私钥只在服务器 |
| BridgeHelper 签名助手（电脑端） | 本仓库 `tools/`（见助手说明） | 首次接入插线生成双配对、注入配对与令牌、快捷覆盖安装 |

流程：① 部署 SignBridge 服务器 ② 打开签名助手连服务器（记住登录态 30 天）
③ 插线首次接入生成双配对 ④ 助手快捷覆盖安装 SideBridge 并注入配对与令牌
⑤ 之后在手机软件里续签、装软件，不用再插电脑。每人自建服务器，不要共用。
免费账号限制：最多同时装 3 个侧载应用、10 个 App ID/7 天、最多 3 台设备、
2 张证书，证书满再签会撤销旧证书。

### 安装与续签怎么走

- 签名：手机把包发到自建服务器签，签好发回手机——普通网络即可，流量/Wi-Fi 都行。
- 装进手机：直连优先（ldprobe 手法直连 lockdownd 62078，iOS 26.4+/27、
  Wi-Fi/热点，不开 VPN、不跟 Loon 抢 VPN 位）；直连不行切回环
  （minimuxer 49152，软件开小 VPN 自己连自己）；本地装失败再退回服务器连手机装。
- 双配对分开存：lockdown（直连）+ RPPairing（回环），助手一次生成并注入。
- 设备令牌 30 天、活动自动续期，助手自动注入，软件里没有手填入口。

### 参考的上游（借鉴，不是 fork 关系）

| 上游 | 参考了什么 |
| --- | --- |
| [SideStore](https://github.com/SideStore/SideStore) | 手机界面四栏布局、软件源格式 |
| [JAS](https://github.com/jkcoxson/jas) | 服务器端签名底子（SignBridge 在其基础上自建） |
| [isideload](https://github.com/nab138/isideload) | Apple ID 登录与签名 |
| [idevice](https://github.com/jkcoxson/idevice) | 配对与 USB/网络通信 |
| [minimuxer](https://github.com/jkcoxson/minimuxer) | 回环安装 |
| ldprobe（zhosix） | 不用回环 VPN 的直连安装手法 |
| [BariStore](https://github.com/barismd/BariStore) | 登录重试、保留应用权限等做法 |

各上游的许可证以其仓库为准；引用/复用代码处保留原声明。

### 旧 fork 代码

仓库里旧的 SideStore fork 代码暂时保留（其它分支与根目录旧工程），
等重做版真机验通、能用之后再删。在此之前不要在旧代码上加功能。
GitHub 仓库的 fork 标记是建仓时留下的，代码关系以上面说明为准。

### 未实测

- 重做版直连/回环本地安装、软件源安装、续签全链待真机验证，
  代码已推、云端构建出包不等于真机可用。

## English

SideBridge is the phone client (iOS/iPadOS) of a three-part set.
**The phone app has been rewritten and is no longer a SideStore fork**:
`redo-app/` is our own SwiftUI code that only borrows SideStore's four-tab
layout (My Apps / Sources / Queue / Settings) and source format. The old fork
is no longer patched.

Signing happens on your self-hosted server; no Apple ID login on the phone,
and the private key never leaves the server. The app opens straight to the
main UI — no pairing picker, no Apple ID prompt. Pairings and the device
token are injected by the desktop helper on first setup; afterwards the
phone manages renewal and installs itself. UI is Chinese/English.

| Part | Repository | Role |
| --- | --- | --- |
| SideBridge client | This repo, `redo-app` branch, [`redo-app/`](redo-app/README.md) | Renewal, source installs, queue, settings; server signs, phone installs locally |
| SignBridge server | [waylon1662/signbridge](https://github.com/waylon1662/signbridge) | Self-hosted on your VPS; Apple ID session and certificate key stay on the server |
| BridgeHelper (desktop) | `tools/` in this repo | First setup over cable: generates both pairings, injects pairings + token, shortcut overwrite-install |

Flow: 1) deploy the SignBridge server; 2) connect BridgeHelper (sign-in
remembered 30 days); 3) plug in for first-time pairing; 4) shortcut-install
SideBridge with pairings and token injected; 5) renew and install from the
phone afterwards, no cable needed. Everyone self-hosts; do not share someone
else's server. Free-account limits: 3 sideloaded apps at once, 10 App IDs
per 7 days, 3 devices, 2 certificates.

### How install/renewal works

- Signing: the phone sends the package to your server, which signs and
  returns it — plain network, cellular or Wi-Fi.
- Installing into the phone: direct first (ldprobe technique, lockdownd
  62078, iOS 26.4+/27, Wi-Fi/hotspot, no VPN); loopback fallback
  (minimuxer 49152); if local install fails, fall back to server-to-phone.
- Two pairings stored separately: lockdown (direct) + RPPairing (loopback).
- Device token: 30 days, sliding renewal on activity, injected by the
  helper — there is no manual token entry in the app.

### Upstreams we reference (not a fork)

| Upstream | What we took from it |
| --- | --- |
| [SideStore](https://github.com/SideStore/SideStore) | Four-tab layout, source format |
| [JAS](https://github.com/jkcoxson/jas) | Server-side signing base |
| [isideload](https://github.com/nab138/isideload) | Apple ID login and signing |
| [idevice](https://github.com/jkcoxson/idevice) | Pairing and USB/network communication |
| [minimuxer](https://github.com/jkcoxson/minimuxer) | Loopback install |
| ldprobe (zhosix) | Direct install without a loopback VPN |
| [BariStore](https://github.com/barismd/BariStore) | Login retry, keeping app capabilities |

Licences are those of each upstream repo; reused code keeps its notices.

### Old fork code

The old SideStore fork code still in this repo (other branches / legacy
project at the root) is kept for now and will be deleted once the rewrite
is verified on a real device. Do not add features to the old code.
The GitHub "fork" badge dates from repo creation; the code relationship
is as described above.

### Not yet verified

- Direct/loopback local install, source installs and the full renewal
  chain of the rewrite still need real-device verification. Code pushed
  and cloud-built does not mean verified on hardware.
