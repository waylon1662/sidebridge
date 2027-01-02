# SideBridge 手机端（重做）

自有 SwiftUI 代码，**不再 fork SideStore**，只借 SideStore 四栏布局：
我的应用 / 软件源 / 队列 / 设置。全中文（中/英双语），打开不选配对、
不登录 Apple ID；配对与设备令牌由签名助手注入，签名全在自建服务器。
手机把包发服务器签、签好发回手机，直连 lockdown 优先本地安装、
minimuxer 回环兜底、本地装失败退回服务器装。真机待验。

参考上游：SideStore（布局/软件源格式）、JAS（服务器签名底子）、
isideload（登录签名）、idevice（配对通信）、minimuxer（回环）、
ldprobe（zhosix，直连）、BariStore（登录重试/保留权限）。
详见仓库根 README。

## 文件清单
- SideBridgeApp/SideBridgeApp.swift — 入口
- SideBridgeApp/Views/ — 四栏界面
- SideBridgeApp/Core/ — 模型、API 客户端、传输层、配对读取
- project.yml — XcodeGen 工程定义，云端构建生成工程

旧 fork 代码先留着，新版真机能用再删；不要在旧代码上加功能。
