//! 收尾验证四步：信任开发者 -> 服务器模式 -> 快捷指令 -> 真触发验证。
//! 文案双语；快捷指令按传输模式引导（直连无 VPN 步、回环先开 VPN）。

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FinishStep { TrustDeveloper, EnableJasMode, SetupShortcut, VerifyRefresh }

impl FinishStep {
    pub fn title(&self) -> &'static str { self.title_lang(false) }
    pub fn title_lang(&self, english: bool) -> &'static str {
        match (self, english) {
            (FinishStep::TrustDeveloper, false) => "信任开发者",
            (FinishStep::TrustDeveloper, true) => "Trust the developer",
            (FinishStep::EnableJasMode, false) => "打开服务器模式",
            (FinishStep::EnableJasMode, true) => "Enable server mode",
            (FinishStep::SetupShortcut, false) => "设置自动刷新",
            (FinishStep::SetupShortcut, true) => "Set up auto-refresh",
            (FinishStep::VerifyRefresh, false) => "验证一次刷新",
            (FinishStep::VerifyRefresh, true) => "Verify one refresh",
        }
    }
    pub fn guide(&self) -> &'static str { self.guide_lang(false, "auto") }
    /// transport: auto/direct/loopback。
    pub fn guide_lang(&self, english: bool, transport: &str) -> &'static str {
        match (self, english) {
            (FinishStep::TrustDeveloper, false) =>
                "在手机上打开「设置 - 通用 - VPN 与设备管理」，点你的 Apple ID，点「信任」。不信任的话应用打不开。",
            (FinishStep::TrustDeveloper, true) =>
                "On the phone: Settings - General - VPN & Device Management, tap your Apple ID, tap Trust.",
            (FinishStep::EnableJasMode, false) =>
                "打开 SideBridge，在设置里打开服务器模式，确认服务器地址和这里一致。以后签名都在服务器上做，手机不用再登录 Apple ID。",
            (FinishStep::EnableJasMode, true) =>
                "Open SideBridge, enable server mode, and check the server address matches this one.",
            (FinishStep::SetupShortcut, false) if transport == "loopback" =>
                "回环模式：快捷指令里先打开回环 VPN，再打开 SideBridge 刷新。每天选一个你醒着用手机的时间；锁屏时刷新会被拒绝，别设半夜。",
            (FinishStep::SetupShortcut, true) if transport == "loopback" =>
                "Loopback mode: the shortcut must start the loopback VPN first, then open SideBridge to refresh. Pick a time you are awake; locked refresh is refused.",
            (FinishStep::SetupShortcut, false) =>
                "直连模式：快捷指令只需打开 SideBridge 再刷新，不用开 VPN。每天选一个你醒着用手机的时间；锁屏时刷新会被拒绝，别设半夜。",
            (FinishStep::SetupShortcut, true) =>
                "Direct mode: the shortcut only opens SideBridge and refreshes, no VPN step. Pick a time you are awake; locked refresh is refused.",
            (FinishStep::VerifyRefresh, false) =>
                "点下面「触发验证」：小助手会刷新服务器状态，确认 Apple ID 已登录、这台设备双配对齐全。手机上也手动刷新一次，成功才算整条链路通。",
            (FinishStep::VerifyRefresh, true) =>
                "Tap Verify below: the helper re-checks server status, Apple ID sign-in and this device's pairing. Also refresh once on the phone.",
        }
    }
    pub fn next(&self) -> Option<FinishStep> {
        match self {
            FinishStep::TrustDeveloper => Some(FinishStep::EnableJasMode),
            FinishStep::EnableJasMode => Some(FinishStep::SetupShortcut),
            FinishStep::SetupShortcut => Some(FinishStep::VerifyRefresh),
            FinishStep::VerifyRefresh => None,
        }
    }
}
