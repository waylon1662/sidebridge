//! BridgeHelper 设置页模块（传输模式三档已接入主页设置区）
//! 传输模式三档、服务器地址查看、退出忘记、导出诊断（自动脱敏）、版本信息。

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportMode {
    Auto,        // 直连优先，失败回退回环（默认）
    DirectOnly,  // 只直连
    LoopbackOnly,// 只回环
}

impl TransportMode {
    pub fn label(&self) -> &'static str { self.label_lang(false) }
    pub fn label_lang(&self, english: bool) -> &'static str {
        match (self, english) {
            (TransportMode::Auto, false) => "自动（直连优先，失败回退）",
            (TransportMode::Auto, true) => "Auto (direct first, loopback fallback)",
            (TransportMode::DirectOnly, false) => "只直连",
            (TransportMode::DirectOnly, true) => "Direct only",
            (TransportMode::LoopbackOnly, false) => "只回环",
            (TransportMode::LoopbackOnly, true) => "Loopback only",
        }
    }
    pub fn hint(&self) -> &'static str { self.hint_lang(false) }
    pub fn hint_lang(&self, english: bool) -> &'static str {
        match (self, english) {
            (TransportMode::Auto, false) => "推荐。直连不用开回环 VPN，不跟 Loon 冲突；直连不行自动换回环。",
            (TransportMode::Auto, true) => "Recommended. Direct needs no loopback VPN; falls back to loopback.",
            (TransportMode::DirectOnly, false) => "需要 Wi-Fi 或热点，纯蜂窝不行。",
            (TransportMode::DirectOnly, true) => "Needs Wi-Fi or a hotspot; cellular alone will not work.",
            (TransportMode::LoopbackOnly, false) => "需要回环 VPN，和 Loon 不能同时开。",
            (TransportMode::LoopbackOnly, true) => "Needs the loopback VPN; cannot run together with Loon.",
        }
    }
}

impl TransportMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            TransportMode::Auto => "auto",
            TransportMode::DirectOnly => "direct",
            TransportMode::LoopbackOnly => "loopback",
        }
    }
    pub fn from_str(s: &str) -> Self {
        match s {
            "direct" => TransportMode::DirectOnly,
            "loopback" => TransportMode::LoopbackOnly,
            _ => TransportMode::Auto,
        }
    }
    pub fn all() -> [TransportMode; 3] {
        [TransportMode::Auto, TransportMode::DirectOnly, TransportMode::LoopbackOnly]
    }
}
