//! BridgeHelper 向导进度与断点续跑模块（新建文件，待接入）
//! 步骤：预检 -> 配对 -> Apple ID -> 签装 -> 收尾。
//! 关掉重开接着走；接入会话以服务器为准同步（小助手/网页谁先完成都行）。
//! 进度只存步骤状态，不存密码、验证码、配对明文。

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum WizardStep {
    Preflight,
    Pairing,
    AppleId,
    SignInstall,
    Finish,
}

impl WizardStep {
    pub fn title(&self) -> &'static str {
        match self {
            WizardStep::Preflight => "开始前检查",
            WizardStep::Pairing => "设备配对",
            WizardStep::AppleId => "登录 Apple ID",
            WizardStep::SignInstall => "签名安装",
            WizardStep::Finish => "收尾验证",
        }
    }
    pub fn all() -> [WizardStep; 5] {
        [WizardStep::Preflight, WizardStep::Pairing, WizardStep::AppleId,
         WizardStep::SignInstall, WizardStep::Finish]
    }
}

#[derive(Debug, Clone, Default)]
pub struct WizardProgress {
    pub session_id: Option<String>, // 接入会话，服务器为准
    pub completed: Vec<WizardStep>,
}

impl WizardProgress {
    /// 当前该走的步：第一个未完成的
    pub fn current(&self) -> Option<WizardStep> {
        WizardStep::all().into_iter().find(|s| !self.completed.contains(s))
    }
    pub fn mark_done(&mut self, step: WizardStep) {
        if !self.completed.contains(&step) {
            self.completed.push(step);
        }
    }
    /// 与服务器会话状态合并：服务器说完成的步本地也算完成（网页先做完的场景）
    pub fn merge_server(&mut self, server_completed: &[WizardStep]) {
        for s in server_completed {
            self.mark_done(*s);
        }
    }
    pub fn is_finished(&self) -> bool {
        self.current().is_none()
    }
    /// 界面一行：每步完成勾 + 当前步指引
    pub fn summary_line(&self) -> String {
        WizardStep::all().iter().map(|s| {
            let mark = if self.completed.contains(s) { "✓" }
                       else if Some(*s) == self.current() { "▶" } else { "·" };
            format!("{mark} {}", s.title())
        }).collect::<Vec<_>>().join("  ")
    }
}
