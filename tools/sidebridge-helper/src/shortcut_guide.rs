//! 快捷指令引导：按传输模式分直连（无 VPN）/回环（先开 VPN），双语。

pub const SHORTCUT_STEPS: &[&str] = &[
    "打开「快捷指令」应用，点底部「自动化」，点右上角加号。",
    "选「特定时间」，选每天一个你醒着用手机的时间，比如早上八点。",
    "选「立即运行」，不要选「运行前询问」。",
    "添加动作：打开 SideBridge，再添加刷新动作。",
    "保存。明天到点会自动刷新，漏一天也没关系，天数每天重置。",
];
pub const SHORTCUT_WARNINGS: &[&str] = &[
    "锁屏时刷新会被拒绝，时间选你通常解锁用手机的时候。",
    "刷新需要 Wi-Fi 或热点，纯蜂窝不行；家里和公司 Wi-Fi 都可以。",
    "如果提示未登录，先打开 SideBridge 手动刷新一次，再检查自动化。",
];

pub fn shortcut_lines(english: bool, transport: &str) -> Vec<&'static str> {
    let loopback = transport == "loopback";
    match (english, loopback) {
        (false, false) => SHORTCUT_STEPS.iter().chain(SHORTCUT_WARNINGS.iter()).copied().collect(),
        (false, true) => vec![
            "回环模式：打开「快捷指令」-「自动化」- 加号，选「特定时间」，选每天醒着用手机的时间。",
            "选「立即运行」，不要选「运行前询问」。",
            "动作顺序：先打开回环 VPN，再打开 SideBridge，最后添加刷新动作。直连的无 VPN 步骤不适用于回环。",
            "保存。锁屏时刷新会被拒绝，别设半夜；回环 VPN 与 Loon 不能同时开。",
        ],
        (true, false) => vec![
            "Open Shortcuts - Automation - +, choose Time of Day, pick a time you are awake.",
            "Choose Run Immediately, not Ask Before Running.",
            "Direct mode: add Open SideBridge, then the refresh action. No VPN step needed.",
            "Save. Locked refresh is refused; refresh needs Wi-Fi or a hotspot.",
        ],
        (true, true) => vec![
            "Loopback mode: Shortcuts - Automation - +, Time of Day, pick a time you are awake.",
            "Choose Run Immediately, not Ask Before Running.",
            "Action order: start the loopback VPN first, then Open SideBridge, then refresh.",
            "Save. Locked refresh is refused; the loopback VPN cannot run with Loon.",
        ],
    }
}
