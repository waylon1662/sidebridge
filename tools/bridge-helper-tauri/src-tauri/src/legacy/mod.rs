#![allow(dead_code)]
//! 旧版原生后端并入 Tauri：原 helper-pc main.rs 核心（去 GUI/CLI 入口）
//! + api/store/update_check/log_redact/preflight/finish_verify/wizard_progress。
//! 进度经 set_progress_sink 推送，Tauri 层转 'wizard-progress' 事件。

use anyhow::{anyhow, Context, Result};
use idevice::{
    afc::{opcode::AfcFopenMode, AfcClient},
    core_device_proxy::CoreDeviceProxy,
    house_arrest::HouseArrestClient,
    installation_proxy::InstallationProxyClient,
    provider::IdeviceProvider,
    remote_pairing::{RemotePairingClient, RpPairingFile},
    rsd::RsdHandshake,
    services::lockdown::LockdownClient,
    usbmuxd::{Connection, UsbmuxdAddr, UsbmuxdConnection},
    IdeviceService, RemoteXpcClient,
};
use std::io::Write;
use std::time::Duration;
use tokio::io::AsyncWriteExt;

pub mod api;
pub mod finish_verify;
pub mod log_redact;
pub mod preflight;
pub mod store;
pub mod update_check;
pub mod wizard_progress;

/// GUI 进度事件；CLI 模式下只打印。
pub(crate) enum GuiEvent {
    /// (任务代次, 文案)：旧任务事件不覆盖新状态。
    Log(u64, String),
    Pct(u64, f32, String),
    /// 阶段进度：(代次, 总进度, 本阶段进度，None=不确定, 中文状态)
    Stage(u64, f32, Option<f32>, String),
    Detected(u64, std::result::Result<DetectedDevice, String>),
}

static GUI_TX: std::sync::OnceLock<std::sync::Mutex<Option<std::sync::mpsc::Sender<GuiEvent>>>> =
    std::sync::OnceLock::new();

static GUI_GEN: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);
pub(crate) fn set_gui_gen(gen: u64) {
    GUI_GEN.store(gen, std::sync::atomic::Ordering::SeqCst);
}
fn gui_gen() -> u64 {
    GUI_GEN.load(std::sync::atomic::Ordering::SeqCst)
}

pub(crate) fn set_gui_tx(tx: std::sync::mpsc::Sender<GuiEvent>) {
    let _ = GUI_TX.set(std::sync::Mutex::new(Some(tx)));
}

fn gui_send(ev: GuiEvent) {
    if let Some(m) = GUI_TX.get() {
        if let Ok(g) = m.lock() {
            if let Some(tx) = g.as_ref() {
                let _ = tx.send(ev);
            }
        }
    }
}


// Tauri 进度汇：report/report_pct/report_stage 除打印外经此推送
// 'wizard-progress' 事件（由 Tauri 命令层注册，pct/stagePct 为 0..1）。
pub type ProgressSink = std::sync::Arc<dyn Fn(f32, Option<f32>, String) + Send + Sync>;
static PROGRESS_SINK: std::sync::OnceLock<std::sync::Mutex<Option<ProgressSink>>> =
    std::sync::OnceLock::new();
pub fn set_progress_sink(sink: Option<ProgressSink>) {
    let m = PROGRESS_SINK.get_or_init(|| std::sync::Mutex::new(None));
    if let Ok(mut g) = m.lock() { *g = sink; }
}
fn progress_emit(pct: f32, stage_pct: Option<f32>, msg: &str) {
    if let Some(m) = PROGRESS_SINK.get() {
        if let Ok(g) = m.lock() {
            if let Some(s) = g.as_ref() { s(pct, stage_pct, msg.to_string()); }
        }
    }
}

/// 流程日志：CLI 打印，GUI 显示在窗口里。
fn report(msg: String) {
    let msg = crate::legacy::log_redact::redact_text(&msg);
    if !msg.is_empty() {
        println!("{msg}");
        gui_send(GuiEvent::Log(gui_gen(), msg.clone())); progress_emit(-1.0, None, &msg);
    }
}

fn report_pct(pct: f32, msg: &str) {
    let msg = crate::legacy::log_redact::redact_text(msg);
    println!("{msg}");
    gui_send(GuiEvent::Pct(gui_gen(), pct, msg.clone())); progress_emit(pct, None, &msg);
}

/// 阶段进度：签名等待 / 下载 / USB 安装各有自己的进度条。
/// CLI 只打印中文状态，GUI 显示总进度 + 本阶段进度。
fn report_stage(overall: f32, stage_pct: Option<f32>, msg: String) {
    let msg = crate::legacy::log_redact::redact_text(&msg);
    println!("{msg}");
    gui_send(GuiEvent::Stage(
        gui_gen(),
        overall.clamp(0.0, 1.0),
        stage_pct.map(|p| p.clamp(0.0, 1.0)),
        msg.clone(),
    ));
    progress_emit(overall.clamp(0.0, 1.0), stage_pct.map(|p| p.clamp(0.0, 1.0)), &msg);
}

const HOST_NAME: &str = "SideBridge";

/// 临时 IPA 名判定（SB-HLP-09）：只清本程序 UUID 命名的，
/// 不碰用户文件。sidebridge-helper-<uuid>.ipa
pub(crate) fn is_stale_temp_ipa_name(name: &str) -> bool {
    name.strip_prefix("sidebridge-helper-")
        .and_then(|rest| rest.strip_suffix(".ipa"))
        .map(|id| uuid::Uuid::parse_str(id).is_ok())
        .unwrap_or(false)
}

/// 启动清理过期临时 IPA（进程被杀残留的已签包，24 小时）。
fn cleanup_stale_temp_ipas() {
    let dir = std::env::temp_dir();
    let Ok(entries) = std::fs::read_dir(&dir) else { return };
    let now = std::time::SystemTime::now();
    for entry in entries.flatten() {
        let name = entry.file_name();
        if !is_stale_temp_ipa_name(&name.to_string_lossy()) { continue; }
        if !entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
            continue;
        }
        let Ok(modified) = entry.metadata().and_then(|m| m.modified())
        else { continue };
        let stale = now.duration_since(modified)
            .map(|age| age >= Duration::from_secs(24 * 60 * 60))
            .unwrap_or(false);
        if stale {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// 设备侧操作分级超时（SB-HLP-07）：usbmuxd/lockdown/隧道/
/// AFC/安装不再无限挂起。超时丢弃 future 不等于设备侧已停，
/// 文案明说状态未知、重插线，并防与残留操作并发重试。
async fn with_device_timeout<T, F>(
    secs: u64, label: &str, fut: F,
) -> Result<T>
where F: std::future::Future<Output = Result<T>> {
    match tokio::time::timeout(Duration::from_secs(secs), fut).await {
        Ok(r) => r,
        Err(_) => Err(anyhow!(
            "{label}超时（{secs} 秒）：设备状态未知，请解锁手机、重插数据线，确认弹窗点信任后再重试；不要与上一次操作并发重试")),
    }
}

/// 标准句柄补齐计划（纯逻辑，供回归测试）：attach/alloc
/// 可能改写全部标准句柄，所以原本有效的（父进程重定向到
/// 管道/文件）事后必须恢复原值，只给原本缺失的补控制台。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum StdHandleAction {
    /// 原本有效：attach/alloc 后恢复快照，不动重定向。
    Restore,
    /// 原本缺失：attach/alloc 给的控制台句柄可用则保留，
    /// 仍缺失才开 CONIN$/CONOUT$ 补。
    FillFromConsole,
}

#[allow(dead_code)] // 非 Windows 仅回归测试使用
pub(crate) fn std_handle_plan(
    originally_valid: [bool; 3],
) -> [StdHandleAction; 3] {
    originally_valid.map(|valid| {
        if valid {
            StdHandleAction::Restore
        } else {
            StdHandleAction::FillFromConsole
        }
    })
}

/// Windows CLI 回父终端：GUI 子系统下无控制台，AttachConsole
/// 后重开标准句柄，println/prompt 才有处去。失败则新开控制台。
/// 部分句柄已重定向时先快照，attach/alloc 后恢复快照——
/// AttachConsole/AllocConsole 本身会改写标准句柄，只在事后
/// 检查「是否有效」挡不住已重定向句柄被控制台覆盖。
#[cfg(windows)]
fn attach_parent_console() {
    use std::os::windows::ffi::OsStrExt;
    #[link(name = "kernel32")]
    extern "system" {
        fn AttachConsole(process_id: u32) -> i32;
        fn AllocConsole() -> i32;
        fn CreateFileW(
            name: *const u16, access: u32, share: u32,
            security: *mut std::ffi::c_void, disposition: u32,
            flags: u32, template: *mut std::ffi::c_void,
        ) -> *mut std::ffi::c_void;
        fn SetStdHandle(which: i32, handle: *mut std::ffi::c_void) -> i32;
        fn GetStdHandle(which: i32) -> *mut std::ffi::c_void;
        fn GetHandleInformation(
            handle: *mut std::ffi::c_void, flags: *mut u32,
        ) -> i32;
    }
    const ATTACH_PARENT_PROCESS: u32 = 0xFFFF_FFFF;
    // STD_INPUT/OUTPUT/ERROR。
    const WHICH: [i32; 3] = [-10, -11, -12];
    unsafe {
        // 有效 = 非空、非 INVALID_HANDLE_VALUE，且句柄表里
        // 真有此句柄（父进程传了已关闭句柄值时不误认）。
        let snapshot: [*mut std::ffi::c_void; 3] = WHICH.map(|which| {
            let h = GetStdHandle(which);
            if h.is_null() || h as isize == -1 {
                return std::ptr::null_mut();
            }
            let mut flags = 0u32;
            if GetHandleInformation(h, &mut flags) == 0 {
                std::ptr::null_mut()
            } else {
                h
            }
        });
        let plan = std_handle_plan(snapshot.map(|h| !h.is_null()));
        if plan.iter().all(|a| *a == StdHandleAction::Restore) {
            return;
        }
        if AttachConsole(ATTACH_PARENT_PROCESS) == 0 {
            let _ = AllocConsole();
        }
        for (i, which) in WHICH.iter().enumerate() {
            match plan[i] {
                StdHandleAction::Restore => {
                    // attach/alloc 可能已覆盖，恢复重定向原值。
                    let _ = SetStdHandle(*which, snapshot[i]);
                }
                StdHandleAction::FillFromConsole => {
                    let current = GetStdHandle(*which);
                    if !current.is_null() && current as isize != -1 {
                        continue;
                    }
                    let (name, access) = if *which == -10 {
                        ("CONIN$", 0x8000_0000u32) // GENERIC_READ
                    } else {
                        ("CONOUT$", 0x4000_0000u32) // GENERIC_WRITE
                    };
                    let wide: Vec<u16> = std::ffi::OsStr::new(name)
                        .encode_wide().chain(std::iter::once(0)).collect();
                    let handle = CreateFileW(
                        wide.as_ptr(), access, 0x3, // SHARE_READ|WRITE
                        std::ptr::null_mut(), 3, // OPEN_EXISTING
                        0, std::ptr::null_mut());
                    if !handle.is_null() && handle as isize != -1 {
                        let _ = SetStdHandle(*which, handle);
                    }
                }
            }
        }
    }
}
#[cfg(not(windows))]
fn attach_parent_console() {}

/// 原生提示框（SB-HLP-02/HLP-N5）：Windows MessageBox、
/// macOS osascript 对话框；其余平台退回 stderr。
#[cfg(windows)]
pub(crate) fn show_native_error(title: &str, message: &str) {
    use std::os::windows::ffi::OsStrExt;
    #[link(name = "user32")]
    extern "system" {
        fn MessageBoxW(
            owner: *mut std::ffi::c_void, text: *const u16,
            caption: *const u16, kind: u32,
        ) -> i32;
    }
    let text: Vec<u16> = std::ffi::OsStr::new(message)
        .encode_wide().chain(std::iter::once(0)).collect();
    let caption: Vec<u16> = std::ffi::OsStr::new(title)
        .encode_wide().chain(std::iter::once(0)).collect();
    unsafe {
        // MB_OK | MB_ICONERROR | MB_SETFOREGROUND
        let _ = MessageBoxW(
            std::ptr::null_mut(), text.as_ptr(), caption.as_ptr(),
            0x0000_0010 | 0x0001_0000);
    }
}
/// AppleScript 字符串转义（HLP-N5）：消息含引号/反斜杠/
/// 换行时不能拼坏脚本，更不能被拼进额外 AppleScript。
#[cfg(any(target_os = "macos", test))]
pub(crate) fn applescript_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\r' | '\n' => out.push(' '),
            _ => out.push(c),
        }
    }
    out
}

/// macOS 原生提示（HLP-N5）：从 Finder 启动时 stderr 无处
/// 可见，GUI 初始化失败/混参必须弹窗明说，不能静默闪退。
/// 调用方已先写 stderr，osascript 失败时终端日志仍有记录。
#[cfg(target_os = "macos")]
pub(crate) fn show_native_error(title: &str, message: &str) {
    let script = format!(
        "display dialog \"{}\" buttons {{\"好\"}} default button 1 \
         with icon stop with title \"{}\"",
        applescript_escape(message), applescript_escape(title));
    let _ = std::process::Command::new("osascript")
        .arg("-e").arg(script)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
}
#[cfg(not(any(windows, target_os = "macos")))]
pub(crate) fn show_native_error(title: &str, message: &str) {
    eprintln!("{title}：{message}");
}

/// CLI 终局是否等回车（HLP-N1）：只有 stdin 是交互终端才
/// 等；脚本/管道调用直接以退出码结束，不阻塞、不消费
/// 调用方管道里的一行输入。
pub(crate) fn should_wait_enter(stdin_is_terminal: bool) -> bool {
    stdin_is_terminal
}

fn wait_enter_if_interactive() {
    use std::io::IsTerminal;
    if should_wait_enter(std::io::stdin().is_terminal()) {
        let _ = prompt("按回车退出");
    }
}
// SideBridge Documents 里的配对文件名，与手机端 PairingFileManager 一致。
const LOCKDOWN_DOC_NAME: &str = "PairingFile_Lockdown.plist";
const RPPAIRING_DOC_NAME: &str = "PairingFile_RemoteRP.plist";
const CONFIG_DOC_NAME: &str = "SideBridgeConfig.json";

#[derive(Clone)]
pub struct DetectedDevice {
    pub udid: String,
    /// lockdown DeviceName 真名（读不到 None，界面才退回尾号）。
    pub name: Option<String>,
    /// 真机 ProductVersion (major, minor)；读不到 None。
    pub ios_version: Option<(u32, u32)>,
    /// 设备侧实测已用免费名额（开发签名应用数）；读不到
    /// （未信任此电脑/字段缺失）None，预检按未知，不报 0。
    pub free_slots_used: Option<u32>,
    /// 设备上已装 SideBridge（开发签名且 bundle 含 SideStore 段）。
    pub sb_installed: bool,
    /// USB 实读已装应用 bundle 列表（同步上报用）；读不到为空。
    pub installed_bundle_ids: Vec<String>,
    /// 其中开发签名的侧载应用（同步文案/免费名额真值）。
    pub sideload_bundle_ids: Vec<String>,
}

pub struct DualPairing {
    pub udid: String,
    /// lockdown DeviceName 真名，上传配对时带给服务端存 devices.name。
    pub device_name: Option<String>,
    /// lockdown 配对文件字节（直连用）
    pub lockdown: Vec<u8>,
    /// RPPairing 配对文件字节（回环用）
    pub rppairing: Vec<u8>,
    /// lockdown 没存到服务器（降级：手机 Documents 有、服务器缺直连份）。
    pub lockdown_upload_failed: bool,
}

pub fn udid_tail(udid: &str) -> String {
    let tail: String = udid.chars().rev().take(4).collect();
    tail.chars().rev().collect()
}

/// SB-X-12：UDID 严格规范化与服务端同一口径——现代
/// 8hex-16hex 或旧式 40 hex，统一大写。上传/恢复头发送
/// 前规范化，不把小写/带空格写法发给服务端逐字核对失败。
pub(crate) fn normalize_udid_strict(raw: &str) -> Option<String> {
    let udid = raw.trim().to_ascii_uppercase();
    let modern = udid.len() == 25
        && udid.as_bytes()[8] == b'-'
        && udid.chars().enumerate()
            .all(|(i, c)| i == 8 || c.is_ascii_hexdigit());
    let legacy = udid.len() == 40
        && udid.chars().all(|c| c.is_ascii_hexdigit());
    (modern || legacy).then_some(udid)
}

fn prompt(label: &str) -> Result<String> {
    print!("{label}");
    std::io::stdout().flush().ok();
    let mut s = String::new();
    if std::io::stdin().read_line(&mut s)? == 0 {
        return Err(anyhow!("输入已结束（EOF），退出"));
    }
    Ok(s.trim().to_string())
}

/// 读配对码关回显：Windows 用 SetConsoleMode 关 ENABLE_ECHO_INPUT，
/// Unix 用 stty -echo。读完必恢复；Unix 被 Ctrl+C 时终端可能留关回显，
/// 明说恢复命令。
fn prompt_secret(label: &str) -> Result<String> {
    #[cfg(windows)]
    let label = label.to_string();
    #[cfg(not(windows))]
    let label = format!("{label}（输入不显示；若 Ctrl+C 后终端不回显，运行 stty echo 恢复）");
    print!("{label}");
    std::io::stdout().flush().ok();
    #[cfg(unix)]
    let echo_off = std::process::Command::new("stty")
        .arg("-echo").stdin(std::process::Stdio::inherit())
        .status().map(|st| st.success()).unwrap_or(false);
    #[cfg(windows)]
    let (echo_off, saved_mode) = win_echo_off();
    #[cfg(not(any(unix, windows)))]
    let echo_off = false;
    let mut s = String::new();
    let read = std::io::stdin().read_line(&mut s);
    #[cfg(unix)]
    if echo_off {
        let _ = std::process::Command::new("stty").arg("echo")
            .stdin(std::process::Stdio::inherit()).status();
        println!();
    }
    #[cfg(windows)]
    if echo_off {
        win_echo_restore(saved_mode);
        println!();
    }
    if read? == 0 {
        return Err(anyhow!("输入已结束（EOF），退出"));
    }
    Ok(s.trim().to_string())
}

#[cfg(windows)]
fn win_echo_off() -> (bool, u32) {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetStdHandle(n: i32) -> *mut std::ffi::c_void;
        fn GetConsoleMode(h: *mut std::ffi::c_void, mode: *mut u32) -> i32;
        fn SetConsoleMode(h: *mut std::ffi::c_void, mode: u32) -> i32;
    }
    unsafe {
        let h = GetStdHandle(-10); // STD_INPUT_HANDLE
        let mut mode: u32 = 0;
        if h.is_null() || GetConsoleMode(h, &mut mode) == 0 {
            println!("（注意：没能关掉回显，配对码输入会显示，请确保无人旁观）");
            return (false, 0);
        }
        const ENABLE_ECHO_INPUT: u32 = 0x0004;
        if SetConsoleMode(h, mode & !ENABLE_ECHO_INPUT) == 0 {
            println!("（注意：没能关掉回显，配对码输入会显示，请确保无人旁观）");
            return (false, mode);
        }
        (true, mode)
    }
}
#[cfg(windows)]
fn win_echo_restore(mode: u32) {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetStdHandle(n: i32) -> *mut std::ffi::c_void;
        fn SetConsoleMode(h: *mut std::ffi::c_void, mode: u32) -> i32;
    }
    unsafe { let _ = SetConsoleMode(GetStdHandle(-10), mode); }
}

/// 服务器错误统一格式 {error:{code,message}}，取中文 message 显示。
/// REV-16：内部/数据库类错误不回显服务端原文（可能带
/// SQL/路径/连接细节），换统一提示；状态码不在正文里，
/// 按错误码判定，无码正文仍走脱敏截断。
pub(crate) fn server_message(body: &str) -> String {
    let code = crate::legacy::api::parse_error_code(body);
    if crate::legacy::api::is_server_unavailable_code(None, code.as_deref()) {
        return crate::legacy::api::sanitize_server_error_message(
            None, code.as_deref(), "");
    }
    serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .and_then(|v| {
            v.get("error")
                .and_then(|e| {
                e.as_str().map(|s| s.to_string())
                    .filter(|s| !s.trim().is_empty())
                    .or_else(|| e.get("message")
                    .and_then(|m| m.as_str())
                    .map(|s| s.to_string())
                    .filter(|s| !s.trim().is_empty())
                    .or_else(|| {
                        e.get("code")
                            .and_then(|c| c.as_str())
                            .map(crate::legacy::log_redact::error_message)
                    }))
            })
        })
        .map(|m| crate::legacy::api::truncate_message(&m))
        .unwrap_or_else(|| crate::legacy::api::truncate_message(body))
}

/// 上传流程结构化错误：会话是否失效按 HTTP 状态+服务端错误码
/// 精确判定，不靠文案子串（decode/code 等词误清会话）。
#[derive(Debug, Clone)]
pub struct FlowError {
    pub message: String,
    pub session_invalid: bool,
    /// 服务端 HTTP 状态与结构化错误码（本地错误为 None）。
    /// GUI 靠它区分管理员 401 / 会话过期 / 已知设备恢复，
    /// 不靠文案子串猜。
    pub status: Option<u16>,
    pub code: Option<String>,
}
impl FlowError {
    fn msg(message: String) -> Self {
        FlowError { message, session_invalid: false, status: None, code: None }
    }
    pub(crate) fn is_admin_unauthorized(&self) -> bool {
        crate::legacy::api::is_admin_unauthorized_code(self.status, self.code.as_deref())
    }
    pub(crate) fn is_session_expired(&self) -> bool {
        crate::legacy::api::is_session_expired_code(self.status, self.code.as_deref())
    }
    /// REV-16：服务端内部/数据库错误（5xx）不是认证失败，
    /// 保留令牌与会话稍后重试，不进过期门控、不降级掩盖。
    pub(crate) fn is_server_unavailable(&self) -> bool {
        crate::legacy::api::is_server_unavailable_code(self.status, self.code.as_deref())
    }
    /// 服务端已知设备保护：该 UDID 已登记、无匹配设备令牌且
    /// 本会话未锁定，配对码不能覆盖（SB-X-01）。
    pub(crate) fn is_known_device(&self) -> bool {
        matches!(self.code.as_deref(),
            Some("pairing_device_known")
            | Some("pairing_recovery_confirmation_required")
            | Some("pairing_recovery_admin_required"))
    }
}
impl std::fmt::Display for FlowError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}
impl std::error::Error for FlowError {}

fn server_error_code(body: &str) -> Option<String> {
    crate::legacy::api::parse_error_code(body)
}

/// 会话/配对码失效的精确判定：与 ApiError 共用同一套
/// 错误码分类（SB-X-08，含 409/410 语义），不分叉维护。
fn session_invalid_status(status: u16, body: &str) -> bool {
    crate::legacy::api::is_session_expired_code(
        Some(status), server_error_code(body).as_deref())
}

/// 响应体限长读（1MiB）：状态/核对/上传响应都不该更大，
/// 防异常服务器无界撑内存。
async fn read_body_capped(resp: reqwest::Response) -> Result<String> {
    const MAX_BODY: usize = 1024 * 1024;
    if resp.content_length().map(|n| n as usize > MAX_BODY).unwrap_or(false) {
        return Err(anyhow!("服务器响应过大，已拒绝"));
    }
    let mut resp = resp;
    let mut buf: Vec<u8> = Vec::new();
    loop {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                if buf.len() + chunk.len() > MAX_BODY {
                    return Err(anyhow!("服务器响应过大，已拒绝"));
                }
                buf.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(_) => return Err(anyhow!("服务器响应中断，检查网络后重试")),
        }
    }
    Ok(String::from_utf8_lossy(&buf).to_string())
}

/// 响应体读失败（SB-HLP-17）：区分「无 body」与「读失败」。
/// 成功响应读失败=凭证未取到，必须报错重试不静默继续；
/// 401/403/404/410 读失败按会话可能失效处理（不确定性
/// 明说，410 是配对窗口过期），GUI 据此清失效会话重开
/// 向导，不一直撞死会话。409 读失败无错误码，可能是已知
/// 设备等业务冲突，不能无条件清会话。
pub(crate) fn body_read_flow_error(status: u16, context: &str) -> FlowError {
    FlowError {
        message: format!(
            "{context}：服务器响应体读取失败（过大或传输中断），结果不确定、凭证未取到。请检查网络后重试；若反复出现，回主页重新开始向导"),
        session_invalid: matches!(status, 401 | 403 | 404 | 410),
        status: Some(status),
        code: None,
    }
}

/// 从核对/上传响应里取服务端给小助手的受限凭证（只查状态、下载包）。
fn helper_token_from(body: &str) -> Option<String> {
    let v = serde_json::from_str::<serde_json::Value>(body).ok()?;
    v.get("helperToken")
        .or_else(|| v.get("helper_token"))
        .and_then(|t| t.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| crate::legacy::api::valid_token(s))
}

/// 服务器地址校验：只许 https（本机 http 例外），只收 host[:port]。
/// 主机严格验：括号内必须真 IPv6、纯数字点分必须真 IPv4（999.999 拒）、
/// 标签逐段验（a.-b 拒）、下划线拒、中文/IDN 转 punycode。
/// 归一化：小写、去尾点、默认端口去掉、端口去前导零、IPv6 规范形。
pub fn validate_server(server: &str) -> Result<String> {
    let server = server.trim().trim_end_matches('/');
    let (scheme_raw, rest) = server.split_once("://")
        .ok_or_else(|| anyhow!("服务器地址必须是 https:// 开头（配对文件是设备凭证，不能明文传）"))?;
    let scheme = scheme_raw.to_ascii_lowercase();
    if rest.is_empty() || rest.contains(['/', '?', '#', '@'])
        || rest.contains(char::is_whitespace) {
        return Err(anyhow!("服务器地址只填 https://你的服务器（可带端口），不要带路径"));
    }
    let (host_raw, port_raw): (String, Option<String>) = if let Some(stripped) = rest.strip_prefix('[') {
        let Some(end) = stripped.find(']') else {
            return Err(anyhow!("服务器地址格式不对，请填 https://你的服务器"));
        };
        let (h, tail) = stripped.split_at(end);
        let port = if tail == "]" { None }
            else if let Some(p) = tail.strip_prefix("]:") { Some(p.to_string()) }
            else { return Err(anyhow!("服务器地址格式不对，请填 https://你的服务器")); };
        // 括号主机必须真 IPv6。
        let ip: std::net::Ipv6Addr = h.parse()
            .map_err(|_| anyhow!("方括号里必须是 IPv6 地址，如 https://[::1]"))?;
        (ip.to_string(), port)
    } else {
        let (h, port) = match rest.rsplit_once(':') {
            Some((h, p)) => (h, Some(p.to_string())),
            None => (rest, None),
        };
        if h.contains(':') {
            return Err(anyhow!("IPv6 地址请用方括号，如 https://[::1]"));
        }
        (h.trim_end_matches('.').to_string(), port)
    };
    let port: Option<u32> = match &port_raw {
        None => None,
        Some(p) => {
            if p.is_empty() || !p.chars().all(|c| c.is_ascii_digit()) {
                return Err(anyhow!("服务器地址端口不对，请填 https://你的服务器"));
            }
            let n: u32 = p.parse().map_err(|_| anyhow!("服务器地址端口不对"))?;
            if !(1..=65535).contains(&n) {
                return Err(anyhow!("服务器地址端口不对，请填 https://你的服务器"));
            }
            // 默认端口归一化去掉（:443 与无端口同一条目）。
            if (scheme == "https" && n == 443) || (scheme == "http" && n == 80) { None } else { Some(n) }
        }
    };
    let is_ipv6 = host_raw.contains(':');
    let host: String = if is_ipv6 {
        host_raw.clone()
    } else if host_raw.chars().all(|c| c.is_ascii_digit() || c == '.') && host_raw.contains('.') {
        // 纯数字点分必须真 IPv4，段不许前导零。
        let ip: std::net::Ipv4Addr = host_raw.parse()
            .map_err(|_| anyhow!("服务器 IP 地址不对，请检查后重填"))?;
        if host_raw.split('.').any(|seg| seg.len() > 1 && seg.starts_with('0')) {
            return Err(anyhow!("服务器 IP 地址不对（段不能有前导零）"));
        }
        ip.to_string()
    } else {
        if host_raw.contains('_') {
            return Err(anyhow!("服务器域名不能带下划线，请检查地址"));
        }
        // 中文/IDN 转 punycode；已是 xn-- 的原样。
        let ascii = if host_raw.is_ascii() {
            host_raw.to_ascii_lowercase()
        } else {
            idna::domain_to_ascii(&host_raw.to_lowercase())
                .map_err(|_| anyhow!("中文域名转换失败，请改用 punycode（xn-- 开头）地址"))?
        };
        if ascii.is_empty() || ascii.len() > 253 {
            return Err(anyhow!("服务器地址格式不对，请填 https://你的服务器"));
        }
        for label in ascii.split('.') {
            if label.is_empty() || label.len() > 63
                || label.starts_with('-') || label.ends_with('-')
                || !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
                return Err(anyhow!("服务器域名格式不对，请检查地址"));
            }
        }
        // 末段纯数字的不是域名（防 1.2.3.999 类伪装）；
        // 单标签纯数字（2130706433 十进制 IP）与 0x 标签同拒，
        // 与手机端同一口径。
        if let Some(tld) = ascii.rsplit('.').next() {
            if tld.chars().all(|c| c.is_ascii_digit()) {
                return Err(anyhow!("服务器地址格式不对，请填 https://你的服务器"));
            }
        }
        if ascii.split('.').any(|l| l.starts_with("0x")) {
            return Err(anyhow!("服务器地址格式不对，请填 https://你的服务器"));
        }
        ascii
    };
    let is_loopback = matches!(host.as_str(), "127.0.0.1" | "localhost" | "::1");
    match scheme.as_str() {
        "https" => {}
        "http" if is_loopback => {}
        _ => return Err(anyhow!(
            "服务器地址必须是 https:// 开头（配对文件是设备凭证，不能明文传；本机调试可用 http://127.0.0.1）")),
    }
    let host_part = if is_ipv6 { format!("[{host}]") } else { host };
    Ok(match port {
        Some(n) => format!("{scheme}://{host_part}:{n}"),
        None => format!("{scheme}://{host_part}"),
    })
}

/// bundleId 格式验：点分标签，字母数字与连字符。
pub(crate) fn valid_bundle_id(b: &str) -> bool {
    !b.is_empty() && b.len() <= 255 && b.contains('.')
        && b.split('.').all(|l| !l.is_empty() && l.len() <= 63
            && !l.starts_with('-') && !l.ends_with('-')
            && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'))
}

/// 向导接口的令牌头：GUI 向导带管理员令牌 + 会话令牌（+受限 helperToken
/// 查状态/下载包）；CLI 旧用法全为空，只带配对码，行为不变。
#[derive(Debug, Clone, Default)]
pub struct OnboardAuth {
    pub admin_token: Option<String>,
    pub onboard_token: Option<String>,
    pub helper_token: Option<String>,
    /// 已知设备恢复确认（SB-X-01）：用户在向导恢复确认步明确
    /// 确认后才为 true，上传时以布尔头 X-Recover-Known-Device
    /// 发送。没有管理员令牌时绝不置 true——配对码不能覆盖
    /// 已知设备，服务端也必须拒绝无管理员令牌的恢复请求。
    pub recover_known_device: bool,
    /// 恢复确认绑定的完整 UDID（X-Recover-Udid），服务端逐字核对。
    pub recover_udid: Option<String>,
    /// USB 实连验归属已通过（生成配对或导入配对实连验证）。
    /// 只在 wizard_upload_pairing 完成实连后置 true，并以布尔头
    /// X-Device-Ownership-Verified 随恢复上传发送。
    pub device_ownership_verified: bool,
}

impl OnboardAuth {
    /// 按接口最小化：上传/核对只带管理员+会话（CLI 只配对码），
    /// 查状态/下载只带受限 helperToken（没有才退管理员+会话），
    /// 不再额外塞 Bearer 重复头。
    /// 恢复确认头只在「已确认恢复 + 有管理员令牌」时发送；
    /// 归属验证头只随恢复上传发送，不给普通请求多塞语义。
    fn apply_upload(&self, mut req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        if let Some(t) = &self.admin_token { req = req.header("X-Helper-Admin-Token", t); }
        if let Some(t) = &self.onboard_token { req = req.header("X-Onboard-Token", t); }
        if self.recover_known_device && self.admin_token.is_some() {
            req = req.header("X-Recover-Known-Device", "1");
            if let Some(u) = &self.recover_udid {
                let normalized = normalize_udid_strict(u)
                    .unwrap_or_else(|| u.clone());
                req = req.header("X-Recover-Udid", normalized);
            }
            if self.device_ownership_verified {
                req = req.header("X-Device-Ownership-Verified", "true");
            }
        }
        req
    }
    fn apply_state(&self, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        if let Some(t) = &self.helper_token {
            return req.header("X-Helper-Token", t);
        }
        self.apply_upload(req)
    }
}

/// 启动参数解析（纯逻辑，先于单实例锁与控制台 attach）：
/// 参数错误不能被「已在运行」掩盖，也不能先产生锁文件副作用。
/// `--gui` 只能单独出现（重复 `--gui` 同样报错，文案明说）；
/// CLI 开关各至多一次，服务器地址至多一个，单横线/未知开关
/// 与空白服务器地址直接报错，不静默忽略打错的开关。
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) enum LaunchArgs {
    Gui,
    Cli { pair_only: bool, server: Option<String> },
}

pub(crate) const USAGE: &str =
    "用法：sidebridge-helper [--gui | --cli] [--pair-only] [服务器地址]";

pub(crate) fn parse_launch_args(
    args: &[String],
) -> std::result::Result<LaunchArgs, String> {
    if args.is_empty() {
        return Ok(LaunchArgs::Gui);
    }
    if args.iter().any(|a| a == "--gui") {
        if args.len() == 1 {
            return Ok(LaunchArgs::Gui);
        }
        return Err(format!(
            "--gui 只能单独使用，不能和其它参数混用（包括重复 --gui）；{USAGE}"));
    }
    let mut pair_only = false;
    let mut seen_cli = false;
    let mut server: Option<String> = None;
    for arg in args {
        match arg.as_str() {
            "--cli" => {
                if seen_cli {
                    return Err(format!("--cli 重复了；{USAGE}"));
                }
                seen_cli = true;
            }
            "--pair-only" => {
                if pair_only {
                    return Err(format!("--pair-only 重复了；{USAGE}"));
                }
                pair_only = true;
            }
            _ if arg.starts_with('-') => {
                return Err(format!("不认识的参数 {arg}；{USAGE}"));
            }
            _ => {
                if arg.trim().is_empty() {
                    return Err(format!("服务器地址不能为空；{USAGE}"));
                }
                if server.is_some() {
                    return Err(format!("服务器地址只能给一个；{USAGE}"));
                }
                server = Some(arg.clone());
            }
        }
    }
    Ok(LaunchArgs::Cli { pair_only, server })
}


pub(crate) fn block_on<F: std::future::Future>(fut: F) -> F::Output {
    // 多线程 runtime 建不出（资源耗尽）退回单线程，
    // 不 expect panic 让 busy 永久卡死（SB-HLP-06）。
    match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        // 大 future 状态机需要大栈，默认 2MiB 会栈溢出（闪退修复）。
        .thread_stack_size(64 * 1024 * 1024)
        .build() {
        Ok(rt) => rt.block_on(fut),
        Err(_) => tokio::runtime::Builder::new_current_thread()
            .enable_all().build()
            .expect("tokio runtime 构建失败，系统资源不足，重启小助手再试")
            .block_on(fut),
    }
}

/// 第一步插线检测：找到 USB 设备返回完整 UDID（只在内存里锁定
/// 后续配对/安装的设备，界面只显示后四位）。
pub async fn detect_device() -> Result<DetectedDevice> {
    with_device_timeout(60, "检测设备", detect_device_inner()).await
}

async fn detect_device_inner() -> Result<DetectedDevice> {
    let mut usbmuxd = connect_usbmuxd().await?;
    let device = find_usb_device(&mut usbmuxd, None).await?;
    let udid = device.udid.clone();
    // 读真机 iOS 版本（lockdown GetValue，信任前也能读 ProductVersion）。
    let (ios_version, device_name) = async {
        let provider = provider_for(&device).ok()?;
        let mut lockdown = LockdownClient::connect(&provider).await.ok()?;
        let name = lockdown.get_value(Some("DeviceName"), None).await.ok()
            .and_then(|v| v.as_string().map(|x| x.trim().to_string()))
            .filter(|x| !x.is_empty());
        let v = lockdown.get_value(Some("ProductVersion"), None).await.ok()?;
        let s = v.as_string()?.to_string();
        let mut it = s.split('.');
        let maj: u32 = it.next()?.parse().ok()?;
        let min: u32 = it.next().and_then(|x| x.parse().ok()).unwrap_or(0);
        Some((Some((maj, min)), name))
    }.await.unwrap_or((None, None));
    // 设备侧采集免费名额真值：InstallationProxy 列已装应用，
    // 数开发签名应用（占免费名额的那些）。未信任此电脑时
    // 多半连不上/读不到，降级未知不阻断检测本身。
    let (free_slots_used, sb_installed, installed_bundle_ids, sideload_bundle_ids) = async {
        let provider = provider_for(&device).ok()?;
        let mut instproxy = tokio::time::timeout(
            Duration::from_secs(20),
            InstallationProxyClient::connect(&provider),
        ).await.ok()?.ok()?;
        let apps = tokio::time::timeout(
            Duration::from_secs(20),
            instproxy.get_apps(Some("User"), None),
        ).await.ok()?.ok()?;
        let infos: Vec<crate::legacy::preflight::InstalledAppInfo> = apps.iter()
            .take(2000)
            .map(|(bundle_id, app)| {
                let dict = app.as_dictionary();
                let get = |k: &str| dict.and_then(|d| d.get(k));
                crate::legacy::preflight::InstalledAppInfo {
                    bundle_id: get("CFBundleIdentifier")
                        .and_then(|v| v.as_string())
                        .map(|x| x.to_string())
                        .unwrap_or_else(|| bundle_id.clone()),
                    signer_identity: get("SignerIdentity")
                        .and_then(|v| v.as_string()).map(|x| x.to_string()),
                    application_type: get("ApplicationType")
                        .and_then(|v| v.as_string()).map(|x| x.to_string()),
                    is_placeholder: get("IsPlaceholder")
                        .and_then(|v| v.as_boolean()).unwrap_or(false),
                }
            })
            .collect();
        let ids: Vec<String> = infos.iter().map(|i| i.bundle_id.clone())
            .filter(|x| !x.is_empty()).collect();
        let sideload: Vec<String> = infos.iter()
            .filter(|i| !i.is_placeholder && i.application_type.as_deref()
                .is_none_or(|t| t == "User"))
            .filter(|i| i.signer_identity.as_deref().map(str::trim)
                .is_some_and(|x| x.starts_with("Apple Development:")
                    || x.starts_with("iPhone Developer:")
                    || x.starts_with("Apple Developer:")))
            .map(|i| i.bundle_id.clone())
            .filter(|x| !x.is_empty()).collect();
        let (used, sb) = crate::legacy::preflight::count_free_slots(&infos)?;
        Some((used, sb, ids, sideload))
    }.await.map(|(used, sb, ids, sl)| (Some(used), sb, ids, sl))
        .unwrap_or((None, false, Vec::new(), Vec::new()));
    Ok(DetectedDevice { udid, name: device_name, ios_version, free_slots_used, sb_installed, installed_bundle_ids, sideload_bundle_ids })
}

async fn run_cli(pair_only: bool, server_arg: Option<String>) -> Result<()> {
    // 参数已在 main 解析校验（先于取锁）；这里只取单实例锁。
    // CLI 与 GUI 共用单实例锁（SB-HLP-08）：GUI 向导进行中
    // 或另一 CLI 在跑时明确报错，不并发抢设备/覆盖配对。
    let _instance_lock = crate::legacy::store::acquire_instance_lock()
        .map_err(|e| anyhow!(
            "{e}（命令行与图形界面不能同时跑，避免并发抢同一台设备）"))?;

    report(format!("SideBridge 小助手"));
    report(format!("1. 先在浏览器打开你的服务器向导页（/onboard），看网页上的一次性配对码"));
    report(format!("2. 数据线把 iPhone/iPad 连到这台电脑，手机解锁停在主屏幕"));
    report(format!("3. 上传后回网页走完登录、注册、签名；小助手会等签好后用数据线安装，手机别拔线"));
    

    let server = match server_arg {
        Some(s) => s,
        None => prompt("服务器地址（例如 https://sr.example.com）：")?,
    };
    let server = validate_server(&server)?;

    let code = loop {
        let input = prompt_secret("网页上的一次性配对码（6 位数字）：")?;
        let digits: String = input.chars().filter(|c| !c.is_whitespace()).collect();
        if digits.len() == 6 && digits.chars().all(|c| c.is_ascii_digit()) {
            break digits;
        }
        report(format!("配对码是网页上显示的 6 位数字，再输一次（Ctrl+C 退出）"));
    };

    run_flow(server, code, pair_only).await?;
    wait_enter_if_interactive();
    Ok(())
}

/// 双配对分开上传（沿用现有逻辑：code 核对在调用方先做，这里传两份）。
/// 返回服务端给的 helperToken（已有则保留已有）。lockdown 传失败只警告，
/// 不影响装机（仍会写进手机 Documents）。
async fn upload_dual_pairing(
    client: &reqwest::Client,
    server: &str,
    code: &str,
    pairing: &mut DualPairing,
    auth: &OnboardAuth,
    mut helper_token: Option<String>,
) -> std::result::Result<Option<String>, FlowError> {
    let uploaded = upload_pairing(
        client,
        server,
        code,
        &pairing.udid,
        "rppairing",
        &pairing.rppairing,
        pairing.device_name.as_deref(),
        auth,
    )
    .await
    .map_err(|e| FlowError {
        message: format!("上传 RPPairing 配对失败：{}", e.message),
        session_invalid: e.session_invalid,
        status: e.status,
        code: e.code,
    })?;
    if uploaded.is_some() { helper_token = uploaded; } // 优先最新令牌
    report(format!("RPPairing 配对已上传（回环用）"));
    // lockdown 上传重试 3 次；仍失败明确降级，不宣称双配对齐全。
    let mut last_err = String::new();
    let mut lockdown_ok = false;
    for attempt in 1..=3 {
        match upload_pairing(client, server, code, &pairing.udid, "lockdown",
                             &pairing.lockdown, pairing.device_name.as_deref(), auth).await {
            Ok(uploaded) => {
                if uploaded.is_some() { helper_token = uploaded; }
                lockdown_ok = true;
                break;
            }
            Err(e) => {
                // 会话失效 / 管理员失效 / 已知设备保护都不是降级：
                // 立即上抛由 GUI 门控/恢复确认步处理，不能吞成
                // 「lockdown 没存」继续装机，更不能重试三次后
                // 用降级文案掩盖已知设备需恢复的事实。
                if e.session_invalid || e.is_admin_unauthorized()
                    || e.is_known_device() || e.is_server_unavailable() {
                    return Err(FlowError {
                        message: format!("上传 lockdown 配对失败：{}", e.message),
                        session_invalid: e.session_invalid,
                        status: e.status,
                        code: e.code,
                    });
                }
                last_err = format!("{e:#}");
                if attempt < 3 {
                    report(format!("lockdown 配对上传第 {attempt} 次没成，稍后重试…"));
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
            }
        }
    }
    if lockdown_ok {
        pairing.lockdown_upload_failed = false;
        report(format!("lockdown 配对已上传（直连用）"));
    } else {
        pairing.lockdown_upload_failed = true;
        report(format!("注意：lockdown 配对没存到服务器（{last_err}），已重试 3 次"));
        report(format!("降级状态：手机 Documents 里会有双配对，但服务器缺直连那份。之后请在小助手图形向导里登录管理员重新上传；若提示已知设备恢复，确认后旧设备令牌会被撤销并生成新令牌——只靠配对码不能覆盖已登记设备。"));
    }
    Ok(helper_token)
}

/// GUI 向导第二步：code 核对（内部码，不显示）→ 生成双配对 → 上传。
/// 返回配对（留内存，安装后写 Documents）与 helperToken。
/// 校验导入的现成配对文件：格式（plist 关键字段）+ 归属
/// （文件带 UDID 时须与当前设备一致）。无 UDID 字段无法从
/// 文件本身验归属，靠格式校验 + 后续连接验证，不假装验过。
pub(crate) fn validate_imported_pairing(
    bytes: &[u8],
    kind: &str,
    expected_udid: Option<&str>,
) -> Result<()> {
    if bytes.is_empty() || bytes.len() > 1024 * 1024 {
        return Err(anyhow!("{kind} 配对文件为空或过大（上限 1MB）"));
    }
    // 归属校验必须有当前设备 UDID；没检测设备不放行导入，
    // 否则他人配对会被标成本机上传。
    let expected = expected_udid.filter(|u| !u.trim().is_empty())
        .ok_or_else(|| anyhow!("导入配对前请先检测设备（要核对配对归属）"))?;
    let value = plist::Value::from_reader(std::io::Cursor::new(bytes))
        .map_err(|_| anyhow!("{kind} 配对文件不是有效 plist，格式不对"))?;
    let dict = value.as_dictionary()
        .ok_or_else(|| anyhow!("{kind} 配对文件格式不对（顶层不是字典）"))?;
    // 字段类型严格：字符串字段须非空字符串，密钥/证书须非空
    // Data；整数/布尔/字典冒充一律拒绝。
    let str_field = |keys: &[&str]| keys.iter().any(|k| {
        dict.get(*k).and_then(|v| v.as_string())
            .map(|x| !x.trim().is_empty()).unwrap_or(false)
    });
    // SB-HIST-02 与服务端 schema 对齐：证书/私钥材料至少
    // 64 字节且像 PEM/DER（服务端 looks_like_pem_or_der）；
    // Helper 只认 Data（比服务端接受 PEM 字符串更严，无真实
    // 文件形态证据不盲目放宽）。可选字段出现时类型须有效；
    // 双协议歧义（同时满足两套键集）拒绝，不等上传到一半
    // 才被服务端拒成半登记/降级。
    let pem_or_der_data = |key: &str, marker: &str| {
        dict.get(key).and_then(|v| v.as_data())
            .map(|x| x.len() >= 64
                && (String::from_utf8_lossy(x).contains(marker)
                    || x.first() == Some(&0x30)))
            .unwrap_or(false)
    };
    let lockdown_keys_ok = [
        "HostCertificate", "RootCertificate", "DeviceCertificate",
    ].iter().all(|key| pem_or_der_data(key, "BEGIN CERTIFICATE"))
        && pem_or_der_data("HostPrivateKey", "PRIVATE KEY")
        && dict.get("RootPrivateKey")
            .map(|_| pem_or_der_data("RootPrivateKey", "PRIVATE KEY"))
            .unwrap_or(true)
        && ["HostID", "SystemBUID", "WiFiMACAddress"].iter().all(|key| {
            dict.get(*key).map(|v| v.as_string()
                .map(|x| !x.trim().is_empty()).unwrap_or(false))
                .unwrap_or(true)
        })
        && dict.get("EscrowBag").map(|v| match v {
            plist::Value::Data(d) => !d.is_empty(),
            plist::Value::String(t) => !t.trim().is_empty(),
            _ => false,
        }).unwrap_or(true);
    let rp_keys_ok = dict.get("private_key")
            .and_then(|v| v.as_data()).map(|x| x.len() == 32)
            .unwrap_or(false)
        && dict.get("public_key")
            .and_then(|v| v.as_data()).map(|x| x.len() == 32)
            .unwrap_or(false)
        && str_field(&["identifier"]);
    match kind {
        "lockdown" => {
            if !lockdown_keys_ok {
                return Err(anyhow!(
                    "lockdown 配对文件缺关键字段或可选字段类型不对（证书/私钥须为至少 64 字节 PEM/DER Data；RootPrivateKey、HostID、SystemBUID、WiFiMACAddress、EscrowBag 可缺省，出现时须有效）"));
            }
            if rp_keys_ok {
                return Err(anyhow!(
                    "lockdown 配对文件同时满足 RPPairing 键集（双协议歧义），已拒绝导入"));
            }
            // idevice 严格解析（证书/私钥材料真能解）再放行。
            idevice::pairing_file::PairingFile::from_bytes(bytes)
                .map_err(|_| anyhow!("lockdown 配对文件解析失败（证书/私钥材料不对），格式不对"))?;
        }
        "rppairing" => {
            // RP 格式本身无 UDID 字段：类型/长度严格校验，
            // 归属靠上传前实连当前设备 validate（见
            // verify_imported_on_device），文件层不假装验过。
            let alt_irk_ok = dict.get("alt_irk")
                .and_then(|v| v.as_data())
                .map(|x| x.len() == 16).unwrap_or(false);
            if !alt_irk_ok || !rp_keys_ok {
                return Err(anyhow!(
                    "RPPairing 配对文件缺关键字段或类型/长度不对（alt_irk 16 字节、公私钥各 32 字节 Data、identifier 字符串），格式不对"));
            }
            if lockdown_keys_ok {
                return Err(anyhow!(
                    "RPPairing 配对文件同时满足 lockdown 键集（双协议歧义），已拒绝导入"));
            }
            let parsed = RpPairingFile::from_bytes(bytes)
                .map_err(|_| anyhow!("RPPairing 配对文件解析失败，格式不对"))?;
            if parsed.alt_irk().map(|x| x.len()) != Some(16) {
                return Err(anyhow!("RPPairing 配对未完成（alt_irk 不对），格式不对"));
            }
        }
        _ => return Err(anyhow!("未知配对类型 {kind}")),
    }
    // 文件带 UDID：必须是字符串且与当前设备一致；类型不对
    // （整数等）也拒绝，不当无 UDID 放行。无 UDID 时归属
    // 由实连验证兜底，上传前必验，不过不上传。
    let expected_normalized = normalize_udid_strict(expected)
        .ok_or_else(|| anyhow!("当前设备 UDID 格式不合法，拒绝导入配对"))?;
    for key in ["UDID", "udid"] {
        if let Some(v) = dict.get(key) {
            let file_udid = v.as_string()
                .ok_or_else(|| anyhow!("{kind} 配对文件 UDID 类型不对，已拒绝"))?;
            let file_normalized = normalize_udid_strict(file_udid)
                .ok_or_else(|| anyhow!("{kind} 配对文件 UDID 格式不对，已拒绝"))?;
            if file_normalized != expected_normalized {
                return Err(anyhow!("{kind} 配对文件不属于这台设备（UDID 不一致），已拒绝"));
            }
        }
    }
    Ok(())
}

/// 导入配对实连验归属：lockdown 用导入记录与当前设备建会话，
/// RPPairing 走隧道 validate_pairing（只验证、不重新配对）。
/// 任一不过 = 不是这台设备的配对，拒绝上传，绝不标成本机。
async fn verify_imported_on_device(
    udid: &str,
    lockdown_bytes: &[u8],
    rppairing_bytes: &[u8],
) -> Result<()> {
    let mut usbmuxd = connect_usbmuxd().await?;
    let device = find_usb_device(&mut usbmuxd, Some(udid)).await?;
    let provider = provider_for(&device)?;
    // lockdown：导入记录能与这台设备建会话才算归属成立。
    let record = idevice::pairing_file::PairingFile::from_bytes(lockdown_bytes)
        .map_err(|_| anyhow!("lockdown 配对文件解析失败，已拒绝导入"))?;
    if let Some(file_udid) = record.udid.as_deref() {
        let norm = |u: &str| u.chars().filter(|c| c.is_ascii_hexdigit())
            .collect::<String>().to_uppercase();
        if norm(file_udid) != norm(udid) {
            return Err(anyhow!("lockdown 配对不属于这台设备，已拒绝导入"));
        }
    }
    let mut lockdown = LockdownClient::connect(&provider).await
        .map_err(|e| anyhow!("连接 lockdown 验证导入配对失败：{e:?}"))?;
    lockdown.start_session(&record).await
        .map_err(|_| anyhow!(
            "导入的 lockdown 配对与这台设备建不了会话（不是这台的或已失效），已拒绝导入；请重新生成配对"))?;
    drop(lockdown);
    // RPPairing：隧道里只 validate，不 connect（connect 失败会
    // 回退重新配对、改掉导入文件语义）。
    let mut rp_file = RpPairingFile::from_bytes(rppairing_bytes)
        .map_err(|_| anyhow!("RPPairing 配对文件解析失败，已拒绝导入"))?;
    // 隧道在本函数内建、用、关（adapter 须活到验证结束）。
    let proxy = CoreDeviceProxy::connect(&provider).await
        .map_err(|e| anyhow!("CoreDeviceProxy 连接失败（iOS 需 17.4+）：{e:?}"))?;
    let rsd_port = proxy.tunnel_info().server_rsd_port;
    let mut adapter = proxy.create_software_tunnel()
        .map_err(|e| anyhow!("建立隧道失败：{e:?}"))?
        .to_async_handle();
    let rsd_stream = adapter.connect(rsd_port).await
        .map_err(|e| anyhow!("连接 RSD 失败：{e:?}"))?;
    let handshake = RsdHandshake::new(rsd_stream).await
        .map_err(|e| anyhow!("RSD 握手失败：{e:?}"))?;
    let service = handshake.services
        .get("com.apple.internal.dt.coredevice.untrusted.tunnelservice")
        .ok_or_else(|| anyhow!("设备上没有配对服务（iOS 需 17.4+）"))?;
    let stream = adapter.connect(service.port).await
        .map_err(|e| anyhow!("连接配对服务失败：{e:?}"))?;
    let mut xpc = RemoteXpcClient::new(stream).await
        .map_err(|e| anyhow!("XPC 初始化失败：{e:?}"))?;
    xpc.do_handshake().await
        .map_err(|e| anyhow!("XPC 握手失败：{e:?}"))?;
    let _ = xpc.recv_root().await;
    let mut client = RemotePairingClient::new(xpc, HOST_NAME);
    client.attempt_pair_verify().await
        .map_err(|e| anyhow!("RPPairing 验证握手失败：{e:?}"))?;
    client.validate_pairing(&mut rp_file).await
        .map_err(|_| anyhow!(
            "导入的 RPPairing 配对不是这台设备的（验证未通过），已拒绝导入；请重新生成配对"))?;
    save_cached_rppairing(udid, &rp_file.to_bytes());
    // 验证通过才把 lockdown 存进 usbmuxd 信任记录，后续 USB
    // 安装/写 Documents 靠它；存失败明说，不假装齐全。
    let mut record = record;
    if record.udid.is_none() { record.udid = Some(udid.to_string()); }
    // 序列化失败不静默假装齐全：与存不进同口径明说上抛。
    let bytes = record.serialize()
        .map_err(|e| anyhow!("导入配对已验证，但信任记录序列化失败：{e:?}；USB 安装可能失败"))?;
    usbmuxd.save_pair_record(udid, bytes).await
        .map_err(|e| anyhow!("导入配对已验证，但信任记录存不进 usbmuxd：{e:?}；USB 安装可能失败"))?;
    Ok(())
}

pub async fn wizard_upload_pairing(
    server: &str,
    code: &str,
    auth: &OnboardAuth,
    expected_udid: Option<&str>,
    imported: Option<(Vec<u8>, Vec<u8>)>,
) -> std::result::Result<(DualPairing, Option<String>), FlowError> {
    let server = validate_server(server)
        .map_err(|e| FlowError::msg(format!("{e:#}")))?;
    let client = crate::legacy::api::http_client()
        .map_err(|e| FlowError::msg(e.message))?;
    report_pct(0.15, "核对向导会话…");
    // 恢复确认头只随配对上传发送，核对配对码时不带，
    // 避免服务端把核对动作误读成恢复授权。
    let verify_auth = OnboardAuth {
        recover_known_device: false,
        recover_udid: None,
        device_ownership_verified: false,
        ..auth.clone()
    };
    let mut helper_token = verify_code(&client, &server, code, &verify_auth).await?;
    if helper_token.is_none() {
        helper_token = auth.helper_token.clone();
    }
    let mut pairing = match imported {
        // 导入现成双配对：校验格式/归属后采用，不重新生成。
        Some((lockdown, rppairing)) => {
            let udid = expected_udid
                .ok_or_else(|| FlowError::msg("导入配对前请先检测设备".to_string()))?
                .to_string();
            validate_imported_pairing(&lockdown, "lockdown", Some(&udid))
                .map_err(|e| FlowError::msg(format!("{e:#}")))?;
            validate_imported_pairing(&rppairing, "rppairing", Some(&udid))
                .map_err(|e| FlowError::msg(format!("{e:#}")))?;
            report_pct(0.22, "实连当前设备验证导入配对归属…");
            with_device_timeout(180, "实连验证导入配对",
                verify_imported_on_device(&udid, &lockdown, &rppairing)).await
                .map_err(|e| FlowError::msg(
                    crate::legacy::log_redact::redact_text(&format!("{e:#}"))))?;
            report_pct(0.25, "采用导入的现成双配对（已实连验证归属）…");
            DualPairing { device_name: read_device_name(&udid).await, udid, lockdown, rppairing, lockdown_upload_failed: false }
        }
        None => {
            report_pct(0.25, "生成双配对（手机弹窗点信任）…");
            with_device_timeout(900, "生成双配对（等手机点信任）",
                generate_dual_pairing(expected_udid)).await
                .map_err(|e| FlowError::msg(crate::legacy::log_redact::redact_text(&format!("{e:#}"))))?
        }
    };
    report(format!(
        "双配对生成完成（设备 …{}）：lockdown（直连）+ RPPairing（回环）",
        udid_tail(&pairing.udid)
    ));
    // 实连归属绑定：生成/导入验证的设备必须就是向导锁定的
    // 那台；不一致绝不上传，更不能带着恢复确认覆盖别的设备。
    if let Some(expected) = expected_udid {
        if pairing.udid != expected {
            return Err(FlowError::msg(
                "实连设备与向导锁定的设备不一致，已停止上传，请只连一台设备重试".to_string()));
        }
    }
    report_pct(0.35, "上传双配对…");
    // 走到这里配对已由 USB 实连生成、或导入配对已实连验归属，
    // 恢复上传才可声明 device_ownership_verified。
    let upload_auth = OnboardAuth {
        device_ownership_verified: auth.recover_known_device,
        ..auth.clone()
    };
    let helper_token =
        upload_dual_pairing(&client, &server, code, &mut pairing, &upload_auth, helper_token).await?;
    report_pct(0.42, if pairing.lockdown_upload_failed {
        "配对已上传（lockdown 降级，服务器缺直连份）"
    } else { "双配对已上传" });
    Ok((pairing, helper_token))
}

/// 等签名完成 → 下载已签包 → USB 安装 → 双配对写进 Documents。
/// from_web=true 是 CLI 旧流程（签名在网页完成，提示回网页）；
/// false 是 GUI 向导（签名已由小助手触发）。
pub async fn wait_download_install(
    server: &str,
    auth: &OnboardAuth,
    pairing: &DualPairing,
    from_web: bool,
    // GUI 刚触发/疑似触发签名：状态持续停在非 signing/signed
    // 说明请求没被受理，短时限报错回签名步，不干等 110 分钟。
    // CLI 网页流程与安装重试传 false（允许久停注册步）。
    expect_signing: bool,
    // 签名前记录的旧签名标识（bundle|version|hash|signedAt）；
    // 重签后标识不变且没见过 signing 步就不下载旧包。
    baseline: Option<String>,
) -> Result<()> {
    let server = validate_server(server)?;
    let client = crate::legacy::api::http_client().map_err(|e| anyhow!(e.message))?;
    if auth.helper_token.is_none() && auth.admin_token.is_none() {
        return Err(anyhow!(
            "服务器没给小助手凭证（服务端版本太旧），没法等签名和数据线安装；升级服务端后重试"
        ));
    }
    report_pct(
        if from_web { 0.65 } else { 0.82 },
        if from_web { "等网页签名完成，手机别拔线…" } else { "等签名完成，手机别拔线…" },
    );
    let signed = wait_until_signed(&client, &server, auth, from_web, expect_signing, baseline).await?;
    if !valid_bundle_id(&signed.bundle_id) {
        return Err(anyhow!("服务器给的 bundle id 格式不对，已拒绝安装"));
    }
    report(format!("签名完成（{}），下载已签安装包…", signed.bundle_id));
    report_pct(if from_web { 0.8 } else { 0.86 }, "下载已签安装包…");
    let ipa_path = download_signed_ipa(&client, &server, auth, from_web).await?;
    let result = async {
        // 装前校验 IPA 内 bundleId 与服务器声明一致、带签名材料，
        // 服务器给了哈希就对哈希；不一致绝不装、绝不写配对。
        let info = verify_ipa(&ipa_path, &signed)?;
        report(format!("安装包校验通过（{} {}），USB 安装中…",
            info.bundle_id, info.version.as_deref().unwrap_or("")));
        report_pct(0.9, "USB 安装中…");
        with_device_timeout(900, "USB 安装",
            install_ipa_usb(&pairing.udid, &ipa_path, &info)).await?;
        report_stage(0.98, Some(1.0), "安装完成，写入双配对到 SideBridge…".into());
        write_pairing_to_documents(pairing, &signed.bundle_id).await?;
        // 直连前提与快捷/本地路径一致：向导此前根本没开
        // Wi-Fi 显示开关，装完直连仍被设备掐。失败警告带回
        // 最终完成文案，不只进日志（用户看不到日志不算告知）。
        let wifi_warning = match enable_wifi_connections(
            &pairing.udid, &pairing.lockdown).await {
            Ok(summary) => { report(summary); None }
            Err(e) => {
                let warning = format!(
                    "打开设备 Wi-Fi 连接没成（{e:#}）；直连前请在 Apple Devices 里勾选「在 Wi-Fi 上显示此 iPhone」");
                report(warning.clone());
                Some(warning)
            }
        };
        Ok::<Option<String>, anyhow::Error>(wifi_warning)
    }.await;
    let _ = std::fs::remove_file(&ipa_path);
    let wifi_warning = result?;
    let wifi_suffix = wifi_warning
        .map(|w| format!("注意：{w}。")).unwrap_or_default();
    if pairing.lockdown_upload_failed {
        report_pct(1.0, &format!("安装完成（降级：手机里双配对齐全，但服务器缺 lockdown 直连份。用直连前请在图形向导登录管理员重新上传；提示已知设备恢复时确认后旧设备令牌会被撤销）。{wifi_suffix}"));
    } else {
        report_pct(1.0, &format!("全部完成：打开手机上的 SideBridge 即可使用（直连 + 回环双留）。{wifi_suffix}"));
    }
    Ok(())
}

/// 查一次向导状态的签名标识（签名前记 baseline 用）。
pub async fn fetch_sign_identity(server: &str, auth: &OnboardAuth) -> Option<String> {
    let server = validate_server(server).ok()?;
    let client = crate::legacy::api::http_client().ok()?;
    // 重试几次再放弃：baseline 取不到曾误判旧包干等 180 秒。
    for attempt in 0..3 {
        if attempt > 0 {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        let resp = auth.apply_state(client.get(format!("{server}/onboard/api/state")))
            .timeout(Duration::from_secs(15)).send().await;
        let Ok(resp) = resp else { continue };
        if !resp.status().is_success() { continue; }
        let Ok(text) = read_body_capped(resp).await else { continue };
        let Ok(state) = serde_json::from_str::<serde_json::Value>(&text) else { continue };
        return Some(sign_identity(&state));
    }
    None
}

/// state 里签名完成时间（秒）：baseline 未知时靠它分新旧包。
fn signed_at_unix(state: &serde_json::Value) -> Option<i64> {
    // 只认签名完成时间；updatedAt 是状态更新时间，旧包被摸一下
    // 就变新，绝不当签名时间。
    ["signedAt", "signed_at"].iter()
        .find_map(|k| state.get(*k).and_then(|v| {
            v.as_i64().or_else(|| v.as_str().and_then(|x| x.trim().parse::<i64>().ok()))
        }))
        .map(|t| if t > 10_000_000_000 { t / 1000 } else { t })
        .filter(|t| *t > 0)
}

fn sign_identity(state: &serde_json::Value) -> String {
    let g = |keys: &[&str]| keys.iter()
        .find_map(|k| state.get(*k))
        .map(|v| match v {
            serde_json::Value::String(s) => s.clone(),
            other => other.to_string(),
        }).unwrap_or_default();
    format!("{}|{}|{}|{}|{}|{}",
        g(&["step"]), g(&["bundleId", "bundle_id"]),
        g(&["version", "appVersion", "bundleVersion"]),
        g(&["sha256", "ipaSha256", "hash"]), g(&["signedAt", "signed_at"]),
        g(&["generation", "signGeneration", "signId"]))
}

pub(crate) struct SignedInfo {
    pub bundle_id: String,
    pub version: Option<String>,
    pub sha256: Option<String>,
}

pub(crate) struct IpaInfo {
    pub bundle_id: String,
    pub version: Option<String>,
    pub build: Option<String>,
}

/// IPA 校验：中央目录找 Payload/*.app/Info.plist 解析 bundleId/版本，
/// 必须与服务器声明一致；必须带 embedded.mobileprovision 与
/// _CodeSignature/CodeResources（签名材料）；服务器哈希对得上。
/// 注：完整密码学验签由 iOS 安装时做，这里拦错包/未签包/串包。
fn verify_ipa(path: &std::path::Path, signed: &SignedInfo) -> Result<IpaInfo> {
    use std::io::Read;
    if let Some(want) = &signed.sha256 {
        let mut f = std::fs::File::open(path)?;
        let mut hasher = <sha2::Sha256 as sha2::Digest>::new();
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = f.read(&mut buf)?;
            if n == 0 { break; }
            sha2::Digest::update(&mut hasher, &buf[..n]);
        }
        let got = format!("{:x}", sha2::Digest::finalize(hasher));
        if !got.eq_ignore_ascii_case(want.trim()) {
            return Err(anyhow!("安装包哈希与服务器声明不一致，已拒绝安装"));
        }
    }
    let f = std::fs::File::open(path)?;
    let mut zip = zip::ZipArchive::new(f)
        .map_err(|_| anyhow!("下载到的不是有效的安装包（zip 解析失败）"))?;
    if zip.len() > 20_000 {
        return Err(anyhow!("安装包文件条目异常多，已拒绝"));
    }
    let mut info_name: Option<String> = None;
    let mut app_prefix: Option<String> = None;
    let mut has_provision = false;
    let mut has_codesig = false;
    let mut seen_names = std::collections::HashSet::new();
    let mut total_uncompressed: u64 = 0;
    for i in 0..zip.len() {
        let entry = zip.by_index(i)
            .map_err(|_| anyhow!("安装包条目读不了，已拒绝"))?;
        let name = entry.name().to_string();
        if !seen_names.insert(name.clone()) {
            return Err(anyhow!("安装包有重复条目，已拒绝"));
        }
        total_uncompressed = total_uncompressed.saturating_add(entry.size());
        if total_uncompressed > 1024 * 1024 * 1024 {
            return Err(anyhow!("安装包解压后异常过大，已拒绝"));
        }
        if name.starts_with('/') || name.split('/').any(|seg| seg == "..") {
            return Err(anyhow!("安装包条目路径异常，已拒绝"));
        }
        if name.starts_with("Payload/") && name.ends_with(".app/Info.plist")
            && name.matches('/').count() == 2 {
            if info_name.is_some() {
                return Err(anyhow!("安装包里有多个应用，已拒绝"));
            }
            app_prefix = Some(name.trim_end_matches("Info.plist").to_string());
            info_name = Some(name.clone());
        }
    }
    // 签名材料必须在同一个 .app 里，不认别处凑数。
    if let Some(prefix) = &app_prefix {
        for i in 0..zip.len() {
            let (name, size) = zip.by_index(i)
                .map(|e| (e.name().to_string(), e.size()))
                .unwrap_or_default();
            if name == format!("{prefix}embedded.mobileprovision") && size > 0 {
                has_provision = true;
            }
            if name == format!("{prefix}_CodeSignature/CodeResources") && size > 0 {
                has_codesig = true;
            }
        }
    }
    // 全条目读完验 CRC：续传拼接/截断包在这里拦下，
    // 不只看中央目录。总量已限 1GiB。
    for i in 0..zip.len() {
        let mut entry = zip.by_index(i)
            .map_err(|_| anyhow!("安装包条目读不了，已拒绝"))?;
        if entry.is_dir() { continue; }
        let size = entry.size();
        let copied = std::io::copy(
            &mut entry.by_ref().take(size.saturating_add(1)),
            &mut std::io::sink())
            .map_err(|_| anyhow!("安装包条目校验失败（CRC/截断），已拒绝"))?;
        if copied != size {
            return Err(anyhow!("安装包条目大小不一致，已拒绝"));
        }
    }
    let info_name = info_name.ok_or_else(|| anyhow!("安装包里没有 Payload 应用，已拒绝安装"))?;
    if !has_provision || !has_codesig {
        return Err(anyhow!("安装包缺签名材料（provision/CodeSignature），已拒绝安装"));
    }
    let mut entry = zip.by_name(&info_name)
        .map_err(|_| anyhow!("安装包 Info.plist 读不了"))?;
    if entry.size() > 1024 * 1024 {
        return Err(anyhow!("安装包 Info.plist 异常过大，已拒绝"));
    }
    let mut bytes = Vec::new();
    // 限长读，声明大小与实际解压不一致也撑不了内存。
    entry.by_ref().take(1024 * 1024 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > 1024 * 1024 {
        return Err(anyhow!("安装包 Info.plist 异常过大，已拒绝"));
    }
    let value = plist::Value::from_reader(std::io::Cursor::new(bytes))
        .map_err(|_| anyhow!("安装包 Info.plist 解析失败"))?;
    let dict = value.as_dictionary()
        .ok_or_else(|| anyhow!("安装包 Info.plist 格式不对"))?;
    let bundle_id = dict.get("CFBundleIdentifier").and_then(|v| v.as_string())
        .unwrap_or_default().to_string();
    if bundle_id != signed.bundle_id || !valid_bundle_id(&bundle_id) {
        return Err(anyhow!("安装包 bundleId 与服务器声明不一致，已拒绝安装与写配对"));
    }
    // 身份标记：任意已签 app 不许拿到配对私钥。重签会改 bundleId，
    // 但名称/可执行名/URL scheme 是 SideStore 本体标记，不随重签变。
    let app_name = ["CFBundleName", "CFBundleDisplayName", "CFBundleExecutable"]
        .iter()
        .filter_map(|k| dict.get(*k).and_then(|v| v.as_string()))
        .any(|n| matches!(n.trim(), "SideStore" | "SideBridge"));
    let mut schemes: Vec<String> = Vec::new();
    if let Some(types) = dict.get("CFBundleURLTypes").and_then(|v| v.as_array()) {
        for t in types {
            if let Some(list) = t.as_dictionary()
                .and_then(|d| d.get("CFBundleURLSchemes"))
                .and_then(|v| v.as_array()) {
                schemes.extend(list.iter()
                    .filter_map(|v| v.as_string().map(|s| s.to_ascii_lowercase())));
            }
        }
    }
    if !app_name || !schemes.iter().any(|s| s == "sidestore" || s == "sidebridge") {
        return Err(anyhow!(
            "安装包不是 SideBridge/SideStore 本体，已拒绝安装与写配对"));
    }
    let version = dict.get("CFBundleShortVersionString").and_then(|v| v.as_string())
        .map(|s| s.chars().take(64).collect::<String>());
    if let (Some(want), Some(got)) = (&signed.version, &version) {
        if want != got {
            return Err(anyhow!("安装包版本与服务器声明不一致，已拒绝安装"));
        }
    }
    Ok(IpaInfo {
        bundle_id,
        version,
        build: dict.get("CFBundleVersion").and_then(|v| v.as_string())
            .map(|s| s.chars().take(64).collect()),
    })
}

/// CLI 旧流程：网页配对码核对 → 双配对上传 → 回网页登录/注册/签名 →
/// 小助手等签好后 USB 安装。进度经 report/report_pct 汇报。
pub(crate) async fn run_flow(server: String, code: String, pair_only: bool) -> Result<()> {
    let server = validate_server(&server)?;
    let auth = OnboardAuth::default();
    report_pct(0.1, "核对配对码…");
    let client = crate::legacy::api::http_client().map_err(|e| anyhow!(e.message))?;
    let helper_token = verify_code(&client, &server, &code, &auth).await?;
    report(format!("配对码核对通过，网页应已显示「完成请上传」"));

    report_pct(0.3, "生成双配对（手机弹窗点信任）…");
    let mut pairing = with_device_timeout(
        900, "生成双配对（等手机点信任）", generate_dual_pairing(None)).await?;
    report(format!(
        "双配对生成完成（设备 …{}）：lockdown（直连）+ RPPairing（回环）",
        udid_tail(&pairing.udid)
    ));
    let helper_token =
        upload_dual_pairing(&client, &server, &code, &mut pairing, &auth, helper_token).await?;

    report_pct(0.55, "已上传，请回到网页查看");
    report(format!("在网页里继续：登录 Apple ID → 注册 → 签名。"));

    if pairing.lockdown_upload_failed && !pair_only {
        // IF-02: incomplete dual batch cannot register/sign on
        // the server; stop here instead of sending the user to
        // the web wizard to hit pairing_incomplete.
        return Err(anyhow!(
            "lockdown 配对没存到服务器，双配对不齐全，网页注册/签名会被服务端拒绝。请检查网络后用图形向导登录管理员重新上传双配对。"
        ));
    }
    if pair_only {
        if pairing.lockdown_upload_failed {
            report(format!("（--pair-only 降级：服务器缺 lockdown 直连配对，签名后网页装机且需手动导入配对。补传请用图形向导登录管理员；已知设备恢复需确认并撤销旧设备令牌，命令行配对码不能覆盖）"));
        } else {
            report(format!("（--pair-only：只上传配对，签名后在网页点安装链接装机，配对文件需在 SideBridge 里手动导入）"));
        }
        return Ok(());
    }

    let Some(helper_token) = helper_token else {
        report(format!("注意：服务器没给小助手凭证（服务端版本太旧），小助手没法等签名和数据线安装。"));
        report(format!("签名后在网页点安装链接装机，配对文件需在 SideBridge 里手动导入；升级服务端后重跑小助手可自动完成。"));
        return Ok(());
    };

    report(format!("小助手在这里等：网页签名完成后自动下载并用数据线安装，再把双配对写进 SideBridge，手机别拔线。"));
    report(format!("想改用网页安装链接的话，按 Ctrl+C 退出即可（那样配对文件不会自动进手机）。"));
    let auth = OnboardAuth {
        helper_token: Some(helper_token),
        ..Default::default()
    };
    // 网页签名开始前记旧标识，防下载上一轮残留旧包。
    let baseline = fetch_sign_identity(&server, &auth).await;
    wait_download_install(&server, &auth, &pairing, true, false, baseline).await
}

/// 核对网页配对码：通过后网页状态从「配对中」变「完成请上传」。
/// 只核对、不消费：上传成功才算用掉。响应可带 helperToken。
async fn verify_code(
    client: &reqwest::Client,
    server: &str,
    code: &str,
    auth: &OnboardAuth,
) -> std::result::Result<Option<String>, FlowError> {
    let resp = auth
        .apply_upload(client.post(format!("{server}/onboard/api/code-verify")))
        .json(&serde_json::json!({ "code": code }))
        .timeout(Duration::from_secs(30))
        .send()
        .await
        .map_err(|_| FlowError::msg("连不上服务器，检查地址和网络".into()))?;
    let status = resp.status();
    let text = match read_body_capped(resp).await {
        Ok(t) => t,
        Err(_) => return Err(body_read_flow_error(
            status.as_u16(), "配对码核对")),
    };
    if status.is_success() {
        return Ok(helper_token_from(&text));
    }
    Err(FlowError {
        message: format!("配对码核对失败（{status}）：{}", server_message(&text)),
        session_invalid: session_invalid_status(status.as_u16(), &text),
        status: Some(status.as_u16()),
        code: server_error_code(&text),
    })
}

/// 分开上传一份配对文件，type 区分 lockdown / rppairing，带配对码
/// （GUI 向导另带管理员 + 会话令牌头，CLI 只带配对码）。
/// 成功响应带 helperToken（服务端给小助手的受限凭证）。
async fn upload_pairing(
    client: &reqwest::Client,
    server: &str,
    code: &str,
    udid: &str,
    kind: &str,
    bytes: &[u8],
    device_name: Option<&str>,
    auth: &OnboardAuth,
) -> std::result::Result<Option<String>, FlowError> {
    if bytes.is_empty() || bytes.len() > 1024 * 1024 {
        return Err(FlowError::msg("配对文件大小异常，已拒绝上传".into()));
    }
    let udid = normalize_udid_strict(udid).ok_or_else(|| {
        FlowError::msg("设备 UDID 格式不合法，已拒绝上传配对".into())
    })?;
    let mut req = auth
        .apply_upload(client.post(format!("{server}/onboard/api/pairing?type={kind}")))
        .header("X-Onboard-Code", code)
        .header("X-Device-Udid", udid);
    // 设备真名走 base64 头（中文名不能直放 HTTP 头），服务端解码存 devices.name。
    if let Some(name) = device_name.filter(|n| !n.trim().is_empty()) {
        use base64::{engine::general_purpose::STANDARD, Engine};
        req = req.header("X-Device-Name-B64", STANDARD.encode(name.trim()));
    }
    let resp = req
        .header("Content-Type", "application/octet-stream")
        .body(bytes.to_vec())
        .timeout(Duration::from_secs(60))
        .send()
        .await
        .map_err(|_| FlowError::msg("上传失败，检查网络".into()))?;
    let status = resp.status();
    let text = match read_body_capped(resp).await {
        Ok(t) => t,
        Err(_) => return Err(body_read_flow_error(
            status.as_u16(), &format!("上传 {kind} 配对"))),
    };
    if status.is_success() {
        // 服务端确认已知设备恢复时明说旧令牌已撤销，
        // 不让用户误以为旧令牌还能继续用。
        let recovered = serde_json::from_str::<serde_json::Value>(&text)
            .ok()
            .and_then(|v| v.get("recoveredKnownDevice")
                .or_else(|| v.get("recovered_known_device"))
                .and_then(|x| x.as_bool()))
            .unwrap_or(false);
        if recovered {
            report(format!("服务器已确认已知设备恢复：旧设备令牌已撤销，稍后生成的新令牌请同步到手机。"));
        }
        return Ok(helper_token_from(&text));
    }
    let code = server_error_code(&text);
    let mut message = format!("服务器拒绝 {kind} 配对（{status}）：{}", server_message(&text));
    // 配对类错误码统一附中文下一步（契约码表见 api.rs）；
    // 已确认恢复仍被拒时也给指引，不让人重跑碰运气。
    if let Some(hint) = crate::legacy::api::pairing_code_hint(code.as_deref()) {
        if !message.contains(hint) {
            message.push_str("。");
            message.push_str(hint);
        }
    }
    Err(FlowError {
        message,
        session_invalid: session_invalid_status(status.as_u16(), &text),
        status: Some(status.as_u16()),
        code,
    })
}

fn step_label(step: &str) -> &str {
    match step {
        "created" => "等配对上传",
        "pairing_uploaded" => "配对已上传，等继续",
        "identified" => "设备已锁定，等登录和注册",
        "team_registered" => "已注册，等签名",
        "signing" => "签名中",
        "signed" => "签名完成",
        other => other,
    }
}

/// 轮询向导状态，直到 step=signed，返回已签包的 bundle id。
/// CLI（from_web）签名失败时网页退回上一步带 error，小助手只提示、
/// 不退出，等用户在网页重试；GUI 向导则把 error 抛回界面点重试。
/// 签名请求未被服务端受理的标记前缀：GUI 据此回证书步
/// 给「重试签名」，而不是只给安装重试干等。
pub(crate) const SIGN_NOT_ACCEPTED_PREFIX: &str = "SIGN_NOT_ACCEPTED:";

async fn wait_until_signed(
    client: &reqwest::Client,
    server: &str,
    auth: &OnboardAuth,
    from_web: bool,
    expect_signing: bool,
    baseline: Option<String>,
) -> Result<SignedInfo> {
    // 会话 2 小时过期；最多等约 110 分钟。
    let deadline = tokio::time::Instant::now() + Duration::from_secs(110 * 60);
    let started = tokio::time::Instant::now();
    let mut seen_signing = false;
    let mut unknown_since: Option<tokio::time::Instant> = None;
    let mut last_msg = String::new();
    let mut last_stage: f32 = 0.05;
    let mut last_progress = tokio::time::Instant::now();
    let mut last_step = String::new();
    let mut stale_since: Option<tokio::time::Instant> = None;
    // 连续失败计数：5xx/网络错误不干等满 110 分钟。
    let mut consecutive_failures: u32 = 0;
    // 连续失败墙钟上限 3 分钟（SB-HLP-19）：按计数估算
    // 会被每轮 15 秒超时拉长到约 12 分钟，文案与实际不符。
    let mut failure_since: Option<tokio::time::Instant> = None;
    let wait_started_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    loop {
        let resp = auth
            .apply_state(client.get(format!("{server}/onboard/api/state")))
            .timeout(Duration::from_secs(15))
            .send()
            .await;
        match resp {
            Ok(r) if r.status().is_success() => {
                let text = match read_body_capped(r).await {
                    Ok(t) => t,
                    Err(_) => {
                        // 状态体读失败按连续失败重试（SB-HLP-17），
                        // 不拿空串解析误判格式/会话。
                        consecutive_failures += 1;
                        let since = *failure_since
                            .get_or_insert_with(tokio::time::Instant::now);
                        if since.elapsed() > Duration::from_secs(180) {
                            return Err(anyhow!(
                                "查签名进度响应体连续读取失败超过 3 分钟，已停止等待；确认服务器和网络后重试"));
                        }
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        continue;
                    }
                };
                consecutive_failures = 0;
                failure_since = None;
                let state: serde_json::Value =
                    serde_json::from_str(&text).context("向导状态格式不对")?;
                let step = state
                    .get("step")
                    .and_then(|s| s.as_str())
                    .unwrap_or_default()
                    .to_string();
                let name = state
                    .get("deviceName")
                    .and_then(|n| n.as_str())
                    .map(|n| format!("（{}）", crate::legacy::api::cap_str(n, 32)))
                    .unwrap_or_default();
                let mut msg = format!(
                    "{}：{}{name}",
                    if from_web { "网页进度" } else { "签名进度" },
                    step_label(&step)
                );
                let error_text = state.get("error").and_then(|e| {
                    e.as_str().map(|s| s.to_string())
                        .or_else(|| e.get("message").and_then(|m| m.as_str()).map(|s| s.to_string()))
                });
                if let Some(err_raw) = error_text.as_deref() {
                    if !err_raw.is_empty() {
                        let err = crate::legacy::api::cap_str(err_raw, 300);
                        // 错误时间戳新于等待开始 = 本次失败，立即抛；
                        // 没时间戳才给 30 秒宽限等旧 error 清掉。
                        let err_at = ["errorAt", "error_at"]
                            .iter().find_map(|k| state.get(*k).and_then(|v| v.as_i64()));
                        let fresh_error = err_at.map(|t| t >= wait_started_unix - 5).unwrap_or(false);
                        if from_web {
                            msg.push_str(&format!("
网页提示：{err}（在网页处理后继续，小助手还等着）"));
                        } else if step != "signing"
                            && (seen_signing || fresh_error
                                || started.elapsed() > Duration::from_secs(30)) {
                            return Err(anyhow!("签名失败：{err}"));
                        } else {
                            msg.push_str(&format!("
提示：{err}"));
                        }
                    }
                }
                // 等签名阶段进度：按网页步骤推进，不假装精确百分比。
                if step == "signing" {
                    seen_signing = true;
                }
                // 未知状态不能干等到会话过期：持续 2 分钟不认识就报错。
                if matches!(
                    step.as_str(),
                    "created" | "pairing_uploaded" | "identified" | "team_registered"
                        | "signing" | "signed"
                ) {
                    unknown_since = None;
                } else {
                    let since = *unknown_since.get_or_insert_with(tokio::time::Instant::now);
                    if since.elapsed() > Duration::from_secs(120) {
                        return Err(anyhow!(
                            "服务器返回了不认识的向导状态（{}），升级小助手或服务端后再试",
                            crate::legacy::api::truncate_message(&step)
                        ));
                    }
                }
                last_stage = match step.as_str() {
                    "created" | "pairing_uploaded" => 0.15,
                    "identified" => 0.4,
                    "team_registered" => 0.65,
                    "signing" => 0.85,
                    "signed" => 1.0,
                    _ => last_stage,
                };
                if msg != last_msg {
                    report_stage(
                        if from_web { 0.55 + 0.25 * last_stage } else { 0.82 + 0.03 * last_stage },
                        Some(last_stage),
                        format!("等签名：{msg}，手机别拔线"),
                    );
                    last_msg = msg.clone();
                }
                if step != last_step {
                    last_step = step.clone();
                    last_progress = tokio::time::Instant::now();
                }
                // SB-X-06：服务端向导签名超时 20 分钟，Helper
                // 无进展上限对齐加余量到 25 分钟，不在服务端
                // 还可能签完时提前判死，也不等满 110 分钟。
                if step == "signing" && last_progress.elapsed() > Duration::from_secs(25 * 60) {
                    return Err(anyhow!("签名 25 分钟无进展（已超过服务端 20 分钟签名上限），已停止等待；刷新状态确认后再重试签名"));
                }
                // SB-X-09 对账：预期 signing 却持续停在其它步
                // 超过 2 分钟 = 请求未被受理（或已回退且无错误
                // 信息），报错回签名步，不盲等也不盲重签。
                if expect_signing && !seen_signing && step != "signed"
                    && started.elapsed() > Duration::from_secs(120) {
                    return Err(anyhow!(
                        "{SIGN_NOT_ACCEPTED_PREFIX}服务器状态一直停在「{}」，签名请求可能没被受理；请确认网络后重新点签名（不要重复快速点击）",
                        step_label(&step)));
                }
                if step == "signed" {
                    // 重签残留旧包：标识与签名前 baseline 相同且没见过
                    // signing 步 = 旧 signed，不下载，继续等新标识。
                    let identity = sign_identity(&state);
                    // baseline 已知且标识相同、没见过 signing = 旧包。
                    // baseline 没取到时靠 signedAt 分新旧：等待开始
                    // 前后签的算新包；没时间戳且 GUI 已触发签名
                    // （from_web=false）也算新包，不误判干等。
                    let stale = if seen_signing {
                        false
                    } else if let Some(b) = baseline.as_deref() {
                        !b.trim_matches('|').is_empty() && b == identity
                    } else if let Some(signed_at) = signed_at_unix(&state) {
                        signed_at < wait_started_unix - 600
                    } else {
                        from_web
                    };
                    if stale {
                        let since = *stale_since.get_or_insert_with(tokio::time::Instant::now);
                        if since.elapsed() > Duration::from_secs(180) {
                            return Err(anyhow!("服务器签名标识一直没更新（疑似旧包残留），请重新签名后再安装"));
                        }
                        if msg != last_msg {
                            report_stage(0.84, Some(0.85),
                                "等新签名完成（旧签名标识未更新，不下载旧包）…".into());
                            last_msg = msg.clone();
                        }
                    } else {
                        let bundle_id = state.get("bundleId").and_then(|b| b.as_str())
                            .map(|x| x.trim().to_string()).filter(|x| !x.is_empty())
                            .ok_or_else(|| anyhow!("已签名但服务器没给 bundle id，去网页点安装链接装机"))?;
                        let version = ["version", "appVersion", "bundleVersion"].iter()
                            .find_map(|k| state.get(*k).and_then(|v| v.as_str()))
                            .map(|x| x.to_string());
                        let sha_raw = ["sha256", "ipaSha256", "hash"].iter()
                            .find_map(|k| state.get(*k).and_then(|v| v.as_str()))
                            .map(|x| x.trim().to_string())
                            .filter(|x| !x.is_empty());
                        // 服务端给了哈希就必须合法，不静默跳过校验。
                        if let Some(x) = &sha_raw {
                            if !(x.len() == 64 && x.chars().all(|c| c.is_ascii_hexdigit())) {
                                return Err(anyhow!("服务器给的安装包哈希格式不对，已拒绝下载"));
                            }
                        }
                        let sha256 = sha_raw;
                        return Ok(SignedInfo { bundle_id, version, sha256 });
                    }
                }
            }
            Ok(r) if r.status().as_u16() == 404 => {
                // 签名任务/会话不存在：立即停轮询，明说重新提交，
                // 不无限等一个已被清理的任务。
                let text = read_body_capped(r).await.unwrap_or_default();
                return Err(anyhow!(
                    "签名任务不存在或已过期（404）：{}。请重新提交签名（回向导重新点签名）",
                    server_message(&text)
                ));
            }
            Ok(r)
                if matches!(
                    r.status().as_u16(),
                    401 | 403
                ) =>
            {
                let status = r.status();
                let text = read_body_capped(r).await.unwrap_or_default();
                // REV-16 口径：只有精确会话/管理员码才称凭证
                // 失效；未知 401/403 不猜，不引导清令牌重登。
                let code = server_error_code(&text);
                let known_expired =
                    crate::legacy::api::is_session_expired_code(
                        Some(status.as_u16()), code.as_deref())
                    || crate::legacy::api::is_admin_unauthorized_code(
                        Some(status.as_u16()), code.as_deref());
                return Err(anyhow!(
                    "{}（{status}）：{}。{}",
                    if known_expired {
                        "小助手凭证已失效"
                    } else {
                        "服务器拒绝查签名进度（未确认是凭证失效，登录状态先保留）"
                    },
                    server_message(&text),
                    if from_web {
                        "重新运行小助手，或去网页点安装链接装机"
                    } else {
                        "回主页重新走一次向导"
                    }
                ));
            }
            Ok(r) => {
                let status = r.status().as_u16();
                // 其它 4xx（400/405/409/410/422 等）是永久错误，
                // 立即报错，不干等约 110 分钟；408/425/429 才重试。
                if (400..500).contains(&status)
                    && !matches!(status, 408 | 425 | 429) {
                    let text = read_body_capped(r).await.unwrap_or_default();
                    return Err(anyhow!(
                        "查签名进度被服务器拒绝（{status}）：{}。{}",
                        server_message(&text),
                        if status == 410 {
                            "签名结果/安装链接已过期，请重新提交签名"
                        } else if from_web {
                            "回网页确认状态后重新运行小助手"
                        } else {
                            "回主页重新走一次向导"
                        }
                    ));
                }
                consecutive_failures += 1;
                let _ = consecutive_failures;
                let since = *failure_since
                    .get_or_insert_with(tokio::time::Instant::now);
                if since.elapsed() > Duration::from_secs(180) {
                    return Err(anyhow!(
                        "查签名进度连续失败（HTTP {status}）超过 3 分钟，已停止等待；确认服务器和网络后重试"));
                }
                let msg = format!("查进度失败（{status}），稍后重试");
                if msg != last_msg {
                    report_stage(if from_web { 0.55 + 0.25 * last_stage } else { 0.82 + 0.03 * last_stage }, Some(last_stage), format!("等签名：{msg}"));
                    last_msg = msg;
                }
            }
            Err(e) => {
                let _ = &e;
                consecutive_failures += 1;
                let _ = consecutive_failures;
                let since = *failure_since
                    .get_or_insert_with(tokio::time::Instant::now);
                if since.elapsed() > Duration::from_secs(180) {
                    return Err(anyhow!(
                        "查签名进度连不上服务器超过 3 分钟，已停止等待；确认服务器和网络后重试"));
                }
                let msg = "查进度连不上服务器，稍后重试".to_string();
                if msg != last_msg {
                    report_stage(if from_web { 0.55 + 0.25 * last_stage } else { 0.82 + 0.03 * last_stage }, Some(last_stage), format!("等签名：{msg}"));
                    last_msg = msg;
                }
            }
        }
        if tokio::time::Instant::now() > deadline {
            return Err(anyhow!(
                "等太久了（会话将过期），{}",
                if from_web {
                    "去网页确认进度或重新运行小助手"
                } else {
                    "回主页重新走一次向导"
                }
            ));
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

/// 下载已签包到临时文件：限长 512MiB、流式分块写盘，不全内存。
/// 中断/5xx/429 自动重试（Retry-After 封顶 30 秒）；带 Range
/// 续传，206 必须 Content-Range 起点/终点/总长全对上才追加，
/// 终点没下满不当完整。无 ETag 也可续传（总长须一致），
/// 拼接正确性由 verify_ipa 全条目 CRC + 服务端哈希兜底；
/// 有 ETag 时换包（ETag 变/消失）截断重下。回 200 截断重下。
/// 总长未知（无 Content-Length/Content-Range 总长）不算下完。
async fn download_signed_ipa(
    client: &reqwest::Client,
    server: &str,
    auth: &OnboardAuth,
    from_web: bool,
) -> Result<std::path::PathBuf> {
    use tokio::io::{AsyncSeekExt, SeekFrom};
    const MAX_IPA: u64 = 512 * 1024 * 1024;
    let path = std::env::temp_dir().join(format!(
        "sidebridge-helper-{}.ipa", uuid::Uuid::new_v4()));
    let mut open_opts = tokio::fs::OpenOptions::new();
    open_opts.write(true).create_new(true);
    #[cfg(unix)]
    open_opts.mode(0o600);
    let mut file = open_opts.open(&path).await
        .context("临时文件建不了，检查磁盘空间")?;
    let mut done: u64 = 0;
    let mut etag: Option<String> = None;
    let mut known_total: Option<u64> = None;
    let mut head: Vec<u8> = Vec::new();
    let mut last_err = String::new();
    // SB-HLP-07/19：整体墙钟上限 30 分钟，单次 600 秒×8 次
    // 重试不能把不可取消安装步拖到数小时。
    let download_deadline = tokio::time::Instant::now()
        + Duration::from_secs(30 * 60);
    // 截断重下宏式闭包做不到 async，内联重复三处。
    for attempt in 0..8 {
        if tokio::time::Instant::now() >= download_deadline {
            last_err = "下载已签安装包超过 30 分钟未完成".into();
            break;
        }
        if attempt > 0 {
            report(format!("下载中断，正在重试续传（第 {attempt} 次）…"));
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        let remaining = download_deadline
            .saturating_duration_since(tokio::time::Instant::now());
        let mut req = auth.apply_state(client.get(format!("{server}/onboard/api/helper/app.ipa")))
            // X-P3-7：覆盖默认 Accept: application/json，下载是二进制。
            .header(reqwest::header::ACCEPT, "application/octet-stream")
            .timeout(remaining.min(Duration::from_secs(600))
                .max(Duration::from_secs(1)));
        if done > 0 {
            req = req.header(reqwest::header::RANGE, format!("bytes={done}-"));
            if let Some(tag) = &etag {
                req = req.header(reqwest::header::IF_RANGE, tag.clone());
            }
        }
        let resp = match req.send().await {
            Ok(r) => r,
            Err(_) => { last_err = "下载已签安装包失败，检查网络后重试".into(); continue; }
        };
        let status = resp.status();
        if status.as_u16() == 416 && done > 0
            && known_total.map(|t| done == t).unwrap_or(false) {
            file.flush().await.ok();
            drop(file);
            if done < 1024 || head != b"PK" {
                let _ = std::fs::remove_file(&path);
                return Err(anyhow!("下载到的不是安装包（{done} 字节）"));
            }
            return Ok(path);
        }
        if !status.is_success() {
            // 5xx/429/408/425 可重试：不删已下部分，续传重试。
            if status.is_server_error()
                || matches!(status.as_u16(), 408 | 425 | 429) {
                let wait = resp.headers().get(reqwest::header::RETRY_AFTER)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.trim().parse::<u64>().ok())
                    .map(|n| n.min(30)).unwrap_or(3);
                last_err = format!("服务器暂时拒绝下载（{status}），稍后重试");
                report(format!("下载被服务器限流/暂时失败（{status}），{wait} 秒后重试…"));
                tokio::time::sleep(Duration::from_secs(wait)).await;
                continue;
            }
            let text = read_body_capped(resp).await.unwrap_or_default();
            let _ = std::fs::remove_file(&path);
            if status.as_u16() == 404 {
                return Err(anyhow!(
                    "已签安装包不存在或已过期（404）：{}。请重新提交签名",
                    server_message(&text)));
            }
            if status.as_u16() == 410 {
                return Err(anyhow!(
                    "已签安装包/安装链接已过期（410）：{}。请重新提交签名后再下载，不要反复重试下载",
                    server_message(&text)));
            }
            if matches!(status.as_u16(), 401 | 403) {
                // 同上：精确码才称凭证失效，未知 401/403 不猜。
                let code = server_error_code(&text);
                let known_expired =
                    crate::legacy::api::is_session_expired_code(
                        Some(status.as_u16()), code.as_deref())
                    || crate::legacy::api::is_admin_unauthorized_code(
                        Some(status.as_u16()), code.as_deref());
                return Err(anyhow!(
                    "{}（{status}）：{}。请回主页重新走一次向导",
                    if known_expired {
                        "下载凭证已失效"
                    } else {
                        "服务器拒绝下载（未确认是凭证失效，登录状态先保留）"
                    },
                    server_message(&text)));
            }
            return Err(anyhow!("服务器拒绝下载安装包（{status}）：{}，确认签名状态后重试",
                server_message(&text)));
        }
        // 本段期望终点（206 时 Content-Range 的 end，含）。
        let mut segment_end: Option<u64> = None;
        if done > 0 {
            if status.as_u16() == 206 {
                let resp_etag = resp.headers().get(reqwest::header::ETAG)
                    .and_then(|v| v.to_str().ok())
                    .map(|v| v.to_string());
                // 首段有 ETag：续传段必须同 ETag，变了/没了都重下。
                // 首段无 ETag：不因缺 ETag 反复截断，靠总长+CRC。
                if etag.is_some() && resp_etag != etag {
                    if file.set_len(0).await.is_err()
                        || file.seek(SeekFrom::Start(0)).await.is_err() {
                        let _ = std::fs::remove_file(&path);
                        return Err(anyhow!("临时文件截断失败，检查磁盘后重试"));
                    }
                    done = 0; head.clear(); etag = None; known_total = None;
                    last_err = "安装包已变化，重新下载".into();
                    continue;
                }
                if resp_etag.is_some() { etag = resp_etag; }
                // Content-Range 严格解析 bytes <start>-<end>/<total|*>。
                let range_header = resp.headers().get(reqwest::header::CONTENT_RANGE)
                    .and_then(|v| v.to_str().ok())
                    .map(|v| v.trim().to_string());
                let parsed = range_header.as_deref().and_then(|v| {
                    let rest = v.strip_prefix("bytes ")?;
                    let (span, total_s) = rest.split_once('/')?;
                    let (start_s, end_s) = span.split_once('-')?;
                    let start: u64 = start_s.trim().parse().ok()?;
                    let end: u64 = end_s.trim().parse().ok()?;
                    let total: Option<u64> = if total_s.trim() == "*" {
                        None
                    } else { Some(total_s.trim().parse().ok()?) };
                    Some((start, end, total))
                });
                let range_ok = match parsed {
                    Some((start, end, total)) => {
                        start == done && end >= start
                            && total.map(|t| end < t).unwrap_or(false)
                            && known_total.map(|kt| total == Some(kt))
                                .unwrap_or(total.is_some())
                            && resp.content_length()
                                .map(|n| n == end - start + 1).unwrap_or(true)
                    }
                    None => false,
                };
                if !range_ok {
                    if file.set_len(0).await.is_err()
                        || file.seek(SeekFrom::Start(0)).await.is_err() {
                        let _ = std::fs::remove_file(&path);
                        return Err(anyhow!("临时文件截断失败，检查磁盘后重试"));
                    }
                    done = 0; head.clear(); etag = None; known_total = None;
                    last_err = "服务器续传信息不一致，重新下载".into();
                    continue;
                }
                let (_, end, total) = parsed.unwrap();
                segment_end = Some(end);
                known_total = total;
            } else {
                // 不支持 Range（回 200）：截断从头下。
                if file.set_len(0).await.is_err()
                    || file.seek(SeekFrom::Start(0)).await.is_err() {
                    let _ = std::fs::remove_file(&path);
                    return Err(anyhow!("临时文件截断失败，检查磁盘后重试"));
                }
                done = 0; head.clear(); etag = None; known_total = None;
            }
        }
        if done == 0 {
            if let Some(tag) = resp.headers().get(reqwest::header::ETAG)
                .and_then(|v| v.to_str().ok()) {
                etag = Some(tag.to_string());
            }
            if status.as_u16() == 206 {
                // 首段误回 206（没发 Range）：Content-Length 只是
                // 本段长，不能当总长误认完整。须 Content-Range
                // 起点 0、终点/总长齐全且段长对上；本段下满但
                // 没到总长走下方续传，没对上整段丢弃重试。
                let range_header = resp.headers()
                    .get(reqwest::header::CONTENT_RANGE)
                    .and_then(|v| v.to_str().ok())
                    .map(|v| v.trim().to_string());
                let parsed = range_header.as_deref().and_then(|v| {
                    let rest = v.strip_prefix("bytes ")?;
                    let (span, total_s) = rest.split_once('/')?;
                    let (start_s, end_s) = span.split_once('-')?;
                    let start: u64 = start_s.trim().parse().ok()?;
                    let end: u64 = end_s.trim().parse().ok()?;
                    let total: u64 = total_s.trim().parse().ok()?;
                    Some((start, end, total))
                });
                let range_ok = match parsed {
                    Some((start, end, total)) => {
                        start == 0 && end < total
                            && resp.content_length()
                                .map(|n| n == end - start + 1)
                                .unwrap_or(true)
                    }
                    None => false,
                };
                if !range_ok {
                    etag = None; known_total = None;
                    last_err = "服务器首段续传信息不一致，重新下载".into();
                    continue;
                }
                let (_, end, total) = parsed.unwrap();
                segment_end = Some(end);
                known_total = Some(total);
            } else {
                // 首段总长：200 的 Content-Length。
                known_total = resp.content_length();
            }
        }
        if known_total.map(|n| n > MAX_IPA).unwrap_or(false) {
            let _ = std::fs::remove_file(&path);
            return Err(anyhow!("安装包异常过大，已拒绝下载"));
        }
        let total = known_total;
        let mut resp = resp;
        let mut last_reported: u64 = done;
        let mut interrupted = false;
        loop {
            let chunk = match resp.chunk().await {
                Ok(Some(c)) => c,
                Ok(None) => break,
                Err(_) => { interrupted = true; break; }
            };
            done += chunk.len() as u64;
            if done > MAX_IPA
                || total.map(|t| done > t).unwrap_or(false)
                || segment_end.map(|e| done > e + 1).unwrap_or(false) {
                let _ = std::fs::remove_file(&path);
                return Err(anyhow!("下载到的安装包大小与服务器声明不一致，已拒绝"));
            }
            if head.len() < 2 { head.extend_from_slice(&chunk[..chunk.len().min(2 - head.len())]); }
            if file.write_all(&chunk).await.is_err() {
                let _ = std::fs::remove_file(&path);
                return Err(anyhow!("写临时文件失败，检查磁盘空间"));
            }
            if done - last_reported >= 512 * 1024 {
                last_reported = done;
                match total {
                    Some(t) if t > 0 => {
                        let frac = done as f32 / t as f32;
                        report_stage(
                            if from_web { 0.8 + 0.1 * frac } else { 0.85 + 0.05 * frac },
                            Some(frac),
                            format!("下载已签安装包：{:.1} / {:.1} MB（{}%）",
                                done as f64 / 1048576.0, t as f64 / 1048576.0,
                                (frac * 100.0) as u32));
                    }
                    _ => report_stage(if from_web { 0.85 } else { 0.87 }, None,
                        format!("下载已签安装包：已下载 {:.1} MB…", done as f64 / 1048576.0)),
                }
            }
        }
        if interrupted {
            last_err = "下载安装包中断".into();
            continue;
        }
        // 干净收尾也要验终点：段终点没到、总长没满、总长
        // 未知，一律算截断续传，不当完整包。
        if segment_end.map(|e| done != e + 1).unwrap_or(false) {
            last_err = "下载安装包中断（续传段未下满）".into();
            continue;
        }
        match total {
            Some(t) if done == t => {}
            Some(t) if done < t => {
                last_err = "下载安装包中断".into();
                continue;
            }
            _ => {
                last_err = "服务器没给安装包总长，无法确认下完整".into();
                continue;
            }
        }
        file.flush().await.ok();
        drop(file);
        report_stage(0.9, Some(1.0), format!("下载完成（{} MB）", done / 1024 / 1024));
        if done < 1024 || head != b"PK" {
            let _ = std::fs::remove_file(&path);
            return Err(anyhow!("下载到的不是安装包（{done} 字节）"));
        }
        return Ok(path);
    }
    drop(file);
    let _ = std::fs::remove_file(&path);
    Err(anyhow!("{}，请重试", if last_err.is_empty() { "下载安装包失败".into() } else { last_err }))
}

async fn connect_usbmuxd() -> Result<UsbmuxdConnection> {
    with_device_timeout(30, "连接 usbmuxd", async {
        UsbmuxdConnection::default().await.map_err(|e| {
        anyhow!(
            "连不上 usbmuxd（{e:?}）。Windows 需要先装经典版 iTunes（Apple Mobile Device Support），\
             微软商店版可能不行；macOS 系统自带。装好后重开小助手"
        )
        })
    }).await
}

/// 轻量 USB 在线检测（顶部状态后台刷新用）：只列设备，
/// 不建 lockdown 会话，不弹信任。
pub async fn usb_presence() -> Result<Option<String>> {
    let mut usbmuxd = connect_usbmuxd().await?;
    let devices = tokio::time::timeout(
        Duration::from_secs(3), usbmuxd.get_devices()).await
        .map_err(|_| anyhow!("读取设备列表超时"))?
        .map_err(|e| anyhow!("读取设备列表失败：{e:?}"))?;
    Ok(devices.into_iter()
        .find(|d| d.connection_type == Connection::Usb)
        .map(|d| d.udid))
}

/// 安装前预检：目标设备必须已被 USB 识别到，否则直接中文
/// 提示插线/解锁/信任，不先下载/签名/上传才失败。
pub async fn ensure_usb_present(udid: &str) -> Result<()> {
    let mut usbmuxd = connect_usbmuxd().await?;
    let devices = tokio::time::timeout(
        Duration::from_secs(3), usbmuxd.get_devices()).await
        .map_err(|_| anyhow!("读取设备列表超时：解锁手机、重插数据线后再点安装"))?
        .map_err(|e| anyhow!("读取设备列表失败：{e:?}"))?;
    if devices.iter().any(|d| d.connection_type == Connection::Usb && d.udid == udid) {
        return Ok(());
    }
    Err(anyhow!(
        "还没识别到这台设备（…{}）：先插好数据线、解锁手机，弹窗点「信任此电脑」，等顶部显示已连接再点安装",
        udid_tail(udid)
    ))
}

async fn find_usb_device(
    usbmuxd: &mut UsbmuxdConnection,
    want_udid: Option<&str>,
) -> Result<idevice::usbmuxd::UsbmuxdDevice> {
    // SB-HLP-07：get_devices 本身也要有上限，不能靠调用方
    // 外层超时兜底（写 Documents 的 find 在单次尝试外）。
    let devices = tokio::time::timeout(
        Duration::from_secs(30), usbmuxd.get_devices()).await
        .map_err(|_| anyhow!(
            "读取设备列表超时（30 秒）：设备状态未知，请解锁手机、重插数据线后再重试"))?
        .map_err(|e| anyhow!("读取设备列表失败：{e:?}"))?;
    let usb: Vec<_> = devices
        .into_iter()
        .filter(|d| d.connection_type == Connection::Usb)
        .filter(|d| want_udid.map(|u| d.udid == u).unwrap_or(true))
        .collect();
    match usb.len() {
        0 => Err(anyhow!(match want_udid {
            Some(u) => format!(
                "扫描锁定的设备（…{}）不在了：确认还是同一台连着数据线、手机解锁，再重试",
                udid_tail(u)
            ),
            None => "没找到 USB 连接的设备：确认数据线连好、手机解锁，弹窗点「信任此电脑」".into(),
        })),
        1 => Ok(usb.into_iter().next().unwrap()),
        n => {
            let tails: Vec<String> = usb.iter().map(|d| format!("…{}", udid_tail(&d.udid))).collect();
            Err(anyhow!(
                "找到 {n} 台 USB 设备（{}），分不清要给哪台配对；只留要接入的那台连着，其余拔掉再试",
                tails.join("、")
            ))
        }
    }
}

fn provider_for(
    device: &idevice::usbmuxd::UsbmuxdDevice,
) -> Result<impl IdeviceProvider> {
    Ok(device.to_provider(
        UsbmuxdAddr::from_env_var().map_err(|e| anyhow!("usbmuxd 地址不对：{e:?}"))?,
        HOST_NAME,
    ))
}

/// 读 lockdown DeviceName 真名（配对后会话已建立时最稳；
/// 读不到返回 None，不阻断配对，服务端保留旧名/尾号）。
pub async fn read_device_name(udid: &str) -> Option<String> {
    let mut usbmuxd = connect_usbmuxd().await.ok()?;
    let device = find_usb_device(&mut usbmuxd, Some(udid)).await.ok()?;
    let provider = provider_for(&device).ok()?;
    let mut lockdown = LockdownClient::connect(&provider).await.ok()?;
    if let Ok(record) = usbmuxd.get_pair_record(udid).await {
        let _ = lockdown.start_session(&record).await;
    }
    lockdown.get_value(Some("DeviceName"), None).await.ok()
        .and_then(|v| v.as_string().map(|x| x.trim().to_string()))
        .filter(|x| !x.is_empty())
}

/// USB -> lockdown 信任配对（拿到 lockdown 配对文件）-> CoreDeviceProxy
/// 隧道 -> RSD -> untrusted tunnelservice -> RemotePairing（RPPairing）。
pub(crate) async fn generate_dual_pairing(
    expected_udid: Option<&str>,
) -> Result<DualPairing> {
    let mut usbmuxd = connect_usbmuxd().await?;
    // 扫描时锁定的 UDID：配对必须还是同一台，换了线/多台不串。
    let device = find_usb_device(&mut usbmuxd, expected_udid).await?;
    let udid = device.udid.clone();
    report(format!(
        "找到设备（…{}），正在配对（手机弹窗点「信任」并输锁屏密码）…",
        udid_tail(&udid)
    ));

    // 1) lockdown 配对：已有信任记录直接复用其字节，没有就新建。
    let lockdown = with_device_timeout(
        300, "lockdown 信任配对（等手机点信任）",
        ensure_lockdown_pairing(&mut usbmuxd, &udid)).await?;

    // 2) RPPairing：先复用本机已保存的（验证通过免点信任），
    // 没有/失效才走 USB 隧道新生成并保存，下次不再弹信任。
    let provider = provider_for(&device)?;
    let rppairing = with_device_timeout(
        300, "RPPairing 隧道配对", pair_via_tunnel(&provider, &udid)).await?;

    let device_name = read_device_name(&udid).await;
    if let Some(name) = &device_name {
        report(format!("识别到设备名：{name}"));
    }
    Ok(DualPairing { udid, device_name, lockdown, rppairing, lockdown_upload_failed: false })
}

/// 返回 lockdown 配对文件字节；同时确保信任记录存进 usbmuxd，
/// 后续 USB 安装 / 写 Documents 的服务连接要靠它。
async fn ensure_lockdown_pairing(usbmuxd: &mut UsbmuxdConnection, udid: &str) -> Result<Vec<u8>> {
    if let Ok(mut existing) = usbmuxd.get_pair_record(udid).await {
        // 归属校验：记录里的 UDID 与当前设备不一致绝不复用（串设备）。
        let belongs = existing.udid.as_deref().map(|u| u == udid).unwrap_or(true);
        if belongs {
            if existing.udid.is_none() { existing.udid = Some(udid.to_string()); }
            // 试会话：撤销/失效的记录 start_session 会失败，失败就重配。
            let device = find_usb_device(usbmuxd, Some(udid)).await?;
            let provider = provider_for(&device)?;
            let session_ok = async {
                let mut lockdown = LockdownClient::connect(&provider).await.ok()?;
                lockdown.start_session(&existing).await.ok()
            }.await.is_some();
            if session_ok {
                if let Ok(bytes) = existing.serialize() {
                    if !bytes.is_empty() {
                        report(format!("这台电脑已信任过，复用已有 lockdown 配对（已验证会话）"));
                        return Ok(bytes);
                    }
                }
            } else {
                report(format!("已有信任记录失效（可能被撤销），重新配对…"));
            }
        } else {
            report(format!("已有信任记录不属于这台设备，重新配对…"));
        }
    }
    // usbmuxd 里没有/失效时，再扫电脑上已有的 lockdown 配对
    // 文件（Apple Mobile Device / libimobiledevice 的记录目录）：
    // 有效就直接复用免点信任，无效才走新配对。
    for path in lockdown_pairing_file_candidates(udid) {
        let Ok(bytes) = std::fs::read(&path) else { continue };
        let Ok(mut record) = idevice::pairing_file::PairingFile::from_bytes(&bytes)
        else { continue };
        let belongs = record.udid.as_deref()
            .map(|u| u.eq_ignore_ascii_case(udid)).unwrap_or(true);
        if !belongs { continue; }
        let device = find_usb_device(usbmuxd, Some(udid)).await?;
        let provider = provider_for(&device)?;
        let session_ok = async {
            let mut lockdown = LockdownClient::connect(&provider).await.ok()?;
            lockdown.start_session(&record).await.ok()
        }.await.is_some();
        if !session_ok {
            report(format!("电脑已有 lockdown 配对文件已失效，重新配对…"));
            continue;
        }
        if record.udid.is_none() { record.udid = Some(udid.to_string()); }
        if let Ok(bytes) = record.serialize() {
            if !bytes.is_empty() {
                let _ = usbmuxd.save_pair_record(udid, bytes.clone()).await;
                report(format!(
                    "检测到电脑已有 lockdown 配对文件，已验证复用，免点信任"));
                return Ok(bytes);
            }
        }
    }
    let device = find_usb_device(usbmuxd, Some(udid)).await?;
    let provider = provider_for(&device)?;
    let mut lockdown = LockdownClient::connect(&provider)
        .await
        .map_err(|e| anyhow!("连接 lockdown 失败：{e:?}"))?;
    let buid = usbmuxd
        .get_buid()
        .await
        .map_err(|e| anyhow!("读取 BUID 失败：{e:?}"))?;
    let host_id = uuid::Uuid::new_v4().to_string().to_uppercase();
    let mut pairing = lockdown
        .pair(host_id, buid, Some(HOST_NAME))
        .await
        .map_err(|e| anyhow!("信任配对失败（手机上点了信任吗？）：{e:?}"))?;
    pairing.udid = Some(udid.to_string());
    lockdown
        .start_session(&pairing)
        .await
        .map_err(|e| anyhow!("信任验证失败：{e:?}"))?;
    let bytes = pairing
        .serialize()
        .map_err(|e| anyhow!("保存信任记录失败：{e:?}"))?;
    usbmuxd
        .save_pair_record(udid, bytes.clone())
        .await
        .map_err(|e| anyhow!("保存信任记录失败：{e:?}"))?;
    report(format!("信任完成，lockdown 配对生成"));
    Ok(bytes)
}

/// 电脑上已有 lockdown 配对文件的候选位置（按 UDID 命名）。
fn lockdown_pairing_file_candidates(udid: &str) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    #[cfg(windows)]
    {
        for var in ["ProgramData", "ALLUSERSPROFILE"] {
            if let Some(d) = std::env::var_os(var) {
                out.push(std::path::PathBuf::from(d)
                    .join("Apple").join("Lockdown")
                    .join(format!("{udid}.plist")));
            }
        }
    }
    #[cfg(target_os = "macos")]
    out.push(std::path::PathBuf::from("/var/db/lockdown")
        .join(format!("{udid}.plist")));
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        out.push(std::path::PathBuf::from("/var/lib/lockdown")
            .join(format!("{udid}.plist")));
        if let Some(d) = std::env::var_os("HOME") {
            out.push(std::path::PathBuf::from(d)
                .join(".config").join("libimobiledevice")
                .join(format!("{udid}.plist")));
        }
    }
    out.dedup();
    out
}

/// 本机保存的 RPPairing（按 UDID）：生成一次后落盘，下次向导
/// 先验证复用，不再每次新生成身份弹「信任此电脑」。
fn rppairing_cache_path(udid: &str) -> Option<std::path::PathBuf> {
    let safe: String = udid.chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-').collect();
    if safe.is_empty() { return None; }
    crate::legacy::store::config_dir()
        .filter(|d| d.is_absolute())
        .map(|d| d.join("pairings").join(format!("{safe}.rppairing")))
}

fn load_cached_rppairing(udid: &str) -> Option<Vec<u8>> {
    let bytes = std::fs::read(rppairing_cache_path(udid)?).ok()?;
    let file = RpPairingFile::from_bytes(&bytes).ok()?;
    if file.alt_irk().is_none() { return None; }
    Some(bytes)
}

fn save_cached_rppairing(udid: &str, bytes: &[u8]) {
    let Some(path) = rppairing_cache_path(udid) else { return };
    if let Some(dir) = path.parent() {
        if std::fs::create_dir_all(dir).is_err() { return; }
        crate::legacy::store::tighten_config_dir(dir);
    }
    let tmp = path.with_extension("rppairing.tmp");
    if std::fs::write(&tmp, bytes).is_ok() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(
                &tmp, std::fs::Permissions::from_mode(0o600));
        }
        if std::fs::rename(&tmp, &path).is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
    }
}

/// 验证本机已保存的 RPPairing 是否还属于这台设备（只验证、
/// 不重新配对，不弹信任）。
async fn validate_cached_rppairing(
    provider: &dyn IdeviceProvider, bytes: &[u8],
) -> Result<Vec<u8>> {
    let mut rp_file = RpPairingFile::from_bytes(bytes)
        .map_err(|_| anyhow!("本机 RPPairing 配对解析失败"))?;
    let proxy = CoreDeviceProxy::connect(provider)
        .await
        .map_err(|e| anyhow!("CoreDeviceProxy 连接失败（iOS 需 17.4+）：{e:?}"))?;
    let rsd_port = proxy.tunnel_info().server_rsd_port;
    let mut adapter = proxy
        .create_software_tunnel()
        .map_err(|e| anyhow!("建立隧道失败：{e:?}"))?
        .to_async_handle();
    let rsd_stream = adapter
        .connect(rsd_port)
        .await
        .map_err(|e| anyhow!("连接 RSD 失败：{e:?}"))?;
    let handshake = RsdHandshake::new(rsd_stream)
        .await
        .map_err(|e| anyhow!("RSD 握手失败：{e:?}"))?;
    let service = handshake
        .services
        .get("com.apple.internal.dt.coredevice.untrusted.tunnelservice")
        .ok_or_else(|| anyhow!("设备上没有配对服务（iOS 需 17.4+）"))?;
    let stream = adapter
        .connect(service.port)
        .await
        .map_err(|e| anyhow!("连接配对服务失败：{e:?}"))?;
    let mut xpc = RemoteXpcClient::new(stream)
        .await
        .map_err(|e| anyhow!("XPC 初始化失败：{e:?}"))?;
    xpc.do_handshake()
        .await
        .map_err(|e| anyhow!("XPC 握手失败：{e:?}"))?;
    let _ = xpc.recv_root().await;
    let mut client = RemotePairingClient::new(xpc, HOST_NAME);
    client.attempt_pair_verify().await
        .map_err(|e| anyhow!("RPPairing 验证握手失败：{e:?}"))?;
    client.validate_pairing(&mut rp_file).await
        .map_err(|_| anyhow!("本机 RPPairing 配对验证未通过"))?;
    Ok(rp_file.to_bytes())
}

async fn pair_via_tunnel(
    provider: &dyn IdeviceProvider, udid: &str,
) -> Result<Vec<u8>> {
    if let Some(cached) = load_cached_rppairing(udid) {
        // 校验失败先重试一次（隧道瞬时失败不该直接新建身份弹信任），
        // 两次都失败才重新配对，并把失败原因写进日志不再吞掉。
        let mut last_err = String::new();
        for attempt in 1..=2 {
            match validate_cached_rppairing(provider, &cached).await {
                Ok(bytes) => {
                    save_cached_rppairing(udid, &bytes);
                    report(format!(
                        "检测到本机已有 RPPairing 配对，已验证复用，免点信任"));
                    return Ok(bytes);
                }
                Err(e) => {
                    last_err = format!("{e:#}");
                    report(format!(
                        "本机已有 RPPairing 配对校验第 {attempt} 次未通过：{last_err}"));
                }
            }
        }
        report(format!(
            "本机已有 RPPairing 配对确实失效（{last_err}），重新配对…"));
    }
    let proxy = CoreDeviceProxy::connect(provider)
        .await
        .map_err(|e| anyhow!("CoreDeviceProxy 连接失败（iOS 需 17.4+）：{e:?}"))?;
    let rsd_port = proxy.tunnel_info().server_rsd_port;
    let mut adapter = proxy
        .create_software_tunnel()
        .map_err(|e| anyhow!("建立隧道失败：{e:?}"))?
        .to_async_handle();
    let rsd_stream = adapter
        .connect(rsd_port)
        .await
        .map_err(|e| anyhow!("连接 RSD 失败：{e:?}"))?;
    let handshake = RsdHandshake::new(rsd_stream)
        .await
        .map_err(|e| anyhow!("RSD 握手失败：{e:?}"))?;
    let service = handshake
        .services
        .get("com.apple.internal.dt.coredevice.untrusted.tunnelservice")
        .ok_or_else(|| anyhow!("设备上没有配对服务（iOS 需 17.4+）"))?;
    let stream = adapter
        .connect(service.port)
        .await
        .map_err(|e| anyhow!("连接配对服务失败：{e:?}"))?;
    let mut xpc = RemoteXpcClient::new(stream)
        .await
        .map_err(|e| anyhow!("XPC 初始化失败：{e:?}"))?;
    xpc.do_handshake()
        .await
        .map_err(|e| anyhow!("XPC 握手失败：{e:?}"))?;
    let _ = xpc.recv_root().await;

    let mut pairing_file = RpPairingFile::generate(HOST_NAME);
    let mut client = RemotePairingClient::new(xpc, HOST_NAME);
    // Inside the USB tunnel the SRP PIN is the dummy "000000".
    client
        .connect(&mut pairing_file, async || "000000".to_string())
        .await
        .map_err(|e| anyhow!("Remote Pairing 失败：{e:?}"))?;
    // idevice 0.1.68：alt_irk 是方法，不再是字段（与服务端同版）。
    if pairing_file.alt_irk().is_none() {
        return Err(anyhow!("配对没完成（文件缺 alt_irk），重试一次"));
    }
    report(format!("RPPairing 配对生成，已保存到本机，下次免点信任"));
    let bytes = pairing_file.to_bytes();
    save_cached_rppairing(udid, &bytes);
    Ok(bytes)
}

/// AFC 分块传包到 PublicStaging + InstallationProxy 安装；
/// AFC 分块传包到 PublicStaging + InstallationProxy 安装；
/// 装后查 bundle/版本确认，暂存包清理掉。
/// 已签 IPA USB 安装（安装 IPA 菜单用）：读包内 bundle/版本后走同一传包+安装。
pub async fn install_signed_ipa_usb(udid: &str, ipa_path: &std::path::Path) -> Result<String> {
    let info = read_ipa_info(ipa_path)?;
    install_ipa_usb(udid, ipa_path, &info).await?;
    Ok(info.bundle_id)
}

/// 快捷/本地装 SideBridge 后自动注入双配对到 Documents 并回读
/// 校验（write_pairing_to_documents 内含临时写+哈希回读+回滚），
/// 打开 SB 不再选配对文件。配对取本机已有：lockdown 用
/// usbmuxd 记录/电脑配对文件，RPPairing 用本机缓存；缺任一份
/// 明说缺哪份，不假装注入成功。非 SB 应用直接跳过。
/// 返回 (是否注入, Wi-Fi 开关警告)。警告必须进安装结果文案：
/// report 只进 GUI 日志/进度，快捷安装的 progress sink 在注入前
/// 已清掉，用户在安装流程里根本看不到开关失败（0.6.37/0.6.38
/// 自动开没生效且无任何提示，Nolan 在 Apple Devices 里确认
/// 「接入 Wi-Fi 时显示此 iPhone」未勾选）。
pub async fn inject_pairing_after_install(
    udid: &str, bundle_id: &str,
) -> Result<(bool, Option<String>)> {
    let lower = bundle_id.to_ascii_lowercase();
    if !lower.contains("sidestore") && !lower.contains("sidebridge") {
        return Ok((false, None));
    }
    let mut usbmuxd = connect_usbmuxd().await?;
    let lockdown = match usbmuxd.get_pair_record(udid).await {
        Ok(mut record) => {
            if record.udid.is_none() { record.udid = Some(udid.to_string()); }
            record.serialize().ok().filter(|b| !b.is_empty())
        }
        Err(_) => None,
    }.or_else(|| {
        lockdown_pairing_file_candidates(udid).into_iter()
            .find_map(|p| std::fs::read(p).ok().filter(|b| !b.is_empty()))
    }).ok_or_else(|| anyhow!(
        "SideBridge 已装好，但本机没有 lockdown 配对可注入；先在向导里配对一次再装"))?;
    let rppairing = load_cached_rppairing(udid).ok_or_else(|| anyhow!(
        "SideBridge 已装好，但本机没有 RPPairing 缓存可注入；先在向导里配对一次再装"))?;
    let pairing = DualPairing {
        udid: udid.to_string(),
        device_name: None,
        lockdown,
        rppairing,
        lockdown_upload_failed: false,
    };
    write_pairing_to_documents(&pairing, bundle_id).await?;
    report(format!("双配对已注入 SideBridge Documents 并回读校验通过"));
    // 直连前提：设备须允许 Wi-Fi 连接（EnableWifiConnections，
    // 即 Finder/Apple Devices 的「在 Wi-Fi 上显示此 iPhone」）。
    // 没开时手机直连 lockdownd 会话会被断开（TLS 读取 -9806），
    // 上游直连工具都要求先开。USB 会话里直接打开并回读确认，
    // 失败警告带回安装结果（不挡注入，用户可手动勾选）。
    let wifi_warning = match enable_wifi_connections(udid, &pairing.lockdown).await {
        Ok(summary) => { report(summary); None }
        Err(e) => {
            let warning = format!(
                "打开设备 Wi-Fi 连接没成（{e:#}）；直连前请在 Apple Devices 里勾选「在 Wi-Fi 上显示此 iPhone」");
            report(warning.clone());
            Some(warning)
        }
    };
    Ok((true, wifi_warning))
}

/// USB lockdown 已配对加密会话里打开 Wi-Fi 显示开关两键：
/// EnableWifiConnections（Apple Devices「在 Wi-Fi 上显示此
/// iPhone」）+ EnableWifiDebugging（Xcode Connect via network），
/// 无线发现可能两键都须为 true，只开一键不够。
///
/// 为什么不用 idevice 的 set_value：锁定版 idevice 0.1.69
/// lockdown.rs 的 set_value 发完请求后 `read_plist().await?`
/// 丢弃响应字典恒返回 Ok，自身不看 Error 字段；它靠
/// read_plist 内部查 Error 才把拒绝变成 Err，拒绝原因只剩
/// 上游映射后的错误类型、原始 Error/ErrorDescription 拿不到，
/// 更没有写后回读——设备回了成功却没应用（或应用了另一键）
/// 时就是假成功。0.6.37/0.6.38 实证：报已打开、Apple Devices
/// 里仍未勾选。故这里自己组 SetValue 帧、自己解析响应查
/// Error 并把拒绝原因原文带出；写前读当前值进日志，写后
/// 回读两键都为 true 才报成功，任一不成立明说哪键、实际
/// 值多少。写入立即生效不用重启（pymobiledevice3 同口径）。
async fn enable_wifi_connections(udid: &str, lockdown_bytes: &[u8]) -> Result<String> {
    with_device_timeout(60, "打开设备 Wi-Fi 连接",
        enable_wifi_connections_inner(udid, lockdown_bytes)).await
}

async fn enable_wifi_connections_inner(
    udid: &str, lockdown_bytes: &[u8],
) -> Result<String> {
    const DOMAIN: &str = "com.apple.mobile.wireless_lockdown";
    const KEYS: [&str; 2] = ["EnableWifiConnections", "EnableWifiDebugging"];
    let record = idevice::pairing_file::PairingFile::from_bytes(lockdown_bytes)
        .map_err(|_| anyhow!("lockdown 配对解析失败"))?;
    let mut usbmuxd = connect_usbmuxd().await?;
    let device = find_usb_device(&mut usbmuxd, Some(udid)).await?;
    let provider = provider_for(&device)?;
    let mut lockdown = LockdownClient::connect(&provider).await
        .map_err(|e| anyhow!("连接 lockdown 失败：{e:?}"))?;
    // 已配对 StartSession 加密会话里写：未配对/明文会话设备
    // 会拒绝 SetValue，这一步失败直接明说，不往下假装写。
    lockdown.start_session(&record).await
        .map_err(|e| anyhow!("lockdown 会话失败（配对可能已失效）：{e:?}"))?;
    let mut summary = Vec::new();
    for key in KEYS {
        // 写前读当前值：日志留证据，区分「本来就开着」与
        // 「这次写开的」；读不到（键不存在回 Error）不挡写，
        // 但原因进日志，不静默。
        match lockdown.get_value(Some(key), Some(DOMAIN)).await {
            Ok(v) => report(format!("Wi-Fi 开关 {key} 当前值：{v:?}")),
            Err(e) => report(format!(
                "Wi-Fi 开关 {key} 当前值读不到（{e:?}），继续尝试写入")),
        }
        lockdown_set_value_checked(&mut lockdown, key, DOMAIN).await?;
        // 写后回读：回读不是 true 就不算成功，哪怕 SetValue
        // 响应没带 Error（假成功正是这么来的）。
        let readback = lockdown.get_value(Some(key), Some(DOMAIN)).await
            .map_err(|e| anyhow!("回读 {key} 失败：{e:?}"))?;
        if readback.as_boolean() != Some(true) {
            return Err(anyhow!(
                "{key} 写后回读不是 true（实际 {readback:?}），设备没应用这个开关"));
        }
        summary.push(format!("{key} 已打开并回读确认"));
    }
    Ok(format!("设备 Wi-Fi 连接已打开（{}，直连前提）", summary.join("；")))
}

/// 自己组 lockdown SetValue 帧并检查响应 Error 字段。
/// 帧格式与 idevice send_plist 一致：4 字节大端长度 +
/// XML plist 字典；Label 任意字符串。响应 Error 可能是
/// 字符串或整数（配 ErrorString/ErrorDescription），
/// 拒绝原因原文带进错误，日志与界面都能看到。
async fn lockdown_set_value_checked(
    lockdown: &mut LockdownClient, key: &str, domain: &str,
) -> Result<()> {
    use tokio::io::AsyncReadExt;
    let mut dict = plist::Dictionary::new();
    dict.insert("Label".into(), plist::Value::String(HOST_NAME.into()));
    dict.insert("Request".into(), plist::Value::String("SetValue".into()));
    dict.insert("Key".into(), plist::Value::String(key.into()));
    dict.insert("Value".into(), plist::Value::Boolean(true));
    dict.insert("Domain".into(), plist::Value::String(domain.into()));
    let mut body = Vec::new();
    plist::Value::Dictionary(dict).to_writer_xml(&mut body)
        .map_err(|e| anyhow!("组 SetValue 请求失败：{e}"))?;
    let socket = lockdown.get_socket()
        .ok_or_else(|| anyhow!("lockdown 连接已断开，没法写 {key}"))?;
    socket.write_all(&(body.len() as u32).to_be_bytes()).await
        .map_err(|e| anyhow!("写 {key} 请求发送失败：{e}"))?;
    socket.write_all(&body).await
        .map_err(|e| anyhow!("写 {key} 请求发送失败：{e}"))?;
    socket.flush().await
        .map_err(|e| anyhow!("写 {key} 请求发送失败：{e}"))?;
    let mut header = [0u8; 4];
    socket.read_exact(&mut header).await
        .map_err(|e| anyhow!("写 {key} 后读设备响应失败：{e}"))?;
    let len = u32::from_be_bytes(header) as usize;
    if len == 0 || len > 16 * 1024 * 1024 {
        return Err(anyhow!("写 {key} 后设备响应长度异常（{len}）"));
    }
    let mut response = vec![0u8; len];
    socket.read_exact(&mut response).await
        .map_err(|e| anyhow!("写 {key} 后读设备响应失败：{e}"))?;
    check_set_value_response(&response, key)
}

/// 解析 SetValue 响应：带 Error 即设备拒绝，原因原文上抛；
/// 不是 plist 字典同样明说，不当成功。
fn check_set_value_response(response: &[u8], key: &str) -> Result<()> {
    let value = plist::Value::from_reader(std::io::Cursor::new(response))
        .map_err(|e| anyhow!("写 {key} 后设备响应不是 plist：{e}"))?;
    let dict = value.as_dictionary()
        .ok_or_else(|| anyhow!("写 {key} 后设备响应不是字典"))?;
    if let Some(error) = dict.get("Error") {
        let reason = match error {
            plist::Value::String(s) => s.clone(),
            plist::Value::Integer(i) => dict.get("ErrorString")
                .and_then(|v| v.as_string()).map(str::to_string)
                .unwrap_or_else(|| i.to_string()),
            other => format!("{other:?}"),
        };
        let detail = dict.get("ErrorDescription")
            .and_then(|v| v.as_string())
            .map(|d| format!("（{d}）")).unwrap_or_default();
        return Err(anyhow!("设备拒绝写入 {key}：{reason}{detail}"));
    }
    Ok(())
}

#[cfg(test)]
mod wifi_switch_tests {
    use super::check_set_value_response;

    fn plist_bytes(pairs: &[(&str, plist::Value)]) -> Vec<u8> {
        let mut dict = plist::Dictionary::new();
        for (k, v) in pairs {
            dict.insert(k.to_string(), v.clone());
        }
        let mut buf = Vec::new();
        plist::Value::Dictionary(dict).to_writer_xml(&mut buf).unwrap();
        buf
    }

    #[test]
    fn set_value_success_response_passes() {
        let bytes = plist_bytes(&[(
            "Request", plist::Value::String("SetValue".into()))]);
        assert!(check_set_value_response(&bytes, "EnableWifiConnections").is_ok());
    }

    #[test]
    fn set_value_string_error_is_reported_with_reason() {
        let bytes = plist_bytes(&[
            ("Error", plist::Value::String("InvalidDomain".into())),
            ("ErrorDescription",
             plist::Value::String("domain not allowed".into())),
        ]);
        let err = check_set_value_response(&bytes, "EnableWifiConnections")
            .unwrap_err().to_string();
        assert!(err.contains("InvalidDomain"), "{err}");
        assert!(err.contains("domain not allowed"), "{err}");
    }

    #[test]
    fn set_value_integer_error_uses_error_string() {
        let bytes = plist_bytes(&[
            ("Error", plist::Value::Integer(plist::Integer::from(2))),
            ("ErrorString", plist::Value::String("MissingValue".into())),
        ]);
        let err = check_set_value_response(&bytes, "EnableWifiDebugging")
            .unwrap_err().to_string();
        assert!(err.contains("MissingValue"), "{err}");
    }

    #[test]
    fn set_value_garbage_response_is_not_success() {
        assert!(check_set_value_response(b"not a plist", "EnableWifiConnections").is_err());
    }
}

/// 快捷/本地装 SideBridge 后注入设备配置（服务器地址+设备令牌+
/// UDID）到 Documents 并回读校验，手机首次打开自动导入令牌进
/// 钥匙串并删文件，不用手填。config 字节只在内存传，含令牌
/// 明文：不落盘、不进日志/报错。非 SB 应用直接跳过。
pub async fn inject_config_after_install(
    udid: &str, bundle_id: &str, config_json: &[u8],
) -> Result<bool> {
    let lower = bundle_id.to_ascii_lowercase();
    if !lower.contains("sidestore") && !lower.contains("sidebridge") {
        return Ok(false);
    }
    write_files_to_documents(udid, bundle_id,
        &[(CONFIG_DOC_NAME, config_json)], "设备配置").await?;
    report(format!("设备配置已注入 SideBridge Documents 并回读校验通过"));
    Ok(true)
}

fn read_ipa_info(path: &std::path::Path) -> Result<IpaInfo> {
    use std::io::Read;
    let file = std::fs::File::open(path)?;
    let mut zip = zip::ZipArchive::new(file).map_err(|e| anyhow!("安装包读不了：{e}"))?;
    let mut plist_name = None;
    for i in 0..zip.len() {
        let name = zip.by_index(i).map_err(|e| anyhow!("{e}"))?.name().to_string();
        if name.starts_with("Payload/") && name.ends_with(".app/Info.plist")
            && name.matches('/').count() == 2 {
            plist_name = Some(name); break;
        }
    }
    let plist_name = plist_name.ok_or_else(|| anyhow!("安装包里没有 Payload/*.app/Info.plist"))?;
    let mut buf = Vec::new();
    zip.by_name(&plist_name).map_err(|e| anyhow!("{e}"))?.read_to_end(&mut buf)?;
    let value = plist::Value::from_reader(std::io::Cursor::new(buf))
        .map_err(|_| anyhow!("Info.plist 解析失败"))?;
    let dict = value.as_dictionary().ok_or_else(|| anyhow!("Info.plist 格式不对"))?;
    let bundle_id = dict.get("CFBundleIdentifier").and_then(|v| v.as_string())
        .ok_or_else(|| anyhow!("Info.plist 缺 CFBundleIdentifier"))?.to_string();
    Ok(IpaInfo {
        bundle_id,
        version: dict.get("CFBundleShortVersionString").and_then(|v| v.as_string()).map(|x| x.to_string()),
        build: dict.get("CFBundleVersion").and_then(|v| v.as_string()).map(|x| x.to_string()),
    })
}

async fn install_ipa_usb(udid: &str, ipa_path: &std::path::Path, info: &IpaInfo) -> Result<()> {
    // 唯一暂存名，防旧残留包被装。
    let afc_path = format!("PublicStaging/sidebridge-{}.ipa",
        uuid::Uuid::new_v4());
    let result = install_ipa_usb_inner(udid, ipa_path, info, &afc_path).await;
    // SB-HLP-09：暂存包清理覆盖所有失败出口（传包/连接/
    // 安装任一失败都清）；清不掉明说残留路径。
    if let Err(e) = cleanup_staging_ipa(udid, &afc_path).await {
        report(format!(
            "注意：手机暂存安装包没清掉（{afc_path}，{e:#}），不影响使用，可稍后重跑小助手清理"));
    }
    result
}

async fn cleanup_staging_ipa(udid: &str, afc_path: &str) -> Result<()> {
    let mut usbmuxd = connect_usbmuxd().await?;
    let device = find_usb_device(&mut usbmuxd, Some(udid)).await?;
    let provider = provider_for(&device)?;
    let mut afc = AfcClient::connect(&provider).await
        .map_err(|e| anyhow!("AFC 重连失败：{e:?}"))?;
    // 不存在也算清完（安装成功路径可能已被系统清掉）。
    let _ = afc.remove(afc_path).await;
    Ok(())
}

async fn install_ipa_usb_inner(
    udid: &str, ipa_path: &std::path::Path, info: &IpaInfo,
    afc_path: &str,
) -> Result<()> {
    use tokio::io::AsyncReadExt;
    let mut usbmuxd = connect_usbmuxd().await?;
    let device = find_usb_device(&mut usbmuxd, Some(udid)).await?;
    let provider = provider_for(&device)?;
    let total = std::fs::metadata(ipa_path).map(|m| m.len()).unwrap_or(0);
    if total == 0 { return Err(anyhow!("安装包文件不见了，请重试")); }
    let afc_path = afc_path.to_string();
    let mut afc = AfcClient::connect(&provider).await
        .map_err(|e| anyhow!("AFC 连接失败：{e:?}"))?;
    let _ = afc.mk_dir("PublicStaging").await;
    let mut fh = afc.open(afc_path.as_str(), AfcFopenMode::WrOnly).await
        .map_err(|e| anyhow!("AFC 打开暂存文件失败：{e:?}"))?;
    let mut file = tokio::fs::File::open(ipa_path).await?;
    let mut written: u64 = 0;
    let mut last_pct = 0u64;
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = file.read(&mut buf).await?;
        if n == 0 { break; }
        fh.write_all(&buf[..n]).await
            .map_err(|e| anyhow!("AFC 传包失败：{e:?}"))?;
        written += n as u64;
        let pct = written * 100 / total;
        if pct >= last_pct + 2 || pct == 100 {
            last_pct = pct;
            let frac = written as f32 / total as f32;
            report_stage(0.9 + 0.04 * frac, Some(frac * 0.5),
                format!("USB 安装：传包到手机 {pct}%"));
        }
    }
    fh.close().await.map_err(|e| anyhow!("AFC 关闭失败：{e:?}"))?;
    drop(afc);

    let mut instproxy = InstallationProxyClient::connect(&provider).await
        .map_err(|e| anyhow!("InstallationProxy 连接失败：{e:?}"))?;
    let mut opts = plist::Dictionary::new();
    opts.insert("PackageType".to_string(),
        plist::Value::String("Developer".to_string()));
    let install_result = instproxy.install_with_callback(
        afc_path.clone(),
        Some(plist::Value::Dictionary(opts)),
        move |(pct, _): (u64, ())| async move {
            let frac = pct as f32 / 100.0;
            report_stage(0.94 + 0.04 * frac, Some(0.5 + frac * 0.5),
                format!("USB 安装：手机安装中 {pct}%"));
        }, (),
    ).await;
    // 暂存包由 wrapper 统一清理（所有出口）。
    install_result.map_err(|e| anyhow!("USB 安装失败：{e:?}"))?;
    // 装后核对：查得到 bundle 且版本与 IPA 一致才算装好。
    let apps = instproxy.get_apps(Some("User"),
        Some(vec![info.bundle_id.clone()])).await
        .map_err(|e| anyhow!("安装后查不到应用状态：{e:?}"))?;
    let app = apps.get(&info.bundle_id)
        .ok_or_else(|| anyhow!("安装后手机上查不到 {}，请重试安装", info.bundle_id))?;
    let dict = app.as_dictionary();
    let installed_version = dict.and_then(|d| d.get("CFBundleShortVersionString"))
        .and_then(|v| v.as_string()).map(|x| x.to_string());
    if let (Some(want), Some(got)) = (&info.version, &installed_version) {
        if want != got {
            return Err(anyhow!("装上的版本（{got}）与安装包（{want}）不一致，请重试"));
        }
    }
    report(format!("已确认装好 {} {}",
        info.bundle_id, installed_version.as_deref().unwrap_or("")));
    Ok(())
}

/// HouseArrest vend_documents + AFC 把双配对写进 SideBridge Documents。
async fn write_pairing_to_documents(pairing: &DualPairing, bundle_id: &str) -> Result<()> {
    write_files_to_documents(&pairing.udid, bundle_id, &[
        (LOCKDOWN_DOC_NAME, &pairing.lockdown),
        (RPPAIRING_DOC_NAME, &pairing.rppairing),
    ], "双配对").await
}

/// 同一 vend_documents 通道写任意一组文件（双配对/设备配置共用）：
/// 临时名写+哈希回读校验、覆盖正式名+回读、失败回滚，见
/// try_write_documents。what 只用于中文报错/日志，不含文件内容。
async fn write_files_to_documents(
    udid: &str, bundle_id: &str, files: &[(&str, &[u8])], what: &str,
) -> Result<()> {
    let mut usbmuxd = connect_usbmuxd().await?;
    let device = find_usb_device(&mut usbmuxd, Some(udid)).await?;
    let provider = provider_for(&device)?;

    // 刚装完 app 容器可能还没就绪，重试几次；整体上限
    // 5 分钟（SB-HLP-07），单次尝试不超过剩余时间。
    let mut last_err = String::new();
    let write_deadline = tokio::time::Instant::now()
        + Duration::from_secs(300);
    for attempt in 1..=5 {
        let remaining = write_deadline
            .saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            last_err = "写 Documents 超过 5 分钟未完成".into();
            break;
        }
        match with_device_timeout(
            remaining.as_secs().clamp(1, 120), "写文件到 Documents",
            try_write_documents(&provider, bundle_id, files)).await {
            Ok(()) => {
                let names: Vec<&str> = files.iter().map(|(n, _)| *n).collect();
                report(format!("{what}已写入 Documents：{}", names.join(" + ")));
                return Ok(());
            }
            Err(e) => {
                last_err = format!("{e:#}");
                if attempt < 5 {
                    report(format!("写 Documents 没成（{last_err}），{attempt}/5 稍后重试…"));
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
            }
        }
    }
    let hint = if what == "双配对" {
        "重新运行小助手可补写，或在 SideBridge 设置里手动导入配对文件"
    } else {
        "请保持数据线连接，重新点快捷安装补写（会重新签发令牌）"
    };
    Err(anyhow!(
        "{what}没能写进 SideBridge Documents（{last_err}）。App 已装好；{hint}"
    ))
}

async fn try_write_documents(
    provider: &dyn IdeviceProvider,
    bundle_id: &str,
    files: &[(&str, &[u8])],
) -> Result<()> {
    if !valid_bundle_id(bundle_id) {
        return Err(anyhow!("bundle id 格式不对，拒绝写文件"));
    }
    let house_arrest = HouseArrestClient::connect(provider).await
        .map_err(|e| anyhow!("HouseArrest 连接失败：{e:?}"))?;
    let mut afc = house_arrest.vend_documents(bundle_id.to_string()).await
        .map_err(|e| anyhow!("打开 {bundle_id} Documents 失败：{e:?}"))?;
    // 定根：只认一个根（优先 /Documents），不在两个根之间来回写。
    let root = if afc.get_file_info("/Documents").await.is_ok() {
        "/Documents"
    } else if afc.get_file_info("Documents").await.is_ok() {
        "Documents"
    } else {
        return Err(anyhow!("找不到 SideBridge 的 Documents 目录"));
    };
    // SB-HLP-09：先备份旧文件字节、写临时名并读回校验，全部
    // 通过才逐个覆盖正式名；覆盖中途失败用备份回滚，不留
    // 「新 lockdown + 旧/损坏 RP」半套。AFC rename 可用性
    // 未验证，不依赖它。
    let mut backups: Vec<Option<Vec<u8>>> = Vec::new();
    for (name, _) in files {
        let path = format!("{root}/{name}");
        // SB-HLP-09：区分「确认不存在」与「存在但备份不了」。
        // 后者绝不能当无备份覆盖正式文件——覆盖失败回滚时
        // 会删掉旧配对且谎称已恢复。备份不了就停在动正式
        // 文件之前报错。空旧文件记 Some(空)，回滚时删除。
        if afc.get_file_info(&path).await.is_err() {
            backups.push(None);
            continue;
        }
        let old = read_afc_at(&mut afc, &path, 1024 * 1024).await
            .map_err(|e| anyhow!(
                "{name} 旧文件存在但读不到（{e:#}），为防覆盖后无法回滚，已停止写入；请重试"))?;
        if old.len() > 1024 * 1024 {
            return Err(anyhow!(
                "{name} 旧文件异常过大（超过 1MiB），为防覆盖后无法回滚，已停止写入；请在 SideBridge 里检查后重试"));
        }
        backups.push(Some(old));
    }
    let tmp_id = uuid::Uuid::new_v4();
    let tmp_paths: Vec<String> = files.iter()
        .map(|(name, _)| format!("{root}/.sidebridge-tmp-{tmp_id}-{name}"))
        .collect();
    let write_and_verify = |bytes: &[u8], back: &[u8]| {
        back.len() == bytes.len() && sha256_hex(back) == sha256_hex(bytes)
    };
    // 阶段一：临时名写+校验，正式文件此时未动。
    for ((name, bytes), tmp) in files.iter().zip(&tmp_paths) {
        let staged = async {
            write_afc_at(&mut afc, tmp, bytes).await?;
            let back = read_afc_at(&mut afc, tmp, bytes.len()).await?;
            if !write_and_verify(bytes, &back) {
                return Err(anyhow!("{name} 临时写入校验不一致"));
            }
            Ok::<(), anyhow::Error>(())
        }.await;
        if let Err(e) = staged {
            for tmp in &tmp_paths {
                let _ = afc.remove(tmp).await;
            }
            return Err(e);
        }
    }
    // 阶段二：逐个覆盖正式名+校验；失败回滚已覆盖的。
    let mut replaced = 0usize;
    let mut failure: Option<anyhow::Error> = None;
    for (name, bytes) in files {
        let path = format!("{root}/{name}");
        let step = async {
            write_afc_at(&mut afc, &path, bytes).await?;
            let back = read_afc_at(&mut afc, &path, bytes.len()).await?;
            if !write_and_verify(bytes, &back) {
                return Err(anyhow!("{name} 写后校验不一致"));
            }
            Ok::<(), anyhow::Error>(())
        }.await;
        match step {
            Ok(()) => replaced += 1,
            Err(e) => { failure = Some(e); break; }
        }
    }
    for tmp in &tmp_paths {
        let _ = afc.remove(tmp).await;
    }
    if let Some(e) = failure {
        // 回滚：有旧备份写回旧字节，无备份删掉新文件，
        // 尽量恢复写入前状态；回滚结果如实拼进错误。
        let mut rollback_notes: Vec<String> = Vec::new();
        for idx in 0..=replaced.min(files.len() - 1) {
            let (name, _) = files[idx];
            let path = format!("{root}/{name}");
            match &backups[idx] {
                Some(old) if !old.is_empty() => {
                    if write_afc_at(&mut afc, &path, old).await.is_err() {
                        rollback_notes.push(format!("{name} 回滚旧文件失败"));
                    }
                }
                Some(_) => {
                    // 旧文件是空的：删掉新文件即恢复无效旧状态。
                    let _ = afc.remove(&path).await;
                }
                None => {
                    let _ = afc.remove(&path).await;
                }
            }
        }
        if rollback_notes.is_empty() {
            return Err(anyhow!(
                "{e:#}；已回滚到写入前的双配对状态，请重试"));
        }
        return Err(anyhow!(
            "{e:#}；{}，手机配对可能不完整，请重新运行小助手补写",
            rollback_notes.join("、")));
    }
    Ok(())
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    format!("{:x}", sha2::Sha256::digest(bytes))
}

async fn read_afc_at(afc: &mut AfcClient, path: &str, expect_len: usize) -> Result<Vec<u8>> {
    use tokio::io::AsyncReadExt;
    let mut fh = afc.open(path, AfcFopenMode::RdOnly).await
        .map_err(|e| anyhow!("AFC 读回打开失败：{e:?}"))?;
    let mut buf = Vec::with_capacity(expect_len);
    // 限长读：多于期望 1 字节就停，防异常大文件撑内存。
    let mut limited = (&mut fh).take((expect_len + 1) as u64);
    limited.read_to_end(&mut buf).await
        .map_err(|e| anyhow!("AFC 读回失败：{e:?}"))?;
    drop(limited);
    fh.close().await.map_err(|e| anyhow!("AFC 读回关闭失败：{e:?}"))?;
    Ok(buf)
}

async fn write_afc_at(afc: &mut AfcClient, path: &str, bytes: &[u8]) -> Result<()> {
    let mut fh = afc.open(path, AfcFopenMode::WrOnly).await
        .map_err(|e| anyhow!("AFC 打开 {path} 失败：{e:?}"))?;
    fh.write_all(bytes).await
        .map_err(|e| anyhow!("AFC 写 {path} 失败：{e:?}"))?;
    fh.close().await
        .map_err(|e| anyhow!("AFC 关闭 {path} 失败：{e:?}"))?;
    Ok(())
}
