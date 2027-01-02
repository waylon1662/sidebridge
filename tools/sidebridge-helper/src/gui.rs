//! BridgeHelper-桥助手 GUI：连接服务器页 → 主页 → 六步向导一条龙。
//!
//! - 打开未登录/没连上：直接连接服务器页（地址 + 管理员密码），
//!   不显示主页状态、不弹向导。
//! - 登录连通才进主页：服务器状态 / Apple ID 状态 / 设备列表 /
//!   首次接入（添加设备）入口 / 退出忘记。
//! - 点首次接入才进向导：插线检测信任 → 建会话上传双配对 →
//!   Apple ID 登录/验证码（已登录可跳过）→ 注册 team → 设备令牌
//!   （生成显示可复制）→ 证书状态 + 风险勾选确认 → 签名等待进度 →
//!   下载 USB 安装写双配对 → 完成提示信任开发者。
//! - 记住登录态：地址 + 语言存普通配置，令牌存系统凭据库（store.rs），
//!   不存明文密码；打开自动用存的令牌连 status，连通进主页，
//!   连不上/401 回连接页提示重试/换服务器；退出调 logout 并清凭据库。
//! - 中英双语、进度、失败中文提示可重试。配对上传/等签名/安装复用
//!   main.rs 现有 flow 函数。CLI 旧用法不变（见 main.rs）。

use crate::api::{http_client, truncate_message, AdminOverview, Api, ApiError, AppleLoginResult, CertInfo, OnboardSession, StatusInfo};
use crate::finish_verify::FinishStep;
use crate::preflight::{run_preflight, CheckLevel, PreflightInput};
use crate::log_redact::{mask_apple_id, redact_text};
use crate::settings_page::TransportMode;
use crate::shortcut_guide::shortcut_lines;
use crate::update_check::{parse_latest_release, should_check, update_hint, UpdateStatus};
use crate::wizard_progress::{WizardProgress, WizardStep as ProgressStep};
use crate::store;
use crate::theme;
use crate::{
    block_on, detect_device, fetch_sign_identity, set_gui_gen, set_gui_tx,
    validate_server,
    validate_imported_pairing, wait_download_install, wizard_upload_pairing,
    DualPairing, FlowError, GuiEvent,
    OnboardAuth,
};
use anyhow::Result;
use eframe::egui;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;

/// 状态新鲜度（SB-HLP-05）：向导 status 刷新成功时刻起
/// 120 秒内才算新鲜；刷新失败清时刻，旧状态不能跳过
/// Apple 登录。0=从未刷新成功。
pub(crate) fn status_is_fresh(fresh_at_unix: i64, now: i64) -> bool {
    fresh_at_unix > 0 && now >= fresh_at_unix && now - fresh_at_unix <= 120
}

/// 导入意图（SB-HLP-10）：填了任一导入路径就必须已校验
/// 采用导入配对，否则不许改走重新生成。
pub(crate) fn import_intent_satisfied(
    lockdown_path: &str, rp_path: &str, has_imported: bool,
) -> bool {
    has_imported
        || (lockdown_path.trim().is_empty() && rp_path.trim().is_empty())
}

/// 多条提示合并展示（SB-HLP-11）：墓碑/吊销/保存失败
/// 互不遮蔽，去空、去重后逐条拼。
pub(crate) fn merge_notices(parts: &[&str]) -> String {
    let mut out: Vec<&str> = Vec::new();
    for part in parts {
        let part = part.trim();
        if !part.is_empty() && !out.contains(&part) {
            out.push(part);
        }
    }
    out.join(" ")
}

/// 已装判断尾号唯一（SB-HLP-21）：多台同尾号分不清，
/// 不算本机已装（与 verify_finish 同口径）。
pub(crate) fn tail_match_is_unique(tails: &[&str], tail: &str) -> bool {
    !tail.is_empty() && tails.iter().filter(|t| **t == tail).count() == 1
}

/// 设备精确匹配（SB-X-11）：服务端下发完整 UDID 时按完整
/// UDID 规范化比对，尾号撞车不再误判；旧服务端无完整
/// UDID 时退回尾号唯一口径（SB-HLP-21）。
pub(crate) fn device_matches_expected(
    device_udid: &str, device_tail: &str,
    expected_udid: &str, expected_tail: &str,
    any_full_udid: bool,
) -> bool {
    if !device_udid.is_empty() {
        return match (crate::normalize_udid_strict(device_udid),
                      crate::normalize_udid_strict(expected_udid)) {
            (Some(a), Some(b)) => a == b,
            _ => false,
        };
    }
    !any_full_udid && !expected_tail.is_empty()
        && device_tail == expected_tail
}

/// 关窗是否须确认（SB-HLP-02/HLP-N2）：任何 busy 步（不只
/// 不可取消步——可取消的 Apple 登录/注册/登录取消等待后
/// 后台请求仍可能在服务端完成）、已取消检测还在后台碰
/// 设备、新令牌未复制、或吊销/abort 游离请求未发完时，
/// 关窗会杀掉后台线程且结果未知，须先明说后果。空闲直接关。
pub(crate) fn close_needs_confirm(
    busy: bool, background_device: bool,
    showing_token: bool, token_copied: bool, detached_pending: u64,
) -> bool {
    busy
        || background_device
        || (showing_token && !token_copied)
        || detached_pending > 0
}

/// 迟到剪贴板结果是否可复位 pending 标志（HLP-N3）：只有
/// 它仍是剪贴板槽最新派发（只是代次失效）时才复位；已有
/// 新验证在飞时旧结果绝不复位新验证的 pending。
pub(crate) fn stale_clipboard_resets_pending(slot_latest: bool) -> bool {
    slot_latest
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// 记住登录过期钳制到 (now, now+30天]；非法/已过/没给按 30 天回填。
fn clamp_expires(expires: Option<i64>, now: i64) -> i64 {
    match expires {
        Some(t) if t > now => t.min(now + 30 * 86_400),
        // 服务端明确给了已过期时间：不回填成 30 天后。
        Some(t) => t,
        None => now + 30 * 86_400,
    }
}

/// 备份提醒统一口径：30 天（与服务端 backup.remindDays 一致；
/// 服务端给了 message/reminderDue 时以服务端为准，本地只兜底）。
pub(crate) const BACKUP_REMIND_DAYS: i64 = 30;

fn backup_reminder(last_backup_unix: i64, now: i64, remind_days: i64, reminder_due: bool) -> String {
    // 提醒口径以服务端 backup.remindDays 为准，没给才用 30 天兜底。
    let remind_days = if remind_days > 0 { remind_days } else { BACKUP_REMIND_DAYS };
    if last_backup_unix <= 0 || last_backup_unix > now {
        return "备份：还没有备份记录。建议先备份一次服务器数据，备份完点「我已备份」。".into();
    }
    let days = ((now - last_backup_unix).max(0)) / 86_400;
    if reminder_due || days >= remind_days {
        format!("备份：距上次备份已 {days} 天（提醒口径 {remind_days} 天），建议尽快再备份一次（升级前尤其要备份，保留数据卷）。")
    } else if days == 0 {
        "备份：今天已备份。".into()
    } else {
        format!("备份：距上次备份 {days} 天。")
    }
}

/// 管理页剩余时间文案（服务端 remainingSecs 为准，
/// 本地不拿时钟重算过期口径）。
pub(crate) fn admin_remaining_label(
    remaining_secs: Option<i64>,
    expiry_status: &str,
    english: bool,
) -> String {
    match expiry_status {
        "not_installed" => {
            if english { "Not installed".into() } else { "未安装".into() }
        }
        "expired" => {
            if english { "Expired".into() } else { "已过期".into() }
        }
        _ => match remaining_secs {
            Some(secs) if secs > 0 => {
                let days = secs / 86_400;
                let hours = (secs % 86_400) / 3_600;
                if english {
                    if days > 0 {
                        format!("{days}d {hours}h left")
                    } else if hours > 0 {
                        format!("{hours}h left")
                    } else {
                        "Under 1h left".into()
                    }
                } else if days > 0 {
                    format!("还剩 {days} 天 {hours} 小时")
                } else if hours > 0 {
                    format!("还剩 {hours} 小时")
                } else {
                    "还剩不到 1 小时".into()
                }
            }
            _ => {
                if english { "Expiry unknown".into() }
                else { "到期未知".into() }
            }
        },
    }
}

/// 续签队列任务状态中文（未知状态原样显示服务端值）。
pub(crate) fn admin_job_status_label(status: &str, english: bool) -> String {
    let zh = match status {
        "queued" => "排队中",
        "running" => "运行中",
        "succeeded" | "success" | "done" | "completed" => "已完成",
        "failed" | "error" => "失败",
        "cancelled" | "canceled" => "已取消",
        other => return other.to_string(),
    };
    if english {
        match status {
            "queued" => "Queued".into(),
            "running" => "Running".into(),
            "failed" | "error" => "Failed".into(),
            "cancelled" | "canceled" => "Cancelled".into(),
            _ => "Done".into(),
        }
    } else {
        zh.into()
    }
}

/// 相对时间文案（任务开始/结束、设备最近在线）：
/// 用服务端校正后的 now 算，不显示原始时间戳。
pub(crate) fn admin_ago_label(
    at_unix: Option<i64>,
    now_unix: i64,
    english: bool,
) -> Option<String> {
    let at = at_unix.filter(|t| *t > 0)?;
    let diff = (now_unix - at).max(0);
    Some(if diff < 60 {
        if english { "just now".into() } else { "刚刚".into() }
    } else if diff < 3_600 {
        let m = diff / 60;
        if english { format!("{m}m ago") } else { format!("{m} 分钟前") }
    } else if diff < 86_400 {
        let h = diff / 3_600;
        if english { format!("{h}h ago") } else { format!("{h} 小时前") }
    } else {
        let d = diff / 86_400;
        if english { format!("{d}d ago") } else { format!("{d} 天前") }
    })
}

#[derive(PartialEq, Clone, Copy)]
enum Screen {
    /// 打开时用存的令牌自动连 status。
    Connecting,
    Connect,
    Home,
    Wizard,
}

/// 左侧导航页（纯界面切换，不动 Screen 状态机）：
/// 只在主页屏可点；连接/向导屏导航禁用，向导高亮「设备」。
#[derive(PartialEq, Clone, Copy)]
enum NavPage {
    Home,
    Devices,
    Account,
    Apps,
    Logs,
    Settings,
}

#[derive(PartialEq, Clone, Copy)]
enum WizStep {
    Plug,
    /// 已知设备恢复确认步（SB-X-01）：服务器已登记这台设备，
    /// 用户明确确认撤销旧设备令牌后才带恢复标志重传。
    RecoverConfirm,
    Upload,
    AppleLogin,
    Apple2fa,
    Register,
    DeviceToken,
    Cert,
    Signing,
    Installing,
    Done,
}

#[derive(Clone, Copy)]
enum Retry {
    Detect,
    Upload,
    Register,
    DeviceToken,
    RotateDeviceToken,
    Cert,
    Sign,
    Install,
}

#[derive(Clone, Copy, PartialEq)]
enum TaskKind { Wizard, Home, Auth }

/// 任务槽：同槽只认最新一次派发，旧响应不覆盖新状态；
/// 不同槽（状态/传输/备份…）可并行互不误丢。
#[derive(Clone, Copy, PartialEq)]
enum TaskSlot { Wizard, Status, Transport, Backup, Update, Auth, Import, Clipboard, Revoke, Admin }
impl TaskSlot {
    fn idx(&self) -> usize {
        match self {
            TaskSlot::Wizard => 0, TaskSlot::Status => 1,
            TaskSlot::Transport => 2, TaskSlot::Backup => 3,
            TaskSlot::Update => 4, TaskSlot::Auth => 5,
            TaskSlot::Import => 6, TaskSlot::Clipboard => 7,
            TaskSlot::Revoke => 8, TaskSlot::Admin => 9,
        }
    }
}

/// 任务来源：结果回来时按来源+代次过滤。主页来源的迟到
/// 结果只许更新主页缓存/记待处理过期，不许推进向导；
/// 向导来源结果绑派发时 wizard_gen，取消/重置后不推进。
#[derive(Clone, Copy, PartialEq, Debug)]
enum TaskOrigin { Home, Wizard, Auth }

#[derive(Clone, Copy)]
struct TaskTag {
    seq: u64, wizard_gen: u64, auth_gen: u64,
    kind: TaskKind, slot: TaskSlot, slot_seq: u64,
    origin: TaskOrigin,
}

#[derive(Clone, Copy, PartialEq)]
enum BusyKind { None, Detect, Upload, Apple, Register, DeviceToken, Cert, Sign, Install, Login, Home, Import }
impl BusyKind {
    /// 令牌签发/上传/签名/安装不可取消：丢弃响应可能让服务端已完成的操作无法对账。
    fn non_cancellable(&self) -> bool {
        matches!(self, BusyKind::Upload | BusyKind::DeviceToken | BusyKind::Sign | BusyKind::Install)
    }
}

/// SB-HLP-06：panic 只复位它自己那一槽的占用。并行任务
/// （主页状态/剪贴板/备份等）panic 不能清掉不可取消步
/// （上传/令牌/签名/安装）的 busy，否则重开并发窗口。
fn panic_resets_busy(slot: TaskSlot, busy_kind: BusyKind) -> bool {
    match slot {
        TaskSlot::Wizard => true,
        TaskSlot::Auth => matches!(busy_kind, BusyKind::Login | BusyKind::Home),
        TaskSlot::Import => busy_kind == BusyKind::Import,
        TaskSlot::Status | TaskSlot::Transport | TaskSlot::Backup
        | TaskSlot::Update | TaskSlot::Clipboard | TaskSlot::Revoke
        | TaskSlot::Admin => false,
    }
}

/// 认证过期三入口统一成一种事件（SB-HLP-01/HIST-06/07）：
/// 管理员 401、本地过期、向导会话过期全部经
/// request_auth_expiry() 进同一门控，不再各入口自带守卫。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum ExpiryKind {
    /// 管理员令牌被服务端拒绝：清凭据、重置向导、回连接页。
    AdminUnauthorized,
    /// 本地记录的过期时刻已到：同上，提示文案不同。
    LocalExpired,
    /// 向导会话过期：只清会话，保留管理员登录。
    SessionExpired,
}
impl ExpiryKind {
    /// 是否要清管理员凭据（会话过期不清）。
    fn clears_admin(self) -> bool {
        matches!(self, ExpiryKind::AdminUnauthorized | ExpiryKind::LocalExpired)
    }
    /// 待处理期间又来一种过期：强者胜。清管理员的覆盖
    /// 只清会话的；同级保留先到者（提示文案不来回跳）。
    fn merge(self, other: ExpiryKind) -> ExpiryKind {
        if self.clears_admin() || !other.clears_admin() { self } else { other }
    }
}

/// 受保护状态下暂存的过期事件。auth_gen 绑定记录时的
/// 登录代次：若期间已重新登录（代次变了），旧事件直接
/// 作废，绝不清新令牌。context 是终局结果的对账说明
/// （如「安装已完成」），应用时拼在过期提示前不丢失。
#[allow(dead_code)] // recorded_at_unix 供诊断/后续提示用
struct PendingExpiry {
    kind: ExpiryKind,
    recorded_at_unix: i64,
    auth_gen: u64,
    context: Option<String>,
}

/// 门控判定输入快照：统一判定函数只看这三项，
/// 三个过期入口与安全点检查共用同一口径。
#[derive(Clone, Copy)]
struct ExpiryGateInput {
    busy: bool,
    busy_kind: BusyKind,
    showing_fresh_device_token: bool,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum ExpiryDecision { ApplyNow, Defer }

/// 单一受保护状态判定：不可取消任务运行中（含令牌签发
/// 在飞），或新设备令牌展示中，任一成立即受保护。
fn auth_expiry_protected(input: ExpiryGateInput) -> bool {
    (input.busy && input.busy_kind.non_cancellable())
        || input.showing_fresh_device_token
}
/// 单一门控判定：受保护只记 pending_expiry，不清除令牌、
/// 不重置向导、不递增任何代次；安全点才应用一次。
fn auth_expiry_gate(input: ExpiryGateInput) -> ExpiryDecision {
    if auth_expiry_protected(input) {
        ExpiryDecision::Defer
    } else {
        ExpiryDecision::ApplyNow
    }
}

struct LoginOutcome {
    server: String,
    token: String,
    expires: Option<i64>,
    status: Option<StatusInfo>,
    status_error: Option<String>,
    save_warning: Option<String>,
    /// 登录响应 serverTime 时钟偏差（秒）。
    server_time_offset_secs: Option<i64>,
    must_change_password: bool,
}

enum TaskEvent {
    Tagged(TaskTag, Box<TaskEvent>),
    AutoLogin(std::result::Result<StatusInfo, ApiError>),
    Login(std::result::Result<LoginOutcome, ApiError>),
    LogoutDone(std::result::Result<(), ApiError>),
    BackupAckDone(std::result::Result<(), ApiError>),
    TransportDone(std::result::Result<String, ApiError>, u64, TransportMode),
    StatusRefreshed(std::result::Result<StatusInfo, ApiError>),
    UploadDone(std::result::Result<(OnboardSession, DualPairing, Option<String>), FlowError>),
    AppleLoginDone(std::result::Result<AppleLoginResult, ApiError>, u64),
    Apple2faDone(std::result::Result<AppleLoginResult, ApiError>, u64),
    AppleLoginProgress(AppleLoginResult, u64),
    UpdateChecked(UpdateStatus),
    RegisterDone(std::result::Result<(), ApiError>),
    DeviceTokenDone(std::result::Result<String, ApiError>),
    CertDone(std::result::Result<CertInfo, ApiError>),
    SignDone(std::result::Result<(), ApiError>, Option<String>),
    InstallDone(std::result::Result<(), String>, DualPairing),
    /// 导入配对后台校验结果：(结果, 两路径快照, 设备 UDID 快照)。
    ImportValidated(
        std::result::Result<(Vec<u8>, Vec<u8>), String>,
        (String, String), String),
    /// 剪贴板后台读回结果（None=读不到/超时）。
    ClipboardRead(Option<String>),
    /// 复制设备令牌后的读回验证（SB-HLP-12）。
    ClipboardVerify(Option<String>),
    /// 撤销设备令牌结果（SB-X-11）：(是否确有活跃令牌被撤, 尾号)。
    DeviceTokenRevoked(std::result::Result<bool, ApiError>, String),
    /// 网页管理并入：管理概览加载结果（P0 只读）。
    AdminOverviewLoaded(std::result::Result<AdminOverview, ApiError>),
    /// 管理操作结果：成功带中文提示；失败保留错误码分类
    /// （密码复核错不清登录，令牌失效走统一过期门控）。
    AdminActionDone(std::result::Result<String, ApiError>),
    /// 后台任务 panic 转成的失败事件（SB-HLP-06）：
    /// busy 必须复位，不能永久卡死只能杀进程。
    Panic(String),
}

/// 破坏性管理操作（删除/撤销）：弹窗二次确认 + 管理员
/// 密码复核后才发请求；label 只放名称/尾号，不放完整 UDID。
#[derive(Clone)]
enum AdminDestructive {
    DeleteDevice { id: String, label: String },
    DeleteAccount { id: String, label: String },
    DeleteApp { id: String, label: String },
    RevokeToken { id: String, label: String },
}
impl AdminDestructive {
    fn title(&self, english: bool) -> String {
        let label = match self {
            AdminDestructive::DeleteDevice { label, .. }
            | AdminDestructive::DeleteAccount { label, .. }
            | AdminDestructive::DeleteApp { label, .. }
            | AdminDestructive::RevokeToken { label, .. } => label,
        };
        match (self, english) {
            (AdminDestructive::DeleteDevice { .. }, false) =>
                format!("删除设备「{label}」？"),
            (AdminDestructive::DeleteDevice { .. }, true) =>
                format!("Delete device {label}?"),
            (AdminDestructive::DeleteAccount { .. }, false) =>
                format!("删除账号「{label}」？"),
            (AdminDestructive::DeleteAccount { .. }, true) =>
                format!("Delete account {label}?"),
            (AdminDestructive::DeleteApp { .. }, false) =>
                format!("删除应用「{label}」？"),
            (AdminDestructive::DeleteApp { .. }, true) =>
                format!("Delete app {label}?"),
            (AdminDestructive::RevokeToken { .. }, false) =>
                format!("撤销「{label}」的设备令牌？"),
            (AdminDestructive::RevokeToken { .. }, true) =>
                format!("Revoke token for {label}?"),
        }
    }
    fn warning(&self, english: bool) -> &'static str {
        match (self, english) {
            (AdminDestructive::DeleteDevice { .. }, false) =>
                "删除后这台设备的配对、令牌和应用记录都会从服务器移除，手机不能再自动续签，需重新接入。服务器上无共享的 IPA 文件也会删。",
            (AdminDestructive::DeleteDevice { .. }, true) =>
                "Pairing, token and app records for this device are removed from the server; the phone must re-onboard to refresh again.",
            (AdminDestructive::DeleteAccount { .. }, false) =>
                "删除后这个 Apple ID 账号的签名存储会从服务器移除，关联应用不能再用它续签。先确认没有应用还在靠它续签。",
            (AdminDestructive::DeleteAccount { .. }, true) =>
                "Signing storage for this Apple ID is removed; linked apps can no longer refresh with it.",
            (AdminDestructive::DeleteApp { .. }, false) =>
                "会先从设备上卸载这个应用，再删服务器记录；卸载失败则不删记录。应用数据会随卸载丢失。",
            (AdminDestructive::DeleteApp { .. }, true) =>
                "The app is uninstalled from the device first, then its server record is deleted. App data is lost on uninstall.",
            (AdminDestructive::RevokeToken { .. }, false) =>
                "撤销后这台手机的旧设备令牌立即失效，不能再自动续签，需重新接入/恢复生成新令牌。",
            (AdminDestructive::RevokeToken { .. }, true) =>
                "The old token stops working immediately; the phone must re-onboard for a new token.",
        }
    }
}

struct App {
    screen: Screen,
    nav: NavPage,
    wiz: WizStep,
    english: bool,
    transport: TransportMode,
    /// 服务器地址输入框；连通后即当前服务器。
    server: String,
    /// 已记住（配置里存的）服务器，令牌按它存取。
    remembered_server: String,
    /// 令牌清除墓碑服务器列表：多台互不覆盖，删除失败时
    /// 拦自动登录复活。
    token_cleared_servers: Vec<String>,
    /// 服务端要求改初始管理员密码：提示去门户改，不堵首装。
    must_change_password: bool,
    /// 各任务槽最新序号（旧响应丢弃）。
    slot_seq: [u64; 10],
    admin_password: String,
    admin_token: Option<String>,
    /// 凭据库里存的令牌（自动登录连不上时供「重新连接」用）。
    saved_token: Option<String>,
    status: Option<StatusInfo>,
    busy: bool,
    busy_label: String,
    error: String,
    notice: String,
    retry: Option<Retry>,
    // 向导状态（配对只留内存，不落盘、不打印）
    device_tail: String,
    session: Option<OnboardSession>,
    pairing: Option<DualPairing>,
    helper_token: Option<String>,
    apple_id: String,
    apple_password: String,
    login_key: String,
    apple_prompt: String,
    /// X-P2-3：最近一次 2FA prompt 结构（短信/号码尾号），
    /// 驱动重发/短信按钮；只存尾号。
    apple_twofa: Option<AppleLoginResult>,
    /// 最近一次轮询/响应里的登录重试进度（次数+脱敏身份）。
    apple_retry: Option<AppleLoginResult>,
    /// 本地记录的上次备份/上次查新版时间（unix 秒）。
    last_backup_unix: i64,
    last_update_check_unix: i64,
    /// 记住登录令牌过期 unix 秒（0=未知）；过期回连接页。
    token_expires_at_unix: i64,
    /// 最近一次服务端 serverTime 与本机偏差（秒，
    /// login/status/onboard-session 三处更新）；过期判断
    /// 用校正 now，本机时钟偏差不误判。
    server_time_offset_secs: i64,
    /// Apple 登录轮询代次：重登/abort 时递增，旧轮询自停、旧结果丢弃。
    poll_gen: Arc<AtomicU64>,
    /// 预检自查勾选：开发者模式（iOS 版本读真机，不勾选推导）。
    preflight_dev_mode: bool,
    /// 收尾四步勾选。
    finish_checked: [bool; 4],
    update_status: Option<UpdateStatus>,
    twofa_code: String,
    device_token: String,
    token_copied: bool,
    cert: Option<CertInfo>,
    cert_risk_checked: bool,
    // 进度（复用 main.rs GuiEvent）
    pct: f32,
    stage_pct: Option<f32>,
    status_line: String,
    log: Vec<String>,
    /// 向导任务序号/向导代次/登录代次：旧结果按作用域丢弃，
    /// 取消向导不误丢传输/备份/更新等主页任务。
    task_seq: u64,
    wizard_gen: u64,
    auth_gen: u64,
    busy_kind: BusyKind,
    detect_seq: u64,
    pending_detect_gen: Option<u64>,
    /// 已取消的检测还在后台碰设备：回来前禁新向导/新检测。
    background_device: bool,
    detected_ios: Option<(u32, u32)>,
    /// 检测时设备侧实测已用免费名额；None=没读到（未知）。
    detected_free_slots: Option<u32>,
    detected_sb_installed: bool,
    preflight_free_confirm: bool,
    status_fresh_at_unix: i64,
    ios_unknown_confirmed: bool,
    awaiting_upload_status: bool,
    cert_checked_at: i64,
    sign_baseline: Option<String>,
    transport_confirmed: TransportMode,
    transport_inflight: bool,
    backup_ack_inflight: bool,
    /// 向导会话绑定的设备 UDID；换设备不复用旧会话。
    session_udid: String,
    transport_pending: Option<TransportMode>,
    transport_seq: u64,
    token_copied_at: i64,
    clipboard_clear_pending: bool,
    /// 已复制到剪贴板的设备令牌（清前比对，防覆盖用户新复制）。
    clipboard_token: String,
    logout_pending: bool,
    finish_verify_pending: bool,
    /// 受保护状态下暂存的认证过期事件（统一门控，见
    /// request_auth_expiry）。只在安全点应用一次；
    /// reset_wizard 不清它，应用/重新登录才清。
    pending_expiry: Option<PendingExpiry>,
    /// 已确认恢复的设备 UDID（SB-X-01）：确认只对这台
    /// 设备有效，换设备必须重新确认。空=未确认。
    recovery_confirmed_udid: String,
    /// 恢复确认步展示的已知设备名（状态里查到才有）。
    recovery_device_name: String,
    /// 扫描锁定的设备 UDID（只在内存，界面只显示后四位）。
    expected_udid: String,
    /// 导入现成配对：两份文件路径 + 校验通过的字节（只在内存）。
    import_lockdown_path: String,
    import_rp_path: String,
    imported_pairing: Option<(Vec<u8>, Vec<u8>)>,
    /// 已校验导入对应的路径快照；路径改了即失效。
    imported_paths: (String, String),
    clipboard_check_inflight: bool,
    /// 待二次确认撤销令牌的设备完整 UDID（只在内存，
    /// 界面只显示尾号）；撤销请求在飞标志。
    revoke_confirm_udid: Option<String>,
    revoke_inflight: bool,
    /// 网页管理并入：管理概览缓存与加载/操作状态。
    /// 进主页自动拉一次；操作后自动重拉；退出/过期清掉，
    /// 不把上一台服务器的设备/账号留给下一台。
    admin: Option<AdminOverview>,
    admin_loading: bool,
    admin_error: String,
    admin_action_inflight: bool,
    admin_confirm: Option<AdminDestructive>,
    /// 密码复核输入（只在内存，提交/取消/失败即清）。
    admin_recheck: String,
    admin_confirm_error: String,
    /// 设备 IP 编辑框（按设备 id）、Anisette 编辑框。
    admin_ip_inputs: std::collections::HashMap<String, String>,
    admin_anisette_input: String,
    clipboard_clear_now: bool,
    /// 令牌复制读回验证中：验证通过前不放行继续。
    token_copy_pending: bool,
    /// 关窗确认弹窗 / 已确认退出放行。
    close_confirm: bool,
    allow_close: bool,
    centered_once: bool,
    /// 吊销/abort 等游离请求在飞数（关窗确认用）。
    detached_pending: Arc<AtomicU64>,
    tx: Sender<GuiEvent>,
    rx: Receiver<GuiEvent>,
    task_tx: Sender<TaskEvent>,
    task_rx: Receiver<TaskEvent>,
}

impl App {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        load_ui_fonts(&cc.egui_ctx);
        theme::apply(&cc.egui_ctx);

        let cfg_load = store::load_config_detailed();
        let cfg_corrupt_notice = cfg_load.corrupt_notice();
        let mut cfg = cfg_load.into_config();
        let (tx, rx) = channel();
        set_gui_tx(tx.clone());
        let (task_tx, task_rx) = channel();
        let now = now_unix();
        // 过期绑服务器：token_server 与 server 不一致不自动用旧令牌。
        // 旧版空绑定只在有未来过期时间时认；空绑定+无过期按已清除
        // 处理（清失败留下的旧令牌不复活、不回填 30 天）。
        let binding_ok = cfg.token_server == cfg.server
            || (cfg.token_server.is_empty() && cfg.token_expires_at_unix > now);
        let tombstoned = !cfg.server.is_empty()
            && cfg.token_cleared_servers.contains(&cfg.server);
        let legacy_cleared = !cfg.server.is_empty()
            && cfg.token_server.is_empty() && cfg.token_expires_at_unix == 0;
        let remembered_expired = cfg.token_expires_at_unix > 0
            && (now >= cfg.token_expires_at_unix
                || cfg.token_expires_at_unix > now + 31 * 86_400);
        let config_server_valid = cfg.server.is_empty()
            || validate_server(&cfg.server).is_ok();
        let mut clear_warning = String::new();
        let mut cfg_dirty = false;
        let saved_token = if tombstoned || legacy_cleared || remembered_expired
            || !binding_ok || !config_server_valid {
            if !cfg.server.is_empty() {
                match store::clear_token(&cfg.server) {
                    Ok(()) => {
                        if cfg.token_cleared_servers.contains(&cfg.server) {
                            cfg.token_cleared_servers.retain(|x| x != &cfg.server);
                            cfg_dirty = true;
                        }
                    }
                    Err(e) => {
                        // 删不掉就立墓碑：下次启动仍拦自动登录。
                        clear_warning = e;
                        if !cfg.token_cleared_servers.contains(&cfg.server) {
                            cfg.token_cleared_servers.push(cfg.server.clone());
                            cfg_dirty = true;
                        }
                    }
                }
            }
            None
        } else {
            store::load_token(&cfg.server)
        };
        // 旧配置自动登录回填：过期 0/远期超 30 天钳制并落盘，
        // 不再永不过期。只在确有存令牌且未立墓碑时回填。
        let mut expires = cfg.token_expires_at_unix;
        if saved_token.is_some() {
            expires = clamp_expires(
                if expires > 0 { Some(expires) } else { None }, now);
            if expires != cfg.token_expires_at_unix || cfg.token_server != cfg.server {
                cfg.token_expires_at_unix = expires;
                cfg.token_server = cfg.server.clone();
                cfg_dirty = true;
            }
        } else if remembered_expired || !binding_ok || tombstoned || legacy_cleared {
            expires = 0;
        }
        let mut cfg_save_warning = String::new();
        if cfg_dirty {
            // 墓碑/过期回填落盘失败必须明说（SB-HLP-11），
            // 不能静默后下次启动旧登录复活还不知情。
            match store::save_config_detailed(&cfg) {
                Ok(outcome) => {
                    if let Some(w) = outcome.warning() {
                        cfg_save_warning = w.to_string();
                    }
                }
                Err(e) => cfg_save_warning = format!(
                    "配置保存失败（{e}）：退出忘记/过期记录可能没落盘，下次启动若自动登录请再次退出并检查配置目录权限。"),
            }
        }
        let screen = if saved_token.is_some() {
            match Api::new(&cfg.server, saved_token.clone()) {
                Ok(api) => {
                    spawn_tagged(task_tx.clone(),
                        TaskTag { seq: 0, wizard_gen: 0, auth_gen: 0,
                            kind: TaskKind::Auth, slot: TaskSlot::Auth,
                            slot_seq: 0, origin: TaskOrigin::Auth },
                        async move { TaskEvent::AutoLogin(api.status().await) });
                    Screen::Connecting
                }
                Err(_) => Screen::Connect,
            }
        } else { Screen::Connect };
        let transport0 = TransportMode::from_str(&cfg.transport);

        Self {
            screen,
            nav: NavPage::Home,
            wiz: WizStep::Plug,
            english: cfg.english,
            transport: transport0,
            remembered_server: cfg.server.clone(),
            token_cleared_servers: cfg.token_cleared_servers.clone(),
            must_change_password: false,
            slot_seq: [0; 10],
            server: cfg.server,
            admin_password: String::new(),
            admin_token: None,
            saved_token,
            status: None,
            busy: false,
            busy_label: String::new(),
            error: String::new(),
            notice: if cfg_corrupt_notice.is_some()
                || !cfg_save_warning.is_empty() || !clear_warning.is_empty() {
                merge_notices(&[
                    cfg_corrupt_notice.as_deref().unwrap_or(""),
                    &cfg_save_warning, &clear_warning])
            } else if !config_server_valid {
                "记住的服务器地址不合规（须 https://主机，可带端口），已停止自动登录，请改对地址后重新登录。".to_string()
            } else if remembered_expired {
                "记住的登录已过期，请重新输入管理员密码登录。".to_string()
            } else {
                String::new()
            },
            retry: None,
            device_tail: String::new(),
            session: None,
            pairing: None,
            helper_token: None,
            apple_id: String::new(),
            apple_password: String::new(),
            login_key: String::new(),
            apple_prompt: String::new(),
            apple_twofa: None,
            apple_retry: None,
            last_backup_unix: cfg.last_backup_unix,
            last_update_check_unix: cfg.last_update_check_unix,
            token_expires_at_unix: expires,
            server_time_offset_secs: 0,
            poll_gen: Arc::new(AtomicU64::new(0)),
            preflight_dev_mode: false,
            finish_checked: [false; 4],
            update_status: None,
            twofa_code: String::new(),
            device_token: String::new(),
            token_copied: false,
            cert: None,
            cert_risk_checked: false,
            pct: 0.0,
            stage_pct: None,
            status_line: String::new(),
            log: Vec::new(),
            task_seq: 0,
            wizard_gen: 0,
            auth_gen: 0,
            busy_kind: BusyKind::None,
            detect_seq: 0,
            pending_detect_gen: None,
            background_device: false,
            detected_ios: None,
            detected_free_slots: None,
            detected_sb_installed: false,
            preflight_free_confirm: false,
            status_fresh_at_unix: 0,
            ios_unknown_confirmed: false,
            awaiting_upload_status: false,
            cert_checked_at: 0,
            sign_baseline: None,
            transport_confirmed: transport0,
            transport_inflight: false,
            backup_ack_inflight: false,
            session_udid: String::new(),
            transport_pending: None,
            transport_seq: 0,
            token_copied_at: 0,
            clipboard_clear_pending: false,
            clipboard_token: String::new(),
            logout_pending: false,
            finish_verify_pending: false,
            pending_expiry: None,
            recovery_confirmed_udid: String::new(),
            recovery_device_name: String::new(),
            expected_udid: String::new(),
            import_lockdown_path: String::new(),
            import_rp_path: String::new(),
            imported_pairing: None,
            imported_paths: (String::new(), String::new()),
            clipboard_check_inflight: false,
            revoke_confirm_udid: None,
            revoke_inflight: false,
            admin: None,
            admin_loading: false,
            admin_error: String::new(),
            admin_action_inflight: false,
            admin_confirm: None,
            admin_recheck: String::new(),
            admin_confirm_error: String::new(),
            admin_ip_inputs: std::collections::HashMap::new(),
            admin_anisette_input: String::new(),
            clipboard_clear_now: false,
            token_copy_pending: false,
            close_confirm: false,
            allow_close: false,
            centered_once: false,
            detached_pending: Arc::new(AtomicU64::new(0)),
            tx,
            rx,
            task_tx,
            task_rx,
        }
    }

    fn t<'a>(&self, zh: &'a str, en: &'a str) -> &'a str {
        if self.english { en } else { zh }
    }

    fn persist(&self) -> Result<(), String> {
        self.persist_detailed().map(|_| ())
    }

    /// 区分「没保存」与「已保存但断电持久性不确定」
    /// （SB-HLP-14）：墓碑/退出等关键路径用这个。
    fn persist_detailed(
        &self,
    ) -> Result<store::SaveOutcome, String> {
        store::save_config_detailed(&store::Config {
            server: self.remembered_server.clone(),
            english: self.english,
            transport: self.transport_confirmed.as_str().to_string(),
            last_backup_unix: self.last_backup_unix,
            last_update_check_unix: self.last_update_check_unix,
            token_expires_at_unix: self.token_expires_at_unix,
            // 无令牌但有墓碑时 token_server 写明绑定服务器，不写空
            // （空绑定曾被当旧配置放行读回旧令牌）。
            token_server: if self.saved_token.is_some() || self.admin_token.is_some()
                || (!self.remembered_server.is_empty()
                    && self.token_cleared_servers
                        .contains(&self.remembered_server)) {
                self.remembered_server.clone()
            } else { String::new() },
            // 旧单字段留空，save_config 由列表首条回填兼容旧版；
            // 直接写首条会在撤墓碑后被合并逻辑复活。
            token_cleared_server: String::new(),
            token_cleared_servers: self.token_cleared_servers.clone(),
        })
    }

    /// 记录一次令牌清除结果：失败立墓碑（下次启动拦复活），
    /// 成功撤同服务器墓碑。
    fn note_token_clear(&mut self, server: &str, result: &std::result::Result<(), String>) {
        if server.is_empty() { return; }
        match result {
            Ok(()) => {
                self.token_cleared_servers.retain(|x| x != server);
            }
            Err(_) => {
                if !self.token_cleared_servers.iter().any(|x| x == server) {
                    self.token_cleared_servers.push(server.to_string());
                }
            }
        }
    }

    fn api(&self) -> Result<Api, String> {
        Api::new(&self.server, self.admin_token.clone()).map_err(|e| e.message)
    }
    fn api_or_fail(&mut self) -> Option<Api> {
        match self.api() {
            Ok(a) => Some(a),
            Err(e) => { self.fail(e, None); None }
        }
    }
    /// 派后台任务并打作用域标签；向导任务序号递增使旧向导
    /// 结果/日志失效，主页/登录同槽只认最新一次，旧响应
    /// 不覆盖新状态，不同槽并行互不误丢。
    fn spawn_task<F>(&mut self, kind: TaskKind, slot: TaskSlot, fut: F)
    where F: std::future::Future<Output = TaskEvent> + Send + 'static {
        let origin = match kind {
            TaskKind::Wizard => TaskOrigin::Wizard,
            TaskKind::Home => TaskOrigin::Home,
            TaskKind::Auth => TaskOrigin::Auth,
        };
        self.spawn_task_origin(kind, slot, origin, fut);
    }
    /// 来源与 kind 不一致时用这个（如向导目的的 status
    /// 刷新仍是 Home kind 保槽/代次语义，但来源标 Wizard，
    /// 结果回来按向导代次过滤，不推进已取消的向导）。
    fn spawn_task_origin<F>(&mut self, kind: TaskKind, slot: TaskSlot,
                            origin: TaskOrigin, fut: F)
    where F: std::future::Future<Output = TaskEvent> + Send + 'static {
        if kind == TaskKind::Wizard {
            self.task_seq += 1;
            set_gui_gen(self.task_seq);
        }
        self.slot_seq[slot.idx()] += 1;
        let tag = TaskTag { seq: self.task_seq, wizard_gen: self.wizard_gen,
                            auth_gen: self.auth_gen, kind, slot,
                            slot_seq: self.slot_seq[slot.idx()], origin };
        spawn_tagged(self.task_tx.clone(), tag, fut);
    }
    /// 吊销/abort 等不回结果的请求统一派发（SB-HLP-03）：
    /// 计数在飞，关窗确认时明说可能没发完；panic 不扩散。
    fn spawn_detached<F>(&self, fut: F)
    where F: std::future::Future<Output = ()> + Send + 'static {
        self.detached_pending.fetch_add(1, Ordering::SeqCst);
        let counter = self.detached_pending.clone();
        std::thread::spawn(move || {
            let _ = std::panic::catch_unwind(
                std::panic::AssertUnwindSafe(|| block_on(fut)));
            counter.fetch_sub(1, Ordering::SeqCst);
        });
    }

    /// 服务端时钟校正后的 now（unix 秒）。
    fn corrected_now(&self) -> i64 {
        now_unix() + self.server_time_offset_secs
    }
    fn token_expired_local(&self) -> bool {
        self.token_expires_at_unix > 0
            && self.corrected_now() >= self.token_expires_at_unix
    }
    /// 新设备令牌展示中：只显示一次，过期处理必须等用户
    /// 复制保存后点继续（或明确取消向导）才可清掉。
    fn showing_fresh_device_token(&self) -> bool {
        self.screen == Screen::Wizard
            && self.wiz == WizStep::DeviceToken
            && !self.device_token.is_empty()
    }
    fn expiry_gate_input(&self) -> ExpiryGateInput {
        ExpiryGateInput {
            busy: self.busy,
            busy_kind: self.busy_kind,
            showing_fresh_device_token: self.showing_fresh_device_token(),
        }
    }
    fn auth_expiry_protected_now(&self) -> bool {
        auth_expiry_protected(self.expiry_gate_input())
    }

    /// 认证过期单一入口（SB-HLP-01/HIST-06/07）：管理员 401、
    /// 本地过期、会话过期全部走这里。受保护状态（不可取消
    /// 任务运行中/新令牌展示中）只记 pending_expiry 并提示，
    /// 不清令牌、不重置向导、不复位 busy、不递增任何代次，
    /// 在飞任务结果因此仍能正常落地；安全点由
    /// apply_pending_expiry_if_safe() 应用一次。
    fn request_auth_expiry(&mut self, kind: ExpiryKind) {
        self.request_auth_expiry_with_context(kind, None);
    }
    /// 带终局对账说明的过期请求：说明随 pending 一起暂存，
    /// 安全点应用时拼在提示前，终局结果不被过期处理吞掉。
    fn request_auth_expiry_with_context(
        &mut self, kind: ExpiryKind, context: Option<String>) {
        match auth_expiry_gate(self.expiry_gate_input()) {
            ExpiryDecision::Defer => {
                let old = self.pending_expiry.take()
                    .filter(|p| p.auth_gen == self.auth_gen);
                let merged = match &old {
                    Some(p) => p.kind.merge(kind),
                    None => kind,
                };
                let context = context.or_else(|| old.and_then(|p| p.context));
                self.pending_expiry = Some(PendingExpiry {
                    kind: merged,
                    recorded_at_unix: now_unix(),
                    auth_gen: self.auth_gen,
                    context,
                });
                self.notice = self.deferred_expiry_notice(merged);
            }
            ExpiryDecision::ApplyNow => {
                // 已有待处理事件时先合并再应用，避免弱事件
                // （会话过期）抢先应用、强事件被吞。
                let old = self.pending_expiry.take()
                    .filter(|p| p.auth_gen == self.auth_gen);
                let (merged, context) = match old {
                    Some(p) => (p.kind.merge(kind),
                                context.or(p.context)),
                    None => (kind, context),
                };
                self.apply_auth_expiry(merged, context);
            }
        }
    }

    fn deferred_expiry_notice(&self, kind: ExpiryKind) -> String {
        if self.showing_fresh_device_token() {
            return self.t(
                "登录已失效，但刚生成的设备令牌仍在显示。请先复制并安全保存，点「继续」后将回连接页重新登录。",
                "Sign-in expired, but the newly issued device token is still displayed. Copy and save it; continuing returns to sign-in.",
            ).to_string();
        }
        match kind {
            ExpiryKind::SessionExpired => self.t(
                "向导会话已过期。当前不可取消步骤完成后将处理，请等它完成，不要关窗口。",
                "Wizard session expired. It will be handled when the current step finishes; keep this window open.",
            ).to_string(),
            _ => self.t(
                "管理员登录已失效。当前不可取消步骤完成后将回连接页重新登录，请等它完成，不要关窗口。",
                "Admin sign-in expired. You will return to sign-in when the current step finishes; keep this window open.",
            ).to_string(),
        }
    }

    /// 安全点应用待处理过期（只应用一次）：不可取消任务
    /// 终局事件处理完、用户确认复制点继续、明确离开向导、
    /// 每帧兜底检查都走这里。仍受保护则原样保留；
    /// 登录代次已变（已重新登录）则作废，绝不清新令牌。
    fn apply_pending_expiry_if_safe(&mut self) -> bool {
        let Some(p) = &self.pending_expiry else { return false };
        if p.auth_gen != self.auth_gen {
            self.pending_expiry = None;
            return false;
        }
        if self.auth_expiry_protected_now() {
            return false;
        }
        let p = self.pending_expiry.take().expect("checked above");
        self.apply_auth_expiry(p.kind, p.context);
        true
    }

    /// 终局结果对账说明挂到待处理过期上，应用时不丢失
    /// （如安装已完成、上传失败原因）。无待处理时忽略。
    fn note_pending_expiry_context(&mut self, context: String) {
        if let Some(p) = &mut self.pending_expiry {
            if p.context.is_none() {
                p.context = Some(context);
            }
        }
    }

    /// 已获门控批准后真正执行过期清理。不要直接调用：
    /// 一切入口先经 request_auth_expiry() 判定。
    fn apply_auth_expiry(&mut self, kind: ExpiryKind, context: Option<String>) {
        self.pending_expiry = None;
        if kind == ExpiryKind::SessionExpired {
            // 只清会话、保留管理员登录；busy 复位只发生在这里
            // （门控已确认不在不可取消步/令牌展示期）。
            self.session = None;
            self.session_udid.clear();
            // 会话已死：在飞向导结果一律作废，不许迟到成功
            // 回调再推进到注册/签发（管理员登录与主页任务
            // 不受影响，auth_gen 不动）。
            self.wizard_gen += 1;
            self.task_seq += 1;
            set_gui_gen(self.task_seq);
            self.awaiting_upload_status = false;
            self.finish_verify_pending = false;
            self.busy = false;
            self.busy_kind = BusyKind::None;
            self.error = self.t(
                "向导会话已过期（管理员登录还在），请回主页重新开始向导",
                "Wizard session expired. Start the wizard again from Home.",
            ).to_string();
            if let Some(ctx) = context {
                self.error = format!("{ctx} {}", self.error);
            }
            self.retry = None;
            return;
        }
        let mut warn = String::new();
        if !self.remembered_server.is_empty() {
            let server = self.remembered_server.clone();
            let result = store::clear_token(&server);
            self.note_token_clear(&server, &result);
            if let Err(e) = result { warn = e; }
        }
        self.admin_token = None;
        self.saved_token = None;
        self.token_expires_at_unix = 0;
        // 代次递增一次性失效全部旧任务：迟到主页/向导结果
        // 回来时按 auth_gen/wizard_gen 被过滤，不清新令牌、
        // 不复活旧向导。
        self.auth_gen += 1;
        self.transport_inflight = false;
        self.transport_pending = None;
        self.backup_ack_inflight = false;
        self.logout_pending = false;
        self.revoke_inflight = false;
        self.reset_wizard();
        // SB-HLP-20：强制过期退出同样清 Apple ID 与导入路径
        // 残留，不只正常退出清。
        self.apple_id.clear();
        self.import_lockdown_path.clear();
        self.import_rp_path.clear();
        self.status = None;
        self.clear_admin_data();
        self.screen = Screen::Connect;
        let persist_note = match self.persist_detailed() {
            Ok(outcome) => outcome.warning().unwrap_or("").to_string(),
            Err(e) => format!(
                "配置保存失败（{e}）：忘记记录可能没落盘，下次启动若自动登录请再次退出。"),
        };
        let base = if warn.is_empty() {
            match kind {
                ExpiryKind::LocalExpired => self.t(
                    "记住的登录已过期，请重新输入管理员密码登录。",
                    "Remembered sign-in expired. Sign in again.").to_string(),
                _ => self.t(
                    "登录已过期，请重新输入管理员密码登录（或换一台服务器）",
                    "Session expired. Sign in again, or switch server.").to_string(),
            }
        } else { warn };
        self.notice = merge_notices(&[
            context.as_deref().unwrap_or(""), &base, &persist_note]);
    }

    /// 新动作门禁：已有待处理过期时不许再发起需管理员/
    /// 会话的新步骤。已到安全点就先应用过期再拦下；
    /// 仍受保护（理论上 UI 不可达）只提示不打断在飞任务。
    /// 返回 true 表示动作已被拦下。
    fn expiry_blocks_new_action(&mut self) -> bool {
        if self.pending_expiry.is_none() {
            return false;
        }
        if !self.apply_pending_expiry_if_safe()
            && self.pending_expiry.is_some() {
            let kind = self.pending_expiry.as_ref()
                .map(|p| p.kind).unwrap_or(ExpiryKind::AdminUnauthorized);
            self.notice = self.deferred_expiry_notice(kind);
        }
        true
    }

    /// 明确离开向导（回主页/取消向导）：这是用户确认的
    /// 安全点——令牌展示中离开即放弃未复制令牌，随后
    /// 待处理过期立即应用，不先回主页再被迟到回调清退。
    fn leave_wizard_to_home(&mut self) {
        if self.pending_expiry.is_some() {
            // 用户已确认离开，受保护状态随之结束。
            self.device_token.clear();
            self.busy = false;
            self.busy_kind = BusyKind::None;
            if self.apply_pending_expiry_if_safe() {
                return;
            }
            // 代次已变作废等情形：继续正常回主页。
            if self.pending_expiry.is_some() {
                return;
            }
        }
        self.reset_wizard();
        self.screen = Screen::Home;
        self.refresh_status();
    }

    fn onboard_auth(&self) -> OnboardAuth {
        OnboardAuth {
            admin_token: self.admin_token.clone(),
            onboard_token: self.session.as_ref().map(|s| s.session_token.clone()),
            helper_token: self
                .helper_token
                .clone()
                .or_else(|| self.session.as_ref().and_then(|s| s.helper_token.clone())),
            // 查状态/下载/签名不带恢复语义；恢复标志只在
            // start_upload 确认后单独置位。
            recover_known_device: false,
            recover_udid: None,
            device_ownership_verified: false,
        }
    }

    fn set_busy(&mut self, zh: &str, en: &str) {
        self.set_busy_kind(BusyKind::Home, zh, en);
    }
    fn set_busy_kind(&mut self, kind: BusyKind, zh: &str, en: &str) {
        self.busy = true;
        self.busy_kind = kind;
        self.busy_label = self.t(zh, en).to_string();
        self.error.clear();
        self.retry = None;
    }

    /// 401 只做分类，处理全部进统一门控：会话过期只清
    /// 会话、保留管理员登录；管理员令牌失效清凭据回
    /// 连接页；403 权限问题不清。受保护状态下两者都只
    /// 记 pending_expiry，不破坏在飞任务/新令牌展示。
    /// 返回 true 表示已处理（已应用或已暂存）。
    fn handle_unauthorized(&mut self, e: &ApiError) -> bool {
        if e.is_session_expired() {
            self.request_auth_expiry(ExpiryKind::SessionExpired);
            return true;
        }
        if e.is_admin_unauthorized() {
            self.request_auth_expiry(ExpiryKind::AdminUnauthorized);
            return true;
        }
        false
    }

    /// 向导任务终局错误：先结束 busy（不可取消步到此为止，
    /// 受保护状态结束），再把 401/会话过期送进门控应用，
    /// 并把终局失败原因作对账说明保留。非过期错误保留
    /// 原重试入口。顺序反了会把过期暂存后 busy 永久卡住。
    fn handle_terminal_error(&mut self, e: &ApiError, retry: Option<Retry>) {
        let msg = e.message.clone();
        self.fail(msg.clone(), retry);
        let context = Some(format!("上一步未完成：{msg}。"));
        if e.is_session_expired() {
            self.request_auth_expiry_with_context(
                ExpiryKind::SessionExpired, context);
        } else if e.is_admin_unauthorized() {
            self.request_auth_expiry_with_context(
                ExpiryKind::AdminUnauthorized, context);
        } else if self.pending_expiry.is_some() {
            // 终局失败 + 先前暂存的过期：说明挂上 pending，
            // drain 安全点应用时一起呈现。
            self.note_pending_expiry_context(
                format!("上一步未完成：{msg}。"));
        }
    }

    fn fail(&mut self, message: String, retry: Option<Retry>) {
        self.busy = false;
        self.busy_kind = BusyKind::None;
        self.error = truncate_message(&message);
        self.retry = retry;
    }

    fn push_log(&mut self, line: String) {
        self.log.push(truncate_message(&redact_text(&line)));
        // 日志只留最近 200 行，诊断复制不无限膨胀。
        if self.log.len() > 200 {
            let excess = self.log.len() - 200;
            self.log.drain(..excess);
        }
    }

    /// 取消等待：令牌签发/上传/签名/安装不可取消（后台仍跑，丢响应可能无法恢复）；
    /// 其余取消只失效向导任务，主页任务（传输/备份/更新）不受影响。
    fn cancel_busy(&mut self) {
        if self.busy_kind.non_cancellable() {
            self.notice = self.t(
                "这一步不能取消：后台令牌签发/上传/签名/安装还在跑，丢弃响应可能导致状态无法对账。请等它完成。",
                "This step cannot be cancelled; token issuance/upload/signing/install is still running. Wait for it to finish.")
                .to_string();
            return;
        }
        // SB-HLP-04：取消必须同时撤销「等 status 回来自动
        // 推进」的意图。只递增代次不够——status 是 Home
        // kind 只认 auth_gen，迟到结果仍会被接受；清掉
        // awaiting/finish 标志后它只更新状态缓存，
        // 不进注册、不签发令牌、不触发收尾验证结论。
        let was_awaiting = self.awaiting_upload_status
            || self.finish_verify_pending;
        self.awaiting_upload_status = false;
        self.finish_verify_pending = false;
        self.task_seq += 1;
        self.wizard_gen += 1;
        set_gui_gen(self.task_seq);
        self.poll_gen.fetch_add(1, Ordering::SeqCst);
        let was_register = self.busy_kind == BusyKind::Register;
        let was_logout = self.logout_pending;
        if self.busy_kind == BusyKind::Login {
            // 登录/自动连/退出是 Auth 任务：取消必须失效它，
            // 否则取消后结果回来仍会进主页/清登录态。
            self.auth_gen += 1;
            self.logout_pending = false;
            if self.screen == Screen::Connecting {
                self.screen = Screen::Connect;
            }
        }
        if self.busy_kind == BusyKind::Detect {
            // 检测还在后台碰设备：回来前禁新向导/新检测。
            self.pending_detect_gen = None;
            self.background_device = true;
        }
        if !self.login_key.is_empty() {
            if let Ok(api) = self.api() {
                let login_key = std::mem::take(&mut self.login_key);
                self.spawn_detached(async move { let _ = api.apple_login_abort(&login_key).await; });
            } else {
                self.login_key.clear();
            }
        }
        // 取消即清密码框，不留明文。
        self.apple_password.clear();
        self.admin_password.clear();
        self.admin_recheck.clear();
        self.twofa_code.clear();
        self.busy = false;
        self.busy_kind = BusyKind::None;
        self.retry = None;
        if was_register {
            // 注册副作用可能已在服务端完成：刷新状态对账，
            // 不假装取消等于没注册（SB-HLP-03）。
            self.refresh_status_wizard();
        }
        self.notice = if was_logout {
            self.t(
                "已取消等待退出：吊销请求可能已在服务器完成，本地登录态先保留；下次请求若提示失效会再清，或重新点退出确认。",
                "Sign-out wait cancelled: revocation may already have completed on the server; local sign-in is kept until the next request confirms.")
                .to_string()
        } else if was_awaiting {
            self.t(
                "已取消等待。状态刷新回来也不会自动进入注册或签发令牌；确认后重新操作。",
                "Cancelled. The pending status refresh will not auto-register or issue a token.")
                .to_string()
        } else {
            self.t(
                "已取消等待。后台请求可能仍在完成，重新操作前先刷新状态确认。",
                "Cancelled waiting. Refresh status before retrying.").to_string()
        };
    }

    fn drain(&mut self) {
        while let Ok(ev) = self.rx.try_recv() {
            match ev {
                GuiEvent::Log(gen, m) => {
                    if gen != self.task_seq { continue; }
                    self.status_line = m.clone();
                    self.push_log(m);
                }
                GuiEvent::Pct(gen, p, m) => {
                    if gen != self.task_seq { continue; }
                    self.pct = self.pct.max(p);
                    self.stage_pct = None;
                    self.status_line = m.clone();
                    self.push_log(m);
                }
                GuiEvent::Stage(gen, overall, stage, m) => {
                    if gen != self.task_seq { continue; }
                    self.pct = self.pct.max(overall);
                    self.stage_pct = stage;
                    self.status_line = m.clone();
                    if self.log.last() != Some(&m) {
                        self.push_log(m);
                    }
                }
                GuiEvent::Detected(gen, result) => {
                    if self.pending_detect_gen != Some(gen) {
                        // 已取消/已重置的旧检测：只清后台占用，绝不推进。
                        self.background_device = false;
                        continue;
                    }
                    self.pending_detect_gen = None;
                    if self.screen != Screen::Wizard || self.wiz != WizStep::Plug || !self.busy {
                        continue;
                    }
                    match result {
                        Ok(dev) => {
                            if !self.expected_udid.is_empty()
                                && self.expected_udid != dev.udid {
                                // 换了设备：旧导入校验作废。
                                self.imported_pairing = None;
                                self.imported_paths =
                                    (String::new(), String::new());
                            }
                            if self.expected_udid != dev.udid {
                                self.ios_unknown_confirmed = false;
                            }
                            self.expected_udid = dev.udid.clone();
                            self.device_tail = dev.udid.chars().rev().take(4)
                                .collect::<String>().chars().rev().collect();
                            self.detected_ios = dev.ios_version;
                            self.detected_free_slots = dev.free_slots_used;
                            self.detected_sb_installed = dev.sb_installed;
                            self.error.clear();
                            // 实测真值上报服务端存档（手机端据此
                            // 显示）；失败不阻断向导，本地预检
                            // 已用实测值。没登录管理员时跳过。
                            if let Some(used) = dev.free_slots_used {
                                if self.admin_token.is_some() {
                                    if let Ok(api) = self.api() {
                                        let udid = dev.udid.clone();
                                        let sb = dev.sb_installed;
                                        self.spawn_detached(async move {
                                            let _ = api.report_free_slots(
                                                &udid, used, sb).await;
                                        });
                                    }
                                }
                            }
                            // 真机版本 + 预检全过才上传；填了导入
                            // 路径先停下校验导入，不自动生成上传。
                            let wants_import = self.imported_pairing.is_some()
                                || !self.import_lockdown_path.trim().is_empty()
                                || !self.import_rp_path.trim().is_empty();
                            if self.preflight().can_continue() && wants_import {
                                self.busy = false;
                                self.busy_kind = BusyKind::None;
                                self.notice = self.t(
                                    "设备已锁定。点「校验并采用导入配对」，通过后再点继续上传。",
                                    "Device detected. Validate the imported pairing, then continue.")
                                    .to_string();
                            } else if self.preflight().can_continue() {
                                self.start_upload();
                            } else {
                                self.busy = false;
                                self.busy_kind = BusyKind::None;
                                self.notice = self.t(
                                    "已读到设备，但开始前检查未通过，处理上面红字后再点继续。",
                                    "Device detected, but preflight failed. Fix the items above, then continue.")
                                    .to_string();
                            }
                        }
                        Err(e) => self.fail(e, Some(Retry::Detect)),
                    }
                }
            }
        }
        while let Ok(ev) = self.task_rx.try_recv() {
            // 来源+派发代次随事件一起带进处理分支：迟到结果
            // 按来源过滤（主页结果不推进向导、旧向导 status
            // 不决定注册/验证、旧会话过期不清新会话）。
            let mut event_origin = TaskOrigin::Home;
            let mut event_wizard_gen = self.wizard_gen;
            let mut event_slot = TaskSlot::Status;
            let ev = match ev {
                TaskEvent::Tagged(tag, inner) => {
                    event_origin = tag.origin;
                    event_wizard_gen = tag.wizard_gen;
                    event_slot = tag.slot;
                    let slot_latest = tag.slot_seq
                        == self.slot_seq[tag.slot.idx()];
                    let valid = slot_latest && match tag.kind {
                        TaskKind::Wizard => tag.wizard_gen == self.wizard_gen
                            && tag.seq == self.task_seq,
                        TaskKind::Home | TaskKind::Auth =>
                            tag.auth_gen == self.auth_gen,
                    };
                    if !valid {
                        // 旧响应直接丢弃，不复位 inflight（新任务
                        // 还在飞，复位会让按钮假空闲/状态被覆盖）。
                        // 仅传输槽序号对上时复位（其自身队列口径）。
                        if let TaskEvent::TransportDone(_, seq, _) = &*inner {
                            if *seq == self.transport_seq
                                && tag.auth_gen != self.auth_gen {
                                self.transport_inflight = false;
                                self.transport_pending = None;
                                self.transport = self.transport_confirmed;
                            }
                        }
                        // HLP-N3：旧剪贴板结果只在仍是槽内最新
                        // 派发时复位标志；重复点击已派新验证时，
                        // 旧结果不复位新验证的 pending/inflight。
                        if stale_clipboard_resets_pending(slot_latest) {
                            if matches!(&*inner, TaskEvent::ClipboardRead(_)) {
                                self.clipboard_check_inflight = false;
                            }
                            if matches!(&*inner, TaskEvent::ClipboardVerify(_)) {
                                self.token_copy_pending = false;
                            }
                        }
                        // SB-HLP-03：取消后迟到的登录成功不能
                        // 直接丢弃成孤儿管理员令牌——用该令牌
                        // 立即吊销再丢弃。已重新登录的新令牌
                        // 不受影响（吊销的是旧结果那一枚）。
                        if let TaskEvent::Login(Ok(out)) = &*inner {
                            let (server, token) =
                                (out.server.clone(), out.token.clone());
                            if let Ok(api) = Api::new(&server, Some(token)) {
                                self.spawn_detached(async move {
                                    let _ = api.logout().await;
                                });
                            }
                            self.notice = self.t(
                                "已取消的登录后来在服务器成功，已自动吊销那枚令牌，不会留孤儿登录。",
                                "The cancelled sign-in later succeeded on the server; that token was revoked automatically.")
                                .to_string();
                        }
                        if let TaskEvent::LogoutDone(r) = &*inner {
                            self.logout_pending = false;
                            self.notice = if r.is_ok() {
                                self.t("退出吊销已在服务器完成；本地登录态下次请求确认失效后清除，或重新点退出。",
                                       "Revocation completed on the server; local sign-in clears on the next request or sign-out.")
                                    .to_string()
                            } else {
                                self.t("退出吊销没确认成功，本地登录态保留，可重新点退出。",
                                       "Revocation was not confirmed; local sign-in kept. Sign out again to retry.")
                                    .to_string()
                            };
                        }
                        if matches!(&*inner, TaskEvent::RegisterDone(_))
                            && self.screen == Screen::Wizard {
                            self.refresh_status_wizard();
                        }
                        // 旧安装结果只在同一向导、同一设备、配对为空时恢复；
                        // 退出/重置后（wizard_gen 变了）绝不复活。
                        if let TaskEvent::InstallDone(_, pairing) = *inner {
                            if tag.wizard_gen == self.wizard_gen
                                && self.screen == Screen::Wizard
                                && self.pairing.is_none()
                                && pairing.udid == self.expected_udid {
                                self.pairing = Some(pairing);
                            }
                        }
                        // 旧代次结果不处理，但安全点检查照常：
                        // 已重新登录时旧 pending 在此作废，
                        // 绝不清新令牌。
                        self.apply_pending_expiry_if_safe();
                        continue;
                    }
                    *inner
                }
                other => other,
            };
            match ev {
                TaskEvent::AutoLogin(r) => {
                    match r {
                        Ok(status) => {
                            self.admin_token = self.saved_token.clone();
                            // 登录已确认有效：旧待处理过期作废。
                            self.pending_expiry = None;
                            self.enter_home(status);
                        }
                        Err(e) if e.is_admin_unauthorized() => {
                            self.handle_unauthorized(&e);
                        }
                        Err(e) => {
                            // 连不上/服务端暂时不可用（REV-16
                            // 内部/数据库错误）：保留存的令牌。
                            // 不可用时不引导重新登录——令牌没
                            // 失效，重登也绕不过服务端故障。
                            self.screen = Screen::Connect;
                            self.notice = format!(
                                "{}。{}",
                                e.message,
                                if e.is_server_unavailable() {
                                    self.t(
                                        "登录状态已保留，稍后点「重新连接」重试，不用重新登录",
                                        "Sign-in kept. Retry later; no need to sign in again."
                                    )
                                } else {
                                    self.t(
                                        "可点「重新连接」重试，或重新登录 / 换服务器",
                                        "Retry, sign in again, or switch server."
                                    )
                                }
                            );
                        }
                    }
                }
                TaskEvent::Login(r) => match r {
                    Ok(out) => {
                        self.admin_password.clear();
                        self.busy = false;
                        self.busy_kind = BusyKind::None;
                        // 新令牌已签发：旧待处理过期绝不能清它。
                        self.pending_expiry = None;
                        // 换服务器：吊销并清旧服务器令牌，不留旧凭据。
                        let mut notes: Vec<String> = Vec::new();
                        if !self.remembered_server.is_empty()
                            && self.remembered_server != out.server {
                            let old_server = self.remembered_server.clone();
                            let old_token = self.admin_token.clone()
                                .or_else(|| self.saved_token.clone())
                                .or_else(|| store::load_token(&old_server));
                            if let Some(t) = old_token {
                                if let Ok(old_api) = Api::new(&old_server, Some(t)) {
                                    self.spawn_detached(async move { let _ = old_api.logout().await; });
                                }
                            }
                            let clear_result = store::clear_token(&old_server);
                            self.note_token_clear(&old_server, &clear_result);
                            if let Err(e) = clear_result {
                                notes.push(e);
                            } else {
                                notes.push(self.t("已清除旧服务器的登录态，吊销请求已发出。",
                                    "Old server sign-in cleared; revocation requested.").to_string());
                            }
                        }
                        if let Some(offset) = out.server_time_offset_secs
                            .or_else(|| out.status.as_ref()
                                .and_then(|s| s.server_time_offset_secs)) {
                            self.server_time_offset_secs = offset;
                        }
                        self.token_expires_at_unix = clamp_expires(
                            out.expires, self.corrected_now());
                        self.admin_token = Some(out.token.clone());
                        self.saved_token = Some(out.token.clone());
                        self.remembered_server = out.server.clone();
                        self.server = out.server.clone();
                        // 结果被接受后才存令牌；状态失败也存，
                        // 可点重新连接重试，不留服务端孤儿。
                        match store::save_token(&out.server, &out.token) {
                            Ok(()) => {
                                self.token_cleared_servers
                                    .retain(|x| x != &out.server);
                            }
                            Err(e) => {
                                // 没存上：立墓碑防下次读回凭据库旧令牌。
                                if !self.token_cleared_servers
                                    .contains(&out.server) {
                                    self.token_cleared_servers
                                        .push(out.server.clone());
                                }
                                notes.push(format!("{e}，这次登录不会被记住"));
                            }
                        }
                        if let Some(w) = out.save_warning { notes.push(w); }
                        self.must_change_password = out.must_change_password
                            || out.status.as_ref()
                                .map(|st| st.must_change_password)
                                .unwrap_or(false);
                        if self.must_change_password {
                            notes.push(self.t(
                                "管理员密码还是初始密码：请去服务器门户改密（不影响先装机，装完记得改）。",
                                "Admin password is still the initial one: change it in the server portal (setup can continue).")
                                .to_string());
                        }
                        if let Err(e) = self.persist() { notes.push(e); }
                        match out.status {
                            Some(status) => {
                                if !notes.is_empty() { self.notice = notes.join(" "); }
                                self.enter_home(status);
                            }
                            None => {
                                // 登录成功但查状态失败：新令牌已保存，
                                // 可点重新连接重试，不留服务端孤儿。
                                self.screen = Screen::Connect;
                                self.notice = format!("{} {}",
                                    out.status_error.unwrap_or_else(|| "查服务器状态失败".into()),
                                    self.t("登录令牌已保存，点「重新连接」重试。",
                                           "Token saved; tap Reconnect to retry."));
                                if !notes.is_empty() {
                                    self.notice = format!("{} {}", self.notice, notes.join(" "));
                                }
                            }
                        }
                    }
                    Err(e) => {
                        self.admin_password.clear();
                        let msg = e.message.clone();
                        self.fail(msg, None);
                    }
                },
                TaskEvent::LogoutDone(r) => {
                    self.logout_pending = false;
                    self.busy = false;
                    self.busy_kind = BusyKind::None;
                    let revoked = r.is_ok();
                    let mut warn = String::new();
                    {
                        let server = self.remembered_server.clone();
                        let result = store::clear_token(&server);
                        self.note_token_clear(&server, &result);
                        if let Err(e) = result { warn = e; }
                    }
                    self.admin_token = None;
                    self.saved_token = None;
                    self.status = None;
                    self.clear_admin_data();
                    if warn.is_empty() {
                        self.remembered_server.clear();
                        self.token_expires_at_unix = 0;
                        self.server.clear();
                    }
                    // 清令牌失败：保留服务器信息供重试清除，
                    // 不把令牌孤儿留在凭据库找不到入口。
                    self.admin_password.clear();
                    self.apple_id.clear();
                    // 退出清导入路径：共用电脑不留上个账号痕迹。
                    self.import_lockdown_path.clear();
                    self.import_rp_path.clear();
                    self.auth_gen += 1;
                    self.transport_inflight = false;
                    self.transport_pending = None;
                    self.backup_ack_inflight = false;
                    self.reset_wizard();
                    // 三类失败合并展示、互不遮蔽（SB-HLP-11）：
                    // 凭据删除失败（墓碑）/吊销未确认/墓碑落盘
                    // 失败或持久性不确定，任一都不能被吞。
                    let persist_note = match self.persist_detailed() {
                        Ok(outcome) => outcome.warning()
                            .unwrap_or("").to_string(),
                        Err(e) => format!(
                            "配置保存失败（{e}）：忘记记录（墓碑）可能没落盘，下次启动若自动登录复活，请再次退出并检查配置目录权限。"),
                    };
                    self.screen = Screen::Connect;
                    let revoked_note = if revoked { "" } else {
                        self.t("本地已忘记此服务器，但服务器吊销没确认成功（可能已离线）；令牌到期前仍可能有效。",
                               "Forgotten locally, but server revocation was not confirmed.")
                    };
                    let merged = merge_notices(
                        &[&warn, revoked_note, &persist_note]);
                    self.notice = if merged.is_empty() {
                        self.t("已退出并忘记此服务器", "Signed out and this server was forgotten.").to_string()
                    } else { merged };
                }
                TaskEvent::StatusRefreshed(r) => {
                    // 来源+代次过滤（SB-HLP-04）：只有本轮向导
                    // 派发的 status 才能决定注册/收尾验证；
                    // 主页迟到结果只更新缓存，取消后的旧向导
                    // 结果不推进、也不清新一轮的等待标志。
                    let wizard_purpose = event_origin == TaskOrigin::Wizard;
                    let wizard_current = wizard_purpose
                        && event_wizard_gen == self.wizard_gen
                        && self.screen == Screen::Wizard;
                    match r {
                    Ok(status) => {
                        self.must_change_password =
                            status.must_change_password;
                        if self.screen == Screen::Home {
                            self.busy = false;
                            self.busy_kind = BusyKind::None;
                        }
                        if !self.transport_inflight && self.transport_pending.is_none() {
                            self.apply_server_transport(&status);
                        }
                        if let Some(offset) = status.server_time_offset_secs {
                            self.server_time_offset_secs = offset;
                        }
                        self.status = Some(status);
                        if wizard_current {
                            self.status_fresh_at_unix = now_unix();
                            if self.awaiting_upload_status {
                                self.awaiting_upload_status = false;
                                self.decide_after_upload();
                            }
                            if self.finish_verify_pending {
                                self.finish_verify_pending = false;
                                self.verify_finish();
                            }
                        } else if self.screen == Screen::Wizard
                            && event_wizard_gen == self.wizard_gen
                            && (self.awaiting_upload_status
                                || self.finish_verify_pending) {
                            // 主页刷新占了 status 槽、本轮向导
                            // 刷新被同槽淘汰：补发向导刷新，
                            // 不拿主页结果做注册决定，也不卡死。
                            self.refresh_status_wizard();
                        }
                    }
                    Err(e) => {
                        let was_awaiting = wizard_current
                            && self.awaiting_upload_status;
                        if was_awaiting {
                            self.awaiting_upload_status = false;
                        }
                        if wizard_current && self.finish_verify_pending {
                            self.finish_verify_pending = false;
                            self.notice = self.t(
                                "验证刷新失败：查不到服务器状态，先确认网络与服务器再验证。",
                                "Verify failed: cannot read server status.").to_string();
                        }
                        if wizard_purpose && !wizard_current
                            && e.is_session_expired() {
                            // 旧向导会话过期：不清新会话、不重置。
                        } else if !self.handle_unauthorized(&e) {
                            if was_awaiting {
                                // 本次刷新失败：旧状态立即失效，
                                // 不许按进向导前的状态跳过登录。
                                self.status_fresh_at_unix = 0;
                                self.decide_after_upload();
                            } else if self.screen == Screen::Home {
                                let msg = e.message.clone();
                                self.fail(msg, None);
                            }
                        }
                    }
                    }
                },
                TaskEvent::BackupAckDone(r) => { self.backup_ack_inflight = false; match r {
                    Ok(()) => {
                        // 待处理过期期间不覆盖门控提示、不再发
                        // 注定 401 的刷新（HIST-06 入口）。
                        if self.pending_expiry.is_none() {
                            let days = self.status.as_ref().and_then(|st| st.backup_remind_days).filter(|d| *d > 0).unwrap_or(BACKUP_REMIND_DAYS);
                            self.notice = format!("已记下备份时间并同步服务器，{days} 天后提醒。");
                            self.refresh_status();
                        }
                    }
                    Err(e) => {
                        if !self.handle_unauthorized(&e) {
                            self.notice = format!(
                                "备份时间已记在本地，但同步服务器失败（{}）；服务器提醒可能不准，升级服务端后重试。",
                                e.message
                            );
                        }
                    }
                } },
                TaskEvent::TransportDone(r, seq, _mode) => {
                    if seq == self.transport_seq {
                        self.transport_inflight = false;
                        match r {
                            Ok(server_mode) => {
                                // 服务端回读为准。
                                let confirmed = TransportMode::from_str(&server_mode);
                                self.transport_confirmed = confirmed;
                                if self.transport_pending.is_none() {
                                    self.transport = confirmed;
                                }
                                let _ = self.persist();
                                if self.pending_expiry.is_none() {
                                    self.notice = format!(
                                        "{}（{}）",
                                        self.t("传输模式已下发并回读确认，手机端刷新状态后生效",
                                               "Transport mode saved and read back from server"),
                                        confirmed.label_lang(self.english));
                                }
                            }
                            Err(e) => {
                                let unauthorized = e.is_admin_unauthorized();
                                // 401 也回滚，不留两端不一致。
                                self.transport = self.transport_confirmed;
                                self.transport_pending = None;
                                let _ = self.persist();
                                if unauthorized {
                                    self.handle_unauthorized(&e);
                                } else {
                                    self.notice = format!(
                                        "{}（{}），{}（{}）",
                                        self.t("传输模式未下发服务器", "Transport mode not saved"),
                                        e.message,
                                        self.t("已保持原模式", "kept previous mode"),
                                        self.transport_confirmed.label_lang(self.english));
                                }
                            }
                        }
                        if let Some(next) = self.transport_pending.take() {
                            if next != self.transport_confirmed {
                                self.request_transport(next);
                            } else {
                                self.transport = self.transport_confirmed;
                            }
                        }
                    }
                }
                TaskEvent::UploadDone(r) => match r {
                    Ok((session, pairing, helper_token)) => {
                        // 上传回来的设备必须还是扫描锁定的那台。
                        if !self.expected_udid.is_empty()
                            && pairing.udid != self.expected_udid {
                            self.session = None;
                            self.session_udid.clear();
                            self.fail(self.t(
                                "上传的设备与扫描锁定的不一致，已丢弃这次配对，请只连一台设备重试",
                                "Uploaded device does not match the detected device; retry with one device.").to_string(),
                                Some(Retry::Upload));
                            self.apply_pending_expiry_if_safe();
                            continue;
                        }
                        if let Some(offset) = session.server_time_offset_secs {
                            self.server_time_offset_secs = offset;
                        }
                        if let Some(exp) = session.expires_at {
                            let mins = ((exp - self.corrected_now()).max(0) + 59) / 60;
                            self.push_log(format!("向导会话约 {mins} 分钟后过期"));
                        }
                        if let Some(exp) = session.pairing_expires_at {
                            let mins = ((exp - self.corrected_now()).max(0) + 59) / 60;
                            self.push_log(format!(
                                "配对上传窗口约 {mins} 分钟后关闭（短于会话）；超时需重新开始向导上传"));
                        }
                        let degraded = pairing.lockdown_upload_failed;
                        self.session_udid = pairing.udid.clone();
                        self.session = Some(session);
                        self.pairing = Some(pairing);
                        self.helper_token = helper_token;
                        self.pct = self.pct.max(0.42);
                        if degraded {
                            self.notice = self.t(
                                "降级：lockdown 配对没存到服务器（已重试）。手机里有双配对、服务器缺直连份；之后重新上传时若提示已知设备恢复，确认后旧设备令牌会被撤销。",
                                "Degraded: lockdown pairing not saved on the server. Re-upload later; known-device recovery revokes the old device token.")
                                .to_string();
                        }
                        if degraded && self.pending_expiry.is_none() {
                            // IF-02: server requires the complete
                            // dual batch for register/token/sign;
                            // degraded must stop at upload with a
                            // retry, not walk into a 409 at
                            // registration. Same-session admin
                            // re-upload is allowed server-side.
                            self.busy = false;
                            self.busy_kind = BusyKind::None;
                            self.wiz = WizStep::Upload;
                            self.fail(self.t(
                                "lockdown 配对没存到服务器（已重试 3 次），双配对不齐全不能继续注册。检查网络后点重试重新上传双配对。",
                                "Lockdown pairing was not saved on the server after 3 tries; the dual batch is incomplete and registration cannot continue. Check the network and retry the upload.").to_string(),
                                Some(Retry::Upload));
                        } else if self.pending_expiry.is_some() {
                            // 上传终局即安全点：不再刷新/决定注册，
                            // drain 末尾统一应用待处理过期。
                            self.busy = false;
                            self.busy_kind = BusyKind::None;
                            self.note_pending_expiry_context(if degraded {
                                "配对已上传（lockdown 降级，服务器缺直连份）。".to_string()
                            } else {
                                "配对已上传到服务器。".to_string()
                            });
                        } else {
                            // 上传后刷新状态再决定是否跳过 Apple 登录，
                            // 不用进向导前的旧状态。
                            self.awaiting_upload_status = true;
                            self.set_busy_kind(BusyKind::Home, "刷新服务器状态…", "Refreshing status…");
                            self.refresh_status_wizard();
                            if self.admin_token.is_none() {
                                self.awaiting_upload_status = false;
                                self.decide_after_upload();
                            }
                        }
                    }
                    Err(e) => {
                        // 会话/配对码失效（结构化判定）才清旧会话，
                        // 下次重试新建；普通错误不靠子串误清。
                        if e.session_invalid {
                            self.session = None;
                            self.session_udid.clear();
                        }
                        if e.is_known_device()
                            && (self.expected_udid.is_empty()
                                || self.recovery_confirmed_udid != self.expected_udid) {
                            // SB-X-01：已知设备需恢复，进明确
                            // 确认步，不报错重试、不让人重跑碰运气。
                            self.enter_recovery_confirm();
                        } else if e.is_known_device() {
                            // 已确认恢复仍被拒：服务端未支持恢复
                            // 契约或管理员令牌无效，不循环弹确认。
                            self.fail(format!(
                                "{}。已确认恢复仍被服务器拒绝：请确认管理员登录有效、服务端已升级支持已知设备恢复，或去服务器门户处理。",
                                e.message), Some(Retry::Upload));
                            self.note_pending_expiry_context(
                                format!("上传未完成：{}。", e.message));
                        } else if e.is_admin_unauthorized()
                            || e.is_session_expired() {
                            // 终局先清 busy 再进门控（见
                            // handle_terminal_error 顺序说明）。
                            let msg = e.message.clone();
                            self.fail(msg.clone(), Some(Retry::Upload));
                            let kind = if e.is_session_expired() {
                                ExpiryKind::SessionExpired
                            } else {
                                ExpiryKind::AdminUnauthorized
                            };
                            self.request_auth_expiry_with_context(
                                kind, Some(format!("上传未完成：{msg}。")));
                            if kind == ExpiryKind::SessionExpired
                                && self.screen == Screen::Wizard {
                                // 管理员登录还在：允许重试上传
                                // 新建会话，不必整条向导重走。
                                self.wiz = WizStep::Upload;
                                self.retry = Some(Retry::Upload);
                            }
                        } else {
                            let msg = e.message.clone();
                            self.fail(msg.clone(), Some(Retry::Upload));
                            self.note_pending_expiry_context(
                                format!("上传未完成：{msg}。"));
                        }
                    }
                },
                TaskEvent::AppleLoginDone(r, gen) => {
                    if gen == self.poll_gen.load(Ordering::SeqCst) {
                        self.on_apple_result(r, false);
                    }
                }
                TaskEvent::Apple2faDone(r, gen) => {
                    if gen == self.poll_gen.load(Ordering::SeqCst) {
                        self.on_apple_result(r, true);
                    }
                }
                TaskEvent::AppleLoginProgress(res, gen) => {
                    if gen != self.poll_gen.load(Ordering::SeqCst) {
                        self.apply_pending_expiry_if_safe();
                        continue;
                    }
                    // 只在登录等待期间刷新重试次数/脱敏身份显示。
                    if self.busy
                        && matches!(self.wiz, WizStep::AppleLogin | WizStep::Apple2fa)
                        && (res.retrying
                            || res.retry_attempt.is_some()
                            || res.client_info_masked.is_some()
                            || res.progress_message.is_some()
                            || res.error.is_some()
                            || !res.retry_history.is_empty())
                    {
                        if self.login_key.is_empty() && !res.login_key.is_empty() {
                            self.login_key = res.login_key.clone();
                        }
                        self.apple_retry = Some(res);
                    }
                }
                TaskEvent::UpdateChecked(status) => {
                    if status != UpdateStatus::Unknown {
                        self.last_update_check_unix = now_unix();
                        let _ = self.persist();
                    }
                    self.update_status = Some(status);
                }
                TaskEvent::RegisterDone(r) => match r {
                    Ok(()) => {
                        self.pct = self.pct.max(0.58);
                        self.start_device_token(false);
                    }
                    Err(e) => self.handle_terminal_error(&e, Some(Retry::Register)),
                },
                TaskEvent::DeviceTokenDone(r) => match r {
                    Ok(token) => {
                        self.busy = false;
                        self.busy_kind = BusyKind::None;
                        self.device_token = token;
                        self.token_copied = false;
                        self.wiz = WizStep::DeviceToken;
                        self.pct = self.pct.max(0.66);
                        // 签发在飞时暂存的过期不因令牌落地就
                        // 应用：展示期仍受保护，等复制确认。
                        if let Some(p) = &self.pending_expiry {
                            let kind = p.kind;
                            self.notice = self.deferred_expiry_notice(kind);
                        }
                    }
                    Err(e) if e.code.as_deref() == Some("token_already_issued") => {
                        self.busy = false;
                        self.busy_kind = BusyKind::None;
                        self.wiz = WizStep::Register;
                        self.error = self.t(
                            "服务器已存在这台设备的令牌。若上次生成时响应丢失，确认重新生成可恢复流程；这会立即使旧令牌失效。",
                            "A token already exists for this device. If the previous response was lost, confirm rotation to recover; the old token will be invalidated immediately."
                        ).to_string();
                        self.retry = Some(Retry::RotateDeviceToken);
                        self.note_pending_expiry_context(
                            "服务器已存在这台设备的令牌，重新登录后可确认轮换恢复。".to_string());
                    }
                    Err(e) => self.handle_terminal_error(&e, Some(Retry::DeviceToken)),
                },
                TaskEvent::CertDone(r) => match r {
                    Ok(cert) => {
                        self.busy = false;
                        self.busy_kind = BusyKind::None;
                        self.cert = Some(cert);
                        self.cert_risk_checked = false; // 新结果清勾选
                        self.cert_checked_at = now_unix();
                        self.wiz = WizStep::Cert;
                        self.pct = self.pct.max(0.74);
                    }
                    Err(e) => self.handle_terminal_error(&e, Some(Retry::Cert)),
                },
                TaskEvent::SignDone(r, baseline) => match r {
                    Ok(()) => {
                        self.sign_baseline = baseline;
                        self.start_install(true);
                    }
                    Err(e) if e.sign_outcome_uncertain() => {
                        // SB-X-09：超时/连接重置/响应中断等任意
                        // 传输错误，或服务端已在签名，都先等状态
                        // 对账，不直接判失败让用户盲目重签；状态
                        // 一直不进 signing 时对账会报错回签名步。
                        self.sign_baseline = baseline;
                        self.notice = self.t(
                            "签名请求结果不确定，服务器可能已在签名，正在等状态对账，不要重复点签名。",
                            "Sign request outcome is uncertain; waiting for server status instead of re-signing.")
                            .to_string();
                        self.start_install(true);
                    }
                    Err(e) => {
                        self.wiz = WizStep::Cert;
                        self.cert_risk_checked = false;
                        self.handle_terminal_error(&e, Some(Retry::Sign));
                    }
                },
                TaskEvent::InstallDone(r, pairing) => {
                    self.pairing = Some(pairing);
                    match r {
                        Ok(()) => {
                            self.busy = false;
                            self.busy_kind = BusyKind::None;
                            self.pct = 1.0;
                            self.stage_pct = Some(1.0);
                            self.wiz = WizStep::Done;
                            if self.pending_expiry.is_some() {
                                // 安装终局即安全点，drain 末尾应用；
                                // 安装完成事实作对账说明保留。
                                self.note_pending_expiry_context(
                                    "安装已完成，打开手机上的 SideBridge 即可使用。".to_string());
                            } else {
                                self.refresh_status_wizard();
                            }
                        }
                        Err(e) => {
                            let msg = e.clone();
                            if let Some(rest) = e.strip_prefix(
                                crate::SIGN_NOT_ACCEPTED_PREFIX) {
                                // 对账确认签名未被受理：回证书步
                                // 重新勾选确认后重试签名。
                                self.wiz = WizStep::Cert;
                                self.cert_risk_checked = false;
                                self.fail(rest.to_string(), Some(Retry::Sign));
                            } else {
                                self.wiz = WizStep::Installing;
                                self.fail(e, Some(Retry::Install));
                            }
                            self.note_pending_expiry_context(
                                format!("安装未完成：{msg}。"));
                        }
                    }
                }
                TaskEvent::ImportValidated(r, paths, udid) => {
                    self.busy = false;
                    self.busy_kind = BusyKind::None;
                    // 路径/设备已变：旧校验结果作废，不采用。
                    if paths.0 != self.import_lockdown_path
                        || paths.1 != self.import_rp_path
                        || udid != self.expected_udid {
                        self.imported_pairing = None;
                        self.notice = self.t(
                            "导入路径或设备已变化，旧校验作废，请重新校验。",
                            "Import paths or device changed; validate again.")
                            .to_string();
                    } else {
                        match r {
                            Ok(pair) => {
                                self.imported_paths = paths;
                                self.imported_pairing = Some(pair);
                                self.error.clear();
                                self.notice = self.t(
                                    "导入配对格式已校验，点继续时将实连当前设备验证归属后再上传。",
                                    "Imported pairing format validated; ownership is verified on the device before upload.")
                                    .to_string();
                            }
                            Err(e) => {
                                self.imported_pairing = None;
                                self.error = e;
                            }
                        }
                    }
                }
                TaskEvent::ClipboardRead(clipboard_now) => {
                    self.clipboard_check_inflight = false;
                    let readable = clipboard_now.is_some();
                    let still_token = !self.clipboard_token.is_empty()
                        && clipboard_now.as_deref()
                            .map(|t| t.trim_end_matches(['\r', '\n'])
                                == self.clipboard_token)
                            .unwrap_or(false);
                    if still_token {
                        // egui copy 须在 UI 线程：结果回 UI 再清。
                        self.clipboard_clear_now = true;
                        self.notice = self.t("剪贴板里的设备令牌已清除。",
                                             "Device token cleared from clipboard.").to_string();
                    } else if readable {
                        self.notice = self.t(
                            "剪贴板已是别的内容，未覆盖清除；设备令牌如还在剪贴板历史里请手动清。",
                            "Clipboard changed; not overwritten. Clear clipboard history manually if needed.").to_string();
                    } else {
                        self.notice = self.t(
                            "读不到剪贴板，未自动清除；请手动复制别的内容覆盖设备令牌。",
                            "Could not read clipboard; copy something else to overwrite the token.").to_string();
                    }
                    self.clipboard_clear_pending = false;
                    self.token_copied = false;
                    self.token_copied_at = 0;
                    self.clipboard_token.clear();
                }
                TaskEvent::ClipboardVerify(read) => {
                    self.token_copy_pending = false;
                    let verified = read.as_deref()
                        .map(|t| t.trim_end_matches(['\r', '\n'])
                            == self.device_token)
                        .unwrap_or(false);
                    if verified {
                        self.token_copied = true;
                        self.token_copied_at = now_unix();
                        self.notice = if self.pending_expiry.is_some() {
                            self.t("设备令牌已复制并读回验证，请安全保存。点「继续」后将处理已失效的登录。注意剪贴板历史/云剪贴板可能留副本，请手动清。",
                                   "Token copied and verified. Clipboard history may keep a copy; clear it manually.")
                                .to_string()
                        } else {
                            self.t("设备令牌已复制并读回验证，60 秒后自动清当前剪贴板。注意剪贴板历史/云剪贴板可能留副本，自动清除管不到，请手动清。",
                                   "Token copied and verified; current clipboard clears in 60 seconds. Clipboard history may keep a copy; clear it manually.")
                                .to_string()
                        };
                    } else {
                        self.token_copied = false;
                        self.token_copied_at = 0;
                        self.notice = self.t(
                            "复制后读回验证没通过（剪贴板可能被占用或读不到），令牌仍显示在上面，不要点继续。请重新复制，或手动抄下保存后点「我已手动保存令牌」。",
                            "Copy could not be verified; the token is still shown. Copy again, or save it manually and confirm.")
                            .to_string();
                    }
                }
                TaskEvent::DeviceTokenRevoked(r, tail) => {
                    self.revoke_inflight = false;
                    self.revoke_confirm_udid = None;
                    match r {
                        Ok(true) => {
                            self.notice = format!(
                                "{}（…{tail}）",
                                self.t(
                                    "设备令牌已撤销，旧令牌立即失效；手机需重新接入/恢复后生成新令牌",
                                    "Device token revoked; the old token is invalid now. Re-onboard the phone to issue a new one"));
                            self.refresh_status();
                        }
                        Ok(false) => {
                            self.notice = format!(
                                "{}（…{tail}）",
                                self.t(
                                    "这台设备没有活跃的设备令牌可撤销",
                                    "No active device token to revoke for this device"));
                            self.refresh_status();
                        }
                        Err(e) => {
                            // 撤销失败不清登录态（管理员失效走
                            // 统一过期门控），主页可重试。
                            let msg = e.message.clone();
                            if e.is_admin_unauthorized() {
                                self.handle_terminal_error(&e, None);
                            } else {
                                self.error = msg;
                            }
                        }
                    }
                }
                TaskEvent::AdminOverviewLoaded(r) => {
                    self.admin_loading = false;
                    match r {
                        Ok(overview) => {
                            if let Some(offset) =
                                overview.server_time_offset_secs {
                                self.server_time_offset_secs = offset;
                            }
                            self.must_change_password =
                                overview.must_change_password;
                            // Anisette 编辑框只在空时回填，不覆盖
                            // 用户正在改的内容。
                            if self.admin_anisette_input.is_empty() {
                                if let Some(url) = &overview.anisette_url {
                                    self.admin_anisette_input = url.clone();
                                }
                            }
                            self.admin = Some(overview);
                            self.admin_error.clear();
                        }
                        Err(e) => {
                            if !self.handle_unauthorized(&e) {
                                self.admin_error = e.message.clone();
                            }
                        }
                    }
                }
                TaskEvent::AdminActionDone(r) => {
                    self.admin_action_inflight = false;
                    match r {
                        Ok(msg) => {
                            // 破坏性操作成功：关弹窗、清复核密码。
                            self.admin_confirm = None;
                            self.admin_recheck.clear();
                            self.admin_confirm_error.clear();
                            self.notice = msg;
                            self.load_admin_overview();
                            self.refresh_status();
                        }
                        Err(e) => {
                            // 密码复核错/缺密码/初始密码：不清登录，
                            // 弹窗留着改密码重试，密码框清掉。
                            let recheck_failed = matches!(
                                e.code.as_deref(),
                                Some("admin_password_wrong"
                                    | "admin_login_required"
                                    | "password_change_required"));
                            if recheck_failed
                                && self.admin_confirm.is_some() {
                                self.admin_confirm_error =
                                    e.message.clone();
                                self.admin_recheck.clear();
                            } else if !self.handle_unauthorized(&e) {
                                self.error = e.message.clone();
                                self.admin_recheck.clear();
                                // 状态可能已变（409 等）：重拉对账。
                                self.load_admin_overview();
                            }
                        }
                    }
                }
                TaskEvent::Panic(msg) => {
                    // SB-HLP-06：后台 panic 转失败，只复位本槽
                    // 占用；并行槽 panic 不清不可取消步 busy、
                    // 不动令牌展示保护，只清自身 inflight 并提示。
                    match event_slot {
                        TaskSlot::Clipboard => {
                            self.clipboard_check_inflight = false;
                            self.token_copy_pending = false;
                        }
                        TaskSlot::Transport => {
                            self.transport_inflight = false;
                            self.transport_pending = None;
                            self.transport = self.transport_confirmed;
                        }
                        TaskSlot::Backup => {
                            self.backup_ack_inflight = false;
                        }
                        TaskSlot::Revoke => {
                            self.revoke_inflight = false;
                        }
                        TaskSlot::Admin => {
                            self.admin_loading = false;
                            self.admin_action_inflight = false;
                        }
                        TaskSlot::Wizard => {
                            self.background_device = false;
                        }
                        _ => {}
                    }
                    if panic_resets_busy(event_slot, self.busy_kind) {
                        self.fail(msg, None);
                    } else {
                        self.notice = msg;
                    }
                }
                // Tagged 已在上面拆包，这里不会到。
                TaskEvent::Tagged(_, _) => {}
            }
            // 统一安全点：每个事件处理完检查一次。不可取消
            // 终局/令牌落地转展示等状态迁移都在上面完成，
            // 这里只在真正安全时应用 pending，且只应用一次；
            // Sign 成功转 Install、签发成功转展示仍受保护，
            // 不会在中途清退。
            self.apply_pending_expiry_if_safe();
        }
    }

    /// 服务端存的传输模式为准（小助手下发、手机读 /status）：
    /// 与本地不同就同步本地显示并存配置，不再两端各判一套。
    fn apply_server_transport(&mut self, status: &StatusInfo) {
        if let Some(t) = &status.transport {
            let mode = TransportMode::from_str(t);
            self.transport_confirmed = mode;
            if mode != self.transport {
                self.transport = mode;
                let _ = self.persist();
            }
        }
    }

    /// 预检用的免费名额真值：优先本次检测的设备侧实测，
    /// 其次服务端存档里这台设备（UDID 精确匹配）的上报值；
    /// 都没有才是未知。绝不拿别的设备的数凑。
    fn effective_free_slots(&self) -> Option<u32> {
        if let Some(used) = self.detected_free_slots {
            return Some(used);
        }
        let st = self.status.as_ref()?;
        st.devices.iter()
            .find(|d| !d.udid.is_empty()
                && d.udid.eq_ignore_ascii_case(&self.expected_udid))
            .and_then(|d| d.free_slots_used)
            .map(|n| n.clamp(0, 99) as u32)
    }

    fn preflight(&self) -> crate::preflight::PreflightResult {
        let sb_installed = self.detected_sb_installed || self.status.as_ref().map(|st| {
            let any_full = st.devices.iter().any(|d| !d.udid.is_empty());
            if any_full {
                st.devices.iter().any(|d| device_matches_expected(
                    &d.udid, &d.udid_tail,
                    &self.expected_udid, &self.device_tail, true))
            } else {
                let tails: Vec<&str> = st.devices.iter()
                    .map(|d| d.udid_tail.as_str()).collect();
                tail_match_is_unique(&tails, &self.device_tail)
            }
        }).unwrap_or(false);
        run_preflight(&PreflightInput {
            ios_version: self.detected_ios,
            ios_detected_unknown: !self.expected_udid.is_empty()
                && self.detected_ios.is_none(),
            ios_unknown_confirmed: self.ios_unknown_confirmed,
            developer_mode: self.preflight_dev_mode,
            free_slots_used: self.effective_free_slots(),
            sb_installed,
            free_slot_confirmed: self.preflight_free_confirm,
            cert_count: self.status.as_ref().and_then(|s| s.cert_count)
                .map(|n| n.clamp(0, 99) as u32),
            cert_limit: self.status.as_ref().and_then(|s| s.cert_limit)
                .map(|n| n.clamp(0, 99) as u32),
            english: self.english,
        })
    }

    fn decide_after_upload(&mut self) {
        self.busy = false;
        self.busy_kind = BusyKind::None;
        // 待处理过期未应用前不决定注册/Apple 登录走向。
        if self.expiry_blocks_new_action() {
            return;
        }
        if status_is_fresh(self.status_fresh_at_unix, now_unix())
            && self.status.as_ref().map(|s| s.apple_id_logged_in).unwrap_or(false) {
            self.start_register();
        } else {
            if self.status.as_ref().map(|s| s.session_missing).unwrap_or(false) {
                self.notice = self.t(
                    "服务器有账号记录但登录会话已丢失，请重新登录 Apple ID。",
                    "Account exists but its session is missing; sign in again.",
                ).to_string();
            }
            self.wiz = WizStep::AppleLogin;
            // 服务端 apple_id 是脱敏值，不预填进输入框。
            if self.apple_id.is_empty() {
                if let Some(id) = self.status.as_ref().and_then(|s| s.apple_id.clone()) {
                    if id.contains('@')
                        && !id.chars().any(|c| "*•…".contains(c)) {
                        self.apple_id = id;
                    }
                }
            }
        }
    }

    /// 收尾真验证：状态里 Apple 已登录 + 本设备配对类型符合传输模式。
    fn verify_finish(&mut self) {
        // 完整 UDID 精确匹配优先（SB-X-11）；旧服务端只有
        // 尾号时尾号必须唯一，多台同尾号不算验证通过。
        let ok = self.status.as_ref().map(|st| {
            if !st.apple_id_logged_in { return false; }
            let any_full = st.devices.iter().any(|d| !d.udid.is_empty());
            let matches: Vec<_> = st.devices.iter()
                .filter(|d| device_matches_expected(
                    &d.udid, &d.udid_tail,
                    &self.expected_udid, &self.device_tail, any_full))
                .collect();
            let dev = if matches.len() == 1 { matches.first().copied() } else { None };
            match dev {
                None => false,
                Some(d) => match self.transport_confirmed {
                    TransportMode::DirectOnly => d.pairing_types.iter().any(|p| p == "lockdown"),
                    TransportMode::LoopbackOnly => d.pairing_types.iter().any(|p| p == "rppairing"),
                    TransportMode::Auto => d.pairing_types.iter().any(|p| p == "lockdown")
                        && d.pairing_types.iter().any(|p| p == "rppairing"),
                },
            }
        }).unwrap_or(false);
        self.finish_checked[3] = ok;
        self.notice = if ok {
            self.t("验证通过：服务器状态确认 Apple ID 已登录、本设备配对齐全。手机上再手动刷新一次确认。",
                   "Verified: Apple ID signed in and this device pairing is present. Refresh once on the phone too.")
                .to_string()
        } else {
            self.t("验证未通过：服务器状态里 Apple ID 未登录或本设备配对不全。打开 SideBridge 手动刷新，确认服务器模式与地址后再验证。",
                   "Not verified yet: check server mode/address in SideBridge, refresh manually, then verify again.")
                .to_string()
        };
    }

    /// 传输模式串行队列：一次只发一个，后点的排队；成功回读服务端。
    fn request_transport(&mut self, mode: TransportMode) {
        // 待处理过期期间不发起新的管理员动作（含排队）。
        if self.expiry_blocks_new_action() {
            self.transport = self.transport_confirmed;
            return;
        }
        self.transport = mode;
        if self.transport_inflight {
            self.transport_pending = Some(mode);
            self.notice = self.t("传输模式切换已排队，等上一个下发完成。",
                                 "Transport change queued.").to_string();
            return;
        }
        let Some(api) = self.api_or_fail() else {
            self.transport = self.transport_confirmed;
            return;
        };
        self.transport_inflight = true;
        self.transport_seq += 1;
        let seq = self.transport_seq;
        let value = mode.as_str().to_string();
        self.spawn_task(TaskKind::Home, TaskSlot::Transport, async move {
            let r = async {
                api.set_transport(&value).await?;
                // 回读服务端存的模式为准。
                let st = api.status().await?;
                Ok::<String, ApiError>(st.transport.unwrap_or(value))
            }.await;
            TaskEvent::TransportDone(r, seq, mode)
        });
    }

    fn enter_home(&mut self, status: StatusInfo) {
        if let Some(offset) = status.server_time_offset_secs {
            self.server_time_offset_secs = offset;
        }
        self.must_change_password = status.must_change_password;
        self.apply_server_transport(&status);
        self.busy = false;
        self.busy_kind = BusyKind::None;
        self.error.clear();
        self.status = Some(status);
        self.clear_admin_data();
        self.screen = Screen::Home;
        self.maybe_check_update();
    }

    /// 每天最多查一次 GitHub 最新版；查不到安静不打扰。
    fn maybe_check_update(&mut self) {
        let now = now_unix();
        let last = if self.last_update_check_unix > 0 {
            Some(self.last_update_check_unix)
        } else {
            None
        };
        if !should_check(last, now) {
            return;
        }
        // 先记尝试时间：查不到也不每次进主页都打 GitHub。
        self.last_update_check_unix = now;
        let _ = self.persist();
        self.spawn_task(TaskKind::Home, TaskSlot::Update, async move {
            let status = async {
                let client = http_client().ok()?;
                let mut resp = client
                    .get("https://api.github.com/repos/waylon1662/sidebridge/releases/latest")
                    .header("User-Agent", "SideBridge-BridgeHelper")
                    .timeout(std::time::Duration::from_secs(15))
                    .send().await.ok()?;
                if !resp.status().is_success() {
                    return None;
                }
                if resp.content_length().map(|n| n > 256 * 1024).unwrap_or(false) {
                    return None;
                }
                // chunked 响应也限长读，不先整包进内存再查。
                let mut buf: Vec<u8> = Vec::new();
                loop {
                    match resp.chunk().await {
                        Ok(Some(chunk)) => {
                            if buf.len() + chunk.len() > 256 * 1024 { return None; }
                            buf.extend_from_slice(&chunk);
                        }
                        Ok(None) => break,
                        Err(_) => return None,
                    }
                }
                let text = String::from_utf8_lossy(&buf).to_string();
                let body: serde_json::Value = serde_json::from_str(&text).ok()?;
                Some(parse_latest_release(&body, env!("CARGO_PKG_VERSION")))
            }.await.unwrap_or(UpdateStatus::Unknown);
            TaskEvent::UpdateChecked(status)
        });
    }

    fn on_apple_result(
        &mut self,
        r: std::result::Result<AppleLoginResult, ApiError>,
        from_2fa: bool,
    ) {
        match r {
            Ok(res) => {
                // 终局进度也留着：失败时界面显示最后一次重试次数/身份，
                // 不只在 busy 期间闪一下就没了。
                if res.retry_attempt.is_some()
                    || res.progress_message.is_some()
                    || !res.retry_history.is_empty()
                    || res.error.is_some()
                {
                    self.apple_retry = Some(res.clone());
                }
                if !res.login_key.is_empty() {
                    self.login_key = res.login_key.clone();
                }
                if res.done {
                    self.apple_password.clear();
                    self.twofa_code.clear();
                    self.login_key.clear();
                    self.refresh_status_wizard();
                    self.start_register();
                } else if res.needs_2fa {
                    self.busy = false;
                    self.busy_kind = BusyKind::None;
                    self.apple_password.clear();
                    // X-P2-3：按 prompt 对象给准确指引——短信
                    // 发到哪个尾号、unknown 时须换方式，不再
                    // 一律说「受信任设备查看」误导短信用户。
                    self.apple_prompt = res.prompt.clone().unwrap_or_else(|| {
                        if res.twofa_unknown {
                            self.t(
                                "上一种验证方式失败，请改用下方按钮换一种方式接收验证码",
                                "The last method failed; use a button below to receive the code another way.",
                            ).to_string()
                        } else if res.twofa_sms {
                            let tail = res.twofa_numbers.iter()
                                .find(|n| Some(n.id) == res.twofa_selected_number_id)
                                .map(|n| n.last_two_digits.clone())
                                .filter(|t| !t.is_empty());
                            match tail {
                                Some(t) => format!(
                                    "验证码已通过短信发到尾号 {t} 的号码，请输入短信里的 6 位数字"),
                                None => self.t(
                                    "验证码已通过短信发送，请输入短信里的 6 位数字",
                                    "The code was sent by SMS; enter the 6 digits from the text message.",
                                ).to_string(),
                            }
                        } else {
                            self.t(
                                "请在受信任设备上查看验证码并输入",
                                "Enter the verification code from a trusted device.",
                            ).to_string()
                        }
                    });
                    let prompt_error = res.error.clone();
                    self.apple_twofa = Some(res);
                    if let Some(err) = prompt_error {
                        self.error = err;
                    }
                    self.wiz = WizStep::Apple2fa;
                    self.pct = self.pct.max(0.5);
                } else if res.retrying && res.error.is_none() {
                    self.apple_password.clear();
                    self.twofa_code.clear();
                    self.apple_retry = Some(res);
                    self.fail(
                        self.t(
                            "服务器仍在自动重试，请稍等一会儿再点登录查看，不要反复点",
                            "The server is still retrying; wait a bit before checking again.",
                        )
                        .to_string(),
                        None,
                    );
                } else if let Some(err) = res.error {
                    self.apple_password.clear();
                    // 验证码错等：留在当前步，改完可重试（loginKey 保留）。
                    self.wiz = if from_2fa {
                        WizStep::Apple2fa
                    } else {
                        WizStep::AppleLogin
                    };
                    self.fail(err, None);
                } else {
                    self.apple_password.clear();
                    self.twofa_code.clear();
                    self.fail(
                        self.t(
                            "Apple ID 登录未完成，请重试",
                            "Apple ID sign-in did not finish. Try again.",
                        )
                        .to_string(),
                        None,
                    );
                }
            }
            Err(e) => {
                self.apple_password.clear();
                self.twofa_code.clear();
                self.handle_terminal_error(&e, None);
            }
        }
    }

    // ---- 动作（后台任务）----

    fn start_login(&mut self) {
        let server = match validate_server(&self.server) {
            Ok(s) => s,
            Err(e) => { self.error = format!("{e:#}"); return; }
        };
        if self.admin_password.is_empty() {
            self.error = self.t("请输入管理员密码", "Enter the admin password.").to_string();
            return;
        }
        self.server = server.clone();
        self.notice.clear();
        self.set_busy_kind(BusyKind::Login, "登录服务器中…", "Signing in…");
        let password = std::mem::take(&mut self.admin_password);
        self.spawn_task(TaskKind::Auth, TaskSlot::Auth, async move {
            let r = async {
                let api = Api::new(&server, None)?;
                let (token, expires, must_change_password,
                     server_time_offset_secs) =
                    api.login(&password).await?;
                // 令牌不在后台存：用户取消等待后结果丢弃，
                // 不能已落凭据库下次自动登录。drain 收到才存。
                let save_warning: Option<String> = None;
                let (status, status_error) =
                    match Api::new(&server, Some(token.clone())) {
                        Ok(a) => match a.status().await {
                            Ok(st) => (Some(st), None),
                            Err(e) => (None, Some(e.message)),
                        },
                        Err(e) => (None, Some(e.message)),
                    };
                Ok::<_, ApiError>(LoginOutcome {
                    server, token, expires, status, status_error,
                    save_warning, must_change_password,
                    server_time_offset_secs,
                })
            }.await;
            TaskEvent::Login(r)
        });
    }

    fn start_reconnect(&mut self) {
        // 每次用存令牌前查本地过期，走统一门控
        // （连接页无受保护状态，立即应用，行为不变）。
        if self.token_expired_local() {
            self.request_auth_expiry(ExpiryKind::LocalExpired);
            return;
        }
        let Some(token) = self.saved_token.clone() else { return };
        match validate_server(&self.server) {
            Ok(s) => self.server = s,
            Err(e) => { self.error = format!("{e:#}"); return; }
        }
        if self.server != self.remembered_server {
            self.error = self.t(
                "记住的登录态属于另一台服务器，请输密码登录这台（旧登录态会被吊销清除）",
                "Remembered sign-in belongs to another server; sign in with password.")
                .to_string();
            return;
        }
        self.notice.clear();
        self.error.clear();
        self.screen = Screen::Connecting;
        match Api::new(&self.server, Some(token)) {
            Ok(api) => self.spawn_task(TaskKind::Auth, TaskSlot::Auth, async move {
                TaskEvent::AutoLogin(api.status().await)
            }),
            Err(e) => { self.screen = Screen::Connect; self.error = e.message; }
        }
    }

    fn logout_forget(&mut self) {
        if self.logout_pending { return; }
        let Some(api) = self.api_or_fail() else { return };
        self.logout_pending = true;
        self.set_busy_kind(BusyKind::Login, "退出并吊销令牌中…", "Signing out…");
        // 等吊销完成（或失败明说）再清本地，不用游离线程赌关应用前发完。
        self.spawn_task(TaskKind::Auth, TaskSlot::Auth, async move {
            TaskEvent::LogoutDone(api.logout().await)
        });
    }

    /// SB-X-11：二次确认后撤销设备令牌（管理员通道）。
    /// 完整 UDID 只在内存传递，界面只显示尾号。
    fn start_revoke_device_token(&mut self, udid: String, tail: String) {
        if self.expiry_blocks_new_action() || self.revoke_inflight {
            return;
        }
        let Some(api) = self.api_or_fail() else { return };
        self.revoke_inflight = true;
        self.spawn_task(TaskKind::Home, TaskSlot::Revoke, async move {
            let r = api.revoke_device_token(&udid).await;
            TaskEvent::DeviceTokenRevoked(r, tail)
        });
    }

    /// 清管理缓存（退出/过期/进主页换服务器时）：不把
    /// 上一台服务器的设备/账号/应用留给下一台；复核
    /// 密码与弹窗一并清。
    fn clear_admin_data(&mut self) {
        self.admin = None;
        self.admin_loading = false;
        self.admin_error.clear();
        self.admin_action_inflight = false;
        self.admin_confirm = None;
        self.admin_recheck.clear();
        self.admin_confirm_error.clear();
        self.admin_ip_inputs.clear();
        self.admin_anisette_input.clear();
    }

    /// 拉管理概览（P0）。待处理过期/本地过期不发注定
    /// 401 的请求，与 refresh_status 同口径。
    fn load_admin_overview(&mut self) {
        if self.admin_token.is_none()
            || self.pending_expiry.is_some()
            || self.admin_loading
            || self.admin_action_inflight
        {
            return;
        }
        if self.token_expired_local() {
            self.request_auth_expiry(ExpiryKind::LocalExpired);
            return;
        }
        let Ok(api) = self.api() else { return };
        self.admin_loading = true;
        self.spawn_task(TaskKind::Home, TaskSlot::Admin, async move {
            TaskEvent::AdminOverviewLoaded(api.admin_overview().await)
        });
    }

    /// 管理操作统一派发（P1/破坏性共用 Admin 槽：同槽
    /// 只认最新，操作回来后重拉概览对账）。
    fn start_admin_action<F>(&mut self, fut: F)
    where
        F: std::future::Future<
                Output = std::result::Result<String, ApiError>,
            > + Send
            + 'static,
    {
        if self.expiry_blocks_new_action()
            || self.admin_action_inflight
        {
            return;
        }
        self.admin_action_inflight = true;
        // 同槽派发使在飞的概览加载作废，加载标志一并复位，
        // 操作回来重拉，不卡死在「加载中」。
        self.admin_loading = false;
        self.error.clear();
        self.spawn_task(TaskKind::Home, TaskSlot::Admin, async move {
            TaskEvent::AdminActionDone(fut.await)
        });
    }

    /// 主页来源刷新：结果只更新状态缓存，不推进向导。
    fn refresh_status(&mut self) {
        self.refresh_status_origin(TaskOrigin::Home);
    }
    /// 向导来源刷新：结果绑当前 wizard_gen 决定注册/
    /// 收尾验证；取消/重置后迟到结果不推进（SB-HLP-04）。
    fn refresh_status_wizard(&mut self) {
        self.refresh_status_origin(TaskOrigin::Wizard);
    }
    fn refresh_status_origin(&mut self, origin: TaskOrigin) {
        if self.admin_token.is_none() { return; }
        // 待处理过期期间不发注定 401 的请求，也不借刷新
        // 绕过门控清退（HIST-06）；安全点统一应用。
        if self.pending_expiry.is_some() {
            return;
        }
        // 本地过期走统一门控：受保护只记 pending，
        // 不清令牌/不重置向导（展示期同样受保护）。
        if self.token_expired_local() {
            self.request_auth_expiry(ExpiryKind::LocalExpired);
            return;
        }
        let Ok(api) = self.api() else { return };
        self.spawn_task_origin(TaskKind::Home, TaskSlot::Status, origin, async move {
            TaskEvent::StatusRefreshed(api.status().await)
        });
    }

    fn reset_wizard(&mut self) {
        // 注意：不清 pending_expiry。待处理过期只能由
        // 安全点应用或重新登录作废，重置向导本身不能
        // 把它吞掉（否则失效令牌会被继续使用）。
        self.wizard_gen += 1;
        self.task_seq += 1;
        set_gui_gen(self.task_seq);
        self.poll_gen.fetch_add(1, Ordering::SeqCst);
        self.apple_retry = None;
        self.wiz = WizStep::Plug;
        self.device_tail.clear();
        self.expected_udid.clear();
        self.imported_pairing = None;
        self.imported_paths = (String::new(), String::new());
        self.detected_ios = None;
        self.detected_free_slots = None;
        self.detected_sb_installed = false;
        self.preflight_dev_mode = false;
        self.preflight_free_confirm = false;
        self.finish_checked = [false; 4];
        self.finish_verify_pending = false;
        self.status_fresh_at_unix = 0;
        self.awaiting_upload_status = false;
        self.pending_detect_gen = None;
        self.session = None;
        self.session_udid.clear();
        self.ios_unknown_confirmed = false;
        self.pairing = None;
        self.helper_token = None;
        self.apple_password.clear();
        // reset 前 abort 未完成的 Apple 登录（SB-HLP-20）：
        // 2FA 步取消/过期/退出都不留服务端孤儿会话。
        // 管理员令牌已清的路径 abort 可能被拒，服务端会话
        // 仍会自行过期；能发就发，不假装已确认。
        if !self.login_key.is_empty() {
            let login_key = std::mem::take(&mut self.login_key);
            if let Ok(api) = self.api() {
                self.spawn_detached(async move { let _ = api.apple_login_abort(&login_key).await; });
            }
        }
        self.apple_prompt.clear();
        self.apple_twofa = None;
        self.twofa_code.clear();
        if self.token_copied { self.clipboard_clear_pending = true; }
        self.device_token.clear();
        self.token_copied = false;
        self.token_copied_at = 0;
        self.token_copy_pending = false;
        self.revoke_confirm_udid = None;
        self.cert = None;
        self.cert_risk_checked = false;
        self.cert_checked_at = 0;
        self.sign_baseline = None;
        // 恢复确认只对本轮向导+这台设备有效，重置即失效。
        self.recovery_confirmed_udid.clear();
        self.recovery_device_name.clear();
        self.pct = 0.0;
        self.stage_pct = None;
        self.status_line.clear();
        self.log.clear();
        self.error.clear();
        self.retry = None;
        self.busy = false;
        self.busy_kind = BusyKind::None;
    }

    fn start_wizard(&mut self) {
        if self.background_device {
            self.notice = self.t(
                "上一次设备检测还在后台跑，等它回来再开始向导，避免抢同一台设备。",
                "Previous device detection is still running; wait before starting.")
                .to_string();
            return;
        }
        if self.busy_kind.non_cancellable() && self.busy {
            self.notice = self.t(
                "后台令牌签发/上传/签名/安装还在跑，不能开新向导。",
                "Background token issuance/upload/sign/install is running; cannot start a new wizard.")
                .to_string();
            return;
        }
        // 待处理过期先在安全点应用，不能带着失效令牌开
        // 新向导与旧任务并发抢设备。
        if self.expiry_blocks_new_action() {
            return;
        }
        self.reset_wizard();
        self.notice.clear();
        self.pct = 0.05;
        self.screen = Screen::Wizard;
        // 进向导先刷新状态，不用主页旧状态决定跳过 Apple 登录。
        self.refresh_status_wizard();
    }

    /// 状态里是否已有这台设备：完整 UDID 精确匹配优先
    /// （SB-X-11），旧服务端只有尾号时按尾号预检。最终以
    /// 服务端 pairing_device_known 为准，恢复授权绑定完整
    /// UDID+管理员令牌。返回 Some(设备名) 表示已知设备。
    fn known_device_match(&self) -> Option<String> {
        if self.device_tail.is_empty() && self.expected_udid.is_empty() {
            return None;
        }
        let status = self.status.as_ref()?;
        let any_full = status.devices.iter().any(|d| !d.udid.is_empty());
        let matches: Vec<_> = status
            .devices.iter()
            .filter(|d| device_matches_expected(
                &d.udid, &d.udid_tail,
                &self.expected_udid, &self.device_tail, any_full))
            .collect();
        if matches.is_empty() {
            None
        } else if matches.len() == 1 {
            Some(matches[0].name.clone())
        } else {
            Some(String::new())
        }
    }

    /// 进入已知设备恢复确认步（SB-X-01）：明确说明将撤销
    /// 旧令牌，用户确认前绝不带恢复标志上传。
    fn enter_recovery_confirm(&mut self) {
        self.busy = false;
        self.busy_kind = BusyKind::None;
        self.retry = None;
        self.error.clear();
        if self.expected_udid.is_empty() {
            self.wiz = WizStep::Plug;
            self.error = self.t(
                "服务器说这台设备已登记，但本地还没锁定设备。请先插线检测设备，再走已知设备恢复。",
                "Server says this device is registered, but no device is locked locally. Detect the device first.")
                .to_string();
            return;
        }
        if let Some(name) = self.known_device_match() {
            if !name.is_empty() {
                self.recovery_device_name = name;
            }
        }
        self.wiz = WizStep::RecoverConfirm;
        self.notice = self.t(
            "检测到这台设备已在服务器登记。继续前请确认恢复：旧设备令牌将被撤销。",
            "This device is already registered on the server. Confirm recovery to revoke the old device token.")
            .to_string();
    }

    /// 用户确认恢复：确认绑定当前 UDID，随后强制 USB
    /// 实连复检（复用现有设备检测）确认还是这台设备，
    /// 检测通过后 start_upload 才带恢复标志上传；换了
    /// 设备则确认自动失效、重新走检测/确认。
    fn confirm_recovery(&mut self) {
        if self.expiry_blocks_new_action() {
            return;
        }
        if self.admin_token.is_none() {
            self.error = self.t(
                "已知设备恢复需要管理员登录。配对码不能覆盖已登记设备，请先重新登录管理员。",
                "Known-device recovery requires admin sign-in. A pairing code cannot overwrite a registered device.")
                .to_string();
            return;
        }
        if self.expected_udid.is_empty() {
            self.wiz = WizStep::Plug;
            self.error = self.t(
                "还没锁定设备，请先插线检测设备。",
                "No device locked yet. Detect the device first.")
                .to_string();
            return;
        }
        self.recovery_confirmed_udid = self.expected_udid.clone();
        self.error.clear();
        self.wiz = WizStep::Plug;
        self.notice = self.t(
            "已确认恢复。正在 USB 实连复检设备，确认无误后上传并撤销旧令牌…",
            "Recovery confirmed. Re-checking the USB device before uploading…")
            .to_string();
        self.spawn_detect();
    }

    /// 导入意图未满足时拦下（SB-HLP-10）：填了路径没校验
    /// 就点继续，不能绕过导入改走重新生成。
    fn import_intent_blocked(&mut self) -> bool {
        if import_intent_satisfied(
            &self.import_lockdown_path, &self.import_rp_path,
            self.imported_pairing.is_some()) {
            return false;
        }
        self.notice = self.t(
            "已填导入配对路径但还没校验通过：先点「校验并采用导入配对」，或清空两个路径再重新生成配对。已停止，未改走重新生成。",
            "Import paths are filled but not validated: validate the imported pairing first, or clear both paths to generate a new pairing.")
            .to_string();
        true
    }

    fn start_detect(&mut self) {
        // 已检测后点「继续上传」走这里：导入未校验先拦。
        if !self.expected_udid.is_empty()
            && self.import_intent_blocked() {
            return;
        }
        if self.background_device {
            self.notice = self.t(
                "上一次检测还在后台跑，等它回来再检测。",
                "Previous detection is still running.").to_string();
            return;
        }
        // 已检测且预检通过时按钮是「继续上传」，不重复检测。
        if !self.expected_udid.is_empty() && self.preflight().can_continue() {
            self.start_upload();
            return;
        }
        self.spawn_detect();
    }

    /// 派 USB 设备检测（现有检测机制，恢复复检共用）。
    fn spawn_detect(&mut self) {
        if self.background_device {
            self.notice = self.t(
                "上一次检测还在后台跑，等它回来再检测。",
                "Previous detection is still running.").to_string();
            return;
        }
        self.set_busy_kind(BusyKind::Detect, "检测设备中…", "Detecting device…");
        self.detect_seq += 1;
        let gen = self.detect_seq;
        self.pending_detect_gen = Some(gen);
        let tx = self.tx.clone();
        std::thread::spawn(move || {
            let r = std::panic::catch_unwind(
                std::panic::AssertUnwindSafe(|| block_on(detect_device())))
                .unwrap_or_else(|_| Err(anyhow::anyhow!(
                    "设备检测异常中断（后台线程 panic），请重插数据线后重试")))
                .map_err(|e| redact_text(&format!("{e:#}")));
            let _ = tx.send(GuiEvent::Detected(gen, r));
        });
    }

    fn start_upload(&mut self) {
        if self.import_intent_blocked() {
            self.busy = false;
            self.busy_kind = BusyKind::None;
            return;
        }
        if self.expiry_blocks_new_action() {
            return;
        }
        // SB-X-01 预检：状态里已有这台设备且本轮未确认
        // 恢复，先进恢复确认步，不直接上传碰 409。
        // 状态过期漏检时，上传 409 还会进同一确认步。
        if !self.expected_udid.is_empty()
            && self.recovery_confirmed_udid != self.expected_udid
            && self.known_device_match().is_some() {
            self.enter_recovery_confirm();
            return;
        }
        let recover_known_device = !self.expected_udid.is_empty()
            && self.recovery_confirmed_udid == self.expected_udid
            && self.admin_token.is_some();
        self.wiz = WizStep::Upload;
        self.set_busy_kind(BusyKind::Upload,
            if recover_known_device {
                "恢复已知设备：建会话并上传双配对，旧令牌将被撤销…"
            } else {
                "建会话并上传双配对…"
            },
            if recover_known_device {
                "Recovering known device: uploading pairing, old token will be revoked…"
            } else {
                "Creating session and uploading pairing…"
            });
        let server = self.server.clone();
        let expected_udid = if self.expected_udid.is_empty() {
            None
        } else { Some(self.expected_udid.clone()) };
        let imported = self.imported_pairing.clone();
        let admin_token = self.admin_token.clone();
        // 重试复用同一会话（未过期且绑定同一设备），不每次新建
        // 留孤儿会话；session_udid/expected 任一为空都不复用，
        // 防跨设备复用旧会话。
        let corrected_now = self.corrected_now();
        let existing = self.session.clone()
            .filter(|s| {
                let now = corrected_now
                    + s.server_time_offset_secs
                        .unwrap_or(self.server_time_offset_secs)
                    - self.server_time_offset_secs;
                s.expires_at.map(|t| now < t).unwrap_or(true)
            })
            .filter(|_| !self.session_udid.is_empty()
                && !self.expected_udid.is_empty()
                && self.session_udid == self.expected_udid);
        if existing.is_none() {
            self.session = None;
            self.session_udid.clear();
        }
        if existing.is_none() {
            // 新会话不用旧会话的 helperToken 查状态/下载。
            self.helper_token = None;
        }
        self.spawn_task(TaskKind::Wizard, TaskSlot::Wizard, async move {
            let r = async {
                let api = Api::new(&server, admin_token.clone())
                    .map_err(|e| FlowError {
                        message: e.message,
                        session_invalid: false,
                        status: e.status,
                        code: e.code,
                    })?;
                let session = match existing {
                    Some(s) => s,
                    None => api.create_onboard_session().await
                        .map_err(|e| FlowError {
                            session_invalid: e.is_session_expired(),
                            message: e.message,
                            status: e.status,
                            code: e.code,
                        })?,
                };
                let auth = OnboardAuth {
                    admin_token,
                    onboard_token: Some(session.session_token.clone()),
                    helper_token: session.helper_token.clone(),
                    recover_known_device,
                    recover_udid: if recover_known_device { expected_udid.clone() } else { None },
                    // 实连验归属在 wizard_upload_pairing 内
                    // 完成生成/导入验证后才置 true。
                    device_ownership_verified: false,
                };
                let (pairing, helper_token) =
                    wizard_upload_pairing(&server, &session.code, &auth,
                        expected_udid.as_deref(), imported).await
                        .map_err(|e| FlowError {
                            message: redact_text(&e.message),
                            session_invalid: e.session_invalid,
                            status: e.status,
                            code: e.code,
                        })?;
                Ok::<_, FlowError>((session, pairing, helper_token))
            }.await;
            TaskEvent::UploadDone(r)
        });
    }

    fn start_apple_login(&mut self) {
        if self.expiry_blocks_new_action() { return; }
        if self.apple_id.trim().is_empty() || self.apple_password.is_empty() {
            self.error = self
                .t(
                    "请输入 Apple ID 和密码",
                    "Enter your Apple ID and password.",
                )
                .to_string();
            return;
        }
        self.apple_retry = None;
        // 重登先 abort 旧轮询：代次递增让旧 settle 自停、旧结果丢弃，
        // 旧 loginKey 通知服务端取消，避免两路轮询打架。
        let gen = self.poll_gen.fetch_add(1, Ordering::SeqCst) + 1;
        if !self.login_key.is_empty() {
            if let Ok(api) = self.api() {
                let old_key = std::mem::take(&mut self.login_key);
                self.spawn_detached(async move { let _ = api.apple_login_abort(&old_key).await; });
            }
        }
        let Some(api) = self.api_or_fail() else { return };
        self.set_busy_kind(BusyKind::Apple, "服务器正在自动重试（最长等 10 分钟），请稍等，不要反复点登录", "The server is retrying automatically; please wait and do not tap sign-in repeatedly");
        let apple_id = self.apple_id.trim().to_string();
        // 密码 take 走：busy 期间输入框不留明文。
        let password = std::mem::take(&mut self.apple_password);
        let progress_tx = self.task_tx.clone();
        let poll_gen = self.poll_gen.clone();
        self.spawn_task(TaskKind::Wizard, TaskSlot::Wizard, async move {
            let r = async {
                let res = api.apple_login(&apple_id, &password).await?;
                settle_apple(&api, res, &progress_tx, &poll_gen, gen).await
            }
            .await;
            TaskEvent::AppleLoginDone(r, gen)
        });
    }

    fn start_apple_2fa(&mut self) {
        if self.expiry_blocks_new_action() { return; }
        let code: String = self
            .twofa_code
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        if !(code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit())) {
            self.error = self.t("验证码是 6 位数字", "The code is 6 digits.").to_string();
            return;
        }
        if self.login_key.is_empty() {
            self.error = self.t(
                "登录会话已失效，请重新输入 Apple ID 和密码登录",
                "Sign-in session expired; sign in again.").to_string();
            return;
        }
        let gen = self.poll_gen.fetch_add(1, Ordering::SeqCst) + 1;
        let Some(api) = self.api_or_fail() else { return };
        self.set_busy_kind(BusyKind::Apple, "服务器正在自动重试（最长等 10 分钟），请稍等，不要反复点登录", "The server is retrying automatically; please wait and do not tap sign-in repeatedly");
        let login_key = self.login_key.clone();
        let progress_tx = self.task_tx.clone();
        let poll_gen = self.poll_gen.clone();
        self.spawn_task(TaskKind::Wizard, TaskSlot::Wizard, async move {
            let r = async {
                let res = api.apple_login_2fa(&login_key, &code).await?;
                settle_apple(&api, res, &progress_tx, &poll_gen, gen).await
            }
            .await;
            TaskEvent::Apple2faDone(r, gen)
        });
    }

    /// X-P2-3：重发/换方式接收验证码。结果仍走
    /// on_apple_result（needs_2fa 时刷新 prompt 与按钮）。
    fn start_apple_2fa_action(&mut self, action: &str, number_id: Option<i64>) {
        if self.expiry_blocks_new_action() { return; }
        if self.login_key.is_empty() {
            self.error = self.t(
                "登录会话已失效，请重新输入 Apple ID 和密码登录",
                "Sign-in session expired; sign in again.").to_string();
            return;
        }
        let gen = self.poll_gen.fetch_add(1, Ordering::SeqCst) + 1;
        let Some(api) = self.api_or_fail() else { return };
        self.set_busy_kind(BusyKind::Apple, "正在重新发送验证码…", "Resending the code…");
        let login_key = self.login_key.clone();
        let action = action.to_string();
        let progress_tx = self.task_tx.clone();
        let poll_gen = self.poll_gen.clone();
        self.spawn_task(TaskKind::Wizard, TaskSlot::Wizard, async move {
            let r = async {
                let res = api.apple_login_2fa_action(
                    &login_key, &action, number_id).await?;
                settle_apple(&api, res, &progress_tx, &poll_gen, gen).await
            }
            .await;
            TaskEvent::Apple2faDone(r, gen)
        });
    }

    fn abort_apple_login(&mut self) {
        // 代次递增：正在跑的 settle 轮询下一轮自停，结果丢弃。
        self.poll_gen.fetch_add(1, Ordering::SeqCst);
        self.task_seq += 1;
        self.busy = false;
        self.busy_kind = BusyKind::None;
        self.apple_retry = None;
        if !self.login_key.is_empty() {
            if let Ok(api) = self.api() {
                let login_key = self.login_key.clone();
                self.spawn_detached(async move { let _ = api.apple_login_abort(&login_key).await; });
            }
        }
        self.login_key.clear();
        self.apple_password.clear();
        self.twofa_code.clear();
        self.apple_prompt.clear();
        self.apple_twofa = None;
        self.error.clear();
        self.wiz = WizStep::AppleLogin;
    }

    fn session_token(&self) -> Option<String> {
        self.session.as_ref().map(|s| s.session_token.clone())
    }

    /// 向导会话丢失/过期统一提示，不静默无反应。
    fn session_token_or_fail(&mut self) -> Option<String> {
        // X-P3-8：用服务端时钟偏差校正本机 now，本机时钟
        // 偏快不提前判会话过期、偏慢不带着过期会话撞服务端。
        let offset = self.session.as_ref()
            .and_then(|s| s.server_time_offset_secs)
            .or_else(|| self.status.as_ref()
                .and_then(|st| st.server_time_offset_secs))
            .unwrap_or(self.server_time_offset_secs);
        let expired = self.session.as_ref()
            .and_then(|s| s.expires_at)
            .map(|t| now_unix() + offset >= t)
            .unwrap_or(false);
        if expired {
            self.session = None;
        }
        match self.session_token() {
            Some(t) => Some(t),
            None => {
                self.fail(
                    self.t(
                        "向导会话已失效或过期，请回主页重新开始向导（管理员登录还在）",
                        "Wizard session expired. Start the wizard again from Home.",
                    )
                    .to_string(),
                    None,
                );
                None
            }
        }
    }

    fn start_register(&mut self) {
        if self.expiry_blocks_new_action() { return; }
        let Some(session_token) = self.session_token_or_fail() else {
            return;
        };
        self.wiz = WizStep::Register;
        let Some(api) = self.api_or_fail() else { return };
        self.set_busy_kind(BusyKind::Register, "注册 team 中…", "Registering team…");
        self.spawn_task(TaskKind::Wizard, TaskSlot::Wizard, async move {
            TaskEvent::RegisterDone(api.register_team(&session_token).await)
        });
    }

    fn start_device_token(&mut self, confirm_rotate: bool) {
        if self.expiry_blocks_new_action() { return; }
        let Some(session_token) = self.session_token_or_fail() else {
            return;
        };
        self.wiz = WizStep::Register;
        let Some(api) = self.api_or_fail() else { return };
        self.set_busy_kind(BusyKind::DeviceToken, "生成设备令牌中…", "Generating device token…");
        self.spawn_task(TaskKind::Wizard, TaskSlot::Wizard, async move {
            TaskEvent::DeviceTokenDone(api.device_token(&session_token, confirm_rotate).await)
        });
    }

    fn start_cert(&mut self) {
        if self.expiry_blocks_new_action() { return; }
        let Some(session_token) = self.session_token_or_fail() else {
            return;
        };
        self.cert_risk_checked = false; // 重查清勾选
        self.wiz = WizStep::Cert;
        let Some(api) = self.api_or_fail() else { return };
        self.set_busy_kind(BusyKind::Cert, "查证书状态中…", "Checking certificate status…");
        self.spawn_task(TaskKind::Wizard, TaskSlot::Wizard, async move {
            TaskEvent::CertDone(api.cert_status(&session_token).await)
        });
    }

    fn start_sign(&mut self) {
        if self.expiry_blocks_new_action() { return; }
        let Some(session_token) = self.session_token_or_fail() else { return };
        if self.pairing.is_none() {
            self.fail(self.t("配对文件不在了，请回主页重新走一次向导",
                             "Pairing files are gone. Run the wizard again.").to_string(), None);
            return;
        }
        // 签名前查配对/证书新鲜度：证书结果超 2 分钟先重查。
        if self.cert.is_none() || now_unix() - self.cert_checked_at > 120 {
            self.notice = self.t("证书状态已过期，先重新查一遍再签名。",
                                 "Certificate status is stale; re-checking first.").to_string();
            self.start_cert();
            return;
        }
        self.wiz = WizStep::Signing;
        let Some(api) = self.api_or_fail() else { return };
        self.set_busy_kind(BusyKind::Sign, "签名中…", "Signing…");
        let server = self.server.clone();
        let auth = self.onboard_auth();
        self.spawn_task(TaskKind::Wizard, TaskSlot::Wizard, async move {
            // 签名前记旧签名标识，防下载重签残留旧包。
            let baseline = fetch_sign_identity(&server, &auth).await;
            let r = api.sign_sb(&session_token).await;
            TaskEvent::SignDone(r, baseline)
        });
    }

    fn start_install(&mut self, expect_signing: bool) {
        // 不设 expiry 门禁：这是签名终局的续接链，签名期
        // 暂存的过期要等安装终局才应用，中途拦截会丢安装。
        let Some(pairing) = self.pairing.take() else {
            self.fail(
                self.t(
                    "配对文件不在了，请回主页重新走一次向导",
                    "Pairing files are gone. Run the wizard again from Home.",
                )
                .to_string(),
                None,
            );
            return;
        };
        self.wiz = WizStep::Installing;
        self.set_busy_kind(BusyKind::Install,
            "等签名完成并安装中，手机别拔线…",
            "Waiting for signing and installing. Keep the cable connected…");
        let server = self.server.clone();
        let auth = self.onboard_auth();
        let baseline = self.sign_baseline.clone();
        self.spawn_task(TaskKind::Wizard, TaskSlot::Wizard, async move {
            let r = wait_download_install(&server, &auth, &pairing, false, expect_signing, baseline)
                .await
                .map_err(|e| redact_text(&format!("{e:#}")));
            TaskEvent::InstallDone(r, pairing)
        });
    }

    fn do_retry(&mut self, retry: Retry) {
        self.error.clear();
        match retry {
            Retry::Detect => {
                self.wiz = WizStep::Plug;
                self.start_detect();
            }
            Retry::Upload => self.start_upload(),
            Retry::Register => self.start_register(),
            Retry::DeviceToken => self.start_device_token(false),
            Retry::RotateDeviceToken => self.start_device_token(true),
            Retry::Cert => self.start_cert(),
            Retry::Sign => self.start_sign(),
            Retry::Install => self.start_install(false),
        }
    }
}

/// 登录/验证码响应是 Pending（服务端还在换身份重试）时，带
/// loginKey 轮询 status 到 done/needs2fa/error，每次把
/// loginProgress 回传界面实时显示。begin 约 2 秒返回
/// loginKey+Pending，status 本身最多等约 2 秒。
async fn settle_apple(
    api: &Api,
    mut res: AppleLoginResult,
    progress_tx: &Sender<TaskEvent>,
    poll_gen: &Arc<AtomicU64>,
    gen: u64,
) -> std::result::Result<AppleLoginResult, ApiError> {
    let mut failures = 0u32;
    // 墙钟上限 10 分钟（SB-HLP-19）：按轮数估算会被每轮
    // 15 秒慢响应拉长到约 50 分钟，与文案不符。
    let deadline = tokio::time::Instant::now()
        + std::time::Duration::from_secs(600);
    loop {
        if tokio::time::Instant::now() >= deadline {
            break;
        }
        if poll_gen.load(Ordering::SeqCst) != gen {
            // 已 abort/重登：旧轮询立即停；begin 刚返回的 loginKey
            // 也要通知服务端取消，不留孤儿登录会话。
            if !res.login_key.is_empty() {
                let _ = api.apple_login_abort(&res.login_key).await;
            }
            res.error = Some("已取消".into());
            return Ok(res);
        }
        // retrying 为准：服务端还在换身份重试时 error 只是进度，
        // 不能当终局；done/needs2fa 才是终局。
        if res.done || res.needs_2fa || (res.error.is_some() && !res.retrying) || res.login_key.is_empty() {
            // 终局进度回传一次，失败界面能显示最后次数/身份。
            let _ = progress_tx.send(TaskEvent::AppleLoginProgress(res.clone(), gen));
            return Ok(res);
        }
        let _ = progress_tx.send(TaskEvent::AppleLoginProgress(res.clone(), gen));
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        match api.apple_login_status(&res.login_key).await {
            Ok(st) => {
                failures = 0;
                res = st;
            }
            Err(e) => {
                if e.is_admin_unauthorized() || e.is_session_expired() {
                    return Err(e);
                }
                failures += 1;
                if failures >= 5 {
                    return Err(e);
                }
            }
        }
    }
    if res.error.is_none() && !res.done && !res.needs_2fa {
        res.error = Some(
            "Apple ID 登录等待超过 10 分钟已停止，请确认服务器状态后重试，不要反复点登录".into());
    }
    Ok(res)
}

fn spawn_tagged<F>(tx: Sender<TaskEvent>, tag: TaskTag, fut: F)
where F: std::future::Future<Output = TaskEvent> + Send + 'static {
    std::thread::spawn(move || {
        // SB-HLP-06：panic 转失败事件回传，busy 不永久卡死。
        // panic 原文可能带敏感串，只给固定中文文案。
        let ev = std::panic::catch_unwind(
            std::panic::AssertUnwindSafe(|| block_on(fut)))
            .unwrap_or_else(|_| TaskEvent::Panic(
                "后台任务异常中断，已停止等待。先刷新状态确认服务器/设备状态，再重试；不要盲目重复不可取消步骤。".into()));
        let _ = tx.send(TaskEvent::Tagged(tag, Box::new(ev)));
    });
}

/// 读系统剪贴板文本（清令牌前比对用）。egui 只有写没有读，
/// 走系统工具：macOS pbpaste、Windows PowerShell Get-Clipboard。
/// 读不到返回 None，调用方不盲清（防覆盖用户新复制的内容）。
/// 非 macOS/Windows 无工具，直接 None（独立 cfg 函数，
/// 不靠尾表达式 cfg 拼接）。
#[cfg(not(any(target_os = "macos", windows)))]
fn read_clipboard_text() -> Option<String> {
    None
}

#[cfg(any(target_os = "macos", windows))]
fn read_clipboard_text() -> Option<String> {
    // 后台阻塞线程调用（spawn_blocking）；子进程 2 秒超时杀掉。
    // stdout 由独立线程并发排空：先等退出再读，剪贴板 >64KiB
    // 时子进程写满管道阻塞、父进程等退出，互相死锁到超时。
    // 只保留前 64KiB+1 判超限，超出部分继续读丢弃排空，
    // 子进程能正常退出，大剪贴板快速判 None 不等满 2 秒。
    #[cfg(target_os = "macos")]
    let mut cmd = std::process::Command::new("pbpaste");
    #[cfg(windows)]
    let mut cmd = {
        let mut c = std::process::Command::new("powershell");
        c.args(["-NoProfile", "-NonInteractive", "-Command",
                "Get-Clipboard -Raw"]);
        c
    };
    use std::io::Read;
    const LIMIT: usize = 64 * 1024;
    cmd.stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null());
    let mut child = cmd.spawn().ok()?;
    let mut stdout = child.stdout.take()?;
    let (tx, rx) = std::sync::mpsc::channel::<Option<Vec<u8>>>();
    let reader = std::thread::spawn(move || {
        let mut kept: Vec<u8> = Vec::new();
        let mut buf = [0u8; 8192];
        let result = loop {
            match stdout.read(&mut buf) {
                Ok(0) => break Some(kept),
                Ok(n) => {
                    if kept.len() <= LIMIT {
                        let take = (LIMIT + 1 - kept.len()).min(n);
                        kept.extend_from_slice(&buf[..take]);
                    }
                    // 超限后继续读丢弃，只排空不留存。
                }
                Err(_) => break None,
            }
        };
        let _ = tx.send(result);
    });
    let deadline = std::time::Instant::now()
        + std::time::Duration::from_secs(2);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    // 子进程已退出/被杀，管道应 EOF；孙进程占着管道不放时
    // 不无限等读线程，超时判 None（读线程分离、限长排空）。
    let out = match rx.recv_timeout(std::time::Duration::from_millis(500)) {
        Ok(v) => { let _ = reader.join(); v }
        Err(_) => return None,
    };
    if !status.map(|s| s.success()).unwrap_or(false) { return None; }
    let out = out?;
    if out.len() > LIMIT { return None; }
    String::from_utf8(out).ok()
}

/// 导入配对文件限长读（后台线程）：先查大小、再限长读，
/// 大文件不整包进内存、不卡 UI。
fn read_pairing_file_capped(path: &str, kind: &str)
    -> std::result::Result<Vec<u8>, String> {
    use std::io::Read;
    let path = path.trim();
    if path.is_empty() {
        return Err(format!("请填 {kind} 配对文件路径"));
    }
    let meta = std::fs::metadata(path)
        .map_err(|e| format!("读 {kind} 配对文件失败：{e}"))?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > 1024 * 1024 {
        return Err(format!("{kind} 配对文件为空、过大（上限 1MB）或不是文件"));
    }
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(1024 * 1024 + 1).read_to_end(&mut bytes))
        .map_err(|e| format!("读 {kind} 配对文件失败：{e}"))?;
    if bytes.is_empty() || bytes.len() > 1024 * 1024 {
        return Err(format!("{kind} 配对文件为空或过大（上限 1MB）"));
    }
    Ok(bytes)
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if !self.centered_once {
            if let Some(cmd) = egui::ViewportCommand::center_on_screen(ctx) {
                ctx.send_viewport_cmd(cmd);
                self.centered_once = true;
            }
        }
        // SB-HLP-02：不可取消步/令牌未复制/吊销未发完时
        // 关窗先拦截确认，明说后果；空闲直接关。
        if !self.allow_close
            && ctx.input(|i| i.viewport().close_requested())
            && close_needs_confirm(
                self.busy, self.background_device,
                self.showing_fresh_device_token(), self.token_copied,
                self.detached_pending.load(Ordering::SeqCst)) {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.close_confirm = true;
        }
        self.drain();
        // 长开跨过期：每帧查本地过期，统一走门控——
        // 不可取消步/新令牌展示期只记 pending，不清退；
        // 已有清管理员的 pending 时不重复请求刷提示。
        let full_pending = self.pending_expiry.as_ref()
            .map(|p| p.kind.clears_admin()).unwrap_or(false);
        if self.admin_token.is_some() && self.token_expired_local()
            && !full_pending {
            self.request_auth_expiry(ExpiryKind::LocalExpired);
        }
        // 安全点兜底：保护状态因 UI 操作结束时在此应用。
        self.apply_pending_expiry_if_safe();
        // 设备令牌剪贴板 60 秒后清（或离开令牌步清）：清前读回
        // 比对，还是令牌才清；已是用户新复制的内容绝不覆盖；
        // 读不到剪贴板不盲清，明说请手动清。
        if self.clipboard_clear_now {
            ctx.copy_text(String::new());
            self.clipboard_clear_now = false;
        }
        // 剪贴板比对走后台线程 + 超时，UI 线程不卡。
        if (self.clipboard_clear_pending
            || (self.token_copied_at > 0
                && now_unix() - self.token_copied_at >= 60))
            && !self.clipboard_check_inflight {
            self.clipboard_check_inflight = true;
            self.spawn_task(TaskKind::Home, TaskSlot::Clipboard, async {
                // 同步子进程读走 spawn_blocking，不占 async worker。
                let read = tokio::task::spawn_blocking(read_clipboard_text)
                    .await.ok().flatten();
                TaskEvent::ClipboardRead(read)
            });
        }
        if self.busy || self.screen == Screen::Connecting {
            ctx.request_repaint_after(std::time::Duration::from_millis(200));
        }
        // 剪贴板 60 秒清除要靠帧唤醒：空闲时也定时重绘到点清。
        if self.token_copied_at > 0 {
            let remain = 60 - (now_unix() - self.token_copied_at);
            ctx.request_repaint_after(std::time::Duration::from_secs(
                remain.clamp(1, 60) as u64));
        }
        if self.screen == Screen::Connect {
            self.nav = NavPage::Home;
        }
        self.ui_sidebar(ctx);
        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(theme::BG))
            .show(ctx, |ui| {
                theme::paint_backdrop(ui);
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        // 内容列居中：左右等距，宽屏封顶，避免贴左/右边距不对称。
                        let avail = ui.available_width();
                        let content_width = (avail - 48.0).clamp(320.0, 880.0).min(avail);
                        let side = ((avail - content_width) / 2.0).max(0.0);
                        let narrow = matches!(self.screen, Screen::Connect | Screen::Connecting);
                        ui.add_space(if narrow { 56.0 } else { 18.0 });
                        ui.horizontal(|ui| {
                            ui.add_space(side);
                            ui.vertical(|ui| {
                                ui.set_width(content_width);
                                ui.set_max_width(content_width);
                                if narrow {
                                    // 连接卡片在内容列内再居中（卡片含内边距约 600 宽）。
                                    let card_width = 600.0_f32.min(content_width);
                                    let card_side = ((content_width - card_width) / 2.0).max(0.0);
                                    ui.horizontal(|ui| {
                                        ui.add_space(card_side);
                                        ui.vertical(|ui| {
                                            ui.set_width(card_width);
                                            ui.set_max_width(card_width);
                                            match self.screen {
                                                Screen::Connecting => {
                                                    theme::card(ui, |ui| self.ui_connecting(ui))
                                                }
                                                _ => theme::card(ui, |ui| self.ui_connect(ui)),
                                            }
                                        });
                                    });
                                } else {
                                    match self.screen {
                                        Screen::Home => self.ui_home(ui),
                                        Screen::Wizard => self.ui_wizard(ui, ctx),
                                        _ => {}
                                    }
                                }
                                ui.add_space(18.0);
                            });
                        });
                    });
            });
        if self.close_confirm {
            let detached = self.detached_pending.load(Ordering::SeqCst);
            egui::Window::new(self.t("确认关闭小助手？", "Close BridgeHelper?"))
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
                .fixed_size([480.0, 0.0])
                .frame(theme::dialog_frame())
                .show(ctx, |ui| {
                    theme::tinted_card(ui, theme::WARN, |ui| {
                    ui.label(self.t(
                        "现在关闭会中断后台步骤：登录/注册/上传/签名/安装状态可能未知（已取消等待的请求也可能已在服务端完成），已取消的设备检测可能还在后台碰设备，刚生成的设备令牌若未保存将丢失（只能轮换），未发完的吊销/取消请求可能没发出。建议等当前步完成、保存令牌后再关。",
                        "Closing now interrupts background steps: upload/sign/install state may be unknown, an unsaved device token will be lost, and pending revocation/cancel requests may not be sent."));
                    if detached > 0 {
                        ui.weak(format!(
                            "{} {detached}",
                            self.t("未发完的吊销/取消请求：", "Pending revocation/cancel requests:")));
                    }
                    });
                    ui.add_space(12.0);
                    ui.columns(2, |cols| {
                        if theme::primary_button(
                            &mut cols[0],
                            self.t("继续等待，不关闭", "Keep waiting"),
                            true,
                            44.0,
                        )
                        .clicked()
                        {
                            self.close_confirm = false;
                        }
                        if theme::danger_button(
                            &mut cols[1],
                            self.t("确认关闭（后果自担）", "Close anyway"),
                            true,
                            44.0,
                        )
                        .clicked()
                        {
                            self.allow_close = true;
                            self.close_confirm = false;
                            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                        }
                    });
                });
        }
    }
}

impl App {
    /// 左侧导航：首页/设备/账号/应用/日志/设置。
    /// 只在主页屏可切换；连接/向导屏禁用（向导高亮「设备」），
    /// 不借导航绕过向导取消/退出清理，状态机不动。
    fn ui_sidebar(&mut self, ctx: &egui::Context) {
        let on_home = self.screen == Screen::Home;
        let shown = if self.screen == Screen::Wizard {
            NavPage::Devices
        } else {
            self.nav
        };
        egui::SidePanel::left("bridgehelper-nav")
            .exact_width(188.0)
            .resizable(false)
            .frame(
                egui::Frame::new()
                    .fill(theme::BG_DEEP)
                    .stroke(egui::Stroke::new(1.0, theme::CARD_STROKE))
                    .inner_margin(egui::Margin::same(16)),
            )
            .show(ctx, |ui| {
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    theme::logo_mark(ui, 38.0);
                    ui.vertical(|ui| {
                        ui.label(
                            egui::RichText::new("BridgeHelper")
                                .size(15.0)
                                .strong()
                                .color(theme::TEXT),
                        );
                        ui.label(
                            egui::RichText::new(self.t("桥助手", "Helper"))
                                .size(13.0)
                                .color(theme::MUTED),
                        );
                    });
                });
                ui.add_space(22.0);
                for (page, zh, en) in [
                    (NavPage::Home, "首页", "Home"),
                    (NavPage::Devices, "设备", "Devices"),
                    (NavPage::Account, "账号", "Account"),
                    (NavPage::Apps, "应用", "Apps"),
                    (NavPage::Logs, "日志", "Logs"),
                    (NavPage::Settings, "设置", "Settings"),
                ] {
                    if theme::nav_item(ui, self.t(zh, en), shown == page, on_home)
                        .clicked()
                    {
                        self.nav = page;
                    }
                    ui.add_space(4.0);
                }
                if !on_home {
                    ui.add_space(8.0);
                    ui.weak(self.t(
                        if self.screen == Screen::Wizard {
                            "向导进行中，导航暂不可用；取消向导回主页后可切换。"
                        } else {
                            "连接服务器后可切换页面。"
                        },
                        if self.screen == Screen::Wizard {
                            "Navigation is unavailable during the wizard."
                        } else {
                            "Connect to switch pages."
                        },
                    ));
                }
                ui.with_layout(
                    egui::Layout::bottom_up(egui::Align::LEFT),
                    |ui| {
                        ui.weak(format!(
                            "{} {}",
                            self.t("小助手版本", "Helper version"),
                            env!("CARGO_PKG_VERSION")
                        ));
                        ui.add_space(8.0);
                        if let Some(left) = theme::segmented2(
                            ui,
                            "中文",
                            "EN",
                            !self.english,
                        ) {
                            self.english = !left;
                            let _ = self.persist();
                        }
                    },
                );
            });
    }

    /// 诊断摘要 + 日志（脱敏在复制时统一做，保留换行）。
    fn diagnostics_text(&self) -> String {
        let mut lines = vec![
            "SideBridge 小助手诊断（已脱敏）".to_string(),
            format!("小助手版本：{}", env!("CARGO_PKG_VERSION")),
            format!("服务器：{}", self.server),
            format!("传输模式：{}", self.transport.as_str()),
        ];
        if let Some(st) = &self.status {
            lines.push(format!("Apple ID 已登录：{}", if st.apple_id_logged_in { "是" } else { "否" }));
            lines.push(format!("设备数：{}", st.devices.len()));
            for d in &st.devices {
                lines.push(format!("设备 …{} 配对：{}", d.udid_tail, d.pairing_types.join("+")));
            }
            if let (Some(c), Some(l)) = (st.cert_count, st.cert_limit) {
                lines.push(format!("证书：{c} / {l}"));
            }
            if let (Some(u), Some(l)) = (st.app_id_used, st.app_id_limit) {
                lines.push(format!("AppID 用量：{u} / {l}"));
            }
            if let Some(m) = &st.backup_message {
                lines.push(m.clone());
            }
            for n in st.notices.iter().take(20) {
                lines.push(n.clone());
            }
        }
        if !self.error.is_empty() {
            lines.push(format!("最近错误：{}", self.error));
        }
        if !self.log.is_empty() {
            lines.push("日志：".to_string());
            lines.extend(self.log.iter().rev().take(100).rev().cloned());
        }
        lines.join("\n")
    }

    fn ui_connecting(&mut self, ui: &mut egui::Ui) {
        ui.set_max_width(ui.available_width());
        theme::page_title(
            ui,
            self.t("连接服务器", "Connect"),
            self.t("正在用记住的登录态连接…", "Connecting with the remembered sign-in…"),
        );
        ui.add_space(18.0);
        ui.vertical_centered(|ui| {
            theme::spinner(ui);
            ui.label(self.t("正在连接服务器…", "Connecting to server…"));
            if !self.server.is_empty() {
                ui.weak(&self.server);
            }
        });
        ui.add_space(24.0);
        if theme::secondary_button(
            ui,
            self.t("取消，手动登录", "Cancel, sign in manually"),
            true,
            44.0,
        )
        .clicked()
        {
            self.auth_gen += 1; // 旧自动登录结果丢弃
            self.screen = Screen::Connect;
        }
    }

    fn ui_connect(&mut self, ui: &mut egui::Ui) {
        ui.set_max_width(ui.available_width());
        theme::page_title(
            ui,
            self.t("连接服务器", "Connect"),
            self.t(
                "连接你的 SideBridge 服务器，登录后进主页管理设备与账号。",
                "Connect to your SideBridge server to manage devices and account.",
            ),
        );
        ui.label(self.t("服务器地址", "Server address"));
        let hint = self.t("https://你的服务器", "https://your-server");
        ui.add_enabled(
            !self.busy,
            egui::TextEdit::singleline(&mut self.server)
                .font(egui::FontId::proportional(14.0))
                .hint_text(hint)
                .desired_width(f32::INFINITY),
        );
        ui.add_space(10.0);
        ui.label(self.t("管理员密码", "Admin password"));
        ui.add_enabled(
            !self.busy,
            egui::TextEdit::singleline(&mut self.admin_password)
                .font(egui::FontId::proportional(14.0))
                .password(true)
                .desired_width(f32::INFINITY),
        );
        ui.weak(self.t(
            if store::REMEMBER_LOGIN_SUPPORTED {
                "登录后记住登录态：令牌存系统凭据库，不存明文密码。"
            } else {
                "此平台不支持记住登录：关掉小助手后需重新登录；密码不保存。"
            },
            if store::REMEMBER_LOGIN_SUPPORTED {
                "Sign-in is remembered: the token goes to the system credential store, never the password."
            } else {
                "Remembered sign-in is not supported on this platform; sign in again after closing."
            },
        ));
        ui.add_space(16.0);
        if self.busy {
            ui.horizontal(|ui| {
                theme::spinner(ui);
                ui.label(&self.busy_label);
            });
            if theme::inline_button(ui, self.t("取消等待", "Cancel waiting"), true).clicked() {
                self.cancel_busy();
            }
        } else {
            if theme::primary_button(
                ui,
                self.t(if store::REMEMBER_LOGIN_SUPPORTED { "登录并记住" } else { "登录（本次）" }, if store::REMEMBER_LOGIN_SUPPORTED { "Sign in and remember" } else { "Sign in (this session)" }),
                true,
                48.0,
            )
            .clicked()
            {
                self.start_login();
            }
            if self.saved_token.is_some()
                && !self.remembered_server.is_empty()
                && self.server.trim().trim_end_matches('/') == self.remembered_server
            {
                ui.add_space(8.0);
                if theme::secondary_button(
                    ui,
                    self.t("重新连接（用记住的登录态）", "Reconnect (remembered sign-in)"),
                    true,
                    44.0,
                )
                .clicked()
                {
                    self.start_reconnect();
                }
            }
        }
        self.ui_messages(ui);
    }

    fn ui_home(&mut self, ui: &mut egui::Ui) {
        // 进主页自动拉一次管理概览（旧服务端报错后不自动
        // 重试，横幅里手动刷新，避免每帧打 404）。
        if self.admin.is_none()
            && self.admin_error.is_empty()
            && !self.admin_loading
            && !self.admin_action_inflight
        {
            self.load_admin_overview();
        }
        match self.nav {
            NavPage::Home => self.ui_home_overview(ui),
            NavPage::Devices => self.ui_devices_page(ui),
            NavPage::Account => self.ui_account_page(ui),
            NavPage::Apps => self.ui_apps_page(ui),
            NavPage::Logs => self.ui_logs_page(ui),
            NavPage::Settings => self.ui_settings_page(ui),
        }
        if self.busy {
            ui.add_space(12.0);
            ui.horizontal(|ui| {
                theme::spinner(ui);
                ui.label(&self.busy_label);
            });
            if theme::inline_button(ui, self.t("取消等待", "Cancel waiting"), true).clicked() {
                self.cancel_busy();
            }
        }
        self.ui_admin_confirm_dialog(ui);
        self.ui_messages(ui);
    }

    /// 管理数据状态横幅：加载中/拉不到（旧服务端明说升级）/
    /// 手动刷新。返回 true 表示已有管理数据可渲染。
    fn ui_admin_banner(&mut self, ui: &mut egui::Ui) -> bool {
        if self.admin.is_some() {
            ui.horizontal(|ui| {
                if self.admin_loading || self.admin_action_inflight {
                    theme::spinner(ui);
                    ui.weak(self.t("管理数据更新中…", "Updating…"));
                }
                if theme::inline_button(
                    ui,
                    self.t("刷新管理数据", "Refresh management data"),
                    !self.admin_loading && !self.admin_action_inflight,
                )
                .clicked()
                {
                    self.admin_error.clear();
                    self.load_admin_overview();
                }
            });
            ui.add_space(8.0);
            return true;
        }
        theme::card(ui, |ui| {
            if self.admin_loading {
                ui.horizontal(|ui| {
                    theme::spinner(ui);
                    ui.label(self.t(
                        "正在拉服务器管理数据（设备/账号/应用/队列）…",
                        "Loading server management data…",
                    ));
                });
            } else if !self.admin_error.is_empty() {
                ui.colored_label(theme::WARN, &self.admin_error);
                ui.add_space(8.0);
                if theme::inline_button(
                    ui,
                    self.t("重试拉管理数据", "Retry"),
                    true,
                )
                .clicked()
                {
                    self.admin_error.clear();
                    self.load_admin_overview();
                }
            } else {
                ui.weak(self.t(
                    "管理数据还没拉到，点下面刷新。",
                    "Management data not loaded yet.",
                ));
                ui.add_space(8.0);
                if theme::inline_button(
                    ui,
                    self.t("拉管理数据", "Load management data"),
                    true,
                )
                .clicked()
                {
                    self.load_admin_overview();
                }
            }
        });
        ui.add_space(12.0);
        false
    }

    /// 破坏性操作弹窗：后果说明 + 管理员密码复核输入 +
    /// 红色确认。密码错弹窗不关、清密码框改了重试；
    /// 取消清密码不发请求。
    fn ui_admin_confirm_dialog(&mut self, ui: &mut egui::Ui) {
        let Some(confirm) = self.admin_confirm.clone() else {
            return;
        };
        let title = confirm.title(self.english);
        let warning = confirm.warning(self.english);
        let mut action: Option<bool> = None; // Some(true)=确认 Some(false)=取消
        egui::Window::new(title)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
            .fixed_size([480.0, 0.0])
            .frame(theme::dialog_frame())
            .show(ui.ctx(), |ui| {
                theme::tinted_card(ui, theme::DANGER, |ui| {
                    ui.label(warning);
                });
                ui.add_space(12.0);
                ui.label(self.t(
                    "这是删除类操作，输入管理员密码复核后才能继续：",
                    "Destructive action: enter the admin password to confirm:",
                ));
                ui.add_space(6.0);
                let hint = self.t("管理员密码", "Admin password").to_string();
                let resp = ui.add(
                    egui::TextEdit::singleline(&mut self.admin_recheck)
                .font(egui::FontId::proportional(14.0))
                        .password(true)
                        .hint_text(hint)
                        .desired_width(f32::INFINITY),
                );
                if resp.lost_focus()
                    && ui.input(|i| i.key_pressed(egui::Key::Enter))
                    && !self.admin_recheck.is_empty()
                    && !self.admin_action_inflight
                {
                    action = Some(true);
                }
                if !self.admin_confirm_error.is_empty() {
                    ui.add_space(8.0);
                    ui.colored_label(
                        theme::DANGER,
                        &self.admin_confirm_error,
                    );
                }
                if self.must_change_password {
                    ui.add_space(8.0);
                    ui.colored_label(theme::WARN, self.t(
                        "⚠ 管理员密码还是初始密码：服务端会拒绝删除类操作，先去服务器门户改密，改完重新登录小助手再删。",
                        "⚠ Initial admin password: destructive actions are refused until you change it in the portal and sign in again."));
                }
                ui.add_space(12.0);
                ui.columns(2, |cols| {
                    if theme::secondary_button(
                        &mut cols[0],
                        self.t("取消", "Cancel"),
                        !self.admin_action_inflight,
                        44.0,
                    )
                    .clicked()
                    {
                        action = Some(false);
                    }
                    if theme::danger_button(
                        &mut cols[1],
                        if self.admin_action_inflight {
                            self.t("处理中…", "Working…")
                        } else {
                            self.t("确认（密码复核）", "Confirm")
                        },
                        !self.admin_action_inflight
                            && !self.admin_recheck.is_empty(),
                        44.0,
                    )
                    .clicked()
                    {
                        action = Some(true);
                    }
                });
            });
        match action {
            Some(false) => {
                self.admin_confirm = None;
                self.admin_recheck.clear();
                self.admin_confirm_error.clear();
            }
            Some(true) => {
                let password = self.admin_recheck.clone();
                self.admin_confirm_error.clear();
                let Some(api) = self.api_or_fail() else { return };
                let english = self.english;
                self.start_admin_action(async move {
                    let msg = |zh: &str, en: &str| {
                        if english { en.to_string() } else { zh.to_string() }
                    };
                    match confirm {
                        AdminDestructive::DeleteDevice { id, label } => {
                            api.admin_delete_device(&id, &password).await?;
                            Ok(format!(
                                "{}「{label}」",
                                msg("已删除设备", "Deleted device")
                            ))
                        }
                        AdminDestructive::DeleteAccount { id, label } => {
                            api.admin_delete_account(&id, &password).await?;
                            Ok(format!(
                                "{}「{label}」",
                                msg("已删除账号", "Deleted account")
                            ))
                        }
                        AdminDestructive::DeleteApp { id, label } => {
                            api.admin_delete_app(&id, &password).await?;
                            Ok(format!(
                                "{}「{label}」",
                                msg("已删除应用", "Deleted app")
                            ))
                        }
                        AdminDestructive::RevokeToken { id, label } => {
                            let revoked = api
                                .admin_revoke_device_token(&id, &password)
                                .await?;
                            Ok(if revoked {
                                format!(
                                    "{}「{label}」{}",
                                    msg("已撤销", "Revoked token for"),
                                    msg(
                                        "的设备令牌，旧令牌立即失效",
                                        "; old token is invalid now",
                                    )
                                )
                            } else {
                                format!(
                                    "「{label}」{}",
                                    msg(
                                        "没有活跃的设备令牌可撤销",
                                        "has no active device token",
                                    )
                                )
                            })
                        }
                    }
                });
            }
            None => {}
        }
    }

    fn ui_home_overview(&mut self, ui: &mut egui::Ui) {
        let status = self.status.clone().unwrap_or_default();
        theme::page_title(
            ui,
            self.t("首页", "Home"),
            self.t("服务器、账号与设备概览。", "Server, account and device overview."),
        );
        let stats: [(String, String); 4] = [
            (
                self.t("设备", "Devices").to_string(),
                format!("{} {}", status.devices.len(), self.t("台", "")),
            ),
            (
                "Apple ID".to_string(),
                if status.session_missing {
                    self.t("会话丢失", "Session missing").to_string()
                } else if status.apple_id_logged_in {
                    self.t("已登录", "Signed in").to_string()
                } else {
                    self.t("未登录", "Not signed in").to_string()
                },
            ),
            (
                self.t("证书", "Certificates").to_string(),
                match (status.cert_count, status.cert_limit) {
                    (Some(c), Some(l)) => format!("{c} / {l}"),
                    _ => "—".to_string(),
                },
            ),
            (
                "AppID".to_string(),
                match (status.app_id_used, status.app_id_limit) {
                    (Some(u), Some(l)) => format!("{u} / {l}"),
                    (Some(u), None) => format!("{u}"),
                    _ => "—".to_string(),
                },
            ),
        ];
        ui.columns(4, |cols| {
            for (col, (label, value)) in cols.iter_mut().zip(stats.iter()) {
                theme::card(col, |ui| {
                    ui.label(
                        egui::RichText::new(label)
                            .size(13.0)
                            .color(theme::MUTED),
                    );
                    ui.label(
                        egui::RichText::new(value)
                            .size(20.0)
                            .strong()
                            .color(theme::TEXT),
                    );
                });
            }
        });
        ui.add_space(12.0);
        theme::card(ui, |ui| self.ui_server_summary(ui, &status));
        ui.add_space(12.0);
        theme::card(ui, |ui| self.ui_account_summary(ui, &status));
        ui.add_space(12.0);
        if self.ui_admin_banner(ui) {
            if let Some(admin) = self.admin.clone() {
                theme::card(ui, |ui| {
                    theme::section_title(
                        ui,
                        self.t("应用与续签队列", "Apps and refresh queue"),
                    );
                    ui.label(format!(
                        "{} {} · {} {} · {} {} · {} {}",
                        self.t("应用", "Apps"),
                        admin.apps.len(),
                        self.t("快到期", "Expiring soon"),
                        admin.expiring_soon_count,
                        self.t("已过期", "Expired"),
                        admin.expired_count,
                        self.t("队列活跃任务", "Active jobs"),
                        admin.active_job_count,
                    ));
                    if admin.expiring_soon_count > 0
                        || admin.expired_count > 0
                    {
                        ui.colored_label(theme::WARN, self.t(
                            "有应用快到期或已过期，去「应用」页点续签。",
                            "Some apps are expiring or expired; refresh them on the Apps page."));
                    }
                    for notice in &admin.notices {
                        ui.weak(notice);
                    }
                    ui.weak(self.t(
                        "设备/账号/应用/队列/设置都能在小助手里直接管，不用再打开服务器网页。",
                        "Devices, accounts, apps, queue and settings are managed here; no server web UI needed."));
                });
            }
        }
        ui.add_space(16.0);
        self.ui_add_device_button(ui, &status);
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if theme::inline_button(ui, self.t("刷新状态", "Refresh"), !self.busy)
                .clicked()
            {
                self.set_busy("刷新状态中…", "Refreshing…");
                self.refresh_status();
            }
            if theme::inline_danger_outline(
                ui,
                self.t("退出并忘记此服务器", "Sign out and forget server"),
                !self.busy,
            )
            .clicked()
            {
                self.logout_forget();
            }
        });
    }

    fn ui_devices_page(&mut self, ui: &mut egui::Ui) {
        let status = self.status.clone().unwrap_or_default();
        theme::page_title(
            ui,
            self.t("设备", "Devices"),
            self.t(
                "已接入服务器的设备：续签、改 IP、撤销令牌、删除都在这里管。",
                "Devices on this server: refresh, IP, token revoke and delete are managed here.",
            ),
        );
        if self.ui_admin_banner(ui) {
            self.ui_admin_devices(ui);
        } else {
            theme::card(ui, |ui| self.ui_device_list(ui, &status));
        }
        ui.add_space(16.0);
        self.ui_add_device_button(ui, &status);
    }

    /// 管理设备列表：应用数/到期/配对/IP + P1 操作
    /// （续签整台、改 IP）+ 破坏性（撤销令牌、删除，
    /// 密码复核弹窗）。
    fn ui_admin_devices(&mut self, ui: &mut egui::Ui) {
        let Some(admin) = self.admin.clone() else { return };
        if admin.devices.is_empty() {
            theme::card(ui, |ui| {
                ui.weak(self.t(
                    "还没有设备，点「首次接入」开始。",
                    "No devices yet. Tap First-time setup to begin.",
                ));
            });
            return;
        }
        let now = self.corrected_now();
        let busy = self.admin_action_inflight || self.busy;
        egui::ScrollArea::vertical()
            .max_height(460.0)
            .show(ui, |ui| {
                for d in &admin.devices {
                    let name = if d.name.is_empty() {
                        self.t("未命名设备", "Unnamed device").to_string()
                    } else {
                        d.name.clone()
                    };
                    theme::card(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(
                                egui::RichText::new(&name)
                                    .strong()
                                    .color(theme::TEXT),
                            );
                            if !d.udid_tail.is_empty() {
                                ui.weak(format!("…{}", d.udid_tail));
                            }
                            if !d.pairing_types.is_empty() {
                                theme::badge(
                                    ui,
                                    &d.pairing_types.join(" + "),
                                    theme::ORANGE_LIGHT,
                                );
                            }
                            if d.expired_count > 0 {
                                theme::badge(
                                    ui,
                                    self.t("有应用已过期", "Expired apps"),
                                    theme::DANGER,
                                );
                            } else if d.expiring_soon_count > 0 {
                                theme::badge(
                                    ui,
                                    self.t("有应用快到期", "Expiring soon"),
                                    theme::WARN,
                                );
                            }
                        });
                        ui.weak(format!(
                            "{} {} · IP {} · {} {}",
                            self.t("应用", "Apps"),
                            d.app_count,
                            if d.ip.is_empty() { "—" } else { &d.ip },
                            self.t("最近在线", "Last seen"),
                            admin_ago_label(d.last_seen, now, self.english)
                                .unwrap_or_else(|| {
                                    self.t("未知", "unknown").to_string()
                                }),
                        ));
                        if let Some(next) = d.next_expires_at {
                            ui.weak(format!(
                                "{}：{}",
                                self.t("下次到期", "Next expiry"),
                                admin_remaining_label(
                                    Some(next - now),
                                    if next <= now {
                                        "expired"
                                    } else {
                                        "ok"
                                    },
                                    self.english,
                                ),
                            ));
                        }
                        if let Some(used) = d.free_slots_used {
                            ui.weak(format!(
                                "{}：{used}",
                                self.t(
                                    "已用免费应用名额（设备上报）",
                                    "Free app slots used (device-reported)",
                                )
                            ));
                        }
                        ui.add_space(8.0);
                        ui.horizontal(|ui| {
                            if theme::inline_button(
                                ui,
                                self.t("续签整台设备", "Refresh device"),
                                !busy,
                            )
                            .clicked()
                            {
                                if let Some(api) = self.api_or_fail() {
                                    let id = d.id.clone();
                                    let label = name.clone();
                                    let english = self.english;
                                    self.start_admin_action(async move {
                                        let (queued, skipped) = api
                                            .admin_refresh_device(&id)
                                            .await?;
                                        Ok(if english {
                                            format!(
                                                "Queued {queued} refresh job(s) for {label}, skipped {skipped}"
                                            )
                                        } else {
                                            format!(
                                                "已为「{label}」入队续签 {queued} 个，跳过 {skipped} 个"
                                            )
                                        })
                                    });
                                }
                            }
                            if theme::inline_danger_outline(
                                ui,
                                self.t("撤销设备令牌", "Revoke token"),
                                !busy,
                            )
                            .clicked()
                            {
                                self.admin_confirm =
                                    Some(AdminDestructive::RevokeToken {
                                        id: d.id.clone(),
                                        label: name.clone(),
                                    });
                                self.admin_recheck.clear();
                                self.admin_confirm_error.clear();
                            }
                            if theme::inline_danger_outline(
                                ui,
                                self.t("删除设备", "Delete device"),
                                !busy,
                            )
                            .clicked()
                            {
                                self.admin_confirm =
                                    Some(AdminDestructive::DeleteDevice {
                                        id: d.id.clone(),
                                        label: name.clone(),
                                    });
                                self.admin_recheck.clear();
                                self.admin_confirm_error.clear();
                            }
                        });
                        ui.add_space(8.0);
                        ui.horizontal(|ui| {
                            ui.label(self.t("设备 IP", "Device IP"));
                            let input = self
                                .admin_ip_inputs
                                .entry(d.id.clone())
                                .or_insert_with(|| d.ip.clone());
                            ui.add(
                                egui::TextEdit::singleline(input)
                .font(egui::FontId::proportional(14.0))
                                    .desired_width(180.0),
                            );
                            let new_ip = self
                                .admin_ip_inputs
                                .get(&d.id)
                                .cloned()
                                .unwrap_or_default();
                            if theme::inline_button(
                                ui,
                                self.t("保存 IP", "Save IP"),
                                !busy && new_ip.trim() != d.ip,
                            )
                            .clicked()
                            {
                                if let Some(api) = self.api_or_fail() {
                                    let id = d.id.clone();
                                    let label = name.clone();
                                    let english = self.english;
                                    self.start_admin_action(async move {
                                        api.admin_change_device_ip(
                                            &id, &new_ip,
                                        )
                                        .await?;
                                        Ok(if english {
                                            format!("Saved IP for {label}")
                                        } else {
                                            format!(
                                                "已保存「{label}」的设备 IP"
                                            )
                                        })
                                    });
                                }
                            }
                        });
                    });
                    ui.add_space(8.0);
                }
            });
    }

    fn ui_account_page(&mut self, ui: &mut egui::Ui) {
        let status = self.status.clone().unwrap_or_default();
        theme::page_title(
            ui,
            self.t("账号", "Account"),
            self.t(
                "Apple ID、证书、AppID 用量与备份提醒。",
                "Apple ID, certificates, AppID usage and backup reminders.",
            ),
        );
        theme::card(ui, |ui| self.ui_account_summary(ui, &status));
        ui.add_space(12.0);
        if self.ui_admin_banner(ui) {
            if let Some(admin) = self.admin.clone() {
                theme::card(ui, |ui| {
                    theme::section_title(
                        ui,
                        self.t("服务器账号", "Server accounts"),
                    );
                    if admin.accounts.is_empty() {
                        ui.weak(self.t(
                            "服务器上还没有 Apple ID 账号，走添加设备向导登录。",
                            "No Apple ID account on the server yet; sign in via the wizard.",
                        ));
                    }
                    for a in &admin.accounts {
                        ui.horizontal(|ui| {
                            ui.label(
                                egui::RichText::new(&a.apple_id_masked)
                                    .strong()
                                    .color(theme::TEXT),
                            );
                            if a.is_primary {
                                theme::badge(
                                    ui,
                                    self.t("主账号", "Primary"),
                                    theme::SUCCESS,
                                );
                            }
                            ui.weak(format!(
                                "{} {}",
                                self.t("关联应用", "Linked apps"),
                                a.app_count
                            ));
                            if theme::inline_danger_outline(
                                ui,
                                self.t("删除账号", "Delete account"),
                                !self.admin_action_inflight && !self.busy,
                            )
                            .clicked()
                            {
                                self.admin_confirm =
                                    Some(AdminDestructive::DeleteAccount {
                                        id: a.id.clone(),
                                        label: a.apple_id_masked.clone(),
                                    });
                                self.admin_recheck.clear();
                                self.admin_confirm_error.clear();
                            }
                        });
                        if let Some(team) = &a.team_name {
                            ui.weak(format!("Team：{team}"));
                        }
                        ui.add_space(6.0);
                    }
                    ui.weak(self.t(
                        "Apple ID 只显示脱敏值；删除账号要输管理员密码复核。",
                        "Apple IDs are masked; deleting an account requires the admin password."));
                });
            }
        }
        ui.add_space(16.0);
        if theme::secondary_button(
            ui,
            self.t("退出并忘记此服务器", "Sign out and forget server"),
            !self.busy,
            44.0,
        )
        .clicked()
        {
            self.logout_forget();
        }
    }

    fn ui_apps_page(&mut self, ui: &mut egui::Ui) {
        let status = self.status.clone().unwrap_or_default();
        theme::page_title(
            ui,
            self.t("应用", "Apps"),
            self.t(
                "应用列表、续签、自动续签开关与续签队列都在这里管。",
                "Apps, refresh, auto-refresh toggles and the queue are managed here.",
            ),
        );
        theme::card(ui, |ui| {
            theme::section_title(ui, self.t("签名额度", "Signing quota"));
            match (status.app_id_used, status.app_id_limit) {
                (Some(u), Some(l)) => {
                    ui.label(format!("AppID 用量：{u} / {l}"));
                }
                (Some(u), None) => {
                    ui.label(format!("AppID 已用：{u}（服务端未给上限）"));
                }
                _ => {
                    ui.weak("AppID 用量：服务端未提供，升级服务端后这里会显示。");
                }
            }
            if let Some(w) = &status.app_id_warning {
                ui.colored_label(theme::DANGER, w);
            }
            if let (Some(c), Some(l)) = (status.cert_count, status.cert_limit) {
                ui.label(format!(
                    "{}：{c} / {l}",
                    self.t("证书", "Certificates")
                ));
            }
            if let Some(err) = &status.cert_error {
                ui.weak(format!("{}：{err}", self.t("证书状态", "Certificate status")));
            }
            if let Some(used) = status.free_slots_used {
                ui.label(format!(
                    "{}：{used}",
                    self.t("已用免费应用名额（设备上报）", "Free app slots used (device-reported)")
                ));
            }
        });
        ui.add_space(12.0);
        if self.ui_admin_banner(ui) {
            self.ui_admin_apps(ui);
            ui.add_space(12.0);
            self.ui_admin_jobs(ui, false);
        }
        ui.add_space(16.0);
        self.ui_add_device_button(ui, &status);
    }

    /// 管理应用列表：到期状态 + 续签/自动续签开关（P1）
    /// + 删除（密码复核，先卸载再删记录）。
    fn ui_admin_apps(&mut self, ui: &mut egui::Ui) {
        let Some(admin) = self.admin.clone() else { return };
        theme::card(ui, |ui| {
            theme::section_title(ui, self.t("应用", "Apps"));
            if admin.apps.is_empty() {
                ui.weak(self.t(
                    "服务器上还没有应用记录。装新应用仍在手机端/向导里走，这里管已登记应用的续签与删除。",
                    "No apps registered yet. Install from the phone/wizard; refresh and delete are managed here.",
                ));
                return;
            }
            let busy = self.admin_action_inflight || self.busy;
            egui::ScrollArea::vertical()
                .max_height(380.0)
                .show(ui, |ui| {
                    for a in &admin.apps {
                        let name = if a.display_name.is_empty() {
                            a.bundle_id.clone()
                        } else {
                            a.display_name.clone()
                        };
                        theme::card(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.label(
                                    egui::RichText::new(&name)
                                        .strong()
                                        .color(theme::TEXT),
                                );
                                let (label, color) =
                                    match a.expiry_status.as_str() {
                                        "expired" => (
                                            self.t("已过期", "Expired"),
                                            theme::DANGER,
                                        ),
                                        "expiring_soon" => (
                                            self.t("快到期", "Expiring soon"),
                                            theme::WARN,
                                        ),
                                        "not_installed" => (
                                            self.t("未安装", "Not installed"),
                                            theme::MUTED,
                                        ),
                                        _ => (
                                            self.t("正常", "OK"),
                                            theme::SUCCESS,
                                        ),
                                    };
                                theme::badge(ui, label, color);
                                ui.weak(admin_remaining_label(
                                    a.remaining_secs,
                                    &a.expiry_status,
                                    self.english,
                                ));
                            });
                            ui.weak(format!(
                                "{} · {}{}",
                                a.device_name,
                                a.bundle_id,
                                a.version
                                    .as_deref()
                                    .map(|v| format!(" · v{v}"))
                                    .unwrap_or_default(),
                            ));
                            if let Some(ago) = admin_ago_label(
                                a.last_refreshed,
                                self.corrected_now(),
                                self.english,
                            ) {
                                ui.weak(format!(
                                    "{}：{ago}",
                                    self.t("上次续签", "Last refreshed")
                                ));
                            }
                            if !a.has_ipa {
                                ui.colored_label(theme::WARN, self.t(
                                    "无已存 IPA，不能续签（重新安装后会存下 IPA）",
                                    "No stored IPA; cannot refresh until reinstalled"));
                            }
                            ui.add_space(8.0);
                            ui.horizontal(|ui| {
                                if theme::inline_button(
                                    ui,
                                    self.t("立即续签", "Refresh now"),
                                    !busy && a.has_ipa,
                                )
                                .clicked()
                                {
                                    if let Some(api) = self.api_or_fail() {
                                        let id = a.id.clone();
                                        let label = name.clone();
                                        let english = self.english;
                                        self.start_admin_action(async move {
                                            api.admin_refresh_app(&id)
                                                .await?;
                                            Ok(if english {
                                                format!(
                                                    "Refresh queued for {label}; watch the queue below"
                                                )
                                            } else {
                                                format!(
                                                    "已为「{label}」入队续签，看下面队列进度"
                                                )
                                            })
                                        });
                                    }
                                }
                                let mut enabled = a.refresh_enabled;
                                if ui
                                    .checkbox(
                                        &mut enabled,
                                        self.t(
                                            "自动续签",
                                            "Auto-refresh",
                                        ),
                                    )
                                    .changed()
                                    && !busy
                                {
                                    if let Some(api) = self.api_or_fail() {
                                        let id = a.id.clone();
                                        let label = name.clone();
                                        let english = self.english;
                                        self.start_admin_action(async move {
                                            api.admin_set_refresh_enabled(
                                                &id, enabled,
                                            )
                                            .await?;
                                            Ok(if english {
                                                format!(
                                                    "Auto-refresh {} for {label}",
                                                    if enabled {
                                                        "on"
                                                    } else {
                                                        "off"
                                                    }
                                                )
                                            } else if enabled {
                                                format!(
                                                    "已打开「{label}」的自动续签"
                                                )
                                            } else {
                                                format!(
                                                    "已关闭「{label}」的自动续签"
                                                )
                                            })
                                        });
                                    }
                                }
                                if theme::inline_danger_outline(
                                    ui,
                                    self.t("删除应用", "Delete app"),
                                    !busy,
                                )
                                .clicked()
                                {
                                    self.admin_confirm = Some(
                                        AdminDestructive::DeleteApp {
                                            id: a.id.clone(),
                                            label: name.clone(),
                                        },
                                    );
                                    self.admin_recheck.clear();
                                    self.admin_confirm_error.clear();
                                }
                            });
                        });
                        ui.add_space(8.0);
                    }
                });
        });
    }

    /// 续签队列/日志（服务端任务记录）：应用页看队列，
    /// 日志页看同一份带失败原因。error 服务端已脱敏。
    fn ui_admin_jobs(&mut self, ui: &mut egui::Ui, logs_page: bool) {
        let Some(admin) = self.admin.clone() else { return };
        theme::card(ui, |ui| {
            theme::section_title(
                ui,
                if logs_page {
                    self.t("服务器续签日志", "Server refresh log")
                } else {
                    self.t("续签队列", "Refresh queue")
                },
            );
            if admin.jobs.is_empty() {
                ui.weak(self.t(
                    "还没有续签任务记录。",
                    "No refresh jobs yet.",
                ));
                return;
            }
            let now = self.corrected_now();
            egui::ScrollArea::vertical()
                .max_height(300.0)
                .show(ui, |ui| {
                    for j in &admin.jobs {
                        ui.horizontal(|ui| {
                            let color = match j.status.as_str() {
                                "failed" | "error" => theme::DANGER,
                                "running" => theme::ORANGE_LIGHT,
                                "queued" => theme::WARN,
                                _ => theme::SUCCESS,
                            };
                            theme::badge(
                                ui,
                                &admin_job_status_label(
                                    &j.status,
                                    self.english,
                                ),
                                color,
                            );
                            ui.label(format!(
                                "{} · {} · {}",
                                j.app_name,
                                j.device_name,
                                match j.kind.as_str() {
                                    "refresh" => self
                                        .t("续签", "Refresh")
                                        .to_string(),
                                    "install" => self
                                        .t("安装", "Install")
                                        .to_string(),
                                    other => other.to_string(),
                                }
                            ));
                            if let Some(ago) = admin_ago_label(
                                j.finished_at.or(j.started_at),
                                now,
                                self.english,
                            ) {
                                ui.weak(ago);
                            }
                            if j.attempts > 1 {
                                ui.weak(format!(
                                    "{} {}",
                                    self.t("尝试", "Attempts"),
                                    j.attempts
                                ));
                            }
                        });
                        if let Some(stage) = &j.stage {
                            if j.status == "running" {
                                ui.weak(format!(
                                    "{}：{stage}",
                                    self.t("阶段", "Stage")
                                ));
                            }
                        }
                        if let Some(err) = &j.error {
                            ui.colored_label(theme::DANGER, err);
                        }
                        ui.add_space(6.0);
                    }
                });
        });
    }

    fn ui_logs_page(&mut self, ui: &mut egui::Ui) {
        theme::page_title(
            ui,
            self.t("日志", "Logs"),
            self.t(
                "服务器续签日志 + 本次运行的向导日志；复制诊断会自动脱敏。",
                "Server refresh log plus this run's wizard log; diagnostics are redacted.",
            ),
        );
        if self.ui_admin_banner(ui) {
            self.ui_admin_jobs(ui, true);
            ui.add_space(12.0);
        }
        theme::card(ui, |ui| {
            theme::section_title(ui, self.t("运行日志", "Run log"));
            if self.log.is_empty() {
                ui.weak(self.t(
                    "暂无日志。走一次接入向导后，这里会显示每一步的记录。",
                    "No log yet. Run the setup wizard to see step records here.",
                ));
            } else {
                egui::ScrollArea::vertical()
                    .max_height(340.0)
                    .stick_to_bottom(true)
                    .show(ui, |ui| {
                        for line in &self.log {
                            ui.weak(line);
                        }
                    });
            }
            ui.add_space(10.0);
            if theme::inline_button(ui, self.t("复制诊断信息（自动脱敏）", "Copy diagnostics (redacted)"), true).clicked() {
                let text = redact_text(&self.diagnostics_text());
                ui.ctx().copy_text(text);
                self.notice = self.t("诊断信息已复制（已脱敏）", "Diagnostics copied (redacted)").to_string();
            }
        });
    }

    fn ui_settings_page(&mut self, ui: &mut egui::Ui) {
        let status = self.status.clone().unwrap_or_default();
        theme::page_title(
            ui,
            self.t("设置", "Settings"),
            self.t(
                "传输模式、版本与服务器连接。",
                "Transport mode, versions and the server connection.",
            ),
        );
        theme::card(ui, |ui| {
            theme::section_title(ui, self.t("界面语言 / Language", "Language / 界面语言"));
            ui.weak(self.t(
                "切换后立即生效，不用重启小助手。",
                "Applies immediately, no restart needed.",
            ));
            ui.add_space(6.0);
            if let Some(left) = theme::segmented2(ui, "中文", "English", !self.english) {
                self.english = !left;
                let _ = self.persist();
            }
        });
        ui.add_space(12.0);
        theme::card(ui, |ui| {
            theme::section_title(ui, self.t("传输模式", "Transport mode"));
            for mode in TransportMode::all() {
                if theme::nav_item(
                    ui,
                    mode.label_lang(self.english),
                    self.transport == mode,
                    true,
                )
                .clicked()
                    && self.transport != mode
                {
                    self.request_transport(mode);
                }
                ui.add_space(4.0);
            }
            ui.weak(self.transport.hint_lang(self.english));
            ui.weak(self.t(
                "改动会下发服务器，手机端刷新状态后按此模式连接。",
                "Changes are sent to the server; the phone applies them after refreshing status.",
            ));
        });
        ui.add_space(12.0);
        if self.ui_admin_banner(ui) {
            if let Some(admin) = self.admin.clone() {
                theme::card(ui, |ui| {
                    theme::section_title(
                        ui,
                        self.t("服务器设置", "Server settings"),
                    );
                    ui.label(self.t("Anisette 地址", "Anisette URL"));
                    ui.add(
                        egui::TextEdit::singleline(
                            &mut self.admin_anisette_input,
                        )
                .font(egui::FontId::proportional(14.0))
                        .desired_width(f32::INFINITY),
                    );
                    ui.add_space(6.0);
                    let new_url =
                        self.admin_anisette_input.trim().to_string();
                    if theme::inline_button(
                        ui,
                        self.t("保存 Anisette 地址", "Save Anisette URL"),
                        !self.admin_action_inflight
                            && !self.busy
                            && !new_url.is_empty()
                            && Some(new_url.as_str())
                                != admin.anisette_url.as_deref(),
                    )
                    .clicked()
                    {
                        if let Some(api) = self.api_or_fail() {
                            let english = self.english;
                            self.start_admin_action(async move {
                                api.admin_set_anisette(&new_url).await?;
                                Ok(if english {
                                    "Anisette URL saved".to_string()
                                } else {
                                    "已保存 Anisette 地址".to_string()
                                })
                            });
                        }
                    }
                    ui.weak(self.t(
                        "改 Anisette 会让服务端清掉已缓存的 Apple 登录令牌，下次签名重新取。地址由服务端校验，内网/非法地址会被拒绝。",
                        "Changing Anisette clears cached Apple tokens on the server; the server validates the URL."));
                    if let Some(hours) = admin.interval_hours {
                        ui.weak(format!(
                            "{}：{} {}",
                            self.t("自动续签检查间隔", "Refresh check interval"),
                            hours,
                            self.t("小时", "hours"),
                        ));
                    }
                    if let Some(days) = admin.refresh_window_days {
                        ui.weak(format!(
                            "{}：{} {}",
                            self.t("提前续签窗口", "Refresh window"),
                            days,
                            self.t("天", "days"),
                        ));
                    }
                    if let Some(mdns) = admin.mdns_enabled {
                        ui.weak(format!(
                            "mDNS {}：{}",
                            self.t("发现", "discovery"),
                            if mdns {
                                self.t("开", "on")
                            } else {
                                self.t("关", "off")
                            },
                        ));
                    }
                    if let Some(version) = &admin.server_version {
                        ui.weak(format!(
                            "{}：{version}",
                            self.t("服务器版本", "Server version")
                        ));
                    }
                    ui.weak(self.t(
                        "检查间隔/续签窗口/mDNS 是服务器配置文件项，这里只读显示，改要改服务器配置后重启。",
                        "Interval, window and mDNS come from the server config file and are read-only here."));
                });
                ui.add_space(12.0);
            }
        }
        theme::card(ui, |ui| {
            theme::section_title(ui, self.t("服务器与版本", "Server and versions"));
            ui.label(format!(
                "{}：{}",
                self.t("服务器", "Server"),
                self.server
            ));
            if let Some(version) = &status.server_version {
                ui.weak(format!("{}：{version}", self.t("服务器版本", "Server version")));
            }
            ui.weak(format!(
                "{}：{}",
                self.t("小助手版本", "Helper version"),
                env!("CARGO_PKG_VERSION")
            ));
            if let Some(update) = &self.update_status {
                if let Some(hint) = update_hint(update) {
                    ui.weak(hint);
                }
            }
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if theme::inline_button(ui, self.t("刷新状态", "Refresh"), !self.busy)
                    .clicked()
                {
                    self.set_busy("刷新状态中…", "Refreshing…");
                    self.refresh_status();
                }
                if theme::inline_button(ui, self.t("复制诊断信息（自动脱敏）", "Copy diagnostics (redacted)"), true).clicked() {
                    let text = redact_text(&self.diagnostics_text());
                    ui.ctx().copy_text(text);
                    self.notice = self.t("诊断信息已复制（已脱敏）", "Diagnostics copied (redacted)").to_string();
                }
            });
            ui.add_space(8.0);
            if theme::secondary_button(
                ui,
                self.t("退出并忘记此服务器", "Sign out and forget server"),
                !self.busy,
                44.0,
            )
            .clicked()
            {
                self.logout_forget();
            }
        });
    }

    fn ui_add_device_button(&mut self, ui: &mut egui::Ui, status: &StatusInfo) {
        let first = status.devices.is_empty();
        if theme::primary_button(
            ui,
            if first {
                self.t("首次接入", "First-time setup")
            } else {
                self.t("添加设备", "Add device")
            },
            !self.busy && !self.background_device,
            52.0,
        )
        .clicked()
        {
            self.start_wizard();
        }
    }

    fn ui_server_summary(&mut self, ui: &mut egui::Ui, status: &StatusInfo) {
        ui.horizontal(|ui| {
            theme::section_title(ui, self.t("服务器", "Server"));
            theme::badge(ui, self.t("已连接", "Connected"), theme::SUCCESS);
        });
        ui.label(&self.server);
        if self.must_change_password || status.must_change_password {
            ui.colored_label(theme::WARN, self.t(
                "⚠ 管理员密码还是初始密码，请去服务器门户改密（不影响先装机）。",
                "⚠ Admin password is still the initial one; change it in the server portal (setup can continue)."));
        }
        if let Some(version) = &status.server_version {
            ui.weak(format!("{}：{version}", self.t("服务器版本", "Server version")));
        }
        if let Some(count) = status.account_count {
            if count > 1 {
                ui.weak(format!(
                    "服务器有 {count} 个 Apple ID 账号，这里显示的是主账号；签名/续签都走主账号。"));
            }
        }
        if let Some(failures) = status.refresh_failures_7d {
            if failures > 0 {
                ui.label(format!(
                    "最近 7 天续签失败 {failures} 次，详情看「日志」页的服务器续签日志。"));
            }
        }
        ui.weak(format!(
            "{}：{}",
            self.t("小助手版本", "Helper version"),
            env!("CARGO_PKG_VERSION")
        ));
        if let Some(update) = &self.update_status {
            if let Some(hint) = update_hint(update) {
                ui.weak(hint);
            }
        }
    }

    fn ui_account_summary(&mut self, ui: &mut egui::Ui, status: &StatusInfo) {
        theme::section_title(ui, self.t("账号与额度", "Account and quota"));
        if status.session_missing {
            ui.colored_label(theme::DANGER, self.t(
                "Apple ID：有账号记录但登录会话已丢失，请在向导里重新登录",
                "Apple ID: account exists but session is missing; sign in again in the wizard"));
        } else if status.apple_id_logged_in {
            ui.horizontal(|ui| {
                ui.label(format!(
                    "Apple ID：{} {}",
                    self.t("已登录", "Signed in"),
                    status.apple_id.as_deref().map(mask_apple_id).unwrap_or_default()
                ));
                theme::badge(ui, self.t("已登录", "Signed in"), theme::SUCCESS);
            });
        } else {
            ui.label(format!(
                "Apple ID：{}",
                self.t("未登录（向导里登录）", "Not signed in (sign in during the wizard)")
            ));
        }
        if let (Some(c), Some(l)) = (status.cert_count, status.cert_limit) {
            ui.label(format!(
                "{}：{c} / {l}",
                self.t("证书", "Certificates")
            ));
        }
        if let Some(err) = &status.cert_error {
            ui.weak(format!("{}：{err}", self.t("证书状态", "Certificate status")));
        }
        // AppID 用量提醒：服务端给了才显示数字，没给只说明未提供。
        match (status.app_id_used, status.app_id_limit) {
            (Some(u), Some(l)) => {
                // 只显示数字；是否告警以服务端 warning/notices 为准，
                // 本地不再按比例重复判断（两端一套口径）。
                ui.label(format!("AppID 用量：{u} / {l}"));
            }
            (Some(u), None) => {
                ui.label(format!("AppID 已用：{u}（服务端未给上限）"));
            }
            _ => {
                ui.weak("AppID 用量：服务端未提供，升级服务端后这里会显示。");
            }
        }
        if let Some(w) = &status.app_id_warning {
            // 红字显示一次；下面 notices 循环会跳过同一条。
            ui.colored_label(theme::DANGER, w);
        }
        // 备份提醒：服务端 backup.message / notices 优先，
        // 没有再按 lastExportAt/本地记录算。
        match &status.backup_message {
            Some(m) => {
                ui.weak(m);
            }
            None => {
                let last_backup = status
                    .last_backup_unix
                    .unwrap_or(self.last_backup_unix);
                ui.weak(backup_reminder(last_backup, now_unix(), status.backup_remind_days.unwrap_or(BACKUP_REMIND_DAYS), status.backup_reminder_due));
            }
        }
        // 服务端其余提醒（续签失败等），已显示的不重复。
        for n in &status.notices {
            if Some(n) == status.backup_message.as_ref()
                || Some(n) == status.app_id_warning.as_ref()
            {
                continue;
            }
            ui.weak(n);
        }
        ui.add_space(8.0);
        if theme::inline_button(
            ui,
            self.t("我已备份，记下时间", "I backed up, record the time"),
            !self.backup_ack_inflight,
        )
        .clicked()
        {
            self.backup_ack_inflight = true;
            self.last_backup_unix = now_unix();
            let _ = self.persist();
            match self.api() {
                Ok(api) => {
                    let at = self.last_backup_unix;
                    self.spawn_task(TaskKind::Home, TaskSlot::Backup, async move {
                        TaskEvent::BackupAckDone(api.mark_backup(at).await)
                    });
                }
                Err(e) => {
                    // 派不出去就复位，不卡死按钮。
                    self.backup_ack_inflight = false;
                    self.notice = e;
                }
            }
            self.notice = self
                .t("已记下备份时间，正在同步服务器…", "Backup time recorded, syncing…")
                .to_string();
        }
    }

    fn ui_device_list(&mut self, ui: &mut egui::Ui, status: &StatusInfo) {
        theme::section_title(ui, self.t("设备", "Devices"));
        if status.devices.is_empty() {
            ui.weak(self.t(
                "还没有设备，点「首次接入」开始。",
                "No devices yet. Tap First-time setup to begin.",
            ));
            return;
        }
        // 撤销动作先收集、滚动区外执行，避免闭包借用冲突。
        let mut revoke_action: Option<(String, String, bool)> = None;
        egui::ScrollArea::vertical()
            .max_height(320.0)
            .show(ui, |ui| {
                for d in &status.devices {
                    let name = if d.name.is_empty() {
                        self.t("未命名设备", "Unnamed device").to_string()
                    } else {
                        d.name.clone()
                    };
                    let types: Vec<String> = d
                        .pairing_types
                        .iter()
                        .map(|p| match p.as_str() {
                            "lockdown" => self.t("直连", "Direct").to_string(),
                            "rppairing" => self.t("回环", "Loopback").to_string(),
                            other => other.to_string(),
                        })
                        .collect();
                    theme::card(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(
                                egui::RichText::new(&name)
                                    .strong()
                                    .color(theme::TEXT),
                            );
                            ui.weak(format!("…{}", d.udid_tail));
                            if !types.is_empty() {
                                theme::badge(ui, &types.join(" + "), theme::ORANGE_LIGHT);
                            }
                            // SB-X-11：有完整 UDID 才给撤销入口；
                            // 旧服务端无完整 UDID 时不猜设备。
                            if !d.udid.is_empty()
                                && theme::inline_danger_outline(
                                    ui,
                                    self.t("撤销设备令牌", "Revoke token"),
                                    !self.revoke_inflight && !self.busy,
                                )
                                .clicked()
                            {
                                revoke_action = Some((
                                    d.udid.clone(),
                                    d.udid_tail.clone(), false));
                            }
                        });
                    });
                    ui.add_space(8.0);
                }
            });
        // 撤销确认弹窗（与关闭确认同一玻璃弹窗风格）：
        // 红色确认 + 玻璃取消，居中模态，不再行内两步。
        if let Some(confirm_udid) = self.revoke_confirm_udid.clone() {
            let dev = status
                .devices
                .iter()
                .find(|d| d.udid == confirm_udid);
            let (name, tail) = match dev {
                Some(d) if !d.name.is_empty() => {
                    (d.name.clone(), d.udid_tail.clone())
                }
                Some(d) => (
                    self.t("未命名设备", "Unnamed device").to_string(),
                    d.udid_tail.clone(),
                ),
                None => (String::new(), String::new()),
            };
            let title = if self.english {
                format!("Revoke token for {name}?")
            } else {
                format!("撤销「{name}」的令牌？")
            };
            egui::Window::new(title)
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
                .fixed_size([480.0, 0.0])
                .frame(theme::dialog_frame())
                .show(ui.ctx(), |ui| {
                    theme::tinted_card(ui, theme::DANGER, |ui| {
                        ui.label(self.t(
                            "撤销后这台手机的旧设备令牌立即失效，不能再自动续签，需重新接入/恢复生成新令牌。确认是这台再点确认撤销。",
                            "The old token stops working immediately and auto-refresh ends; the phone must re-onboard for a new token. Confirm this is the right device."));
                        if !tail.is_empty() {
                            ui.weak(format!("…{tail}"));
                        }
                    });
                    ui.add_space(12.0);
                    ui.columns(2, |cols| {
                        if theme::secondary_button(
                            &mut cols[0],
                            self.t("取消", "Cancel"),
                            true,
                            44.0,
                        )
                        .clicked()
                        {
                            revoke_action =
                                Some((String::new(), String::new(), false));
                        }
                        if theme::danger_button(
                            &mut cols[1],
                            self.t(
                                "确认撤销（旧令牌立即失效）",
                                "Confirm revoke"),
                            !self.revoke_inflight && !self.busy,
                            44.0,
                        )
                        .clicked()
                        {
                            revoke_action =
                                Some((confirm_udid.clone(), tail.clone(), true));
                        }
                    });
                });
        }
        if let Some((udid, tail, confirmed)) = revoke_action {
            if confirmed {
                self.revoke_confirm_udid = None;
                self.start_revoke_device_token(udid, tail);
            } else if udid.is_empty() {
                self.revoke_confirm_udid = None;
            } else {
                self.revoke_confirm_udid = Some(udid);
            }
        }
    }

    fn ui_wizard(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let cur = match self.wiz {
            WizStep::Plug => 0,
            WizStep::RecoverConfirm | WizStep::Upload => 1,
            WizStep::AppleLogin | WizStep::Apple2fa => 2,
            WizStep::Register | WizStep::DeviceToken => 3,
            WizStep::Cert | WizStep::Signing => 4,
            WizStep::Installing | WizStep::Done => 5,
        };
        theme::page_title(
            ui,
            self.t("添加设备", "Add device"),
            self.t(
                "六步向导：插线、上传配对、Apple 登录、注册令牌、证书签名、安装。",
                "Six-step wizard: cable, pairing upload, Apple sign-in, token, signing, install.",
            ),
        );
        theme::card(ui, |ui| {
            theme::step_bar(
                ui,
                &[
                    self.t("插线", "Cable"),
                    self.t("上传", "Upload"),
                    self.t("Apple 登录", "Apple sign-in"),
                    self.t("注册令牌", "Register & token"),
                    self.t("证书签名", "Cert & sign"),
                    self.t("安装", "Install"),
                ],
                cur,
            );
            if self.must_change_password {
                ui.colored_label(theme::WARN, self.t(
                    "⚠ 管理员密码还是初始密码：先装机，装完去服务器门户改密。",
                    "⚠ Initial admin password: finish setup, then change it in the portal."));
            }
            ui.weak(self.t("总进度", "Overall"));
            ui.add(
                egui::ProgressBar::new(self.pct)
                    .fill(theme::ORANGE)
                    .show_percentage(),
            );
        });
        ui.add_space(14.0);

        theme::card(ui, |ui| match self.wiz {
            WizStep::Plug => {
                ui.label(self.t(
                    "请用数据线连接手机，手机解锁停在主屏幕。",
                    "Connect the phone by cable, unlocked on the Home Screen.",
                ));
                ui.weak(self.t(
                    "手机弹出「信任此电脑」时点信任并输锁屏密码。",
                    "Tap Trust and enter the passcode when the phone asks.",
                ));
                theme::section_title(ui, self.t("开始前检查", "Preflight"));
                let dev_label = self.t("开发者模式已开（设置-隐私与安全性）", "Developer Mode is on").to_string();
                ui.checkbox(&mut self.preflight_dev_mode, dev_label);
                match self.detected_ios {
                    Some((maj, min)) => {
                        ui.weak(format!("{} iOS {maj}.{min}（{} iOS 17.4）",
                            self.t("真机版本：", "Device iOS:"),
                            self.t("配对最低", "pairing needs")));
                    }
                    None => {
                        ui.weak(self.t(
                            "iOS 版本点检测后读真机（配对最低 iOS 17.4，26.4 以下只走回环）。",
                            "iOS version is read from the device on Detect (pairing needs 17.4+)."));
                    }
                }
                if !self.expected_udid.is_empty()
                    && self.detected_ios.is_none() {
                    let lbl = self.t(
                        "已检测到设备但读不到 iOS 版本，我确认继续（低于 17.4 会在配对阶段失败）",
                        "iOS version unreadable; I confirm continuing (below 17.4 pairing will fail)")
                        .to_string();
                    ui.checkbox(&mut self.ios_unknown_confirmed, lbl);
                }
                // 免费名额真值展示（设备侧实测/服务端存档）。
                if let Some(used) = self.effective_free_slots() {
                    ui.weak(format!("{} {used} / 3{}",
                        self.t("免费名额已用：", "Free slots used:"),
                        if self.detected_free_slots.is_some() {
                            self.t("（本次检测实测）", " (measured on device)")
                        } else {
                            self.t("（服务端存档，检测后更新）",
                                   " (server record, refreshes on Detect)")
                        }));
                }
                // 免费名额满强确认勾选（未装 SB 时阻断，勾了才放行）。
                if self.effective_free_slots()
                    .map(|n| n >= 3).unwrap_or(false) {
                    let lbl = self.t(
                        "免费名额已满，我确认已删旧应用或装进 LiveContainer，继续",
                        "Free slots full; I confirm I deleted an old app or use LiveContainer")
                        .to_string();
                    ui.checkbox(&mut self.preflight_free_confirm, lbl);
                }
                let preflight = self.preflight();
                for level in [&preflight.ios, &preflight.developer_mode,
                              &preflight.free_slots, &preflight.certificates] {
                    match level {
                        CheckLevel::Pass => {}
                        CheckLevel::Warn(m) => { ui.weak(format!("⚠ {m}")); }
                        CheckLevel::Unknown(m) => { ui.weak(format!("？{m}")); }
                        CheckLevel::Block(m) => { ui.colored_label(theme::DANGER, m); }
                    }
                }
                ui.add_space(12.0);
                ui.strong(self.t("或导入现成配对（先填路径、检测设备，再校验；不必重新生成）",
                    "Or import existing pairing files (fill paths, detect device, then validate)"));
                let paths_before = (self.import_lockdown_path.clone(),
                                    self.import_rp_path.clone());
                ui.label(self.t("lockdown 配对文件路径", "Lockdown pairing file path"));
                ui.add_enabled(!self.busy, egui::TextEdit::singleline(
                    &mut self.import_lockdown_path)
                .font(egui::FontId::proportional(14.0)).desired_width(f32::INFINITY));
                ui.label(self.t("RPPairing 配对文件路径", "RPPairing file path"));
                ui.add_enabled(!self.busy, egui::TextEdit::singleline(
                    &mut self.import_rp_path)
                .font(egui::FontId::proportional(14.0)).desired_width(f32::INFINITY));
                // 校验后改路径：已校验字节立即失效，不拿旧文件上传。
                if self.imported_pairing.is_some()
                    && (paths_before.0 != self.import_lockdown_path
                        || paths_before.1 != self.import_rp_path) {
                    self.imported_pairing = None;
                    self.imported_paths = (String::new(), String::new());
                    self.notice = self.t(
                        "导入路径已改，旧校验作废，请重新校验。",
                        "Import paths changed; validate again.").to_string();
                }
                if theme::secondary_button(
                    ui,
                    self.t("校验并采用导入配对", "Validate and use imported pairing"),
                    !self.busy,
                    44.0,
                )
                .clicked() {
                    if self.expected_udid.is_empty() {
                        self.error = self.t(
                            "先点「检测设备」锁定当前设备，再导入配对（要核对归属）。",
                            "Detect the device first, then import pairing.")
                            .to_string();
                    } else {
                        // 读文件+校验走后台限长读，UI 线程不卡。
                        let paths = (self.import_lockdown_path.clone(),
                                     self.import_rp_path.clone());
                        let udid = self.expected_udid.clone();
                        self.set_busy_kind(BusyKind::Import,
                            "校验导入配对…", "Validating imported pairing…");
                        self.spawn_task(
                            TaskKind::Wizard, TaskSlot::Import, async move {
                                let r = (|| {
                                    let lockdown = read_pairing_file_capped(
                                        &paths.0, "lockdown")?;
                                    let rppairing = read_pairing_file_capped(
                                        &paths.1, "rppairing")?;
                                    validate_imported_pairing(
                                        &lockdown, "lockdown", Some(&udid))
                                        .map_err(|e| format!("{e:#}"))?;
                                    validate_imported_pairing(
                                        &rppairing, "rppairing", Some(&udid))
                                        .map_err(|e| format!("{e:#}"))?;
                                    Ok::<_, String>((lockdown, rppairing))
                                })();
                                TaskEvent::ImportValidated(r, paths, udid)
                            });
                    }
                }
                if self.imported_pairing.is_some() {
                    ui.weak(self.t("已采用导入配对（上传前实连当前设备验证归属，不过不上传）。",
                        "Imported pairing in use (ownership verified on device before upload)."));
                }
                // 进度勾与按钮同一判定 can_continue。
                let detected = !self.expected_udid.is_empty();
                let mut prog = WizardProgress::default();
                if detected && preflight.can_continue() {
                    prog.mark_done(ProgressStep::Preflight);
                }
                ui.weak(prog.summary_line());
                ui.add_space(18.0);
                if self.busy {
                    self.ui_busy(ui);
                } else if theme::primary_button(
                    ui,
                    if detected
                        && !import_intent_satisfied(
                            &self.import_lockdown_path,
                            &self.import_rp_path,
                            self.imported_pairing.is_some()) {
                        self.t("先校验导入配对", "Validate imported pairing first")
                    } else if detected {
                        self.t("继续上传配对", "Continue to upload pairing")
                    } else {
                        self.t("检测设备，下一步", "Detect device, next")
                    },
                    !self.background_device
                        && (!detected || preflight.can_continue()),
                    48.0,
                ).clicked()
                {
                    self.start_detect();
                }
            }
            WizStep::RecoverConfirm => {
                // SB-X-01 恢复确认步：先说清后果再让用户确认，
                // 不用「重跑向导补传」这类必然失败的指引。
                theme::section_title(ui, self.t("已知设备恢复", "Known-device recovery"));
                ui.add_space(8.0);
                let dev_label = if self.recovery_device_name.is_empty() {
                    format!("{}（…{}）",
                        self.t("这台设备", "This device"), self.device_tail)
                } else {
                    format!("{}（…{}）",
                        self.recovery_device_name, self.device_tail)
                };
                ui.label(format!(
                    "{} {}",
                    dev_label,
                    self.t("已在服务器登记。", "is already registered on the server.")));
                ui.weak(self.t(
                    "如果你丢了这台设备的令牌、换机或重装了 SideBridge，可以在这里恢复：小助手会 USB 实连复检这台设备，重新上传配对，并生成新设备令牌。设备登记、应用和任务记录保留，不用删设备。",
                    "If you lost this device token, changed phones, or reinstalled SideBridge, recover here: the helper re-checks this USB device, re-uploads pairing, and issues a new device token. Registration, apps, and jobs are kept."));
                ui.colored_label(theme::WARN, self.t(
                    "⚠ 确认恢复后，旧设备令牌会被立即撤销。手机若还在用旧令牌，恢复后必须换成稍后生成的新令牌。",
                    "⚠ Confirming recovery immediately revokes the old device token. If the phone still uses it, switch to the new token issued later."));
                ui.weak(self.t(
                    "恢复需要管理员登录 + 数据线实连这台设备；只靠配对码不能覆盖已登记设备。",
                    "Recovery requires admin sign-in plus this device on USB; a pairing code alone cannot overwrite a registered device."));
                ui.add_space(16.0);
                if theme::primary_button(
                    ui,
                    self.t(
                        "确认恢复，撤销旧令牌并继续",
                        "Confirm recovery, revoke old token"),
                    !self.busy && self.admin_token.is_some(),
                    48.0,
                ).clicked() {
                    self.confirm_recovery();
                }
                if self.admin_token.is_none() {
                    ui.weak(self.t(
                        "当前没有管理员登录，无法恢复。请回连接页重新登录管理员后再走恢复。",
                        "No admin sign-in, recovery is unavailable. Sign in as admin first."));
                }
                ui.add_space(8.0);
                if theme::secondary_button(
                    ui,
                    self.t("取消恢复，不改动旧令牌", "Cancel recovery, keep old token"),
                    !self.busy,
                    44.0,
                )
                .clicked() {
                    self.recovery_confirmed_udid.clear();
                    self.wiz = WizStep::Plug;
                    self.notice = self.t(
                        "已取消恢复，旧设备令牌未改动。",
                        "Recovery cancelled; the old device token is unchanged.")
                        .to_string();
                }
            }
            WizStep::Upload => {
                if !self.device_tail.is_empty() {
                    ui.label(format!(
                        "{}（…{}）",
                        self.t("已找到设备", "Device found"),
                        self.device_tail
                    ));
                }
                self.ui_busy_or_log(ui);
            }
            WizStep::AppleLogin => {
                theme::section_title(ui, self.t("登录 Apple ID", "Sign in to Apple ID"));
                ui.weak(self.t(
                    "密码只发给你的服务器，不保存在这台电脑。",
                    "The password goes only to your server and is not stored here.",
                ));
                ui.add_space(8.0);
                ui.label("Apple ID");
                ui.add_enabled(
                    !self.busy,
                    egui::TextEdit::singleline(&mut self.apple_id)
                .font(egui::FontId::proportional(14.0))
                        .desired_width(f32::INFINITY),
                );
                ui.add_space(8.0);
                ui.label(self.t("密码", "Password"));
                ui.add_enabled(
                    !self.busy,
                    egui::TextEdit::singleline(&mut self.apple_password)
                .font(egui::FontId::proportional(14.0))
                        .password(true)
                        .desired_width(f32::INFINITY),
                );
                ui.add_space(16.0);
                if self.busy {
                    self.ui_busy(ui);
                    theme::tinted_card(ui, theme::ORANGE, |ui| self.ui_apple_retry(ui));
                } else {
                    // 失败终局进度：最后一次重试次数/身份留着显示。
                    if !self.error.is_empty() && self.apple_retry.is_some() {
                        theme::tinted_card(ui, theme::ORANGE, |ui| self.ui_apple_retry(ui));
                    }
                    if theme::primary_button(ui, self.t("登录", "Sign in"), true, 48.0)
                        .clicked()
                    {
                        self.start_apple_login();
                    }
                    // 跳过只在刷新后确认已登录时出现。
                    if status_is_fresh(self.status_fresh_at_unix, now_unix())
                        && self.status.as_ref().map(|st| st.apple_id_logged_in).unwrap_or(false) {
                        ui.add_space(8.0);
                        if theme::secondary_button(
                            ui,
                            self.t("服务器已登录，跳过这步", "Already signed in on the server, skip"),
                            true,
                            40.0,
                        )
                        .clicked() {
                            self.error.clear();
                            self.apple_password.clear();
                            self.start_register();
                        }
                    }
                }
            }
            WizStep::Apple2fa => {
                theme::section_title(ui, self.t("输入验证码", "Enter verification code"));
                if !self.apple_prompt.is_empty() {
                    ui.weak(&self.apple_prompt);
                }
                ui.add_space(8.0);
                let code_hint = self.t("6 位验证码", "6-digit code");
                ui.add_enabled(
                    !self.busy,
                    egui::TextEdit::singleline(&mut self.twofa_code)
                .font(egui::FontId::proportional(14.0))
                        .hint_text(code_hint)
                        .desired_width(f32::INFINITY),
                );
                ui.add_space(16.0);
                if self.busy {
                    self.ui_busy(ui);
                    theme::tinted_card(ui, theme::ORANGE, |ui| self.ui_apple_retry(ui));
                } else {
                    if !self.error.is_empty() && self.apple_retry.is_some() {
                        theme::tinted_card(ui, theme::ORANGE, |ui| self.ui_apple_retry(ui));
                    }
                    if theme::primary_button(ui, self.t("提交验证码", "Submit code"), true, 48.0)
                        .clicked()
                    {
                        self.start_apple_2fa();
                    }
                    // X-P2-3：没收到码时换方式，不必取消重登。
                    let mut twofa_action: Option<(&str, Option<i64>)> = None;
                    if theme::secondary_button(
                        ui,
                        self.t("没收到？重新发送", "Resend code"),
                        true,
                        40.0,
                    )
                    .clicked() {
                        twofa_action = Some(("resend", None));
                    }
                    if theme::secondary_button(
                        ui,
                        self.t("发送到受信任设备", "Send to trusted devices"),
                        true,
                        40.0,
                    )
                    .clicked() {
                        twofa_action = Some(("sendToDevices", None));
                    }
                    if let Some(prompt) = self.apple_twofa.clone() {
                        for number in &prompt.twofa_numbers {
                            let label = if number.last_two_digits.is_empty() {
                                "通过短信发送".to_string()
                            } else {
                                format!("短信发送到尾号 {}", number.last_two_digits)
                            };
                            if theme::secondary_button(ui, &label, true, 40.0)
                                .clicked() {
                                twofa_action = Some(("sendSms", Some(number.id)));
                            }
                        }
                    }
                    if let Some((action, number_id)) = twofa_action {
                        self.start_apple_2fa_action(action, number_id);
                    }
                    ui.add_space(8.0);
                    if theme::secondary_button(
                        ui,
                        self.t("取消登录，重新输入", "Cancel sign-in"),
                        true,
                        40.0,
                    )
                    .clicked()
                    {
                        self.abort_apple_login();
                    }
                }
            }
            WizStep::Register => {
                self.ui_busy_or_log(ui);
                if !self.busy && self.retry.is_some() {
                    ui.add_space(8.0);
                    if theme::inline_button(
                        ui,
                        self.t("去 Apple ID 登录", "Go to Apple ID sign-in"),
                        true,
                    )
                    .clicked()
                    {
                        self.error.clear();
                        self.retry = None;
                        self.wiz = WizStep::AppleLogin;
                    }
                }
            }
            WizStep::DeviceToken => {
                theme::section_title(ui, self.t("设备令牌已生成", "Device token generated"));
                ui.weak(self.t(
                    "复制保存好，再点继续。",
                    "Copy and keep it safe, then continue.",
                ));
                ui.add_space(8.0);
                let mut shown = self.device_token.clone();
                ui.add(
                    egui::TextEdit::singleline(&mut shown)
                .font(egui::FontId::proportional(14.0))
                        .interactive(false)
                        .desired_width(f32::INFINITY),
                );
                ui.add_space(10.0);
                if theme::primary_button(
                    ui,
                    if self.token_copied {
                        self.t("已复制 ✓", "Copied ✓")
                    } else {
                        self.t("复制设备令牌", "Copy device token")
                    },
                    !self.token_copy_pending,
                    44.0,
                )
                .clicked()
                {
                    // SB-HLP-12：复制后后台读回比对，一致才
                    // 放行继续；剪贴板历史风险复制时就明说。
                    ctx.copy_text(self.device_token.clone());
                    self.clipboard_token = self.device_token.clone();
                    self.token_copied = false;
                    self.token_copied_at = 0;
                    self.token_copy_pending = true;
                    self.notice = self.t(
                        "正在读回验证复制是否成功…注意：剪贴板历史/云剪贴板可能留令牌副本，60 秒自动清除管不到历史，请手动清。",
                        "Verifying the copy… Clipboard history may keep a copy; clear it manually.")
                        .to_string();
                    self.spawn_task(TaskKind::Home, TaskSlot::Clipboard, async {
                        let read = tokio::task::spawn_blocking(read_clipboard_text)
                            .await.ok().flatten();
                        TaskEvent::ClipboardVerify(read)
                    });
                }
                if !self.token_copied && !self.token_copy_pending
                    && theme::inline_button(
                        ui,
                        self.t("我已手动保存令牌（不靠剪贴板）", "I saved the token manually"),
                        true,
                    )
                    .clicked() {
                    self.clipboard_token = self.device_token.clone();
                    self.token_copied = true;
                    self.token_copied_at = now_unix();
                    self.notice = self.t(
                        "已确认手动保存。剪贴板里若复制过令牌，60 秒后会比对清除；历史副本请手动清。",
                        "Manual save confirmed. Clipboard history copies still need manual clearing.")
                        .to_string();
                }
                ui.add_space(8.0);
                if theme::primary_button(
                    ui,
                    if self.pending_expiry.is_some() {
                        self.t("已复制保存，继续（处理登录失效）",
                               "Copied and saved, continue (handle expired sign-in)")
                    } else {
                        self.t("继续", "Continue")
                    },
                    self.token_copied,
                    48.0,
                )
                .clicked()
                {
                    // 用户确认已复制保存 = 安全点：先清展示令牌，
                    // 待处理过期在此应用一次，不再 start_cert
                    // 拿失效令牌继续走。
                    self.clipboard_clear_pending = true;
                    self.device_token.clear();
                    if !self.apply_pending_expiry_if_safe() {
                        self.start_cert();
                    }
                }
            }
            WizStep::Cert => {
                theme::section_title(ui, self.t("证书状态", "Certificate status"));
                if let Some(cert) = &self.cert {
                    for line in &cert.lines {
                        ui.weak(line);
                    }
                }
                ui.add_space(10.0);
                let risk_label = self.t(
                    "我已了解证书风险，确认继续签名",
                    "I understand the certificate risk and confirm signing",
                );
                ui.checkbox(&mut self.cert_risk_checked, risk_label);
                ui.weak(self.t(
                    "证书满时签名可能撤销旧证书，已签应用可能需要重签。",
                    "When certificates are full, signing may revoke an old one and signed apps may need re-signing.",
                ));
                ui.add_space(16.0);
                if self.busy {
                    self.ui_busy(ui);
                } else {
                    if theme::primary_button(
                        ui,
                        self.t("确认，开始签名", "Confirm and sign"),
                        self.cert_risk_checked,
                        48.0,
                    )
                    .clicked()
                    {
                        self.start_sign();
                    }
                    ui.add_space(8.0);
                    if theme::inline_button(
                        ui,
                        self.t("重新查证书状态", "Re-check certificate status"),
                        true,
                    )
                    .clicked() {
                        self.start_cert();
                    }
                }
            }
            WizStep::Signing | WizStep::Installing => {
                self.ui_busy_or_log(ui);
                if !self.busy && self.wiz == WizStep::Installing && self.retry.is_some() {
                    ui.add_space(8.0);
                    if theme::inline_button(ui, self.t("重新签名", "Sign again"), true)
                        .clicked()
                    {
                        self.error.clear();
                        self.start_sign();
                    }
                }
            }
            WizStep::Done => {
                theme::section_title(ui, self.t("全部完成 🎉", "All done 🎉"));
                ui.label(self.t(
                    "打开手机上的 SideBridge 即可使用。",
                    "Open SideBridge on the phone to use it.",
                ));
                // 收尾四步：前三步勾选，第四步真触发验证才勾。
                let mut step = Some(FinishStep::TrustDeveloper);
                let mut idx = 0usize;
                while let Some(st) = step {
                    if idx < 3 {
                        ui.checkbox(&mut self.finish_checked[idx], st.title_lang(self.english));
                    } else {
                        let mut checked = self.finish_checked[idx];
                        ui.add_enabled(false, egui::Checkbox::new(&mut checked, st.title_lang(self.english)));
                    }
                    ui.weak(st.guide_lang(self.english, self.transport_confirmed.as_str()));
                    idx += 1;
                    step = st.next();
                }
                if theme::primary_button(
                    ui,
                    self.t("触发验证（刷新服务器状态核对）",
                           "Verify (re-check server status)"),
                    true,
                    44.0,
                ).clicked() {
                    self.finish_verify_pending = true;
                    self.refresh_status_wizard();
                    if self.admin_token.is_none() {
                        self.finish_verify_pending = false;
                        self.verify_finish();
                    }
                }
                if self.finish_checked.iter().all(|c| *c) {
                    ui.colored_label(theme::SUCCESS, self.t("收尾四步已全部完成 ✓", "All finish steps done ✓"));
                }
                for line in shortcut_lines(self.english, self.transport_confirmed.as_str()) {
                    ui.weak(line);
                }
                // 版本检查（update_check.rs）：有新版才提示，
                // 文案含升级保数据；查不到安静不打扰。
                if let Some(status) = &self.update_status {
                    if let Some(hint) = update_hint(status) {
                        ui.weak(hint);
                    }
                }
                ui.add_space(18.0);
                if theme::primary_button(
                    ui,
                    self.t("回主页", "Back to Home"),
                    true,
                    48.0,
                )
                .clicked()
                {
                    self.leave_wizard_to_home();
                }
            }
        });

        self.ui_messages(ui);

        if self.wiz != WizStep::Done {
            ui.add_space(14.0);
            if theme::secondary_button(
                ui,
                self.t("取消向导，回主页", "Cancel wizard, back to Home"),
                !self.busy,
                44.0,
            )
            .clicked()
            {
                // 令牌展示中取消 = 明确放弃未复制令牌，
                // 待处理过期随即应用，不回主页再被清退。
                self.leave_wizard_to_home();
            }
            if self.busy {
                ui.weak(self.t(
                    "处理中请别关窗口、别拔线。",
                    "Keep this window open and the cable connected.",
                ));
            }
        }
    }

    fn ui_busy(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            theme::spinner(ui);
            ui.label(&self.busy_label);
        });
        ui.add_space(8.0);
        if theme::inline_button(ui, self.t("取消等待", "Cancel waiting"), true).clicked() {
            self.cancel_busy();
        }
    }

    /// Apple 登录等待：实时显示重试次数与每次换的身份
    /// （client_info / user_agent，服务端给脱敏值、本地再脱敏）。
    fn ui_apple_retry(&self, ui: &mut egui::Ui) {
        let Some(res) = &self.apple_retry else {
            ui.weak(self.t(
                "正在等服务器回报重试进度…",
                "Waiting for the server to report retry progress…",
            ));
            return;
        };
        if res.retrying {
            ui.weak(self.t("服务器正在换身份自动重试…", "Server is retrying with a new identity…"));
        }
        if let Some(m) = &res.progress_message {
            ui.weak(m);
        }
        if let Some(attempt) = res.retry_attempt {
            if attempt <= 0 {
                ui.strong(self.t("准备重试，尚未开始", "Preparing to retry"));
            } else {
                match res.retry_max {
                    Some(max) if max > 0 => {
                        ui.strong(format!("第 {attempt} 次重试（最多 {max} 次）"));
                    }
                    _ => {
                        ui.strong(format!("第 {attempt} 次重试"));
                    }
                }
            }
        }
        if res.retry_history.is_empty() {
            if let Some(ci) = &res.client_info_masked {
                ui.weak(format!("本次身份 client_info：{ci}"));
            }
            if let Some(ua) = &res.user_agent_masked {
                ui.weak(format!("本次身份 user_agent：{ua}"));
            }
        } else {
            for a in &res.retry_history {
                ui.weak(format!("第 {} 次：", a.attempt));
                if !a.client_info_masked.is_empty() {
                    ui.weak(format!("  client_info：{}", a.client_info_masked));
                }
                if !a.user_agent_masked.is_empty() {
                    ui.weak(format!("  user_agent：{}", a.user_agent_masked));
                }
            }
        }
    }

    fn ui_busy_or_log(&mut self, ui: &mut egui::Ui) {
        if !self.status_line.is_empty() {
            ui.strong(&self.status_line);
            ui.add_space(6.0);
        }
        match self.stage_pct {
            Some(sp) if self.busy => {
                ui.weak(self.t("本阶段进度", "This stage"));
                ui.add(
                    egui::ProgressBar::new(sp)
                        .fill(theme::ORANGE)
                        .show_percentage(),
                );
            }
            _ if self.busy => self.ui_busy(ui),
            _ => {}
        }
        if !self.log.is_empty() {
            ui.add_space(10.0);
            theme::card(ui, |ui| {
                egui::ScrollArea::vertical()
                    .max_height(200.0)
                    .stick_to_bottom(true)
                    .show(ui, |ui| {
                        for line in &self.log {
                            ui.weak(line);
                        }
                    });
            });
        }
    }

    /// 提示 + 失败中文重试（各屏共用）。
    fn ui_messages(&mut self, ui: &mut egui::Ui) {
        if !self.notice.is_empty() {
            ui.add_space(12.0);
            let notice = self.notice.clone();
            theme::tinted_card(ui, theme::ORANGE, |ui| {
                ui.label(&notice);
            });
        }
        if !self.error.is_empty() && !self.busy {
            ui.add_space(12.0);
            theme::tinted_card(ui, theme::DANGER, |ui| {
            ui.colored_label(theme::DANGER, self.t("出错了", "Something went wrong"));
            ui.label(&self.error.clone());
            if let Some(retry) = self.retry {
                let rotating = matches!(retry, Retry::RotateDeviceToken);
                ui.weak(if rotating {
                    self.t(
                        "只有在确认旧令牌可以失效时才继续。手机端若正在使用旧令牌，需要随后同步替换。",
                        "Continue only if it is safe to invalidate the old token. If the phone uses it, update the phone afterward.",
                    )
                } else {
                    self.t(
                        "检查数据线、手机解锁和网络后点重试。",
                        "Check the cable, unlock and network, then retry.",
                    )
                });
                ui.add_space(8.0);
                if theme::primary_button(
                    ui,
                    if rotating {
                        self.t("确认重新生成，旧令牌将失效", "Confirm rotation; invalidate old token")
                    } else {
                        self.t("重试", "Retry")
                    },
                    true,
                    44.0,
                )
                .clicked()
                {
                    self.do_retry(retry);
                }
            }
            });
        }
    }
}

/// 加载系统字体：西文用 Segoe UI（Windows 原生界面字体），
/// 中文回退微软雅黑；等宽用 Consolas + 雅黑回退。
/// 旧版把雅黑顶到最前面，西文/数字也变成雅黑字形，看着怪；
/// 现在按字形回退，各用各的原生字体。
fn load_ui_fonts(ctx: &egui::Context) {
    fn read_font(candidates: &[&str]) -> Option<Vec<u8>> {
        for path in candidates {
            let size_ok = std::fs::metadata(path)
                .map(|m| m.len() > 0 && m.len() <= 32 * 1024 * 1024)
                .unwrap_or(false);
            if size_ok {
                if let Ok(bytes) = std::fs::read(path) {
                    return Some(bytes);
                }
            }
        }
        None
    }
    let latin = read_font(&[
        r"C:\Windows\Fonts\segoeui.ttf",
        "/System/Library/Fonts/Helvetica.ttc",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    ]);
    let cjk = read_font(&[
        r"C:\Windows\Fonts\msyh.ttc",
        r"C:\Windows\Fonts\msyhl.ttc",
        r"C:\Windows\Fonts\simhei.ttf",
        "/System/Library/Fonts/PingFang.ttc",
        "/System/Library/Fonts/Hiragino Sans GB.ttc",
        "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
        "/usr/share/fonts/truetype/noto/NotoSansCJK-Regular.ttc",
    ]);
    let mono = read_font(&[
        r"C:\Windows\Fonts\consola.ttf",
        "/System/Library/Fonts/Menlo.ttc",
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
    ]);
    if latin.is_none() && cjk.is_none() && mono.is_none() {
        return;
    }
    let mut fonts = egui::FontDefinitions::default();
    let mut proportional: Vec<String> = Vec::new();
    if let Some(bytes) = latin {
        fonts.font_data.insert(
            "ui-latin".to_owned(),
            egui::FontData::from_owned(bytes).into(),
        );
        proportional.push("ui-latin".to_owned());
    }
    if let Some(bytes) = cjk {
        fonts.font_data.insert(
            "cjk".to_owned(),
            egui::FontData::from_owned(bytes).into(),
        );
        proportional.push("cjk".to_owned());
    }
    let mut monospace: Vec<String> = Vec::new();
    if let Some(bytes) = mono {
        fonts.font_data.insert(
            "ui-mono".to_owned(),
            egui::FontData::from_owned(bytes).into(),
        );
        monospace.push("ui-mono".to_owned());
    }
    if proportional.iter().any(|n| n == "cjk") {
        monospace.push("cjk".to_owned());
    }
    // 系统字体排前面，egui 自带字体兜底（图标/符号）。
    for (family, names) in [
        (egui::FontFamily::Proportional, proportional),
        (egui::FontFamily::Monospace, monospace),
    ] {
        if names.is_empty() {
            continue;
        }
        let entry = fonts.families.entry(family).or_default();
        for (i, name) in names.into_iter().enumerate() {
            entry.insert(i, name);
        }
    }
    ctx.set_fonts(fonts);
}

pub fn run_gui() -> Result<()> {
    // Prevent two GUI processes from overwriting each other's config snapshots.
    let _instance_lock = store::acquire_instance_lock()
        .map_err(|e| anyhow::anyhow!(e))?;
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_icon(std::sync::Arc::new(egui::IconData {
                // 64x64 RGBA 原始像素（assets/icon.png 同图），免引入图片解码依赖。
                rgba: include_bytes!("../assets/icon.rgba").to_vec(),
                width: 64,
                height: 64,
            }))
            .with_inner_size([920.0, 640.0])
            .with_min_inner_size([760.0, 540.0]),
        ..Default::default()
    };
    eframe::run_native(
        "BridgeHelper-桥助手",
        options,
        Box::new(|cc| Ok(Box::new(App::new(cc)))),
    )
    .map_err(|e| anyhow::anyhow!("{e}"))
}

#[cfg(test)]
mod expiry_gate_tests {
    use super::*;

    fn input(busy: bool, kind: BusyKind, showing: bool) -> ExpiryGateInput {
        ExpiryGateInput {
            busy,
            busy_kind: kind,
            showing_fresh_device_token: showing,
        }
    }

    #[test]
    fn non_cancellable_and_showing_token_defer_expiry() {
        // SB-HLP-01/HIST-07：上传/签发/签名/安装在飞暂存。
        for kind in [BusyKind::Upload, BusyKind::DeviceToken,
                     BusyKind::Sign, BusyKind::Install] {
            assert_eq!(auth_expiry_gate(input(true, kind, false)),
                       ExpiryDecision::Defer);
        }
        // SB-HIST-06：令牌展示期 busy 已结束仍暂存。
        assert_eq!(auth_expiry_gate(input(false, BusyKind::None, true)),
                   ExpiryDecision::Defer);
    }

    #[test]
    fn panic_only_resets_own_slot_busy() {
        // SB-HLP-06：并行槽 panic 不清不可取消步 busy。
        for slot in [TaskSlot::Status, TaskSlot::Transport,
                     TaskSlot::Backup, TaskSlot::Update,
                     TaskSlot::Clipboard] {
            for kind in [BusyKind::Upload, BusyKind::DeviceToken,
                         BusyKind::Sign, BusyKind::Install] {
                assert!(!panic_resets_busy(slot, kind));
            }
        }
        assert!(panic_resets_busy(TaskSlot::Wizard, BusyKind::Sign));
        assert!(panic_resets_busy(TaskSlot::Auth, BusyKind::Login));
        assert!(!panic_resets_busy(TaskSlot::Auth, BusyKind::Install));
        assert!(panic_resets_busy(TaskSlot::Import, BusyKind::Import));
        assert!(!panic_resets_busy(TaskSlot::Import, BusyKind::Upload));
    }

    #[test]
    fn idle_and_cancellable_apply_immediately() {
        assert_eq!(auth_expiry_gate(input(false, BusyKind::None, false)),
                   ExpiryDecision::ApplyNow);
        for kind in [BusyKind::Home, BusyKind::Register,
                     BusyKind::Cert, BusyKind::Apple, BusyKind::Detect] {
            assert_eq!(auth_expiry_gate(input(true, kind, false)),
                       ExpiryDecision::ApplyNow);
        }
        // busy 已结束的残留 kind 不构成保护。
        assert_eq!(auth_expiry_gate(input(false, BusyKind::Upload, false)),
                   ExpiryDecision::ApplyNow);
    }

    #[test]
    fn stronger_expiry_wins_merge() {
        assert_eq!(ExpiryKind::SessionExpired
                       .merge(ExpiryKind::AdminUnauthorized),
                   ExpiryKind::AdminUnauthorized);
        assert_eq!(ExpiryKind::AdminUnauthorized
                       .merge(ExpiryKind::SessionExpired),
                   ExpiryKind::AdminUnauthorized);
        assert_eq!(ExpiryKind::LocalExpired
                       .merge(ExpiryKind::AdminUnauthorized),
                   ExpiryKind::LocalExpired);
        assert_eq!(ExpiryKind::SessionExpired
                       .merge(ExpiryKind::SessionExpired),
                   ExpiryKind::SessionExpired);
    }
}
