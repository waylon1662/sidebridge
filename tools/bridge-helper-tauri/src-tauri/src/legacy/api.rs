//! 服务器接口（与服务端契约严格一致，字段解析做防御性兼容）：
//!   POST /helper/api/login            {password} -> {token, expiresAt}
//!   GET  /helper/api/status           头 X-Helper-Admin-Token
//!        -> {appleIdLoggedIn, appleId, devices:[{udidTail,name,pairingTypes}],
//!            certCount, certLimit,
//!            appIdUsage:{used,max,available,freeLimit,warning:bool,message},
//!            backup:{lastExportAt,remindDays,reminderDue,message},
//!            refreshFailures:{...}, notices:[提醒文案...]}
//!        注：freeSlotsUsed 是设备侧真值（小助手检测时采集后
//!        经 POST /helper/api/free-slots 按 UDID 上报）；未上报
//!        的设备显式 null + freeSlots{known:false}，预检按未知。
//!        parse_status 兼容 freeSlotsUsed/freeSlots.used，
//!        devices[] 每台带自己的 freeSlotsUsed/freeSlots。
//!            （也兼容旧平铺 appIdUsed/appIdLimit/lastBackupAt）
//!   POST /helper/api/logout           头 X-Helper-Admin-Token，吊销令牌
//!   POST /helper/api/onboard/sessions 头 X-Helper-Admin-Token
//!        -> {sessionToken, code, helperToken, expiresAt}（code 内部用不显示）
//!   POST /helper/api/apple-login      {appleId,password}
//!        -> {loginKey, needs2fa, prompt, done, message, loginProgress}
//!   POST /helper/api/apple-login/2fa  {loginKey, code} 或 {loginKey, action:"abort"}
//!        -> {done, needs2fa, prompt, error, message, loginProgress}
//!   GET  /helper/api/apple-login/status 头 X-Login-Key（loginKey 必填：
//!        服务端 9ec19be 无参直接 400「缺少 loginKey」，拿到 loginKey
//!        前无法轮询；begin 约 2 秒后返回 loginKey+Pending，之后带
//!        loginKey 轮询实时显示）
//!   loginProgress 实际字段（服务端已脱敏，客户端再脱敏一遍）：
//!        {attempt, maxAttempts, retrying, message,
//!         identities: [{attempt, clientInfo/client_info,
//!                       userAgent/user_agent}]}
//!        也兼容旧 loginRetry{history:[...]}、平铺字段及 snake_case。
//!   现有向导接口带 X-Helper-Admin-Token + X-Onboard-Token（=sessionToken）：
//!   GET  /onboard/api/state、POST /onboard/api/register-team、
//!   POST /onboard/api/device-token、GET /onboard/api/cert-status、
//!   POST /onboard/api/sign-sb         {confirmCertRisk:true}
//!   POST /onboard/api/pairing?type=lockdown|rppairing（正文为配对字节）
//!        已知设备恢复时另带布尔头 X-Recover-Known-Device: 1 与
//!        X-Recover-Udid: <完整 UDID>，归属验证头
//!        X-Device-Ownership-Verified: true（USB 实连验归属后才置），
//!        且必须同时带有效的 X-Helper-Admin-Token；配对码本身不能
//!        覆盖已知设备。成功响应可带 recoveredKnownDevice: true，
//!        表示旧设备令牌已撤销。契约清单见修复 NOTES。
//! 错误统一 {error:{code,message}}，message 是中文，直接显示给用户。
//! 令牌只放请求头，不进 URL、不打印、不落盘（凭据库除外，见 store.rs）。

use crate::legacy::log_redact::{mask_identity, redact_text};
use crate::legacy::server_message;
use serde_json::Value;
use std::fmt;

#[derive(Debug, Clone)]
pub(crate) struct ApiError {
    pub status: Option<u16>,
    pub code: Option<String>,
    pub message: String,
    /// 本地超时（服务端可能仍在跑，调用方须对账不能盲重试）。
    pub is_timeout: bool,
}
impl ApiError {
    pub(crate) fn msg(message: String) -> Self {
        ApiError { status: None, code: None, message: truncate_message(&message), is_timeout: false }
    }
}

/// 精确作用域码全等匹配，不用子串：Apple 的 session_expired
/// 既不清管理员令牌、也不当向导会话过期。无码不猜。
/// ApiError 与上传流程 FlowError 共用同一套分类，口径不分叉。
pub(crate) fn is_admin_unauthorized_code(status: Option<u16>, code: Option<&str>) -> bool {
    status == Some(401) && matches!(code,
        Some("token_expired" | "admin_token_expired" | "helper_admin_token_expired"
            | "invalid_admin_token" | "admin_unauthorized" | "unauthorized"
            // 服务端 a500b80 实际码：令牌缺失/失效/改密码后失效。
            | "helper_admin_token_missing" | "helper_admin_token_invalid"))
}
/// SB-X-08：按精确错误码语义判定，不靠 401/403/404 状态门
/// ——服务端 pairing_code_used/udid_locked 是 409、
/// pairing_window_expired 是 410，旧状态门让它们永远判不出
/// 会话失效、不清旧会话。只认 4xx（5xx 是 REV-16 内部错误，
/// 不误清）；pairing_invalid 是文件格式问题、pairing_device_
/// known 是已知设备恢复、sign_in_progress 是签名进行中，
/// 都不清会话。udid_locked 会话已锁另一台，须换新会话。
pub(crate) fn is_session_expired_code(status: Option<u16>, code: Option<&str>) -> bool {
    matches!(status, Some(400..=499))
        && matches!(code,
            Some("onboard_session_expired" | "onboard_token_expired"
                | "invalid_onboard_token" | "onboard_token_invalid"
                | "onboard_unauthorized" | "onboard_session_not_found"
                | "onboard_token_missing" | "pairing_window_expired"
                | "pairing_code_missing" | "udid_locked"
                | "pairing_code_used" | "pairing_code_expired"
                | "invalid_pairing_code" | "helper_token_invalid"
                | "helper_token_missing" | "onboard_code_mismatch"))
}

/// 密码长度上限（字节）与服务端对齐（SB-X-16）：管理员登录/
/// 改密与 Apple ID 登录服务端都接受至 1024 字节，Helper
/// 本地不能更严把合法长密码挡在门外。
pub(crate) const MAX_PASSWORD_BYTES: usize = 1024;

pub(crate) fn password_len_ok(password: &str) -> bool {
    !password.is_empty() && password.len() <= MAX_PASSWORD_BYTES
}

/// X-P2-1 版本门禁：本客户端协议版本。所有请求带
/// X-SideBridge-Api-Version 头，服务端据此对过旧/过新客户端
/// 回 426 明确文案；status 的 version.apiVersion/
/// minClientApiVersion 本地再判一次，不靠服务端兜底。
pub(crate) const CLIENT_API_VERSION: i64 = 1;

/// apiVersion 门禁判定（可单测，与 iOS 同口径）：旧服务端无
/// 字段不拦截；minClient 高于本机 → 升级小助手；apiVersion
/// 高于本机 → 升级服务端；低于 1 → 异常。
pub(crate) fn api_compatibility_error(
    api_version: Option<i64>, min_client: Option<i64>,
) -> Option<String> {
    if let Some(min) = min_client {
        if min > CLIENT_API_VERSION {
            return Some(format!(
                "服务器要求客户端协议版本至少 {min}，当前小助手为 {CLIENT_API_VERSION}，请先升级小助手再继续"));
        }
        if min < 1 {
            return Some(format!("服务器协议版本异常（minClientApiVersion={min}），已停止，请核对服务器版本"));
        }
    }
    if let Some(v) = api_version {
        if v < 1 {
            return Some(format!("服务器协议版本异常（apiVersion={v}），已停止，请核对服务器版本"));
        }
        if v > CLIENT_API_VERSION {
            return Some(format!(
                "服务器协议版本 {v} 高于小助手支持的 {CLIENT_API_VERSION}，请先升级小助手再继续"));
        }
    }
    None
}

/// 超时预算（秒）：客户端超时必须覆盖服务端最坏同步段
/// + 余量，否则服务端还在跑、客户端先放弃，用户盲目
/// 重试撞 portal 锁/重复动作（契约 fixture
/// timeoutBudgetsSecs/serverWorstSyncSecs 同步）。服务端
/// 最坏同步段：portal 排队 20、单段 120、复合段
/// （dev_session 构建）900、证书查询 single-flight 等待
/// 25；register-team = 排队20+复合900+取团队120+注册120
/// =1160；cert-status = flight25+排队20+复合900+取团队120
/// +列证书120=1185；sign-sb 提交前先跑同一证书查询，
/// 同 1185（签名本身异步，状态轮询另有截止）。
/// 2FA 等待 180 在服务端线程，begin/2fa/status 约 2 秒返回。
pub(crate) mod timeouts {
    /// 状态/短接口：服务端 status 证书探针封顶 5 秒。
    pub(crate) const SHORT: u64 = 30;
    /// 管理员登录（argon 校验 + DB）。
    pub(crate) const LOGIN: u64 = 60;
    /// Apple 登录 begin/2fa/status：服务端约 2 秒返回一步，
    /// 30 秒足够含 finalize，不干等。
    pub(crate) const APPLE_STEP: u64 = 30;
    /// 注册 team：覆盖最坏同步段 1160 + 余量。
    /// 超时后须查状态对账，不盲重试。
    pub(crate) const REGISTER_TEAM: u64 = 21 * 60;
    /// 查证书：覆盖最坏同步段 1185 + 余量。
    pub(crate) const CERT_STATUS: u64 = 21 * 60;
    /// sign-sb 提交：提交前证书查询同 CERT_STATUS 口径。
    pub(crate) const SIGN_SUBMIT: u64 = 21 * 60;
}

/// REV-16：服务端内部/数据库错误是「暂时不可用」，不是认证
/// 失败。5xx 一律不算管理员/会话失效（上面两判定只认精确
/// 401 码）；内部类错误码即使状态异常也按不可用处理。
/// 调用方须保留管理员令牌与向导会话，稍后重试，不引导
/// 重新登录、不清凭据。
pub(crate) fn is_server_unavailable_code(status: Option<u16>, code: Option<&str>) -> bool {
    matches!(status, Some(500..=599))
        || matches!(code,
            Some("internal" | "db_error" | "database_error"
                | "helper_admin_check_failed" | "admin_check_failed"
                | "device_token_check_failed"))
}

/// 内部/数据库类错误不回显服务端原文（可能带 SQL/路径/
/// 连接细节）：统一换成不泄漏的中文提示，并明说登录状态
/// 已保留。已知安全的 5xx（如 disk_unknown、队列满）保留
/// 服务端中文文案；无码 5xx 同样不回显原文。
pub(crate) fn sanitize_server_error_message(
    status: Option<u16>, code: Option<&str>, message: &str,
) -> String {
    let sensitive = matches!(code,
        Some("internal" | "db_error" | "database_error"
            | "helper_admin_check_failed" | "admin_check_failed"
            | "device_token_check_failed"))
        || (matches!(status, Some(500..=599)) && code.is_none());
    if sensitive {
        return "服务器暂时无法处理（内部/数据库错误），登录状态已保留，请稍后重试；不用重新登录，也不要清除令牌".to_string();
    }
    truncate_message(message)
}

/// 服务端配对类错误码的中文下一步指引（契约对齐
/// signbridge onboard.rs 当前码表）。未知码返回 None，
/// 不猜、不覆盖服务端原文。
pub(crate) fn pairing_code_hint(code: Option<&str>) -> Option<&'static str> {
    match code {
        Some("pairing_device_known" | "pairing_recovery_confirmation_required") =>
            Some("这台设备已在服务器登记，配对码不能覆盖；请用小助手图形向导登录管理员，走「已知设备恢复」确认（确认后旧设备令牌会被撤销）"),
        Some("pairing_recovery_admin_required") =>
            Some("覆盖/确认已登记设备需要管理员凭据，请先在小助手登录管理员再重试，配对码不能覆盖"),
        Some("pairing_recovery_udid_mismatch" | "pairing_confirmation_mismatch") =>
            Some("恢复确认绑定的设备与本次连接的设备不一致，请只连要恢复的那台、核对尾号后重新确认"),
        Some("pairing_unverified_confirmation_required") =>
            Some("这台设备的配对仅凭配对码登记、未经管理员确认：请用小助手管理员登录重新上传双配对，或在向导里核对 UDID 尾号后显式确认，再继续注册/签名"),
        Some("pairing_incomplete" | "pairing_not_uploaded") =>
            Some("双配对不齐全（lockdown + RPPairing 须同会话两份都上传）：检查网络后在小助手重新上传双配对，不要只补一份就注册"),
        Some("pairing_already_uploaded") =>
            Some("这台设备的配对已上传过，配对码不能重复覆盖；要重新配对请重新生成配对码，或用图形向导管理员恢复"),
        Some("cert_risk_not_confirmed") =>
            Some("签名需要先确认证书风险：回证书步勾选风险确认后再签名"),
        Some("disk_unknown") =>
            Some("服务器暂时无法确认磁盘空间，签名已被拒绝（不是登录失效）；稍后再试，不要清除令牌"),
        Some("disk_full") =>
            Some("服务器磁盘空间不足，签名已被拒绝；清理服务器磁盘后再试"),
        Some("sign_queue_full") =>
            Some("服务器签名队列已满，稍后再试，不要反复点签名"),
        // X-P3-2：其余服务端码的下一步指引补齐，不只回原文。
        Some("rate_limited" | "portal_rate_limited" | "install_resume_rate_limited"
            | "pairing_recovery_rate_limited") =>
            Some("请求太频繁已被限流，等一会儿再试，不要反复点"),
        Some("request_timeout" | "upload_timeout" | "portal_external_timeout") =>
            Some("服务端可能仍在处理或远端状态未知，先刷新状态对账，不要盲目重试同一动作"),
        Some("admin_password_wrong") =>
            Some("管理员密码不对，核对后重试；多次失败会触发限流"),
        Some("admin_password_changed") =>
            Some("管理员密码刚被修改，用新密码重新登录"),
        Some("password_change_required") =>
            Some("管理员初始密码必须先去服务器门户修改，改完重新登录小助手"),
        Some("cert_status_unknown") =>
            Some("证书状态未知（还没登录 Apple ID 或查询失败），先确认证书状态再签名"),
        Some("sidebridge_ipa_missing") =>
            Some("服务器上没有未签名的 SideBridge 安装包，请管理员先放好再签名"),
        Some("team_not_registered" | "team_register_failed" | "team_not_found") =>
            Some("设备还没注册到团队，回向导注册步重新注册"),
        Some("not_logged_in" | "session_expired") =>
            Some("服务器 Apple ID 未登录或会话已过期，在向导里重新登录 Apple ID"),
        Some("client_upgrade_required") =>
            Some("小助手版本太旧，请升级小助手后再继续"),
        Some("server_upgrade_required") =>
            Some("服务端版本太旧，请升级服务端（保留数据卷）后再继续"),
        Some("sign_in_progress") =>
            Some("已有签名在进行，等它完成后再试，不要重复提交"),
        Some("upload_busy" | "server_busy" | "portal_busy" | "backup_busy") =>
            Some("服务器正忙，等当前任务完成后再试"),

        // U4：fixture 其余现行码的下一步指引补齐（与 iOS
        // 中文映射同口径），不只回服务端原文。契约单测按
        // fixture errorCodes+legacyErrorCodes 全量断言有指引。
        Some("account_changed") =>
            Some("服务器账号已变更，请重新走首次接入确认"),
        Some("account_deleting" | "device_deleting") =>
            Some("服务器正在删除账号/设备，等删除完成后再试，不要重复提交"),
        Some("admin_login_required" | "portal_login_required") =>
            Some("请先登录服务器门户/小助手管理员再继续"),
        Some("app_id_limit" | "app_id_quota") =>
            Some("App ID 名额已用完，等名额释放或删掉不用的 App ID 再试"),
        Some("backup_failed" | "backup_snapshot_failed") =>
            Some("服务器备份失败，请查服务器日志后重试"),
        Some("backup_invalid") =>
            Some("备份文件无效，已拒绝导入，换一份完整备份再试"),
        Some("backup_too_large" | "body_too_large" | "payload_too_large") =>
            Some("上传内容超过服务器上限，已拒绝，减小文件后再试"),
        Some("bad_request") =>
            Some("请求参数有问题，核对输入后重试；反复出现请升级小助手/服务端"),
        Some("cancel_persist_failed") =>
            Some("取消状态没能保存，取消尚未确认，请稍后重试"),
        Some("certificate_revoked") =>
            Some("签名证书已被吊销，重新签名会换新证书，旧证书签的应用会失效"),
        Some("csrf_check_failed") =>
            Some("请求校验失败，请刷新后重试"),
        Some("device_deleted") =>
            Some("该设备已在服务器删除，请重新走首次接入"),
        Some("device_not_identified" | "udid_invalid" | "udid_required") =>
            Some("设备标识不对或还没锁定设备，只连要接入的那台重新检测"),
        Some("device_not_registered") =>
            Some("设备未在开发者账号注册，回向导注册步重新注册"),
        Some("device_token_check_failed") =>
            Some("服务器暂时无法校验设备令牌（内部/数据库错误），令牌未失效，稍后重试，不要清除令牌"),
        Some("device_token_invalid" | "device_token_udid_mismatch") =>
            Some("设备令牌不对或与本机 UDID 不匹配，在向导里重新生成令牌并同步到手机"),
        Some("device_token_required") =>
            Some("公网访问需要设备令牌，先在向导生成令牌并填进 SideBridge"),
        Some("download_busy") =>
            Some("服务器正忙于下载，等当前任务完成后再试"),
        Some("helper_admin_token_invalid" | "helper_admin_token_missing") =>
            Some("小助手管理员登录已失效，重新输入管理员密码登录"),
        Some("helper_token_invalid" | "helper_token_missing"
            | "onboard_session_expired" | "onboard_token_missing"
            | "pairing_window_expired" | "pairing_code_used"
            | "pairing_code_missing" | "onboard_code_mismatch"
            | "udid_locked") =>
            Some("向导会话/配对码已过期或已用过，重新开始向导生成新会话"),
        Some("install_link_expired") =>
            Some("安装链接已过期，回向导重新签名生成新链接"),
        Some("internal") =>
            Some("服务器内部错误，登录状态已保留，稍后重试；反复出现请查服务器日志，不要清除令牌"),
        Some("job_expired" | "job_not_cancellable" | "job_not_found"
            | "job_input_missing") =>
            Some("签名任务已过期/不存在/输入缺失，请重新提交签名"),
        Some("job_not_ready") =>
            Some("签名还没完成，等一会儿再查，不要重复提交"),
        Some("pairing_code_unavailable") =>
            Some("配对码暂时生成不出来，稍后重试"),
        Some("pairing_device_row_missing") =>
            Some("服务器还没有这台设备的配对记录，在小助手重新上传双配对"),
        Some("pairing_invalid") =>
            Some("配对文件格式不对，重新生成双配对后再上传"),
        Some("token_already_issued") =>
            Some("设备令牌已签发过，丢失请走已知设备恢复流程，不要重复签发"),
        Some("weak_export_password") =>
            Some("导出密码太弱，换更强的密码"),
        Some("wrong_export_password") =>
            Some("导出密码不对，核对后重试"),
        Some("job_active") =>
            Some("任务还在排队/运行中，先取消任务再删除，不要直接删"),
        Some("device_changed") =>
            Some("设备记录已变更，刷新设备列表后重新导入配对"),
        Some("device_unreachable") =>
            Some("设备连不上：确认手机解锁亮屏、与电脑/服务器同网后重试"),
        Some("icon_not_found") =>
            Some("这个应用没有可提取的图标，不影响签名安装，可忽略"),
        Some("job_in_progress") =>
            Some("这个应用已有排队/运行中的任务，等它完成后再试，不要重复提交"),
        Some("login_in_progress") =>
            Some("这个账号正在登录，等登录结束或取消后再切换账号"),
        Some("pairing_not_found") =>
            Some("这台设备还没有可导出的配对文件，先在向导里完成配对上传"),
        Some("pairing_udid_mismatch") =>
            Some("配对文件属于另一台设备，已拒绝导入；选对设备的配对文件再试"),
        Some("password_mismatch") =>
            Some("两次输入的新密码不一致，重新输入并确认"),
        Some("password_same") =>
            Some("新密码不能跟旧密码一样，换一个新密码"),
        Some("password_too_short") =>
            Some("新密码至少 12 位，换更长的密码"),
        Some("session_missing") =>
            Some("这个账号的登录会话已丢失，重新登录 Apple ID"),
        Some("signed_ipa_not_found") =>
            Some("已签安装包不存在（签名还没完成或已过期），确认任务完成后再下载；过期就重新签名"),
        Some("sync_incomplete") =>
            Some("设备返回的应用列表不完整，已跳过清理以免误删；稍后重新同步"),
        Some("upload_in_progress") =>
            Some("已有安装包在上传处理中，等它完成后再试"),
        _ => None,
    }
}

impl ApiError {
    pub(crate) fn is_admin_unauthorized(&self) -> bool {
        is_admin_unauthorized_code(self.status, self.code.as_deref())
    }
    pub(crate) fn is_session_expired(&self) -> bool {
        is_session_expired_code(self.status, self.code.as_deref())
    }
    pub(crate) fn is_server_unavailable(&self) -> bool {
        is_server_unavailable_code(self.status, self.code.as_deref())
    }
    /// SB-X-09：sign-sb 结果不确定（任意传输错误无 HTTP
    /// 状态，含超时/连接重置/响应中断）或服务端已在签名
    /// （sign_in_progress）时，必须先查状态对账，不能直接
    /// 判失败让用户盲目重签。明确 4xx 业务拒绝不在此列。
    pub(crate) fn sign_outcome_uncertain(&self) -> bool {
        self.status.is_none()
            || self.code.as_deref() == Some("sign_in_progress")
    }
}

/// 服务端文案入界面/日志前统一脱敏 + 截断。
pub(crate) fn truncate_message(s: &str) -> String {
    let s = redact_text(s.trim());
    if s.chars().count() <= 300 { return s; }
    format!("{}…（已截断）", s.chars().take(300).collect::<String>())
}
pub(crate) fn cap_str(s: &str, max: usize) -> String {
    let s = redact_text(s.trim());
    s.chars().take(max).collect()
}

/// serverTime 偏差（服务端 - 本机，秒）：login/status/
/// onboard-session 三处响应都带 serverTime，过期判断
/// 一律用校正后的 now，本机时钟快慢不误判。脏值/偏差
/// 超 1 天不采信（多半服务端时钟坏），返回 None 退本机。
pub(crate) fn server_time_offset_at(v: &Value, local_now: i64) -> Option<i64> {
    get_i64(v, &["serverTime", "server_time"])
        .filter(|t| (946_684_800..4_102_444_800).contains(t))
        .map(|server| server - local_now)
        .filter(|offset| offset.abs() <= 86_400)
}

pub(crate) fn server_time_offset(v: &Value) -> Option<i64> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .ok()?;
    server_time_offset_at(v, now)
}

/// 429 body 里的 retryAfterSecs（Retry-After 头的镜像，
/// 代理吞头时兜底）；钳制 1..=3600，脏值 None。
pub(crate) fn retry_after_from_body(text: &str) -> Option<i64> {
    let v: Value = serde_json::from_str(text).ok()?;
    v.get("error")
        .and_then(|e| get_i64(e, &["retryAfterSecs", "retry_after_secs"]))
        .filter(|n| (1..=3600).contains(n))
}

/// Retry-After 只认秒数形态（HTTP-date 旧服务端不用），
/// 钳制 1..=3600，脏值 None。
pub(crate) fn parse_retry_after_secs(v: &str) -> Option<i64> {
    v.trim().parse::<i64>().ok().filter(|n| (1..=3600).contains(n))
}

/// 统一 HTTP 客户端：连接超时 + 禁重定向。构建失败直接报错，
/// 绝不回退 Client::new（会丢禁重定向、令牌被带去别的站点）。
pub(crate) fn http_client() -> ApiResult<reqwest::Client> {
    // X-P2-1/X-P3-7：默认头统一带协议版本 + 客户端标识 +
    // Accept，api.rs 与 main.rs 上传/下载共用同一客户端，
    // 不逐请求漏带。版本头不含任何凭据。
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert(
        "X-SideBridge-Api-Version",
        reqwest::header::HeaderValue::from_str(&CLIENT_API_VERSION.to_string())
            .expect("api version header"),
    );
    headers.insert(
        "X-SideBridge-Client",
        reqwest::header::HeaderValue::from_static(
            concat!("bridgehelper/", env!("CARGO_PKG_VERSION"))),
    );
    headers.insert(
        reqwest::header::ACCEPT,
        reqwest::header::HeaderValue::from_static("application/json"),
    );
    reqwest::Client::builder()
        .connect_timeout(std::time::Duration::from_secs(10))
        .default_headers(headers)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| ApiError::msg("HTTP 客户端初始化失败，重启小助手再试".into()))
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for ApiError {}

pub(crate) type ApiResult<T> = Result<T, ApiError>;

fn net_err(context: &str, e: reqwest::Error) -> ApiError {
    // 只留错误类型，绝不拼 reqwest 原文（内含完整 URL/查询串）。
    let (kind, hint) = if e.is_timeout() {
        ("timeout", "请求超时。服务端可能仍在处理，先刷新状态对账，不要盲目重试")
    } else if e.is_connect() {
        ("connect", "连不上服务器，检查地址和网络")
    } else if e.is_body() || e.is_decode() {
        ("body", "服务器响应中断，检查网络后重试")
    } else {
        ("request", "请求失败，检查地址和网络")
    };
    ApiError {
        status: e.status().map(|s| s.as_u16()),
        code: None,
        message: format!("{context}：{hint}（{kind}）"),
        is_timeout: e.is_timeout(),
    }
}

#[derive(Debug, Clone, Default)]
pub(crate) struct DeviceInfo {
    /// 完整 UDID（服务端管理员通道下发）：只在内存用于精确
    /// 匹配与撤销设备令牌（SB-X-11），界面/日志只显示尾号。
    /// 旧服务端不下发时为空，匹配退回尾号唯一口径。
    pub udid: String,
    pub udid_tail: String,
    pub name: String,
    pub pairing_types: Vec<String>,
    /// 这台设备上报过的已用免费名额；None=没上报过（未知）。
    pub free_slots_used: Option<i64>,
    /// 上报时间（unix 秒，服务端盖章）；显示时标明新旧。
    pub free_slots_reported_at: Option<i64>,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct StatusInfo {
    pub apple_id_logged_in: bool,
    /// 账号在但会话丢失（服务端 sessionMissing），须重登。
    pub session_missing: bool,
    pub cert_error: Option<String>,
    pub apple_id: Option<String>,
    pub devices: Vec<DeviceInfo>,
    pub cert_count: Option<i64>,
    pub cert_limit: Option<i64>,
    /// AppID 用量提醒（服务端 status 可选字段；没有就是 None，
    /// 界面只提示未提供，不编数字）。
    pub app_id_used: Option<i64>,
    pub app_id_limit: Option<i64>,
    pub app_id_warning: Option<String>,
    /// 服务端上次备份时间（unix 秒，可选）；没有用本地记录。
    pub last_backup_unix: Option<i64>,
    /// 服务端备份提醒文案（backup.message / notices 里的备份条）。
    pub backup_message: Option<String>,
    /// 服务端提醒列表（notices，含 AppID/备份/续签失败文案）。
    pub notices: Vec<String>,
    /// 服务端备份提醒口径（backup.remindDays，统一 30 天）与是否到期。
    pub backup_remind_days: Option<i64>,
    pub backup_reminder_due: bool,
    /// 服务端存的传输模式（transport/transportMode：auto/direct/loopback）；
    /// 小助手下发、手机端读 /status 生效。旧服务端无此字段。
    pub transport: Option<String>,
    /// 已用免费应用名额（服务端给了才有；没有预检显示未知，
    /// 不拿 AppID 用量冒充）。
    pub free_slots_used: Option<i64>,
    /// 服务端版本 version{version,gitSha} 拼好的展示串。
    pub server_version: Option<String>,
    /// 最近 7 天续签失败数。
    pub refresh_failures_7d: Option<i64>,
    /// 服务端要求改管理员密码（初始密码未改）；只提示去门户改，
    /// 不堵首装/向导。
    pub must_change_password: bool,
    /// X-P2-1：服务端协议版本（旧服务端无字段为 None）。
    pub api_version: Option<i64>,
    pub min_client_api_version: Option<i64>,
    /// X-P3-3：服务端账号总数；>1 时界面明示只显示主账号，
    /// 不让用户误以为另一个账号丢了。
    pub account_count: Option<i64>,
    /// X-P3-8：服务端时钟与本机偏差秒（serverTime - 本机）；
    /// 过期判断用校正后的 now，本机时钟快慢不误判过期。
    pub server_time_offset_secs: Option<i64>,
}

#[derive(Debug, Clone)]
pub(crate) struct OnboardSession {
    pub session_token: String,
    /// 内部配对码，只用于沿用现有配对上传逻辑，不显示给用户。
    pub code: String,
    pub helper_token: Option<String>,
    pub expires_at: Option<i64>,
    /// X-P3-4：配对上传窗口截止（15 分钟，短于会话 2 小时）；
    /// 旧服务端无此字段为 None。
    pub pairing_expires_at: Option<i64>,
    /// 建会话响应 serverTime 算出的时钟偏差（秒）；
    /// 会话/配对窗口过期判断用校正 now。旧服务端 None。
    pub server_time_offset_secs: Option<i64>,
}

/// 一次登录重试换的身份（已脱敏，可直接显示）。
#[derive(Debug, Clone, Default)]
pub(crate) struct AppleLoginAttempt {
    pub attempt: i64,
    pub client_info_masked: String,
    pub user_agent_masked: String,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct AppleLoginResult {
    pub login_key: String,
    pub needs_2fa: bool,
    pub done: bool,
    pub prompt: Option<String>,
    /// X-P2-3：服务端 prompt 对象解析结果（旧服务端只有
    /// 字符串 prompt 时以下全为默认，界面退回通用文案）。
    pub twofa_sms: bool,
    pub twofa_unknown: bool,
    pub twofa_numbers: Vec<TwoFactorNumber>,
    pub twofa_selected_number_id: Option<i64>,
    pub error: Option<String>,
    /// 当前重试次数（服务端 loginProgress.attempt）；None=服务端没给。
    pub retry_attempt: Option<i64>,
    pub retry_max: Option<i64>,
    /// 服务端是否正在换身份重试（loginProgress.retrying）。
    pub retrying: bool,
    /// 服务端进度文案（loginProgress.message），可直接显示。
    pub progress_message: Option<String>,
    pub client_info_masked: Option<String>,
    pub user_agent_masked: Option<String>,
    /// 每次重试的身份历史（脱敏），界面逐条实时显示。
    pub retry_history: Vec<AppleLoginAttempt>,
}

/// 受信任号码（只显示尾号，完整号码不进界面/日志）。
#[derive(Debug, Clone, Default)]
pub(crate) struct TwoFactorNumber {
    pub id: i64,
    pub last_two_digits: String,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct CertInfo {
    /// 可直接显示的摘要行（中文优先，服务端给了什么显示什么）。
    pub lines: Vec<String>,
}

fn get_str(v: &Value, keys: &[&str]) -> Option<String> {
    keys.iter()
        .find_map(|k| v.get(*k).and_then(|x| x.as_str()))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// 令牌只收可见 ASCII 且限长：脏值进请求头会让 reqwest panic。
pub(crate) fn valid_token(t: &str) -> bool {
    !t.is_empty() && t.len() <= 512
        && t.bytes().all(|b| (33..127).contains(&b))
}
fn get_token(v: &Value, keys: &[&str]) -> Option<String> {
    get_str(v, keys).filter(|t| valid_token(t))
}

fn get_bool(v: &Value, keys: &[&str]) -> bool {
    keys.iter()
        .find_map(|k| {
            v.get(*k).and_then(|x| {
                x.as_bool()
                    .or_else(|| x.as_i64().map(|n| n != 0))
                    .or_else(|| match x.as_str().map(|s| s.trim().to_ascii_lowercase()).as_deref() {
                        Some("true" | "1" | "yes") => Some(true),
                        Some("false" | "0" | "no") => Some(false),
                        _ => None,
                    })
            })
        })
        .unwrap_or(false)
}

fn get_i64(v: &Value, keys: &[&str]) -> Option<i64> {
    keys.iter().find_map(|k| {
        v.get(*k).and_then(|x| {
            x.as_i64()
                .or_else(|| x.as_f64().filter(|f| f.is_finite()).map(|f| f.clamp(-9.0e15, 9.0e15) as i64))
                .or_else(|| x.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
                .or_else(|| x.as_str().and_then(|s| s.trim().parse::<f64>().ok())
                    .filter(|f| f.is_finite()).map(|f| f.clamp(-9.0e15, 9.0e15) as i64))
        })
    })
}

/// 错误码统一口径（与 main.rs 共用）：兼容
/// {error:{code|errorCode}}、{error:"code_like"}、
/// {code}、{errorCode}；只认小写蛇形码，中文文案不误认。
pub(crate) fn parse_error_code(body: &str) -> Option<String> {
    let v = serde_json::from_str::<Value>(body).ok()?;
    let clean = |raw: &str| -> Option<String> {
        let c = raw.trim().to_ascii_lowercase();
        if c.len() >= 3 && c.len() <= 64
            && c.chars().all(|ch| ch.is_ascii_lowercase()
                || ch.is_ascii_digit() || ch == '_' || ch == '-')
            && c.chars().next().map(|ch| ch.is_ascii_lowercase()).unwrap_or(false)
        { Some(c) } else { None }
    };
    // error 对象解构出的是 &Map，顶层是 &Value：分开两层闭包，
    // 不能把 &Map 直接喂给收 &Value 的闭包（编译不过）。
    let from_map = |o: &serde_json::Map<String, Value>| -> Option<String> {
        ["code", "errorCode", "error_code"].iter()
            .find_map(|k| o.get(*k).and_then(|x| x.as_str()).and_then(clean))
    };
    let from_obj = |o: &Value| -> Option<String> {
        o.as_object().and_then(|m| from_map(m))
    };
    match v.get("error") {
        // error 对象无码（如只有 message）回退顶层 code/errorCode。
        Some(Value::Object(o)) => from_map(o).or_else(|| from_obj(&v)),
        Some(Value::String(e)) => clean(e).or_else(|| from_obj(&v)),
        _ => from_obj(&v),
    }
}

fn error_code(body: &str) -> Option<String> {
    parse_error_code(body)
}

/// error 字段可能是字符串，也可能是 {code,message} 对象。
fn error_field(v: &Value) -> Option<String> {
    match v.get("error") {
        Some(Value::String(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
        Some(obj @ Value::Object(_)) => get_str(obj, &["message", "code"]),
        _ => None,
    }
}

pub(crate) struct Api {
    pub server: String,
    pub admin_token: Option<String>,
    client: reqwest::Client,
}

impl Api {
    /// 构造强制校验地址 + 客户端构建，失败报错不带病运行。
    pub(crate) fn new(server: &str, admin_token: Option<String>) -> ApiResult<Self> {
        let server = crate::legacy::validate_server(server)
            .map_err(|e| ApiError::msg(format!("{e:#}")))?;
        let admin_token = admin_token.filter(|t| valid_token(t));
        Ok(Self { server, admin_token, client: http_client()? })
    }

    fn req(&self, method: reqwest::Method, path: &str) -> reqwest::RequestBuilder {
        let mut r = self.client.request(method, format!("{}{path}", self.server));
        if let Some(t) = &self.admin_token {
            r = r.header("X-Helper-Admin-Token", t);
        }
        r
    }

    /// 向导接口：管理员令牌 + 会话令牌双头。
    fn onboard_req(
        &self,
        method: reqwest::Method,
        path: &str,
        session_token: &str,
    ) -> reqwest::RequestBuilder {
        self.req(method, path)
            .header("X-Onboard-Token", session_token)
    }

    async fn send_json(&self, context: &str, req: reqwest::RequestBuilder) -> ApiResult<Value> {
        self.send_json_timeout(context, req, timeouts::SHORT).await
    }
    /// 分接口超时 + 响应体限长（1MiB）流式读，防无界撑内存。
    async fn send_json_timeout(
        &self, context: &str, req: reqwest::RequestBuilder, secs: u64,
    ) -> ApiResult<Value> {
        let mut resp = req.timeout(std::time::Duration::from_secs(secs))
            .send().await.map_err(|e| net_err(context, e))?;
        let status = resp.status();
        // X-P3-1：429 的 Retry-After（秒）透传到文案，用户
        // 知道等多久，不反复点撞限流。封顶 1 小时防脏值。
        let retry_after = resp.headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| parse_retry_after_secs(v));
        const MAX_BODY: usize = 1024 * 1024;
        if resp.content_length().map(|n| n as usize > MAX_BODY).unwrap_or(false) {
            return Err(ApiError::msg(format!("{context}：服务器响应过大，已拒绝")));
        }
        let mut buf: Vec<u8> = Vec::new();
        loop {
            match resp.chunk().await {
                Ok(Some(chunk)) => {
                    if buf.len() + chunk.len() > MAX_BODY {
                        return Err(ApiError::msg(format!("{context}：服务器响应过大，已拒绝")));
                    }
                    buf.extend_from_slice(&chunk);
                }
                Ok(None) => break,
                Err(e) => return Err(net_err(context, e)),
            }
        }
        let text = String::from_utf8_lossy(&buf).to_string();
        if status.is_success() {
            if text.trim().is_empty() {
                return Ok(Value::Object(Default::default()));
            }
            return serde_json::from_str(&text).map_err(|_| ApiError {
                status: Some(status.as_u16()), code: None,
                message: format!("{context}：服务器返回格式不对"), is_timeout: false,
            });
        }
        let code = error_code(&text);
        let mut message = server_message(&text);
        if message.is_empty() { message = format!("{context}失败（{status}）"); }
        // REV-16：内部/数据库错误换统一提示，不回显原文，
        // 也不让上层把 5xx 误读成登录失效。
        let message = sanitize_server_error_message(
            Some(status.as_u16()), code.as_deref(), &message);
        let message = match pairing_code_hint(code.as_deref()) {
            Some(hint) if !message.contains(hint) =>
                format!("{message}。{hint}"),
            _ => message,
        };
        // 头优先，body retryAfterSecs 兜底；码保留在
        // ApiError.code，上层按码分类不丢。
        let retry_after = retry_after.or_else(|| retry_after_from_body(&text));
        let message = match retry_after {
            Some(secs) if status.as_u16() == 429 =>
                format!("{message}（约 {secs} 秒后再试）"),
            _ => message,
        };
        Err(ApiError {
            status: Some(status.as_u16()),
            code,
            message,
            is_timeout: false,
        })
    }

    /// 管理员密码登录，返回 (令牌, 过期 unix 秒, 是否须改
    /// 初始密码, serverTime 时钟偏差秒)。密码只发这一次。
    pub(crate) async fn login(
        &self, password: &str,
    ) -> ApiResult<(String, Option<i64>, bool, Option<i64>)> {
        if !password_len_ok(password) {
            return Err(ApiError::msg(format!(
                "管理员密码不能为空且不能超过 {MAX_PASSWORD_BYTES} 字节")));
        }
        let v = self
            .send_json_timeout(
                "登录",
                self.req(reqwest::Method::POST, "/helper/api/login")
                    .json(&serde_json::json!({ "password": password })), timeouts::LOGIN,
            )
            .await?;
        let token = get_token(&v, &["token", "adminToken"]).ok_or_else(|| ApiError {
            status: None,
            code: None,
            message: "登录成功但服务器没给令牌，升级服务端后再试".into(), is_timeout: false,
        })?;
        Ok((token, parse_expires_at(&v),
            get_bool(&v, &["mustChangePassword", "must_change_password"]),
            server_time_offset(&v)))
    }

    /// 「我已备份」同步服务端：记下备份时间，服务端据此算 30 天提醒。
    /// 旧服务端无此接口时报错，调用方保留本地记录并明说未同步。
    pub(crate) async fn mark_backup(&self, at_unix: i64) -> ApiResult<()> {
        // 备份时间钳制到现在，未来时间不发给服务端。
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(at_unix);
        if at_unix < now - 365 * 86_400 {
            return Err(ApiError::msg("备份时间太旧，未同步".to_string()));
        }
        let at_unix = at_unix.min(now);
        self.send_json(
            "同步备份时间",
            self.req(reqwest::Method::POST, "/helper/api/backup/ack")
                .json(&serde_json::json!({ "lastBackupAt": at_unix })),
        )
        .await
        .map(|_| ())
    }

    /// 传输模式下发服务端存档，手机端读 /status 的 transport 生效。
    /// 旧服务端无此接口时报错，调用方明说只存了本地、未下发。
    pub(crate) async fn set_transport(&self, transport: &str) -> ApiResult<()> {
        if !matches!(transport, "auto" | "direct" | "loopback") {
            return Err(ApiError::msg("传输模式不对，未下发".to_string()));
        }
        self.send_json(
            "下发传输模式",
            self.req(reqwest::Method::POST, "/helper/api/settings/transport")
                .json(&serde_json::json!({ "transport": transport })),
        )
        .await
        .map(|_| ())
    }

    /// 上报设备侧实测免费名额（检测时采集）：服务端按 UDID
    /// 存档，手机 /status 与小助手 status 据此显示真值。
    /// 旧服务端无此接口时报错，调用方只记日志不阻断向导
    /// （本地预检已用实测值）。
    pub(crate) async fn report_free_slots(
        &self, udid: &str, used: u32, sb_installed: bool,
    ) -> ApiResult<()> {
        let udid = crate::legacy::normalize_udid_strict(udid).ok_or_else(|| {
            ApiError::msg("设备 UDID 格式不合法，未上报免费名额".to_string())
        })?;
        self.send_json(
            "上报免费名额",
            self.req(reqwest::Method::POST, "/helper/api/free-slots")
                .json(&serde_json::json!({
                    "udid": udid, "used": used, "sbInstalled": sb_installed,
                })),
        )
        .await
        .map(|_| ())
    }

    pub(crate) async fn status(&self) -> ApiResult<StatusInfo> {
        let v = self
            .send_json("查服务器状态", self.req(reqwest::Method::GET, "/helper/api/status"))
            .await?;
        let st = parse_status(&v);
        // X-P2-1：版本不兼容在 status 就拦下并明说升级哪端，
        // 不让向导走到一半才撞字段/错误码不一致。
        if let Some(msg) = api_compatibility_error(
            st.api_version, st.min_client_api_version) {
            return Err(ApiError {
                status: Some(426),
                code: Some(if st.min_client_api_version
                    .map(|m| m > CLIENT_API_VERSION).unwrap_or(false)
                    || st.api_version.map(|v| v > CLIENT_API_VERSION)
                        .unwrap_or(false) {
                    "client_upgrade_required".into()
                } else {
                    "server_upgrade_required".into()
                }),
                message: msg,
                is_timeout: false,
            });
        }
        Ok(st)
    }

    /// SB-X-11：撤销某台设备的设备令牌（管理员通道）。
    /// 返回 true=确有活跃令牌被撤销、false=没有活跃令牌。
    /// UDID 发送前严格规范化，格式不对本地拒绝不发请求。
    pub(crate) async fn revoke_device_token(&self, udid: &str) -> ApiResult<bool> {
        let udid = crate::legacy::normalize_udid_strict(udid).ok_or_else(|| {
            ApiError::msg("设备 UDID 格式不合法，未撤销".to_string())
        })?;
        let v = self
            .send_json(
                "撤销设备令牌",
                self.req(reqwest::Method::POST, "/helper/api/device-token/revoke")
                    .json(&serde_json::json!({ "udid": udid })),
            )
            .await?;
        Ok(get_bool(&v, &["revoked"]))
    }
}

// ---------------------------------------------------------------------------
// 网页管理并入 BridgeHelper：/helper/api/admin/*
// P0 只读概览（设备/账号/应用/队列/提醒/设置摘要），
// P1 操作（续签/开关/改 IP/Anisette）只带管理员令牌，
// 破坏性删除另带管理员密码复核（服务端验，错密码回
// admin_password_wrong，不清登录）。旧服务端无此接口时
// 404，界面明说升级服务端，不编造数据。
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub(crate) struct AdminDevice {
    pub id: String,
    pub name: String,
    pub udid_tail: String,
    pub ip: String,
    pub pairing_types: Vec<String>,
    pub app_count: i64,
    pub expiring_soon_count: i64,
    pub expired_count: i64,
    pub next_expires_at: Option<i64>,
    pub last_seen: Option<i64>,
    pub free_slots_used: Option<i64>,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct AdminAccount {
    pub id: String,
    /// 服务端已脱敏的 Apple ID，界面直接显示。
    pub apple_id_masked: String,
    pub team_name: Option<String>,
    pub is_primary: bool,
    pub app_count: i64,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct AdminApp {
    pub id: String,
    pub device_name: String,
    pub bundle_id: String,
    pub display_name: String,
    pub version: Option<String>,
    pub has_ipa: bool,
    pub refresh_enabled: bool,
    pub remaining_secs: Option<i64>,
    /// ok / expiring_soon / expired / not_installed（服务端算）。
    pub expiry_status: String,
    pub last_refreshed: Option<i64>,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct AdminJob {
    pub app_name: String,
    pub device_name: String,
    pub kind: String,
    pub status: String,
    pub error: Option<String>,
    pub started_at: Option<i64>,
    pub finished_at: Option<i64>,
    pub stage: Option<String>,
    pub attempts: i64,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct AdminOverview {
    pub must_change_password: bool,
    pub expiring_soon_count: i64,
    pub expired_count: i64,
    pub active_job_count: i64,
    pub devices: Vec<AdminDevice>,
    pub accounts: Vec<AdminAccount>,
    pub apps: Vec<AdminApp>,
    pub jobs: Vec<AdminJob>,
    pub notices: Vec<String>,
    pub anisette_url: Option<String>,
    pub interval_hours: Option<i64>,
    pub refresh_window_days: Option<i64>,
    pub mdns_enabled: Option<bool>,
    pub server_version: Option<String>,
    pub server_time_offset_secs: Option<i64>,
}

/// 管理字段直读限长：id/尾号/脱敏邮箱/bundleId 是结构化
/// 值，不能走 cap_str 的脱敏（uuid/尾号会被打成星号，
/// 操作就对不上记录）。名称类字段另走 admin_name 脱敏。
fn admin_str(v: &Value, key: &str, max: usize) -> String {
    get_str(v, &[key])
        .map(|s| s.chars().take(max).collect())
        .unwrap_or_default()
}

fn admin_name(v: &Value, key: &str, max: usize) -> String {
    get_str(v, &[key]).map(|s| cap_str(&s, max)).unwrap_or_default()
}

fn parse_admin_overview(v: &Value) -> AdminOverview {
    let arr = |key: &str| -> Vec<Value> {
        v.get(key)
            .and_then(|x| x.as_array())
            .map(|a| a.iter().take(200).cloned().collect())
            .unwrap_or_default()
    };
    AdminOverview {
        must_change_password: get_bool(v, &["mustChangePassword"]),
        expiring_soon_count: get_i64(v, &["expiringSoonCount"]).unwrap_or(0),
        expired_count: get_i64(v, &["expiredCount"]).unwrap_or(0),
        active_job_count: get_i64(v, &["activeJobCount"]).unwrap_or(0),
        devices: arr("devices")
            .iter()
            .map(|d| AdminDevice {
                id: admin_str(d, "id", 128),
                name: admin_name(d, "name", 64),
                udid_tail: admin_str(d, "udidTail", 8).trim_start_matches('…').to_string(),
                ip: admin_str(d, "ip", 64),
                pairing_types: d
                    .get("pairingTypes")
                    .and_then(|p| p.as_array())
                    .map(|a| {
                        a.iter()
                            .take(8)
                            .filter_map(|x| x.as_str().map(|s| s.chars().take(32).collect()))
                            .collect()
                    })
                    .unwrap_or_default(),
                app_count: get_i64(d, &["appCount"]).unwrap_or(0),
                expiring_soon_count: get_i64(d, &["expiringSoonCount"]).unwrap_or(0),
                expired_count: get_i64(d, &["expiredCount"]).unwrap_or(0),
                next_expires_at: get_i64(d, &["nextExpiresAt"]).filter(|t| *t > 0),
                last_seen: get_i64(d, &["lastSeen"]).filter(|t| *t > 0),
                free_slots_used: get_i64(d, &["freeSlotsUsed"])
                    .filter(|n| (0..=99).contains(n)),
            })
            .filter(|d| !d.id.is_empty())
            .collect(),
        accounts: arr("accounts")
            .iter()
            .map(|a| AdminAccount {
                id: admin_str(a, "id", 128),
                apple_id_masked: admin_str(a, "appleId", 128),
                team_name: Some(admin_name(a, "teamName", 64)).filter(|s| !s.is_empty()),
                is_primary: get_bool(a, &["isPrimary"]),
                app_count: get_i64(a, &["appCount"]).unwrap_or(0),
            })
            .filter(|a| !a.id.is_empty())
            .collect(),
        apps: arr("apps")
            .iter()
            .map(|a| AdminApp {
                id: admin_str(a, "id", 128),
                device_name: admin_name(a, "deviceName", 64),
                bundle_id: admin_str(a, "bundleId", 255),
                display_name: admin_name(a, "displayName", 128),
                version: Some(admin_str(a, "version", 64)).filter(|s| !s.is_empty()),
                has_ipa: get_bool(a, &["hasIpa"]),
                refresh_enabled: get_bool(a, &["refreshEnabled"]),
                remaining_secs: get_i64(a, &["remainingSecs"]),
                expiry_status: admin_str(a, "expiryStatus", 32),
                last_refreshed: get_i64(a, &["lastRefreshed"]).filter(|t| *t > 0),
            })
            .filter(|a| !a.id.is_empty())
            .collect(),
        jobs: arr("jobs")
            .iter()
            .map(|j| AdminJob {
                app_name: admin_name(j, "appName", 128),
                device_name: admin_name(j, "deviceName", 64),
                kind: admin_str(j, "kind", 32),
                status: admin_str(j, "status", 32),
                // 服务端已脱敏，客户端再脱敏一遍（与 status 同口径）。
                error: get_str(j, &["error"])
                    .map(|s| cap_str(&redact_text(&s), 300)),
                started_at: get_i64(j, &["startedAt"]).filter(|t| *t > 0),
                finished_at: get_i64(j, &["finishedAt"]).filter(|t| *t > 0),
                stage: Some(admin_str(j, "stage", 64)).filter(|s| !s.is_empty()),
                attempts: get_i64(j, &["attempts"]).unwrap_or(0),
            })
            .collect(),
        notices: v
            .get("notices")
            .and_then(|n| n.as_array())
            .map(|a| {
                a.iter()
                    .take(20)
                    .filter_map(|x| x.as_str().map(|s| cap_str(&redact_text(s), 300)))
                    .collect()
            })
            .unwrap_or_default(),
        anisette_url: None,
        interval_hours: None,
        refresh_window_days: None,
        mdns_enabled: None,
        server_version: v.get("version").and_then(|ver| {
            get_str(ver, &["version"]).map(|s| s.chars().take(64).collect())
        }),
        server_time_offset_secs: server_time_offset(v),
    }
}

/// 管理接口路径 id 校验：只收服务端 uuid 形状的短串，
/// 防脏 id 拼进 URL 路径（不带斜杠/空白/控制符）。
fn admin_path_id(id: &str) -> ApiResult<String> {
    let id = id.trim();
    if id.is_empty()
        || id.len() > 128
        || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(ApiError::msg(
            "记录编号不合法，刷新管理数据后重试".to_string(),
        ));
    }
    Ok(id.to_string())
}

impl Api {
    /// P0：管理概览 + 设置摘要一次拉全。设置拉不到不拖垮
    /// 概览（旧服务端概览本身就会先 404 明说升级）。
    pub(crate) async fn admin_overview(&self) -> ApiResult<AdminOverview> {
        let v = self
            .send_json(
                "查管理数据",
                self.req(reqwest::Method::GET, "/helper/api/admin/overview"),
            )
            .await
            .map_err(|e| {
                if e.status == Some(404) {
                    ApiError {
                        message: "服务器还不支持小助手管理（旧版本），升级服务端后这里能直接管设备/账号/应用/队列；现在先去服务器网页管理。".to_string(),
                        ..e
                    }
                } else {
                    e
                }
            })?;
        let mut overview = parse_admin_overview(&v);
        if let Ok(s) = self
            .send_json(
                "查服务器设置",
                self.req(reqwest::Method::GET, "/helper/api/admin/settings"),
            )
            .await
        {
            overview.anisette_url =
                get_str(&s, &["anisetteUrl"]).map(|u| u.chars().take(512).collect());
            overview.interval_hours = get_i64(&s, &["intervalHours"]);
            overview.refresh_window_days = get_i64(&s, &["refreshWindowDays"]);
            overview.mdns_enabled = s.get("mdnsEnabled").and_then(|x| x.as_bool());
        }
        Ok(overview)
    }

    async fn admin_post(
        &self,
        context: &str,
        path: String,
        body: Value,
    ) -> ApiResult<Value> {
        self.send_json(
            context,
            self.req(reqwest::Method::POST, &path).json(&body),
        )
        .await
    }

    /// P1：续签单个应用（服务端幂等，已有活跃任务回原任务）。
    pub(crate) async fn admin_refresh_app(&self, app_id: &str) -> ApiResult<()> {
        let id = admin_path_id(app_id)?;
        self.admin_post(
            "续签应用",
            format!("/helper/api/admin/apps/{id}/refresh"),
            serde_json::json!({}),
        )
        .await
        .map(|_| ())
    }

    /// P1：续签整台设备，返回 (已入队, 跳过)。
    pub(crate) async fn admin_refresh_device(
        &self,
        device_id: &str,
    ) -> ApiResult<(i64, i64)> {
        let id = admin_path_id(device_id)?;
        let v = self
            .admin_post(
                "续签设备",
                format!("/helper/api/admin/devices/{id}/refresh"),
                serde_json::json!({}),
            )
            .await?;
        Ok((
            get_i64(&v, &["queued"]).unwrap_or(0),
            get_i64(&v, &["skipped"]).unwrap_or(0),
        ))
    }

    /// P1：开关单个应用的自动续签。
    pub(crate) async fn admin_set_refresh_enabled(
        &self,
        app_id: &str,
        enabled: bool,
    ) -> ApiResult<()> {
        let id = admin_path_id(app_id)?;
        self.admin_post(
            "改自动续签开关",
            format!("/helper/api/admin/apps/{id}/refresh-enabled"),
            serde_json::json!({ "enabled": enabled }),
        )
        .await
        .map(|_| ())
    }

    /// P1：改设备 IP（服务端校验私网地址）。
    pub(crate) async fn admin_change_device_ip(
        &self,
        device_id: &str,
        ip: &str,
    ) -> ApiResult<()> {
        let id = admin_path_id(device_id)?;
        let ip = ip.trim();
        if ip.is_empty() || ip.len() > 64 {
            return Err(ApiError::msg("设备 IP 不能为空".to_string()));
        }
        self.admin_post(
            "改设备 IP",
            format!("/helper/api/admin/devices/{id}/ip"),
            serde_json::json!({ "ip": ip }),
        )
        .await
        .map(|_| ())
    }

    /// P1：改 Anisette 地址（服务端防 SSRF 校验后落库）。
    pub(crate) async fn admin_set_anisette(&self, url: &str) -> ApiResult<()> {
        let url = url.trim();
        if url.is_empty() || url.len() > 512 {
            return Err(ApiError::msg("Anisette 地址不能为空".to_string()));
        }
        self.admin_post(
            "改 Anisette 地址",
            "/helper/api/admin/settings/anisette".to_string(),
            serde_json::json!({ "url": url }),
        )
        .await
        .map(|_| ())
    }

    /// 破坏性操作统一入口：令牌 + 管理员密码复核。
    /// 密码只进这一次请求体，不存、不打印。
    async fn admin_destructive(
        &self,
        context: &str,
        path: String,
        password: &str,
    ) -> ApiResult<Value> {
        if !password_len_ok(password) {
            return Err(ApiError::msg(format!(
                "管理员密码不能为空且不能超过 {MAX_PASSWORD_BYTES} 字节"
            )));
        }
        self.admin_post(
            context,
            path,
            serde_json::json!({ "adminPassword": password }),
        )
        .await
    }

    pub(crate) async fn admin_delete_device(
        &self,
        device_id: &str,
        password: &str,
    ) -> ApiResult<()> {
        let id = admin_path_id(device_id)?;
        self.admin_destructive(
            "删除设备",
            format!("/helper/api/admin/devices/{id}/delete"),
            password,
        )
        .await
        .map(|_| ())
    }

    pub(crate) async fn admin_delete_account(
        &self,
        account_id: &str,
        password: &str,
    ) -> ApiResult<()> {
        let id = admin_path_id(account_id)?;
        self.admin_destructive(
            "删除账号",
            format!("/helper/api/admin/accounts/{id}/delete"),
            password,
        )
        .await
        .map(|_| ())
    }

    pub(crate) async fn admin_delete_app(
        &self,
        app_id: &str,
        password: &str,
    ) -> ApiResult<()> {
        let id = admin_path_id(app_id)?;
        self.admin_destructive(
            "删除应用",
            format!("/helper/api/admin/apps/{id}/delete"),
            password,
        )
        .await
        .map(|_| ())
    }

    /// 破坏性：按设备记录撤销设备令牌（密码复核版；
    /// 向导/设备页原有按 UDID 撤销入口保留不动）。
    pub(crate) async fn admin_revoke_device_token(
        &self,
        device_id: &str,
        password: &str,
    ) -> ApiResult<bool> {
        let id = admin_path_id(device_id)?;
        let v = self
            .admin_destructive(
                "撤销设备令牌",
                format!("/helper/api/admin/devices/{id}/revoke-token"),
                password,
            )
            .await?;
        Ok(get_bool(&v, &["revoked"]))
    }
}

fn parse_status(v: &Value) -> StatusInfo {
    let devices = v
        .get("devices")
        .and_then(|d| d.as_array())
        .map(|arr| {
            arr.iter().take(100)
                .map(|d| DeviceInfo {
                    udid: get_str(d, &["udid"])
                        .and_then(|u| crate::legacy::normalize_udid_strict(&u))
                        .unwrap_or_default(),
                    udid_tail: get_str(d, &["udidTail", "udid_tail", "udid"])
                        .map(|u| {
                            let tail: String = u.chars().rev().take(4).collect();
                            tail.chars().rev().collect()
                        })
                        .unwrap_or_default(),
                    name: get_str(d, &["name", "deviceName"]).map(|n| cap_str(&n, 64)).unwrap_or_default(),
                    free_slots_used: get_i64(d, &["freeSlotsUsed", "free_slots_used"])
                        .or_else(|| d.get("freeSlots")
                            .and_then(|f| get_i64(f, &["used", "count"])))
                        .filter(|n| (0..=99).contains(n)),
                    free_slots_reported_at: d.get("freeSlots")
                        .and_then(|f| get_i64(f, &["reportedAt", "reported_at"]))
                        .filter(|t| *t > 0),
                    pairing_types: d
                        .get("pairingTypes")
                        .or_else(|| d.get("pairing_types"))
                        .and_then(|p| p.as_array())
                        .map(|a| {
                            a.iter().take(8)
                                .filter_map(|x| x.as_str().map(|s| s.chars().take(32).collect()))
                                .collect()
                        })
                        .unwrap_or_default(),
                })
                .collect()
        })
        .unwrap_or_default();
    // AppID 用量：服务端实际嵌套 appIdUsage{used,max,freeLimit,
    // warning:bool,message}；也兼容旧平铺字段。max 可为 null，
    // 这时上限用 freeLimit。warning 是布尔，文案在 message。
    let usage = v.get("appIdUsage").or_else(|| v.get("app_id_usage"));
    let pick_i64 = |flat: &[&str], nested: &[&str]| {
        get_i64(v, flat).or_else(|| usage.and_then(|u| get_i64(u, nested)))
    };
    // 上限 0 = 未知（服务端 max=0），不能显示 used/0，也不能
    // 挡住 freeLimit 兜底；已用负数按脏数据丢弃。
    let app_id_used = pick_i64(&["appIdUsed", "app_id_used"], &["used", "count", "appIdUsed"])
        .filter(|n| *n >= 0);
    let app_id_limit = [
        get_i64(v, &["appIdLimit", "app_id_limit"]),
        usage.and_then(|u| get_i64(u, &["max"])),
        usage.and_then(|u| get_i64(u, &["freeLimit"])),
        usage.and_then(|u| get_i64(u, &["limit", "appIdLimit"])),
    ].into_iter().flatten().find(|n| *n > 0);
    let app_id_warning = get_str(v, &["appIdWarning", "app_id_warning"])
        .or_else(|| usage.and_then(|u| get_str(u, &["warning", "appIdWarning"])))
        .or_else(|| {
            usage
                .filter(|u| get_bool(u, &["warning"]))
                .and_then(|u| get_str(u, &["message"]))
        });
    // 备份提醒：服务端实际 backup{lastExportAt,message}，
    // 文案同时进 notices；也兼容旧平铺 lastBackupAt。
    let backup = v.get("backup");
    let notices: Vec<String> = v
        .get("notices")
        .and_then(|n| n.as_array())
        .map(|arr| {
            {
                let mut seen = std::collections::HashSet::new();
                arr.iter().take(50)
                    .filter_map(|x| {
                        x.as_str().map(|t| cap_str(t, 300))
                            .or_else(|| get_str(x, &["message", "text"]).map(|t| cap_str(&t, 300)))
                    })
                    .filter(|t| !t.is_empty() && seen.insert(t.clone()))
                    .collect()
            }
        })
        .unwrap_or_default();
    let backup_message = backup
        .and_then(|b| get_str(b, &["message"]))
        .filter(|m| !m.trim().is_empty())
        .or_else(|| notices.iter().find(|t| t.contains("备份")).cloned());
    StatusInfo {
        apple_id_logged_in: get_bool(v, &["appleIdLoggedIn", "apple_id_logged_in"]),
        session_missing: get_bool(v, &["sessionMissing", "session_missing"]),
        cert_error: get_str(v, &["certError", "cert_error"]).map(|m| cap_str(&m, 300)),
        apple_id: get_str(v, &["appleId", "apple_id"]).map(|a| cap_str(&a, 128)),
        devices,
        cert_count: get_i64(v, &["certCount", "cert_count"]).filter(|n| *n >= 0),
        // 上限 0 是真实上限（SB-HLP-22 口径），不能过滤成
        // 未知；负数才是脏数据。服务端当前下发 2 或 null，
        // 将来下发 0 时预检须按 0 警告。
        cert_limit: get_i64(v, &["certLimit", "cert_limit"]).filter(|n| *n >= 0),
        app_id_used,
        app_id_limit,
        app_id_warning: app_id_warning.map(|w| cap_str(&w, 300)),
        last_backup_unix: get_i64(v, &["lastBackupAt", "last_backup_at", "lastBackupUnix"])
            .or_else(|| {
                backup.and_then(|b| {
                    // 导出与「我已备份」确认取较新者。
                    [
                        get_i64(b, &["lastExportAt", "last_export_at"]),
                        get_i64(b, &["lastAckAt", "last_ack_at"]),
                        get_i64(b, &["lastBackupAt"]),
                    ].into_iter().flatten().max()
                })
            })
            .filter(|t| {
                // 备份时间钳制：未来时间不算数（时钟错/脏数据）。
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(i64::MAX);
                *t > 0 && *t <= now + 86_400
            }),
        backup_message: backup_message.map(|w| cap_str(&w, 300)),
        notices,
        backup_remind_days: backup.and_then(|b| get_i64(b, &["remindDays", "remind_days"]))
            .filter(|d| (1..=365).contains(d)),
        backup_reminder_due: backup
            .map(|b| get_bool(b, &["reminderDue", "reminder_due"]))
            .unwrap_or(false),
        transport: get_str(v, &["transport", "transportMode", "transport_mode"])
            .map(|t| t.to_ascii_lowercase())
            .filter(|t| matches!(t.as_str(), "auto" | "direct" | "loopback")),
        free_slots_used: get_i64(
            v,
            &["freeSlotsUsed", "free_slots_used", "activeAppsUsed", "freeAppSlotsUsed"],
        )
        .or_else(|| {
            v.get("freeSlots")
                .or_else(|| v.get("free_slots"))
                .and_then(|f| get_i64(f, &["used", "count"]))
        })
        .filter(|n| *n >= 0),
        server_version: {
            let ver = v.get("version");
            match ver {
                Some(Value::String(s)) if !s.trim().is_empty() => {
                    Some(cap_str(s, 64))
                }
                Some(obj) => {
                    let name = get_str(obj, &["name"]).unwrap_or_else(|| "SignBridge".into());
                    let version = get_str(obj, &["version"]).unwrap_or_default();
                    let sha = get_str(obj, &["gitSha", "git_sha"])
                        .map(|s| s.chars().take(12).collect::<String>())
                        .unwrap_or_default();
                    let joined = [name, version, sha]
                        .into_iter().filter(|s| !s.is_empty())
                        .collect::<Vec<_>>().join(" ");
                    if joined.is_empty() { None } else { Some(cap_str(&joined, 96)) }
                }
                _ => None,
            }
        },
        must_change_password: get_bool(
            v, &["mustChangePassword", "must_change_password"]),
        refresh_failures_7d: v.get("refreshFailures")
            .and_then(|f| get_i64(f, &["failedLast7Days", "failed_last_7_days"]))
            .filter(|n| *n >= 0),
        api_version: v.get("version")
            .and_then(|ver| get_i64(ver, &["apiVersion", "api_version"])),
        min_client_api_version: v.get("version")
            .and_then(|ver| get_i64(ver, &["minClientApiVersion", "min_client_api_version"])),
        account_count: get_i64(v, &["accountCount", "account_count"])
            .filter(|n| *n >= 0),
        server_time_offset_secs: server_time_offset(v),
    }
}

/// expiresAt 兼容 unix 秒/毫秒与 ISO8601；脏值/远期非法返回 None。
pub(crate) fn parse_expires_at(v: &Value) -> Option<i64> {
    if let Some(n) = get_i64(v, &["expiresAt", "expires_at", "expiresAtUnix"]) {
        let secs = if n > 10_000_000_000 { n / 1000 } else { n };
        // 2000-01-01 .. 2100-01-01 之外视为脏值。
        return if (946_684_800..4_102_444_800).contains(&secs) { Some(secs) } else { None };
    }
    let s = get_str(v, &["expiresAt", "expires_at"])?;
    if let Ok(n) = s.trim().parse::<i64>() {
        let secs = if n > 10_000_000_000 { n / 1000 } else { n };
        return if (946_684_800..4_102_444_800).contains(&secs) { Some(secs) } else { None };
    }
    parse_iso8601_unix(&s).filter(|t| (946_684_800..4_102_444_800).contains(t))
}

fn parse_iso8601_unix(s: &str) -> Option<i64> {
    // 形如 2027-01-26T12:00:00Z / 2027-01-26T20:00:00+08:00 / 带小数秒。
    let (date, rest) = s.split_once('T')?;
    let mut d = date.split('-');
    let (y, mo, da) = (
        d.next()?.parse::<i64>().ok()?,
        d.next()?.parse::<i64>().ok()?,
        d.next()?.parse::<i64>().ok()?,
    );
    let (time, offset_secs) = if let Some(t) = rest.strip_suffix('Z') {
        (t, 0i64)
    } else if let Some(idx) = rest.rfind(['+', '-']) {
        let (t, off) = rest.split_at(idx);
        let sign = if off.starts_with('-') { -1 } else { 1 };
        let mut o = off[1..].split(':');
        let oh: i64 = o.next()?.parse().ok()?;
        let om: i64 = match o.next() { Some(x) => x.parse().ok()?, None => 0 };
        if !(0..=14).contains(&oh) || !(0..60).contains(&om) || o.next().is_some() { return None; }
        (t, sign * (oh * 3600 + om * 60))
    } else {
        (rest, 0)
    };
    let time = time.split('.').next()?;
    let mut t = time.split(':');
    let (h, mi, sec) = (
        t.next()?.parse::<i64>().ok()?,
        t.next()?.parse::<i64>().ok()?,
        t.next().and_then(|x| x.parse().ok()).unwrap_or(0),
    );
    // 范围校验：月/日（含闰年）/时分秒/时区偏移，脏值 None。
    if !(1970..=9999).contains(&y) || !(1..=12).contains(&mo)
        || !(0..24).contains(&h) || !(0..60).contains(&mi) || !(0..=60).contains(&sec)
        || offset_secs.abs() > 14 * 3600 {
        return None;
    }
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let dim = [31, if leap { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][(mo - 1) as usize];
    if da < 1 || da > dim { return None; }
    if d.next().is_some() || t.next().is_some() { return None; }
    // days-from-civil（Howard Hinnant 算法），不引日期库。
    let yy = if mo <= 2 { y - 1 } else { y };
    let era = if yy >= 0 { yy } else { yy - 399 } / 400;
    let yoe = yy - era * 400;
    let mp = (mo + 9) % 12;
    let doy = (153 * mp + 2) / 5 + da - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + h * 3600 + mi * 60 + sec - offset_secs)
}

impl Api {
    /// 吊销令牌；失败也照常清本地凭据（调用方忽略结果）。
    pub(crate) async fn logout(&self) -> ApiResult<()> {
        self.send_json(
            "退出登录",
            self.req(reqwest::Method::POST, "/helper/api/logout")
                .json(&serde_json::json!({})),
        )
        .await
        .map(|_| ())
    }

    pub(crate) async fn create_onboard_session(&self) -> ApiResult<OnboardSession> {
        let v = self
            .send_json(
                "建向导会话",
                self.req(reqwest::Method::POST, "/helper/api/onboard/sessions")
                    .json(&serde_json::json!({})),
            )
            .await?;
        let session_token =
            get_token(&v, &["sessionToken", "session_token", "onboardToken"]).ok_or_else(|| {
                ApiError {
                    status: None,
                    code: None,
                    message: "建会话成功但服务器没给会话令牌，升级服务端后再试".into(), is_timeout: false,
                }
            })?;
        let code = get_str(&v, &["code"])
            .filter(|c| c.len() == 6 && c.bytes().all(|b| b.is_ascii_digit()))
            .ok_or_else(|| ApiError {
            status: None,
            code: None,
            message: "建会话成功但服务器没给配对码，升级服务端后再试".into(), is_timeout: false,
        })?;
        Ok(OnboardSession {
            session_token,
            code,
            helper_token: get_token(&v, &["helperToken", "helper_token"]),
            expires_at: parse_expires_at(&v),
            pairing_expires_at: parse_expires_at(&serde_json::json!({
                "expiresAt": v.get("pairingCodeExpiresAt")
                    .or_else(|| v.get("pairing_code_expires_at"))
                    .cloned().unwrap_or(Value::Null)
            })),
            server_time_offset_secs: server_time_offset(&v),
        })
    }

    fn parse_apple(&self, v: &Value, fallback_key: &str) -> AppleLoginResult {
        // 重试信息：服务端实际 loginProgress{attempt,maxAttempts,
        // retrying,message,identities:[...]} 优先；也兼容旧
        // loginRetry{history:[...]} 与平铺字段，身份本地再脱敏。
        let progress = v
            .get("loginProgress")
            .or_else(|| v.get("login_progress"))
            .filter(|x| x.is_object());
        let retry = progress
            .or_else(|| v.get("loginRetry"))
            .or_else(|| v.get("login_retry"))
            .or_else(|| v.get("retry"));
        let pick_i64 = |keys: &[&str]| {
            retry.and_then(|r| get_i64(r, keys)).or_else(|| get_i64(v, keys))
        };
        let pick_id = |keys: &[&str]| {
            retry
                .and_then(|r| get_str(r, keys))
                .or_else(|| get_str(v, keys))
                .map(|s| mask_identity(&s))
                .filter(|s| !s.is_empty())
        };
        let parse_attempt = |a: &Value, idx: i64| AppleLoginAttempt {
            attempt: get_i64(a, &["attempt", "retryAttempt", "retry_attempt", "index"])
                .unwrap_or(idx),
            client_info_masked: get_str(
                a,
                &["clientInfoMasked", "client_info_masked", "clientInfo", "client_info"],
            )
            .map(|s| mask_identity(&s))
            .unwrap_or_default(),
            user_agent_masked: get_str(
                a,
                &["userAgentMasked", "user_agent_masked", "userAgent", "user_agent"],
            )
            .map(|s| mask_identity(&s))
            .unwrap_or_default(),
        };
        let history: Vec<AppleLoginAttempt> = retry
            .and_then(|r| {
                r.get("identities")
                    .or_else(|| r.get("history"))
                    .or_else(|| r.get("attempts"))
            })
            .or_else(|| v.get("identities"))
            .or_else(|| v.get("loginRetryHistory"))
            .and_then(|h| h.as_array())
            .map(|arr| {
                arr.iter().take(20)
                    .enumerate()
                    .map(|(i, a)| parse_attempt(a, i as i64 + 1))
                    .collect()
            })
            .unwrap_or_default();
        // 当前身份：平铺/嵌套没给时用 identities 最后一条。
        let last = history.last();
        let progress_message = progress
            .and_then(|r| get_str(r, &["message"]))
            .or_else(|| {
                // 旧服务端无 loginProgress 时顶层 message 才是进度文案。
                if progress.is_none() {
                    get_str(v, &["message"])
                } else {
                    None
                }
            });
        AppleLoginResult {
            login_key: get_token(v, &["loginKey", "login_key"])
                .unwrap_or_else(|| fallback_key.to_string()),
            needs_2fa: get_bool(v, &["needs2fa", "needs_2fa", "needsTwoFactor"]),
            done: get_bool(v, &["done", "loggedIn", "success"]),
            // X-P2-3：prompt 对象 {unknown,sms,numbers,
            // selectedNumberId} 解析成结构化字段（见下方
            // twofa_*）；字符串 prompt 仍当提示文案，进度
            // message 不冒充验证码提示。
            prompt: get_str(v, &["prompt"]).map(|x| cap_str(&x, 300)).or_else(|| {
                if progress.is_none() {
                    get_str(v, &["message"])
                } else {
                    None
                }
            }),
            error: error_field(v).map(|x| cap_str(&x, 300)),
            retry_attempt: pick_i64(&["attempt", "retryAttempt", "retry_attempt"]),
            retry_max: pick_i64(&["maxAttempts", "max_attempts", "retryMax", "retry_max"]),
            retrying: retry.map(|r| get_bool(r, &["retrying"])).unwrap_or(false)
                || get_bool(v, &["retrying"]),
            progress_message: progress_message.map(|x| cap_str(&x, 300)),
            client_info_masked: pick_id(&[
                "clientInfoMasked", "client_info_masked", "clientInfo", "client_info",
            ])
            .or_else(|| {
                last.map(|a| a.client_info_masked.clone())
                    .filter(|t| !t.is_empty())
            }),
            user_agent_masked: pick_id(&[
                "userAgentMasked", "user_agent_masked", "userAgent", "user_agent",
            ])
            .or_else(|| {
                last.map(|a| a.user_agent_masked.clone())
                    .filter(|t| !t.is_empty())
            }),
            retry_history: history,
            twofa_sms: v.get("prompt")
                .map(|p| get_bool(p, &["sms"])).unwrap_or(false),
            twofa_unknown: v.get("prompt")
                .map(|p| get_bool(p, &["unknown"])).unwrap_or(false),
            twofa_numbers: v.get("prompt")
                .and_then(|p| p.get("numbers"))
                .and_then(|n| n.as_array())
                .map(|arr| arr.iter().take(10).filter_map(|n| {
                    let id = get_i64(n, &["id"])?;
                    // 只留尾号：优先 lastTwoDigits，缺失才从
                    // number 末尾取 2 位数字，完整号码不保留。
                    let tail = get_str(n, &["lastTwoDigits", "last_two_digits"])
                        .map(|t| t.chars().filter(|c| c.is_ascii_digit())
                            .collect::<String>())
                        .filter(|t| t.len() == 2)
                        .or_else(|| get_str(n, &["number"]).and_then(|num| {
                            let digits: String = num.chars()
                                .filter(|c| c.is_ascii_digit()).collect();
                            (digits.len() >= 2).then(|| {
                                digits[digits.len() - 2..].to_string()
                            })
                        }))
                        .unwrap_or_default();
                    Some(TwoFactorNumber { id, last_two_digits: tail })
                }).collect())
                .unwrap_or_default(),
            twofa_selected_number_id: v.get("prompt")
                .and_then(|p| get_i64(p, &["selectedNumberId", "selected_number_id"])),
        }
    }

    /// X-P2-3：2FA 辅助动作（重发/发到受信任设备/短信到
    /// 指定号码），与服务端 action 口径一致。动作后服务端
    /// 回新 prompt，调用方按 needs_2fa 继续等输码。
    pub(crate) async fn apple_login_2fa_action(
        &self,
        login_key: &str,
        action: &str,
        number_id: Option<i64>,
    ) -> ApiResult<AppleLoginResult> {
        if !matches!(action, "resend" | "sendToDevices" | "sendSms") {
            return Err(ApiError::msg("验证码动作不支持".into()));
        }
        if action == "sendSms" && number_id.is_none() {
            return Err(ApiError::msg("短信发送需要选择号码".into()));
        }
        let mut body = serde_json::json!({
            "loginKey": login_key, "action": action,
        });
        if let Some(id) = number_id {
            body["numberId"] = serde_json::json!(id);
        }
        let v = self
            .send_json_timeout(
                "重新发送验证码",
                self.req(reqwest::Method::POST, "/helper/api/apple-login/2fa")
                    .json(&body), timeouts::APPLE_STEP,
            )
            .await?;
        Ok(self.parse_apple(&v, login_key))
    }

    pub(crate) async fn apple_login(
        &self,
        apple_id: &str,
        password: &str,
    ) -> ApiResult<AppleLoginResult> {
        if !password_len_ok(password) {
            return Err(ApiError::msg(format!(
                "Apple ID 密码不能为空且不能超过 {MAX_PASSWORD_BYTES} 字节")));
        }
        let v = self
            .send_json_timeout(
                "Apple ID 登录",
                self.req(reqwest::Method::POST, "/helper/api/apple-login")
                    .json(&serde_json::json!({ "appleId": apple_id, "password": password })), timeouts::APPLE_STEP,
            )
            .await?;
        Ok(self.parse_apple(&v, ""))
    }

    pub(crate) async fn apple_login_2fa(
        &self,
        login_key: &str,
        code: &str,
    ) -> ApiResult<AppleLoginResult> {
        let v = self
            .send_json_timeout(
                "提交验证码",
                self.req(reqwest::Method::POST, "/helper/api/apple-login/2fa")
                    .json(&serde_json::json!({ "loginKey": login_key, "code": code })), timeouts::APPLE_STEP,
            )
            .await?;
        Ok(self.parse_apple(&v, login_key))
    }

    pub(crate) async fn apple_login_abort(&self, login_key: &str) -> ApiResult<()> {
        self.send_json(
            "取消 Apple ID 登录",
            self.req(reqwest::Method::POST, "/helper/api/apple-login/2fa")
                .json(&serde_json::json!({ "loginKey": login_key, "action": "abort" })),
        )
        .await
        .map(|_| ())
    }

    pub(crate) async fn apple_login_status(
        &self,
        login_key: &str,
    ) -> ApiResult<AppleLoginResult> {
        // loginKey 必填：服务端无参直接 400「缺少 loginKey」，
        // 本地先拦，不发必失败的请求（见文件头）。
        if login_key.is_empty() {
            return Err(ApiError {
                status: Some(400),
                code: None,
                message: "缺少 loginKey，暂时查不到登录进度".into(), is_timeout: false,
            });
        }
        // loginKey 只放请求头，不进 URL（日志/代理不留痕）。
        let req = self
            .req(reqwest::Method::GET, "/helper/api/apple-login/status")
            .header("X-Login-Key", login_key);
        let v = self.send_json_timeout("查 Apple ID 登录状态", req, timeouts::APPLE_STEP).await?;
        Ok(self.parse_apple(&v, login_key))
    }

    pub(crate) async fn register_team(&self, session_token: &str) -> ApiResult<()> {
        self.send_json_timeout(
            "注册 team",
            self.onboard_req(reqwest::Method::POST, "/onboard/api/register-team", session_token)
                .json(&serde_json::json!({})), timeouts::REGISTER_TEAM,
        )
        .await
        .map(|_| ())
    }

    /// 生成设备令牌，返回可复制的令牌文本。
    pub(crate) async fn device_token(
        &self,
        session_token: &str,
        confirm_rotate: bool,
    ) -> ApiResult<String> {
        let v = self
            .send_json(
                "生成设备令牌",
                self.onboard_req(reqwest::Method::POST, "/onboard/api/device-token", session_token)
                    .json(&serde_json::json!({ "confirmRotate": confirm_rotate })),
            )
            .await?;
        get_token(&v, &["deviceToken", "device_token", "token"]).ok_or_else(|| ApiError {
            status: None,
            code: None,
            message: "服务器没给设备令牌，升级服务端后再试".into(), is_timeout: false,
        })
    }

    pub(crate) async fn cert_status(&self, session_token: &str) -> ApiResult<CertInfo> {
        let v = self
            .send_json_timeout(
                "查证书状态",
                self.onboard_req(reqwest::Method::GET, "/onboard/api/cert-status", session_token),
                timeouts::CERT_STATUS,
            )
            .await?;
        let mut lines = Vec::new();
        // IF-06: not-logged-in / warning must not read as "ok to
        // continue" — signing would be blocked server-side.
        if v.get("loggedIn").and_then(|x| x.as_bool()) == Some(false) {
            lines.push("服务器还没登录 Apple ID，先登录再签名".into());
        }
        if let Some(w) = get_str(&v, &["warning"]) {
            if !w.trim().is_empty() {
                lines.push(cap_str(&w, 300));
            }
        }
        if let Some(msg) = get_str(&v, &["message", "summary"]) {
            lines.push(cap_str(&msg, 300));
        }
        let count = get_i64(&v, &["certCount", "cert_count", "count", "used"])
            .filter(|n| *n >= 0);
        let limit = get_i64(&v, &["certLimit", "cert_limit", "limit", "max"])
            .filter(|n| *n >= 0);
        if let (Some(c), Some(l)) = (count, limit) {
            lines.push(format!("证书已用 {c} / 上限 {l}"));
        } else if let Some(c) = count {
            lines.push(format!("证书已有 {c} 张"));
        }
        if get_bool(&v, &["full", "isFull", "certFull"]) {
            lines.push("证书已达上限，继续签名可能撤销一张旧证书，旧证书签的应用会打不开".into());
        }
        if lines.is_empty() {
            lines.push("服务器已返回证书状态，可以继续".into());
        }
        Ok(CertInfo { lines })
    }

    pub(crate) async fn sign_sb(&self, session_token: &str) -> ApiResult<()> {
        self.send_json_timeout(
            "开始签名",
            self.onboard_req(reqwest::Method::POST, "/onboard/api/sign-sb", session_token)
                .json(&serde_json::json!({ "confirmCertRisk": true })), timeouts::SIGN_SUBMIT,
        )
        .await
        .map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_field_shapes() {
        let v: Value = serde_json::json!({"error": {"code": "x", "message": "中文提示"}});
        assert_eq!(error_field(&v).as_deref(), Some("中文提示"));
        let v: Value = serde_json::json!({"error": "验证码不对"});
        assert_eq!(error_field(&v).as_deref(), Some("验证码不对"));
        let v: Value = serde_json::json!({"done": true});
        assert_eq!(error_field(&v), None);
    }

    #[test]
    fn error_code_shapes_unified() {
        assert_eq!(parse_error_code(
            r#"{"error":{"code":"Onboard_Session_Expired","message":"x"}}"#)
            .as_deref(), Some("onboard_session_expired"));
        assert_eq!(parse_error_code(r#"{"error":"pairing_code_used"}"#)
            .as_deref(), Some("pairing_code_used"));
        assert_eq!(parse_error_code(r#"{"errorCode":"helper_token_invalid"}"#)
            .as_deref(), Some("helper_token_invalid"));
        assert_eq!(parse_error_code(r#"{"error":"验证码不对"}"#), None);
        // error 对象只有 message / 码不合规：回退顶层码。
        assert_eq!(parse_error_code(
            r#"{"error":{"message":"x"},"code":"token_expired"}"#)
            .as_deref(), Some("token_expired"));
        assert_eq!(parse_error_code(
            r#"{"error":{"code":"中文"},"errorCode":"helper_token_invalid"}"#)
            .as_deref(), Some("helper_token_invalid"));
        let st = parse_status(&serde_json::json!(
            {"mustChangePassword": true, "devices": []}));
        assert!(st.must_change_password);
    }

    #[test]
    fn rev16_server_unavailable_is_not_auth_failure() {
        // 服务端修好 REV-16 后 DB 错误回 500 + 内部类码：
        // 不得判管理员/会话失效，文案不回显原文。
        for code in ["internal", "db_error", "database_error",
                     "helper_admin_check_failed", "device_token_check_failed"] {
            let e = ApiError { status: Some(500), code: Some(code.into()),
                message: String::new(), is_timeout: false };
            assert!(e.is_server_unavailable(), "{code}");
            assert!(!e.is_admin_unauthorized(), "{code}");
            assert!(!e.is_session_expired(), "{code}");
            let msg = sanitize_server_error_message(
                Some(500), Some(code),
                "database is locked: /srv/data/app.db token=abc123");
            assert!(!msg.contains("app.db") && !msg.contains("abc123"), "{msg}");
            assert!(msg.contains("登录状态已保留"), "{msg}");
        }
        // 无码 5xx（代理/网关页）同样不回显、不算失效。
        let e = ApiError { status: Some(502), code: None,
            message: String::new(), is_timeout: false };
        assert!(e.is_server_unavailable()
            && !e.is_admin_unauthorized() && !e.is_session_expired());
        assert!(!sanitize_server_error_message(
            Some(502), None, "<html>upstream secret</html>")
            .contains("secret"));
        // 已知安全 5xx 保留服务端中文文案。
        assert_eq!(sanitize_server_error_message(
            Some(503), Some("disk_unknown"), "暂时无法确认服务器磁盘空间"),
            "暂时无法确认服务器磁盘空间");
        // 真认证失效仍精确判定，不被不可用分类吞掉。
        let e = ApiError { status: Some(401),
            code: Some("helper_admin_token_invalid".into()),
            message: String::new(), is_timeout: false };
        assert!(e.is_admin_unauthorized() && !e.is_server_unavailable());
    }

    #[test]
    fn parse_login_progress_identities() {
        // 服务端 9ec19be 实际形状。
        let v: Value = serde_json::json!({
            "loginKey": "k1", "needs2fa": false, "done": false,
            "prompt": null, "message": "正在重试",
            "loginProgress": {
                "attempt": 3, "maxAttempts": 10, "retrying": true,
                "message": "第 3 次，已换身份",
                "identities": [
                    {"attempt": 1, "clientInfo": "Mac15,7 ***", "client_info": "Mac15,7 ***",
                     "userAgent": "akd/1 ***", "user_agent": "akd/1 ***"},
                    {"attempt": 3, "client_info": "iMac21,1 ***", "user_agent": "akd/2 ***"}
                ]
            }
        });
        let r = Api::new("https://x.example.com", None).unwrap().parse_apple(&v, "");
        assert_eq!(r.login_key, "k1");
        assert_eq!(r.retry_attempt, Some(3));
        assert_eq!(r.retry_max, Some(10));
        assert!(r.retrying);
        assert_eq!(r.progress_message.as_deref(), Some("第 3 次，已换身份"));
        assert_eq!(r.retry_history.len(), 2);
        assert_eq!(r.retry_history[1].attempt, 3);
        assert_eq!(r.client_info_masked.as_deref(), Some("iMac21,1 ***"));
        assert_eq!(r.user_agent_masked.as_deref(), Some("akd/2 ***"));
        assert_eq!(r.prompt, None);
    }

    #[test]
    fn parse_status_nested_usage_and_notices() {
        // 服务端实际形状：appIdUsage 嵌套、warning 布尔、
        // 备份在 backup/notices。
        let v: Value = serde_json::json!({
            "appleIdLoggedIn": true, "appleId": "a@b.c", "devices": [],
            "certCount": 1, "certLimit": 3,
            "appIdUsage": {"used": 9, "max": null, "available": 1,
                           "freeLimit": 10, "warning": true,
                           "message": "AppID 用量接近免费上限"},
            "backup": {"lastExportAt": 1700000000, "remindDays": 30,
                       "reminderDue": true, "message": "距上次备份导出已 40 天"},
            "notices": ["AppID 用量接近免费上限", "距上次备份导出已 40 天"]
        });
        let st = parse_status(&v);
        assert_eq!(st.app_id_used, Some(9));
        assert_eq!(st.app_id_limit, Some(10));
        assert_eq!(st.app_id_warning.as_deref(), Some("AppID 用量接近免费上限"));
        assert_eq!(st.last_backup_unix, Some(1700000000));
        assert_eq!(st.backup_message.as_deref(), Some("距上次备份导出已 40 天"));
        assert_eq!(st.notices.len(), 2);
    }

    #[test]
    fn parse_status_session_missing() {
        let v: Value = serde_json::json!({
            "appleIdLoggedIn": false, "sessionMissing": true,
            "appleId": "a***@example.com", "certError": "证书状态查询失败",
            "backup": {"remindDays": -3},
            "notices": [{"message": "备份提醒"}, "备份提醒"]
        });
        let st = parse_status(&v);
        assert!(st.session_missing && !st.apple_id_logged_in);
        assert_eq!(st.cert_error.as_deref(), Some("证书状态查询失败"));
        assert_eq!(st.backup_remind_days, None);
        assert_eq!(st.notices.len(), 1);
    }

    #[test]
    fn field_aliases() {
        let v: Value = serde_json::json!({
            "appleIdLoggedIn": true, "appleId": "a@b.c",
            "certCount": "2", "certLimit": 3
        });
        assert!(get_bool(&v, &["appleIdLoggedIn"]));
        assert_eq!(get_str(&v, &["appleId"]).as_deref(), Some("a@b.c"));
        assert_eq!(get_i64(&v, &["certCount"]), Some(2));
        assert_eq!(get_i64(&v, &["certLimit"]), Some(3));
    }

    #[test]
    fn cross_p2_version_gate_and_timeouts() {
        assert!(api_compatibility_error(None, None).is_none());
        assert!(api_compatibility_error(Some(1), Some(1)).is_none());
        assert!(api_compatibility_error(Some(2), Some(2)).is_some());
        assert!(api_compatibility_error(Some(2), Some(1)).is_some());
        assert!(api_compatibility_error(Some(0), None).is_some());
        assert!(api_compatibility_error(Some(1), Some(0)).is_some());
        // 客户端超时覆盖服务端最坏同步段（fixture 同步）：
        // register 20+900+120+120，cert/sign 25+20+900+120+120。
        assert!(timeouts::REGISTER_TEAM > 20 + 900 + 120 + 120);
        assert!(timeouts::CERT_STATUS > 25 + 20 + 900 + 120 + 120);
        assert!(timeouts::SIGN_SUBMIT > 25 + 20 + 900 + 120 + 120);
        assert!(timeouts::APPLE_STEP >= 15 && timeouts::APPLE_STEP <= 60);
        assert_eq!(parse_retry_after_secs("30"), Some(30));
        assert_eq!(parse_retry_after_secs("0"), None);
        assert_eq!(parse_retry_after_secs("99999"), None);
        assert_eq!(parse_retry_after_secs("Wed, 21 Oct 2026"), None);
    }

    #[test]
    fn cross_p2_twofa_prompt_object() {
        let v: Value = serde_json::json!({
            "loginKey": "k1", "needs2fa": true, "done": false,
            "prompt": {"unknown": false, "sms": true,
                "numbers": [{"id": 1, "number": "+86 ••• ••• 1234",
                             "lastTwoDigits": "34"},
                            {"id": 2, "number": "+1 555 010 9876"}],
                "selectedNumberId": 1}
        });
        let r = Api::new("https://x.example.com", None).unwrap()
            .parse_apple(&v, "");
        assert!(r.needs_2fa && r.twofa_sms && !r.twofa_unknown);
        assert_eq!(r.twofa_numbers.len(), 2);
        assert_eq!(r.twofa_numbers[0].last_two_digits, "34");
        assert_eq!(r.twofa_numbers[1].last_two_digits, "76");
        assert_eq!(r.twofa_selected_number_id, Some(1));
        // 完整号码不保留在解析结果里。
        assert!(!format!("{:?}", r.twofa_numbers).contains("9876"));
    }

    #[test]
    fn contract_fixture_hints_timeouts_servertime() {
        // U4/U5：按 iOS 契约 fixture 全量断言——每个现行/
        // 旧错误码都有 Helper 下一步指引，超时预算与
        // fixture 一致且覆盖服务端最坏同步段，serverTime
        // 三处端点与样本齐全。fixture 改了这里先红。
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../SideStore/Tests/UnitTests/Fixtures/server-contract.json"))
            .expect("fixture json");
        for key in ["errorCodes", "legacyErrorCodes"] {
            for code in fixture[key].as_array().expect(key) {
                let code = code.as_str().expect("code str");
                assert!(pairing_code_hint(Some(code)).is_some(),
                    "错误码 {code} 缺 Helper 指引");
            }
        }
        assert!(pairing_code_hint(Some("no_such_code_xyz")).is_none());
        assert!(pairing_code_hint(None).is_none());
        let budgets = &fixture["timeoutBudgetsSecs"];
        assert_eq!(budgets["helperShort"].as_u64(), Some(timeouts::SHORT));
        assert_eq!(budgets["helperLogin"].as_u64(), Some(timeouts::LOGIN));
        assert_eq!(budgets["helperAppleStep"].as_u64(),
            Some(timeouts::APPLE_STEP));
        assert_eq!(budgets["helperRegisterTeam"].as_u64(),
            Some(timeouts::REGISTER_TEAM));
        assert_eq!(budgets["helperCertStatus"].as_u64(),
            Some(timeouts::CERT_STATUS));
        assert_eq!(budgets["helperSignSubmit"].as_u64(),
            Some(timeouts::SIGN_SUBMIT));
        let worst = &fixture["serverWorstSyncSecs"];
        let g = |k: &str| worst[k].as_u64().expect(k);
        // iOS signDownload 须覆盖服务端下载流总上限
        // （旧 1500 < 1800 未覆盖），resource 须覆盖
        // 最长单请求 signDownload。
        assert!(budgets["signDownload"].as_u64().expect("signDownload")
            > g("signDownloadTotal"));
        assert!(budgets["resource"].as_u64().expect("resource")
            >= budgets["signDownload"].as_u64().expect("signDownload"));
        assert!(timeouts::REGISTER_TEAM
            > g("portalQueueWait") + g("portalLongSegment")
                + 2 * g("portalSegment"));
        assert!(timeouts::CERT_STATUS
            > g("certQueryFlight") + g("portalQueueWait")
                + g("portalLongSegment") + 2 * g("portalSegment"));
        let endpoints: Vec<&str> = fixture["serverTimeEndpoints"]
            .as_array().expect("endpoints")
            .iter().filter_map(|v| v.as_str()).collect();
        for ep in ["POST /helper/api/login", "GET /helper/api/status",
                   "POST /helper/api/onboard/sessions"] {
            assert!(endpoints.contains(&ep), "缺 serverTime 端点 {ep}");
        }
        // serverTime 偏差：正常/脏值/超 1 天。
        let now = 1_795_924_800i64;
        assert_eq!(server_time_offset_at(
            &serde_json::json!({"serverTime": now + 3600}), now),
            Some(3600));
        assert_eq!(server_time_offset_at(
            &serde_json::json!({"serverTime": now - 60}), now), Some(-60));
        assert_eq!(server_time_offset_at(
            &serde_json::json!({"serverTime": 0}), now), None);
        assert_eq!(server_time_offset_at(
            &serde_json::json!({"serverTime": now + 90_000}), now), None);
        assert_eq!(server_time_offset_at(&serde_json::json!({}), now), None);
        // 429 body retryAfterSecs 兜底解析。
        assert_eq!(retry_after_from_body(
            r#"{"error":{"code":"rate_limited","retryAfterSecs":45}}"#),
            Some(45));
        assert_eq!(retry_after_from_body(
            r#"{"error":{"code":"rate_limited","retryAfterSecs":99999}}"#),
            None);
        assert_eq!(retry_after_from_body("<html>busy</html>"), None);
    }

    #[test]
    fn cross_p3_status_fields() {
        let v: Value = serde_json::json!({
            "devices": [], "accountCount": 2,
            "version": {"name": "SignBridge", "version": "1.0",
                        "apiVersion": 1, "minClientApiVersion": 1}
        });
        let st = parse_status(&v);
        assert_eq!(st.api_version, Some(1));
        assert_eq!(st.min_client_api_version, Some(1));
        assert_eq!(st.account_count, Some(2));
        assert!(pairing_code_hint(Some("rate_limited")).is_some());
        assert!(pairing_code_hint(Some("client_upgrade_required")).is_some());
    }

    #[test]
    fn admin_overview_parse_and_path_id() {
        let v: Value = serde_json::json!({
            "mustChangePassword": false,
            "expiringSoonCount": 1, "expiredCount": 0, "activeJobCount": 1,
            "devices": [{
                "id": "550e8400-e29b-41d4-a716-446655440000", "name": "手机", "udidTail": "…AB12",
                "ip": "192.168.1.9", "pairingTypes": ["lockdown"],
                "appCount": 2, "expiringSoonCount": 1, "expiredCount": 0,
                "nextExpiresAt": 1795924800, "lastSeen": 1795838400,
                "freeSlotsUsed": 3
            }, {"id": "", "name": "脏行"}],
            "accounts": [{
                "id": "acc-1", "appleId": "a***@example.com",
                "teamName": "Team", "isPrimary": true, "appCount": 2
            }],
            "apps": [{
                "id": "app-1", "deviceId": "dev-1", "deviceName": "手机",
                "bundleId": "com.example.app", "displayName": "示例",
                "version": "1.0", "hasIpa": true, "refreshEnabled": true,
                "expiresAt": 1795924800, "remainingSecs": 86400,
                "expiryStatus": "expiring_soon", "lastRefreshed": 1795838400
            }],
            "jobs": [{
                "id": "job-1", "appName": "示例", "deviceName": "手机",
                "kind": "refresh", "status": "running", "attempts": 1
            }],
            "notices": ["提醒一条"],
            "version": {"version": "0.1.0"},
            "serverTime": 1795924800
        });
        let o = parse_admin_overview(&v);
        assert_eq!(o.devices.len(), 1);
        assert_eq!(o.devices[0].udid_tail, "AB12");
        assert_eq!(o.devices[0].id, "550e8400-e29b-41d4-a716-446655440000");
        assert_eq!(o.accounts[0].apple_id_masked, "a***@example.com");
        assert!(o.accounts[0].is_primary);
        assert_eq!(o.apps[0].expiry_status, "expiring_soon");
        assert_eq!(o.jobs[0].status, "running");
        assert_eq!(o.notices.len(), 1);
        // 路径 id 只收 uuid 形状，斜杠/空白/空串本地拒绝。
        assert!(admin_path_id("550e8400-e29b-41d4-a716-446655440000").is_ok());
        assert!(admin_path_id("../etc").is_err());
        assert!(admin_path_id("a b").is_err());
        assert!(admin_path_id("").is_err());
        // 密码复核错码不清登录：admin_password_wrong 不在
        // 管理员令牌失效码表里（精确码分类）。
        assert!(!is_admin_unauthorized_code(
            Some(401), Some("admin_password_wrong")));
        assert!(!is_admin_unauthorized_code(
            Some(403), Some("admin_login_required")));
    }
}
