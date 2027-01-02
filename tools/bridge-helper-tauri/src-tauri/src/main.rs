#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
use serde_json::{json, Value};
use base64::{engine::general_purpose::STANDARD, Engine};

fn client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder().timeout(std::time::Duration::from_secs(25)).build().map_err(|e| e.to_string())
}
fn err_msg(body:&Value,status:reqwest::StatusCode)->String{
    body.get("error").and_then(|e|e.get("message").and_then(|v|v.as_str()).or_else(||e.as_str()))
        .map(|s|s.to_string()).unwrap_or_else(||format!("服务器返回 {status}"))
}
#[tauri::command]
async fn login(server: String, password: String) -> Result<Value, String> {
    if !server.starts_with("https://") { return Err("服务器地址必须是 https:// 开头".into()); }
    let resp = client()?.post(format!("{server}/helper/api/login")).json(&json!({"password":password}))
        .send().await.map_err(|e| format!("连不上服务器：{e}"))?;
    let status=resp.status(); let body:Value=resp.json().await.unwrap_or_else(|_|json!({}));
    if !status.is_success(){return Err(err_msg(&body,status));} Ok(body)
}
#[tauri::command]
async fn overview(server: String, token: String) -> Result<Value, String> {
    api(server,token,"GET".into(),"/helper/api/admin/overview".into(),None).await
}
#[tauri::command]
async fn api(server:String,token:String,method:String,path:String,body:Option<Value>) -> Result<Value,String> {
    let m=method.parse::<reqwest::Method>().map_err(|_|"方法不对".to_string())?;
    let mut req=client()?.request(m,format!("{server}{path}"))
        .header("X-Helper-Admin-Token",&token).header("Authorization",format!("Bearer {token}"));
    if let Some(b)=body{req=req.json(&b);}
    let resp=req.send().await.map_err(|e|format!("连不上服务器：{e}"))?;
    let status=resp.status(); let body:Value=resp.json().await.unwrap_or_else(|_|json!({}));
    if !status.is_success(){return Err(err_msg(&body,status));} Ok(body)
}
#[tauri::command]
async fn app_icon(server:String,token:String,id:String) -> Result<String,String> {
    let resp=client()?.get(format!("{server}/helper/api/admin/apps/{id}/icon"))
        .header("X-Helper-Admin-Token",&token).header("Authorization",format!("Bearer {token}"))
        .send().await.map_err(|e|format!("取图标失败：{e}"))?;
    if !resp.status().is_success(){return Err("服务器没有这个应用的图标".into());}
    let bytes=resp.bytes().await.map_err(|e|e.to_string())?;
    Ok(format!("data:image/png;base64,{}",STANDARD.encode(bytes)))
}
/// 原生文件选择器选配对文件，返回完整路径（取消返回空）。
#[tauri::command]
async fn pick_pairing_file(
    app: tauri::AppHandle, title: String, extensions: Option<Vec<String>>,
) -> Result<String, String> {
    use tauri_plugin_dialog::DialogExt;
    let exts: Vec<String> = extensions
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| vec!["plist".into(), "rppairing".into()]);
    let ext_refs: Vec<&str> = exts.iter().map(|s| s.as_str()).collect();
    let picked = app.dialog().file().set_title(title)
        .add_filter("文件", &ext_refs)
        .blocking_pick_file();
    Ok(picked.and_then(|p| p.into_path().ok())
        .map(|p| p.to_string_lossy().to_string()).unwrap_or_default())
}
/// 原生文件夹选择器（导出配对保存目录用），取消返回空。
#[tauri::command]
async fn pick_folder(app: tauri::AppHandle, title: String) -> Result<String, String> {
    use tauri_plugin_dialog::DialogExt;
    let picked = app.dialog().file().set_title(title).blocking_pick_folder();
    Ok(picked.and_then(|p| p.into_path().ok())
        .map(|p| p.to_string_lossy().to_string()).unwrap_or_default())
}

// USB 发现（旧版原生后端）：usbmuxd 找 USB 设备 + lockdown 读 iOS
// 版本 + InstallationProxy 数免费名额/SideBridge 是否已装。
#[tauri::command]
async fn detect_device() -> Result<Value, String> {
    // Box::pin：idevice 检测状态机很大，放堆上别压栈（闪退修复）。
    let d = Box::pin(legacy::detect_device()).await
        .map_err(|e| legacy::log_redact::redact_text(&format!("{e:#}")))?;
    Ok(json!({
        "udid": d.udid,
        "udidTail": legacy::udid_tail(&d.udid),
        "name": d.name,
        "iosVersion": d.ios_version.map(|(a, b)| format!("{a}.{b}")),
        "freeSlotsUsed": d.free_slots_used,
        "sbInstalled": d.sb_installed,
    }))
}

#[tauri::command]
async fn usb_device_present(udid: String) -> Result<Value, String> {
    Box::pin(legacy::ensure_usb_present(udid.trim())).await
        .map_err(|e| legacy::log_redact::redact_text(&format!("{e:#}")))?;
    Ok(json!({"connected": true}))
}

#[tauri::command]
async fn usb_presence() -> Result<Value, String> {
    match Box::pin(legacy::usb_presence()).await {
        Ok(Some(udid)) => Ok(json!({"connected": true, "udid": udid})),
        Ok(None) => Ok(json!({"connected": false, "udid": Value::Null})),
        Err(e) => Err(legacy::log_redact::redact_text(&format!("{e:#}"))),
    }
}

// 记住登录（旧版原生后端并入）：令牌存系统凭据库，30 天内自动登录，退出清除。
fn session_entry() -> Result<keyring::Entry, String> {
    keyring::Entry::new("BridgeHelper", "helper-session").map_err(|e| e.to_string())
}
#[tauri::command]
fn session_save(server: String, token: String, expires_at: Option<Value>) -> Result<(), String> {
    let v = json!({"server": server, "token": token, "expiresAt": expires_at});
    session_entry()?.set_password(&v.to_string()).map_err(|e| e.to_string())
}
#[tauri::command]
fn session_load() -> Result<Option<Value>, String> {
    match session_entry()?.get_password() {
        Ok(raw) => Ok(serde_json::from_str(&raw).ok()),
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}
#[tauri::command]
fn session_clear() -> Result<(), String> {
    match session_entry()?.delete_credential() {
        Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
        Err(e) => Err(e.to_string()),
    }
}
#[tauri::command]
fn win_ctl(window: tauri::Window, act: String) {
    match act.as_str() {
        "min" => { let _ = window.minimize(); }
        "max" => {
            if window.is_maximized().unwrap_or(false) { let _ = window.unmaximize(); }
            else { let _ = window.maximize(); }
        }
        "close" => { let _ = window.close(); }
        "drag" => { let _ = window.start_dragging(); }
        _ => {}
    }
}

// ===== 旧版原生后端并入：向导 / 更新 / 配对导出占位 =====
// 向导状态只放内存：onboard 会话（sessionToken/code/helperToken）与
// 双配对字节不落盘、不回前端（配对含私钥，等于设备凭证）。
mod legacy;
use legacy::api::{Api, OnboardSession};
use legacy::{DualPairing, OnboardAuth};
use std::sync::atomic::{AtomicBool, Ordering};
use tauri::Emitter;

struct WizardState {
    server: String,
    admin_token: String,
    session: OnboardSession,
    pairing: Option<DualPairing>,
    helper_token: Option<String>,
    login_key: Option<String>,
}
static WIZARD: std::sync::Mutex<Option<WizardState>> = std::sync::Mutex::new(None);
static WIZARD_BUSY: AtomicBool = AtomicBool::new(false);

struct BusyGuard;
impl BusyGuard {
    fn acquire() -> Result<Self, String> {
        WIZARD_BUSY.compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .map(|_| BusyGuard)
            .map_err(|_| "向导正在运行中，等当前步骤完成再试（不要并发抢设备）".to_string())
    }
}
impl Drop for BusyGuard {
    fn drop(&mut self) { WIZARD_BUSY.store(false, Ordering::SeqCst); }
}

fn install_progress_sink(app: &tauri::AppHandle) {
    let app = app.clone();
    legacy::set_progress_sink(Some(std::sync::Arc::new(move |pct, stage_pct, msg| {
        // pct<0 表示纯日志行；统一发 0..100，前端直接画进度条。
        let _ = app.emit("wizard-progress", json!({
            "pct": if pct < 0.0 { Value::Null } else { json!((pct * 100.0).round()) },
            "stagePct": stage_pct.map(|p| (p * 100.0).round()),
            "msg": msg,
        }));
    })));
}

async fn ensure_session(server: &str, token: &str) -> Result<(), String> {
    let server = legacy::validate_server(server).map_err(|e| format!("{e:#}"))?;
    {
        let g = WIZARD.lock().unwrap();
        if let Some(w) = g.as_ref() {
            if w.server == server && w.admin_token == token { return Ok(()); }
        }
    }
    let api = Api::new(&server, Some(token.to_string())).map_err(|e| e.message)?;
    let session = api.create_onboard_session().await.map_err(|e| e.message)?;
    let helper_token = session.helper_token.clone();
    *WIZARD.lock().unwrap() = Some(WizardState {
        server, admin_token: token.to_string(), session,
        pairing: None, helper_token, login_key: None,
    });
    Ok(())
}

fn wizard_snapshot() -> Result<(String, String, String, Option<String>, Option<String>), String> {
    let g = WIZARD.lock().unwrap();
    let w = g.as_ref().ok_or("还没有向导会话，先点下一步创建会话")?;
    Ok((w.server.clone(), w.admin_token.clone(), w.session.code.clone(),
        Some(w.session.session_token.clone()),
        w.helper_token.clone().or_else(|| w.session.helper_token.clone())))
}

/// 创建 onboard 会话。id/sessionId 是本地句柄（真 sessionToken/code
/// 只留后端内存，不回前端、不显示）。
#[tauri::command]
async fn wizard_start(server: String, token: String) -> Result<Value, String> {
    // 强制新会话：旧会话/旧配对一并丢弃，避免串到上一台设备。
    *WIZARD.lock().unwrap() = None;
    ensure_session(&server, &token).await?;
    let g = WIZARD.lock().unwrap();
    let w = g.as_ref().unwrap();
    let id = uuid::Uuid::new_v4().to_string();
    Ok(json!({
        "ok": true, "id": id, "sessionId": id,
        "expiresAt": w.session.expires_at,
        "pairingExpiresAt": w.session.pairing_expires_at,
    }))
}

async fn wizard_upload_inner(
    app: tauri::AppHandle, server: String, token: String,
    expected_udid: Option<String>, imported: Option<(Vec<u8>, Vec<u8>)>,
    recover: bool,
) -> Result<Value, String> {
    let _busy = BusyGuard::acquire()?;
    install_progress_sink(&app);
    ensure_session(&server, &token).await?;
    let (server, admin, code, session_token, helper) = wizard_snapshot()?;
    let auth = OnboardAuth {
        admin_token: Some(admin),
        onboard_token: session_token,
        helper_token: helper,
        recover_known_device: recover,
        recover_udid: if recover { expected_udid.clone() } else { None },
        device_ownership_verified: false, // legacy 实连验归属后自行置位
    };
    let (pairing, helper_token) = Box::pin(legacy::wizard_upload_pairing(
        &server, &code, &auth, expected_udid.as_deref(), imported,
    )).await.map_err(|e| e.message)?;
    let out = json!({
        "ok": true,
        "udid": pairing.udid,
        "udidTail": legacy::udid_tail(&pairing.udid),
        "lockdownUploadFailed": pairing.lockdown_upload_failed,
        "deviceName": pairing.device_name,
    });
    if let Some(w) = WIZARD.lock().unwrap().as_mut() {
        w.pairing = Some(pairing);
        if helper_token.is_some() { w.helper_token = helper_token; }
    }
    Ok(out)
}

/// 导入现成双配对：格式真校验 + USB 实连验归属 + 上传（旧版逻辑）。
#[tauri::command]
async fn wizard_upload_pairing(
    app: tauri::AppHandle, server: String, token: String, udid: String,
    lockdown_path: String, rppairing_path: String, recover: Option<bool>,
) -> Result<Value, String> {
    let read = |path: &str, kind: &str| -> Result<Vec<u8>, String> {
        let bytes = std::fs::read(path.trim())
            .map_err(|e| format!("读不了 {kind} 配对文件（{path}）：{e}"))?;
        if bytes.is_empty() || bytes.len() > 1024 * 1024 {
            return Err(format!("{kind} 配对文件为空或过大（上限 1MB）"));
        }
        Ok(bytes)
    };
    let imported = Some((read(&lockdown_path, "lockdown")?, read(&rppairing_path, "RPPairing")?));
    Box::pin(wizard_upload_inner(app, server, token, Some(udid), imported, recover.unwrap_or(false))).await
}

/// USB 生成双配对并上传（手机弹窗点信任，旧版 generate_dual_pairing）。
#[tauri::command]
async fn wizard_generate_pairing(
    app: tauri::AppHandle, server: String, token: String,
    udid: Option<String>, recover: Option<bool>,
) -> Result<Value, String> {
    Box::pin(wizard_upload_inner(app, server, token,
        udid.filter(|u| !u.trim().is_empty()), None, recover.unwrap_or(false))).await
}

/// 向导后半程：Apple 登录（需验证码回 {needCode:true}，带 code 再调
/// 本命令继续）→ 注册 team → 设备令牌 → 证书状态 → 签名 → 等签好 →
/// 下载 → USB 安装 → 双配对写 Documents。进度走 'wizard-progress'。
#[tauri::command]
async fn wizard_run(
    app: tauri::AppHandle, server: String, token: String,
    apple_id: Option<String>, apple_password: Option<String>, code: Option<String>,
    confirm_rotate: Option<bool>,
) -> Result<Value, String> {
    // 整个向导后半程 future 放堆上：它嵌套签名/下载/安装大状态机，
    // 是命令分发栈溢出的主嫌疑（闪退修复）。
    Box::pin(wizard_run_inner(app, server, token, apple_id, apple_password, code, confirm_rotate)).await
}

async fn wizard_run_inner(
    app: tauri::AppHandle, server: String, token: String,
    apple_id: Option<String>, apple_password: Option<String>, code: Option<String>,
    confirm_rotate: Option<bool>,
) -> Result<Value, String> {
    let _busy = BusyGuard::acquire()?;
    install_progress_sink(&app);
    ensure_session(&server, &token).await?;
    let (server, admin, _code, session_token, helper) = wizard_snapshot()?;
    let session_token = session_token.ok_or("向导会话令牌缺失，回上一步重新创建会话")?;
    let pairing = {
        let g = WIZARD.lock().unwrap();
        let w = g.as_ref().ok_or("还没有向导会话")?;
        match &w.pairing {
            Some(p) => DualPairing {
                udid: p.udid.clone(), device_name: p.device_name.clone(),
                lockdown: p.lockdown.clone(),
                rppairing: p.rppairing.clone(),
                lockdown_upload_failed: p.lockdown_upload_failed,
            },
            None => return Err("还没上传双配对：先生成或导入配对，再走签名安装".into()),
        }
    };
    if pairing.lockdown_upload_failed {
        return Err("lockdown 配对没存到服务器，双配对不齐全，注册/签名会被服务端拒绝。请重新上传双配对（提示已知设备恢复时确认恢复）".into());
    }
    let api = Api::new(&server, Some(admin.clone())).map_err(|e| e.message)?;
    let emit = |pct: f32, msg: &str| {
        let _ = app.emit("wizard-progress", json!({
            "pct": (pct * 100.0).round(), "stagePct": Value::Null, "msg": msg }));
    };

    // Apple 登录：带 code = 提交验证码；带账号密码 = 新登录；
    // 都不带 = 服务器可能已登录，直接往后走（未登录会在注册步报错）。
    let code = code.filter(|c| !c.trim().is_empty());
    let apple_id = apple_id.filter(|s| !s.trim().is_empty());
    if code.is_some() || apple_id.is_some() {
        emit(0.45, "Apple ID 登录中…");
        let mut result = if let Some(code) = &code {
            let login_key = WIZARD.lock().unwrap().as_ref()
                .and_then(|w| w.login_key.clone())
                .ok_or("没有进行中的 Apple 登录，先填账号密码登录再输验证码")?;
            api.apple_login_2fa(&login_key, code.trim()).await.map_err(|e| e.message)?
        } else {
            let password = apple_password.filter(|p| !p.is_empty())
                .ok_or("填了 Apple ID 就要填密码")?;
            api.apple_login(apple_id.as_deref().unwrap().trim(), &password)
                .await.map_err(|e| e.message)?
        };
        if !result.login_key.is_empty() {
            if let Some(w) = WIZARD.lock().unwrap().as_mut() {
                w.login_key = Some(result.login_key.clone());
            }
        }
        // 服务端异步重试中：轮询状态直到完成/需验证码/出错。
        for _ in 0..45 {
            if result.done || result.needs_2fa || result.error.is_some() { break; }
            if result.login_key.is_empty() { break; }
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            result = api.apple_login_status(&result.login_key).await.map_err(|e| e.message)?;
            if let Some(m) = &result.progress_message { emit(0.48, m); }
        }
        if result.needs_2fa {
            return Ok(json!({
                "ok": false, "needCode": true,
                "prompt": result.prompt,
                "twofaSms": result.twofa_sms,
                "twofaNumbers": result.twofa_numbers.iter()
                    .map(|n| json!({"id": n.id, "lastTwoDigits": n.last_two_digits}))
                    .collect::<Vec<_>>(),
            }));
        }
        if let Some(err) = result.error.filter(|e| !e.trim().is_empty()) {
            return Err(format!("Apple ID 登录失败：{err}"));
        }
        if !result.done {
            return Err("Apple ID 登录还没完成（服务器仍在重试或状态未知），稍后再点继续；反复不行回上一步重登".into());
        }
        emit(0.52, "Apple ID 登录完成");
    }

    emit(0.55, "注册 team…");
    api.register_team(&session_token).await.map_err(|e| e.message)?;
    emit(0.60, "生成设备令牌…");
    let device_token = api.device_token(&session_token, confirm_rotate.unwrap_or(false))
        .await.map_err(|e| e.message)?;
    emit(0.65, "查证书状态…");
    let cert = api.cert_status(&session_token).await.map_err(|e| e.message)?;
    for line in &cert.lines { emit(0.68, line); }

    let auth = OnboardAuth {
        admin_token: Some(admin),
        onboard_token: Some(session_token.clone()),
        helper_token: helper,
        ..Default::default()
    };
    let baseline = Box::pin(legacy::fetch_sign_identity(&server, &auth)).await;
    emit(0.72, "开始签名…");
    api.sign_sb(&session_token).await.map_err(|e| e.message)?;
    Box::pin(legacy::wait_download_install(&server, &auth, &pairing, false, true, baseline))
        .await.map_err(|e| legacy::log_redact::redact_text(&format!("{e:#}")))?;
    Ok(json!({
        "ok": true, "needCode": false,
        "deviceToken": device_token,
        "certLines": cert.lines,
        "udidTail": legacy::udid_tail(&pairing.udid),
        "lockdownUploadFailed": pairing.lockdown_upload_failed,
    }))
}


/// 向导验证码切换发送方式：短信（sendSms+numberId）/重发到
/// Apple 设备（sendToDevices）/按原方式重发（resend）。用向导
/// 状态里保存的 login_key，不回前端。返回新 prompt 与号码列表，
/// 界面据此刷新验证码步。
#[tauri::command]
async fn wizard_2fa_action(
    server: String, token: String, action: String, number_id: Option<i64>,
) -> Result<Value, String> {
    let _busy = BusyGuard::acquire()?;
    ensure_session(&server, &token).await?;
    let (server, admin, _code, _session_token, _helper) = wizard_snapshot()?;
    let login_key = WIZARD.lock().unwrap().as_ref()
        .and_then(|w| w.login_key.clone())
        .ok_or("没有进行中的 Apple 登录，先填账号密码登录再发验证码")?;
    let api = Api::new(&server, Some(admin)).map_err(|e| e.message)?;
    let mut result = api.apple_login_2fa_action(&login_key, &action, number_id)
        .await.map_err(|e| e.message)?;
    for _ in 0..45 {
        if result.done || result.needs_2fa || result.error.is_some() { break; }
        if result.login_key.is_empty() { break; }
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        result = api.apple_login_status(&result.login_key).await.map_err(|e| e.message)?;
    }
    if let Some(err) = result.error.filter(|e| !e.trim().is_empty()) {
        return Err(format!("发送验证码失败：{err}"));
    }
    Ok(json!({
        "ok": true, "needCode": result.needs_2fa, "done": result.done,
        "prompt": result.prompt,
        "twofaSms": result.twofa_sms,
        "twofaNumbers": result.twofa_numbers.iter()
            .map(|n| json!({"id": n.id, "lastTwoDigits": n.last_two_digits}))
            .collect::<Vec<_>>(),
    }))
}

/// 更新错误转中文友好提示：不把英文原始错误和网址抛给用户。
/// 原始错误只进日志（eprintln），界面只说人话和下一步。
fn friendly_update_error(e: &dyn std::fmt::Display) -> String {
    let raw = e.to_string();
    eprintln!("[update] {raw}");
    let low = raw.to_lowercase();
    if low.contains("404") || low.contains("not found") {
        "更新通道还没发布新版，当前版本先用着；等发布后再检查".to_string()
    } else if low.contains("timed out") || low.contains("timeout") || low.contains("connect") || low.contains("dns") || low.contains("network") || low.contains("error sending request") {
        "连不上更新服务，可能是网络不通或 GitHub 暂时打不开，稍后再试".to_string()
    } else if low.contains("signature") || low.contains("verify") {
        "新版签名校验没通过，已取消安装，当前版本不受影响".to_string()
    } else {
        "暂时检查不了更新，稍后再试；当前版本可以正常用".to_string()
    }
}

/// 自动更新（Tauri updater）：查 GitHub helper-latest 通道的 latest.json。
/// 签名用内置公钥验，验不过不装。查不到如实报错，不假装已是最新。
#[tauri::command]
async fn check_update(app: tauri::AppHandle) -> Result<Value, String> {
    use tauri_plugin_updater::UpdaterExt;
    let current = env!("CARGO_PKG_VERSION");
    let updater = app.updater().map_err(|e| { eprintln!("[update] {e}"); "更新组件没就绪，重启助手再试".to_string() })?;
    match updater.check().await {
        Ok(Some(update)) => Ok(json!({
            "current": current, "latest": update.version,
            "hasUpdate": true, "notes": update.body,
            "date": update.date.map(|d| d.to_string()),
        })),
        Ok(None) => Ok(json!({
            "current": current, "latest": current, "hasUpdate": false,
        })),
        Err(e) => Ok(json!({
            "current": current, "latest": Value::Null, "hasUpdate": false,
            "error": friendly_update_error(&e),
        })),
    }
}


/// updater 公钥（与 tauri.conf.json plugins.updater.pubkey 一致），
/// 单文件覆盖更新时用它验 BridgeHelper.exe 的 minisign 签名。
const UPDATER_PUBKEY: &str = "dW50cnVzdGVkIGNvbW1lbnQ6IG1pbmlzaWduIHB1YmxpYyBrZXk6IDNCNkNBMTU4RUM4NUJBRUEKUldUcXVvWHNXS0ZzTzYwc243empBQTZLVE0vRlBlZ3dHOGZ5cUphWXJ4QnpHVTNSMnVaR0pmMzcK";
const HELPER_EXE_URL: &str = "https://github.com/waylon1662/sidebridge/releases/download/helper-latest/BridgeHelper.exe";
const HELPER_ZIP_URL: &str = "https://github.com/waylon1662/sidebridge/releases/download/helper-latest/BridgeHelper.exe.zip";

/// 更新覆盖当前这份 exe（Nolan 2027-01-02：桌面单文件版点更新，
/// 不能装到 %LOCALAPPDATA% 多出一份，关掉重开又变回旧版）。
/// 下载单文件新版 -> minisign 验签 -> 当前 exe 改名 .old ->
/// 新版落到原路径 -> 拉起新版退出。任一步失败都不动当前 exe，
/// 调用方回退 NSIS 安装器通道。
async fn download_with_progress(app: &tauri::AppHandle, dl: &reqwest::Client, url: &str) -> Result<Vec<u8>, String> {
    let mut resp = dl.get(url).send().await
        .map_err(|e| format!("下载新版失败：{e}"))?;
    if !resp.status().is_success() {
        return Err(format!("下载新版失败：服务器返回 {}", resp.status()));
    }
    let total = resp.content_length();
    let mut buf: Vec<u8> = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| format!("下载新版中断：{e}"))? {
        buf.extend_from_slice(&chunk);
        let pct = total.filter(|t| *t > 0)
            .map(|t| (buf.len() as f64 * 100.0 / t as f64).min(100.0));
        let _ = app.emit("update-progress", json!({
            "downloaded": buf.len(), "total": total, "pct": pct,
        }));
    }
    Ok(buf)
}

async fn install_update_inplace(app: &tauri::AppHandle, version: &str) -> Result<(), String> {
    use std::io::{Cursor, Read, Write};
    let cur = std::env::current_exe().map_err(|e| e.to_string())?;
    let dir = cur.parent().ok_or("找不到程序所在目录")?.to_path_buf();
    let tmp = dir.join(".BridgeHelper.update.tmp");
    // 先探目录可写，不可写直接回退安装器，不白下几 MB
    {
        let probe = dir.join(".BridgeHelper.update.probe");
        std::fs::File::create(&probe)
            .map_err(|e| format!("程序所在目录写不了（{e}），改走安装器更新"))?;
        let _ = std::fs::remove_file(&probe);
    }
    let dl = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(600)).build().map_err(|e| e.to_string())?;
    // 先下签名并解析（311 字节），格式不对在下大包前就回退；
    // .sig 资产是 minisign 原始文本，latest.json 里才是 base64，两种都认
    // （0.6.36 前只认 base64，验签必失败，每次更新白下 9.9MB 再回退 3MB 安装器）。
    let sig_raw = dl.get(format!("{HELPER_EXE_URL}.sig")).send().await
        .map_err(|e| format!("下载新版签名失败：{e}"))?
        .error_for_status().map_err(|e| format!("下载新版签名失败：{e}"))?
        .text().await.map_err(|e| e.to_string())?;
    let sig_text = if sig_raw.trim_start().starts_with("untrusted comment") {
        sig_raw.trim().to_string()
    } else {
        String::from_utf8(
            STANDARD.decode(sig_raw.trim()).map_err(|_| "新版签名格式不对，已取消更新".to_string())?,
        ).map_err(|_| "新版签名格式不对，已取消更新".to_string())?
    };
    let pubkey_text = String::from_utf8(
        STANDARD.decode(UPDATER_PUBKEY).map_err(|_| "更新公钥不对，已取消更新".to_string())?,
    ).map_err(|_| "更新公钥不对，已取消更新".to_string())?;
    let pubkey_line = pubkey_text.lines().last().unwrap_or("").trim();
    let pubkey = minisign_verify::PublicKey::from_base64(pubkey_line)
        .map_err(|_| "更新公钥不对，已取消更新".to_string())?;
    let signature = minisign_verify::Signature::decode(&sig_text)
        .map_err(|_| "新版签名格式不对，已取消更新".to_string())?;
    // 下压缩包（约 3.9MB，替代 9.9MB 原始 exe）；压缩包不存在才下原始 exe
    let buf = match download_with_progress(app, &dl, HELPER_ZIP_URL).await {
        Ok(zip_buf) => {
            let mut archive = zip::ZipArchive::new(Cursor::new(zip_buf))
                .map_err(|_| "下载到的新版压缩包损坏，已取消更新".to_string())?;
            let mut entry = archive.by_name("BridgeHelper.exe")
                .map_err(|_| "新版压缩包里没有程序文件，已取消更新".to_string())?;
            let mut out: Vec<u8> = Vec::new();
            entry.read_to_end(&mut out)
                .map_err(|e| format!("解压新版失败：{e}"))?;
            out
        }
        Err(_) => download_with_progress(app, &dl, HELPER_EXE_URL).await?,
    };
    if buf.len() < 1_000_000 || &buf[..2] != b"MZ" {
        return Err("下载到的新版不完整，已取消更新".into());
    }
    pubkey.verify(&buf, &signature, false)
        .map_err(|_| "新版签名校验没通过，已取消更新，当前版本不受影响".to_string())?;
    // 落盘到同目录临时文件再换名，保证覆盖的是当前这份
    {
        let mut f = std::fs::File::create(&tmp)
            .map_err(|e| format!("程序所在目录写不了（{e}），改走安装器更新"))?;
        f.write_all(&buf).map_err(|e| e.to_string())?;
        f.sync_all().ok();
    }
    let old = dir.join(format!("{}.old",
        cur.file_name().unwrap_or_default().to_string_lossy()));
    let _ = std::fs::remove_file(&old);
    std::fs::rename(&cur, &old).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("覆盖当前程序失败：{e}")
    })?;
    if let Err(e) = std::fs::rename(&tmp, &cur) {
        let _ = std::fs::rename(&old, &cur); // 还原，旧版继续能用
        return Err(format!("覆盖当前程序失败：{e}"));
    }
    startup_log(&format!("updated in place to v{version}: {}", cur.display()));
    let _ = app.emit("update-progress", json!({"done": true, "version": version}));
    std::process::Command::new(&cur).spawn()
        .map_err(|e| format!("新版已覆盖，但自动重启失败：{e}，请手动重新打开"))?;
    std::process::exit(0);
}

/// 一键更新：重新查一次（防弹窗期间版本变化），下载进度经
/// update-progress 事件推前端，下载完验签安装。Windows 上安装器
/// 会先退出本程序装新版；非 Windows 装完重启。
#[tauri::command]
async fn install_update(app: tauri::AppHandle) -> Result<Value, String> {
    use tauri_plugin_updater::UpdaterExt;
    let updater = app.updater().map_err(|e| { eprintln!("[update] {e}"); "更新组件没就绪，重启助手再试".to_string() })?;
    let update = updater.check().await
        .map_err(|e| friendly_update_error(&e))?
        .ok_or_else(|| "已经是最新版，不用更新".to_string())?;
    let version = update.version.clone();
    // 先覆盖当前这份 exe；目录不可写/单文件通道不可用才回退安装器
    if let Err(e) = install_update_inplace(&app, &version).await {
        startup_log(&format!("in-place update failed, fallback to installer: {e}"));
        eprintln!("[update] in-place failed, fallback: {e}");
    }
    let app2 = app.clone();
    let mut downloaded: u64 = 0;
    update.download_and_install(
        move |chunk, total| {
            downloaded += chunk as u64;
            let pct = total.filter(|t| *t > 0)
                .map(|t| (downloaded as f64 * 100.0 / t as f64).min(100.0));
            let _ = app2.emit("update-progress", json!({
                "downloaded": downloaded, "total": total, "pct": pct,
            }));
        },
        || {},
    ).await.map_err(|e| friendly_update_error(&e))?;
    let _ = app.emit("update-progress", json!({"done": true, "version": version}));
    // Windows 一般已在安装时退出；走到这里就主动重启进新版。
    app.restart();
}

// ===== 设备管理：配对导出/重导入/同步/安装 IPA（服务端 admin 接口）=====
// 契约（jas-fork helper.rs，2026-12-31 新增，部署后生效）：
//   POST /helper/api/admin/devices/{id}/pairing/export {adminPassword, pairingType?}
//     -> {ok, deviceId, udid, pairingType, pairingBase64, fileName,
//         pairings:[{pairingType, pairingBase64, fileName, updatedAt}]}
//   POST /helper/api/admin/devices/{id}/pairing/import
//     {adminPassword, pairingBase64, pairingType?} -> {ok, deviceId, udid, pairingType, verifiedLive}
//   POST /helper/api/admin/devices/{id}/sync
//     -> {ok, deviceId, installedCount, knownCount, missingCount,
//         prunedCount, prunedBundleIds, pendingStaleBundleIds}
//   POST /helper/api/admin/devices/{id}/install-ipa（multipart: ipa/accountId?/store?）
//     -> 202 {ok, jobId, appId, deviceId, accountId, bundleId, displayName, version, stored}
// 配对含私钥：导出内容只在后端解码落盘，不回前端；前端只拿路径。

fn client_timeout(secs: u64) -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(secs))
        .build().map_err(|e| e.to_string())
}

fn check_server_device(server: &str, device_id: &str) -> Result<(String, String), String> {
    let server = server.trim().trim_end_matches('/').to_string();
    if !server.starts_with("https://") { return Err("服务器地址必须是 https:// 开头".into()); }
    let device_id = device_id.trim().to_string();
    if device_id.is_empty() {
        return Err("服务器没给这台设备的 ID，没法操作（先刷新主页再试）".into());
    }
    // 路径段转义：只放行 unreserved，其余百分号编码，防 ID 里的字符改路径。
    let enc: String = device_id.bytes().map(|b| match b {
        b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
        _ => format!("%{b:02X}"),
    }).collect();
    Ok((server, enc))
}

async fn admin_post(
    server: &str, token: &str, path: &str, body: Option<Value>, timeout_secs: u64,
) -> Result<Value, String> {
    let mut req = client_timeout(timeout_secs)?.post(format!("{server}{path}"))
        .header("X-Helper-Admin-Token", token)
        .header("Authorization", format!("Bearer {token}"));
    if let Some(b) = body { req = req.json(&b); }
    let resp = req.send().await.map_err(|e| format!("连不上服务器：{e}"))?;
    let status = resp.status();
    let body: Value = resp.json().await.unwrap_or_else(|_| json!({}));
    if !status.is_success() { return Err(err_msg(&body, status)); }
    Ok(body)
}

fn default_export_dir() -> Result<std::path::PathBuf, String> {
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .ok_or("找不到用户目录，请在弹窗里填保存目录")?;
    Ok(std::path::PathBuf::from(home).join("Downloads"))
}

/// 导出配对：管理员密码复核后服务端给两份（lockdown + rppairing），
/// 后端解码写到 save_dir（前端选定）或下载目录，只回路径不回内容。
#[tauri::command]
async fn export_pairing(
    server: String, token: String, device_id: String,
    admin_password: String, save_dir: Option<String>,
) -> Result<Value, String> {
    if admin_password.is_empty() { return Err("导出配对要输入管理员密码复核".into()); }
    let (server, id) = check_server_device(&server, &device_id)?;
    let body = admin_post(&server, &token,
        &format!("/helper/api/admin/devices/{id}/pairing/export"),
        Some(json!({"adminPassword": admin_password})), 60).await?;
    let pairings = body.get("pairings").and_then(|v| v.as_array()).cloned()
        .filter(|a| !a.is_empty())
        .unwrap_or_else(|| vec![json!({
            "pairingType": body.get("pairingType").cloned().unwrap_or_else(|| json!("rppairing")),
            "pairingBase64": body.get("pairingBase64").cloned().unwrap_or(Value::Null),
            "fileName": body.get("fileName").cloned().unwrap_or(Value::Null),
        })]);
    let dir = match save_dir.filter(|s| !s.trim().is_empty()) {
        Some(d) => std::path::PathBuf::from(d.trim()),
        None => default_export_dir()?,
    };
    std::fs::create_dir_all(&dir)
        .map_err(|e| format!("保存目录建不了（{}）：{e}", dir.display()))?;
    let mut files = Vec::new();
    for p in &pairings {
        let kind = p.get("pairingType").and_then(|v| v.as_str()).unwrap_or("pairing");
        let b64 = p.get("pairingBase64").and_then(|v| v.as_str())
            .ok_or(format!("服务器没给 {kind} 配对内容"))?;
        let bytes = STANDARD.decode(b64)
            .map_err(|_| format!("服务器给的 {kind} 配对内容解码失败"))?;
        if bytes.is_empty() { return Err(format!("服务器给的 {kind} 配对是空的")); }
        // fileName 只取文件名部分，防服务端值带路径分隔符写出目录外。
        let raw_name = p.get("fileName").and_then(|v| v.as_str()).unwrap_or("");
        let name = std::path::Path::new(raw_name).file_name()
            .map(|n| n.to_string_lossy().to_string())
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| format!("pairing-{kind}.plist"));
        // 不静默覆盖已有配对文件：重名加序号。
        let mut target = dir.join(&name);
        if target.exists() {
            let stem = std::path::Path::new(&name).file_stem()
                .map(|s| s.to_string_lossy().to_string()).unwrap_or_else(|| name.clone());
            let ext = std::path::Path::new(&name).extension()
                .map(|s| format!(".{}", s.to_string_lossy())).unwrap_or_default();
            for n in 1..1000 {
                let cand = dir.join(format!("{stem}-{n}{ext}"));
                if !cand.exists() { target = cand; break; }
            }
        }
        std::fs::write(&target, &bytes)
            .map_err(|e| format!("写配对文件失败（{}）：{e}", target.display()))?;
        files.push(json!({
            "pairingType": kind,
            "fileName": target.file_name().map(|n| n.to_string_lossy().to_string()),
            "path": target.to_string_lossy(),
        }));
    }
    let dir_str = dir.to_string_lossy().to_string();
    Ok(json!({
        "ok": true,
        "path": dir_str,
        "dir": dir_str,
        "files": files,
        "message": format!("配对文件已导出 {} 份到 {}", files.len(), dir_str),
    }))
}

/// 重新导入配对：读本地两份文件 base64 后逐份调 import。
/// 先 rppairing（服务端实连验归属）再 lockdown；后者失败时如实说
/// 前者已导入，不假装全成功。recover 服务端无此参数，仅本地接受不转发。
#[tauri::command]
async fn reimport_pairing(
    server: String, token: String, device_id: String,
    admin_password: String, lockdown_path: String, rppairing_path: String,
    recover: Option<bool>,
) -> Result<Value, String> {
    let _ = recover;
    if admin_password.is_empty() { return Err("重新导入配对要输入管理员密码复核".into()); }
    let (server, id) = check_server_device(&server, &device_id)?;
    let read = |path: &str, kind: &str| -> Result<String, String> {
        let bytes = std::fs::read(path.trim())
            .map_err(|e| format!("读不了 {kind} 配对文件（{path}）：{e}"))?;
        if bytes.is_empty() || bytes.len() > 1024 * 1024 {
            return Err(format!("{kind} 配对文件为空或过大（上限 1MB）"));
        }
        Ok(STANDARD.encode(bytes))
    };
    let rp_b64 = read(&rppairing_path, "RPPairing")?;
    let lock_b64 = read(&lockdown_path, "lockdown")?;
    let path = format!("/helper/api/admin/devices/{id}/pairing/import");
    let rp = admin_post(&server, &token, &path, Some(json!({
        "adminPassword": admin_password, "pairingBase64": rp_b64,
        "pairingType": "rppairing",
    })), 120).await?;
    let lock = admin_post(&server, &token, &path, Some(json!({
        "adminPassword": admin_password, "pairingBase64": lock_b64,
        "pairingType": "lockdown",
    })), 120).await
        .map_err(|e| format!("RPPairing 已导入，但 lockdown 导入失败：{e}"))?;
    let verified = rp.get("verifiedLive").and_then(|v| v.as_bool()).unwrap_or(false);
    Ok(json!({
        "ok": true,
        "verifiedLive": verified,
        "rppairing": rp,
        "lockdown": lock,
        "message": if verified {
            "配对已重新导入（RPPairing 已实连设备验证归属）".to_string()
        } else {
            "配对已重新导入（服务端未实连验证，请确认设备在线后同步一次）".to_string()
        },
    }))
}


// ===== 服务器备份真导出 / 真导入 =====
// 服务端 /helper/api/admin/backup/export|import：助手令牌 +
// 管理员密码复核。导出包 SBBK2 用导出密码加密（≥12 位），
// 后端直接落盘、只回路径不回内容；导入上传 .sbbk，服务端
// 校验后暂存，重启容器生效（导入前自动备份当前数据）。

fn backup_file_name() -> String {
    // 本地时间文件名（不用 chrono）：unix 秒 + UTC+8 换算日期。
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
        + 8 * 3600;
    let (days, tod) = (secs.div_euclid(86400), secs.rem_euclid(86400));
    // civil-from-days（Howard Hinnant 算法）
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "signbridge-backup-{y:04}{m:02}{d:02}-{:02}{:02}{:02}.sbbk",
        tod / 3600,
        (tod % 3600) / 60,
        tod % 60
    )
}

/// 真导出备份：服务端生成加密备份包，后端写到 save_dir
/// （前端选定）或下载目录，落盘后核对大小才报成功。
#[tauri::command]
async fn export_backup(
    server: String, token: String,
    admin_password: String, export_password: String,
    save_dir: Option<String>,
) -> Result<Value, String> {
    if admin_password.is_empty() {
        return Err("导出备份要输入管理员密码复核".into());
    }
    if export_password.chars().count() < 12 {
        return Err("导出密码至少 12 位，备份里有登录态和配对文件，别用弱密码".into());
    }
    let server = server.trim().trim_end_matches('/').to_string();
    if !server.starts_with("https://") {
        return Err("服务器地址必须是 https:// 开头".into());
    }
    // 备份最大 100MB，生成含 KDF 与快照，超时放宽到 10 分钟。
    let resp = client_timeout(600)?
        .post(format!("{server}/helper/api/admin/backup/export"))
        .header("X-Helper-Admin-Token", &token)
        .header("Authorization", format!("Bearer {token}"))
        .json(&json!({
            "password": export_password,
            "adminPassword": admin_password,
        }))
        .send().await
        .map_err(|e| format!("连不上服务器，备份没导出：{e}"))?;
    let status = resp.status();
    if !status.is_success() {
        let body: Value = resp.json().await.unwrap_or_else(|_| json!({}));
        return Err(err_msg(&body, status));
    }
    let bytes = resp.bytes().await
        .map_err(|e| format!("备份下载中断，没保存：{e}"))?;
    if bytes.len() < 64 || !bytes.starts_with(b"SBBK") {
        return Err("服务器返回的不是备份文件，没保存，请重试".into());
    }
    let dir = match save_dir.filter(|s| !s.trim().is_empty()) {
        Some(d) => std::path::PathBuf::from(d.trim()),
        None => default_export_dir()?,
    };
    std::fs::create_dir_all(&dir)
        .map_err(|e| format!("保存目录建不了（{}）：{e}", dir.display()))?;
    // 不静默覆盖已有备份：重名加序号。
    let name = backup_file_name();
    let mut target = dir.join(&name);
    if target.exists() {
        let stem = name.trim_end_matches(".sbbk");
        for n in 1..1000 {
            let cand = dir.join(format!("{stem}-{n}.sbbk"));
            if !cand.exists() { target = cand; break; }
        }
    }
    std::fs::write(&target, &bytes)
        .map_err(|e| format!("写备份文件失败（{}）：{e}", target.display()))?;
    let on_disk = std::fs::metadata(&target).map(|m| m.len()).unwrap_or(0);
    if on_disk != bytes.len() as u64 {
        let _ = std::fs::remove_file(&target);
        return Err("备份文件落盘大小对不上，已删掉残缺文件，请重试".into());
    }
    let path = target.to_string_lossy().to_string();
    Ok(json!({
        "ok": true,
        "path": path,
        "fileName": target.file_name().map(|n| n.to_string_lossy().to_string()),
        "size": bytes.len(),
        "message": format!("备份已导出到 {path}（{:.1} MB）",
            bytes.len() as f64 / 1048576.0),
    }))
}

/// 真导入备份：上传本地 .sbbk + 导出密码 + 管理员密码复核，
/// 服务端校验后暂存；重启容器后生效，导入前服务端自动
/// 备份当前数据。服务端没回 staged 就不报成功。
#[tauri::command]
async fn import_backup(
    server: String, token: String,
    admin_password: String, export_password: String,
    file_path: String,
) -> Result<Value, String> {
    if admin_password.is_empty() {
        return Err("导入备份要输入管理员密码复核".into());
    }
    if export_password.is_empty() {
        return Err("请输入这份备份的导出密码".into());
    }
    let server = server.trim().trim_end_matches('/').to_string();
    if !server.starts_with("https://") {
        return Err("服务器地址必须是 https:// 开头".into());
    }
    let path = std::path::PathBuf::from(file_path.trim());
    let meta = std::fs::metadata(&path)
        .map_err(|e| format!("读不了备份文件（{}）：{e}", path.display()))?;
    if !meta.is_file() { return Err("备份路径不是文件".into()); }
    if meta.len() < 64 { return Err("备份文件太小，不是完整的备份".into()); }
    if meta.len() > 101 * 1024 * 1024 {
        return Err("备份文件超过 100MB，服务器不收".into());
    }
    {
        use std::io::Read;
        let mut head = [0u8; 5];
        let mut f = std::fs::File::open(&path)
            .map_err(|e| format!("读不了备份文件（{}）：{e}", path.display()))?;
        f.read_exact(&mut head)
            .map_err(|_| "备份文件太小，不是完整的备份".to_string())?;
        if &head != b"SBBK1" && &head != b"SBBK2" {
            return Err("这不是 SignBridge 备份文件（.sbbk），换一份再试".into());
        }
    }
    let file_name = path.file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "signbridge-backup.sbbk".into());
    let part = reqwest::multipart::Part::file(&path).await
        .map_err(|e| format!("读不了备份文件（{}）：{e}", path.display()))?
        .file_name(file_name)
        .mime_str("application/octet-stream").map_err(|e| e.to_string())?;
    let form = reqwest::multipart::Form::new()
        .text("adminPassword", admin_password)
        .text("password", export_password)
        .part("file", part);
    let resp = client_timeout(600)?
        .post(format!("{server}/helper/api/admin/backup/import"))
        .header("X-Helper-Admin-Token", &token)
        .header("Authorization", format!("Bearer {token}"))
        .multipart(form)
        .send().await
        .map_err(|e| format!("上传备份失败，没导入：{e}"))?;
    let status = resp.status();
    let body: Value = resp.json().await.unwrap_or_else(|_| json!({}));
    if !status.is_success() { return Err(err_msg(&body, status)); }
    if body.get("staged").and_then(|v| v.as_bool()) != Some(true) {
        return Err("服务器没确认暂存导入，不算成功，请重试".into());
    }
    Ok(body)
}

/// 从设备同步已装应用（服务端实连读列表并按口径清理记录）。
#[tauri::command]
async fn sync_device(server: String, token: String, device_id: String,
    device_udid: Option<String>) -> Result<Value, String> {
    let (server, id) = check_server_device(&server, &device_id)?;
    // 优先走已连接 USB 设备本地读已装列表上报，服务端不用
    // 够局域网 IP、用户不用手填 IP。USB 没插/对不上才退回
    // 服务端按自动识别 IP 实连。
    let mut payload: Option<Value> = None;
    if let Ok(d) = Box::pin(legacy::detect_device()).await {
        let want = device_udid.unwrap_or_default();
        let want = want.trim().trim_start_matches('…');
        let matches = want.is_empty() || d.udid == want || d.udid.ends_with(want);
        if matches && !d.installed_bundle_ids.is_empty() {
            payload = Some(json!({"source": "usb",
                "installedBundleIds": d.installed_bundle_ids,
                "sideloadBundleIds": d.sideload_bundle_ids,
                "freeSlotsUsed": d.free_slots_used,
                "sbInstalled": d.sb_installed}));
        }
    }
    let mut body = admin_post(&server, &token,
        &format!("/helper/api/admin/devices/{id}/sync"), payload, 180).await?;
    let n = |k: &str| body.get(k).and_then(|v| v.as_u64()).unwrap_or(0);
    let message = format!(
        "同步完成：侧载应用已装 {} 个，服务器记录 {} 个，缺席 {} 个，已清理 {} 个（手机共 {} 个应用）",
        n("installedCount"), n("knownCount"), n("missingCount"), n("prunedCount"),
        n("deviceAppCount"));
    if let Some(obj) = body.as_object_mut() {
        obj.insert("message".into(), json!(message));
    }
    Ok(body)
}

/// 安装任意 IPA：读本地 IPA 以 multipart 上传服务端签名安装，
/// 回 jobId 等任务信息（进度看主页/日志的 jobs）。
/// account_id 不填用主 ID；store 默认 true（存下供自动续签）。
async fn install_ipa_network(
    server: String, token: String, device_id: String, ipa_path: String,
    account_id: Option<String>, store: Option<bool>,
) -> Result<Value, String> {
    let (server, id) = check_server_device(&server, &device_id)?;
    let path = std::path::PathBuf::from(ipa_path.trim());
    let meta = std::fs::metadata(&path)
        .map_err(|e| format!("读不了 IPA 文件（{}）：{e}", path.display()))?;
    if !meta.is_file() { return Err("IPA 路径不是文件".into()); }
    if meta.len() == 0 { return Err("IPA 文件是空的".into()); }
    if meta.len() > 512 * 1024 * 1024 { return Err("IPA 超过 512MB，服务器不收".into()); }
    if path.extension().map(|e| e.to_string_lossy().to_lowercase()).as_deref() != Some("ipa") {
        return Err("路径不是 .ipa 文件".into());
    }
    let file_name = path.file_name().map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "app.ipa".into());
    let part = reqwest::multipart::Part::file(&path).await
        .map_err(|e| format!("读不了 IPA 文件（{}）：{e}", path.display()))?
        .file_name(file_name)
        .mime_str("application/octet-stream").map_err(|e| e.to_string())?;
    let mut form = reqwest::multipart::Form::new()
        .part("ipa", part)
        .text("store", if store.unwrap_or(true) { "true" } else { "false" });
    if let Some(a) = account_id.filter(|s| !s.trim().is_empty()) {
        form = form.text("accountId", a.trim().to_string());
    }
    // 大 IPA 上传慢：超时放宽到 20 分钟（服务端上传上限同口径）。
    let resp = client_timeout(20 * 60)?
        .post(format!("{server}/helper/api/admin/devices/{id}/install-ipa"))
        .header("X-Helper-Admin-Token", &token)
        .header("Authorization", format!("Bearer {token}"))
        .multipart(form)
        .send().await.map_err(|e| format!("上传 IPA 失败：{e}"))?;
    let status = resp.status();
    let mut body: Value = resp.json().await.unwrap_or_else(|_| json!({}));
    if !status.is_success() { return Err(err_msg(&body, status)); }
    let name = body.get("displayName").and_then(|v| v.as_str()).unwrap_or("应用");
    let job = body.get("jobId").and_then(|v| v.as_str()).unwrap_or("");
    let message = if job.is_empty() {
        format!("已提交安装 {name}，进度看主页任务")
    } else {
        format!("已提交安装 {name}（任务 {job}），进度看主页/日志")
    };
    if let Some(obj) = body.as_object_mut() {
        obj.insert("message".into(), json!(message));
    }
    Ok(body)
}


// ===== 安装 IPA 三阶段：下载(SB)/签名/USB 安装，真实进度 =====
// 进度事件 'install-progress'：{stage, stagePct|null, doneBytes,
// totalBytes, msg}。stagePct 只在有真实字节/回调时给，签名阶段
// 服务端没有细粒度百分比就给 null（界面显示进行中+已等时间），
// 绝不编假百分比。
static INSTALL_BUSY: AtomicBool = AtomicBool::new(false);
struct InstallGuard;
impl InstallGuard {
    fn acquire() -> Result<Self, String> {
        INSTALL_BUSY.compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .map(|_| InstallGuard)
            .map_err(|_| "已有安装在进行中，等它完成再装下一个".to_string())
    }
}
impl Drop for InstallGuard {
    fn drop(&mut self) { INSTALL_BUSY.store(false, Ordering::SeqCst); }
}

fn emit_install(app: &tauri::AppHandle, stage: &str, stage_pct: Option<f64>,
                done: Option<u64>, total: Option<u64>, msg: &str) {
    let _ = app.emit("install-progress", json!({
        "stage": stage,
        "stagePct": stage_pct.map(|p| p.clamp(0.0, 100.0)),
        "doneBytes": done, "totalBytes": total, "msg": msg,
    }));
}

/// 流式下载到临时文件，真实字节进度（每 512KB 报一次）。
async fn download_stream(
    app: &tauri::AppHandle, url: &str, stage: &str, label: &str,
    headers: Vec<(&str, String)>, expect_size: Option<u64>,
) -> Result<std::path::PathBuf, String> {
    use tokio::io::AsyncWriteExt;
    let mut req = client_timeout(20 * 60)?.get(url)
        .header("User-Agent", "BridgeHelper");
    for (k, v) in headers { req = req.header(k, v); }
    let mut resp = req.send().await.map_err(|e| format!("{label}下载失败：{e}"))?;
    if !resp.status().is_success() {
        return Err(format!("{label}下载失败：服务器返回 {}", resp.status()));
    }
    let total = resp.content_length().or(expect_size);
    let path = std::env::temp_dir().join(format!(
        "sidebridge-helper-{}.ipa", uuid::Uuid::new_v4()));
    let mut file = tokio::fs::File::create(&path).await
        .map_err(|e| format!("临时文件建不了：{e}"))?;
    let mut done: u64 = 0;
    let mut last_reported: u64 = 0;
    let mut head: Vec<u8> = Vec::new();
    loop {
        let chunk = resp.chunk().await.map_err(|e| format!("{label}下载中断：{e}"))?;
        let Some(chunk) = chunk else { break };
        if head.len() < 2 { head.extend_from_slice(&chunk[..chunk.len().min(2 - head.len())]); }
        file.write_all(&chunk).await.map_err(|e| format!("写临时文件失败：{e}"))?;
        done += chunk.len() as u64;
        if done > 512 * 1024 * 1024 {
            let _ = std::fs::remove_file(&path);
            return Err(format!("{label}超过 512MB，已拒绝"));
        }
        if done - last_reported >= 512 * 1024 {
            last_reported = done;
            let pct = total.filter(|t| *t > 0)
                .map(|t| done as f64 * 100.0 / t as f64);
            emit_install(app, stage, pct, Some(done), total,
                &format!("{label}：{:.1}{} MB", done as f64 / 1048576.0,
                    total.map(|t| format!(" / {:.1}", t as f64 / 1048576.0))
                        .unwrap_or_default()));
        }
    }
    file.flush().await.ok();
    drop(file);
    if done < 1024 || head != b"PK" {
        let _ = std::fs::remove_file(&path);
        return Err(format!("下载到的{label}不是安装包（{done} 字节）"));
    }
    if let Some(t) = total.filter(|t| *t > 0) {
        if done != t {
            let _ = std::fs::remove_file(&path);
            return Err(format!("{label}没下完整（{done}/{t} 字节），重试一次"));
        }
    }
    emit_install(app, stage, Some(100.0), Some(done), total,
        &format!("{label}下载完成（{:.1} MB）", done as f64 / 1048576.0));
    Ok(path)
}

/// 上传服务端只签名 -> 轮询任务 -> 下载已签包 -> USB 安装。
async fn sign_and_usb_install(
    app: &tauri::AppHandle, server: &str, token: &str,
    device_id: &str, udid: &str, ipa_path: &std::path::Path, store: bool,
) -> Result<Value, String> {
    let (server, id) = check_server_device(server, device_id)?;
    let file_name = ipa_path.file_name().map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "app.ipa".into());
    emit_install(app, "signing", None, None, None, "上传安装包到服务器签名…");
    let part = reqwest::multipart::Part::file(ipa_path).await
        .map_err(|e| format!("读不了 IPA 文件：{e}"))?
        .file_name(file_name)
        .mime_str("application/octet-stream").map_err(|e| e.to_string())?;
    let form = reqwest::multipart::Form::new().part("ipa", part)
        .text("store", if store { "true" } else { "false" });
    let resp = client_timeout(20 * 60)?
        .post(format!("{server}/helper/api/admin/devices/{id}/sign-ipa"))
        .header("X-Helper-Admin-Token", token)
        .header("Authorization", format!("Bearer {token}"))
        .multipart(form).send().await
        .map_err(|e| format!("上传 IPA 失败：{e}"))?;
    let status = resp.status();
    let body: Value = resp.json().await.unwrap_or_else(|_| json!({}));
    if !status.is_success() { return Err(err_msg(&body, status)); }
    let job_id = body.get("jobId").and_then(|v| v.as_str())
        .ok_or("服务器没回签名任务号")?.to_string();
    let display_name = body.get("displayName").and_then(|v| v.as_str())
        .unwrap_or("应用").to_string();

    Box::pin(poll_sign_and_usb(app, &server, token, &id, udid, &job_id, &display_name)).await
}

/// 轮询签名任务（服务端 downloading 真实百分比 / signing 无假
/// 百分比）-> 下载已签包 -> USB 安装 -> 调服务端清理临时文件夹。
async fn poll_sign_and_usb(
    app: &tauri::AppHandle, server: &str, token: &str,
    device_id: &str, udid: &str, job_id: &str, display_name: &str,
) -> Result<Value, String> {
    let (server, id) = check_server_device(server, device_id)?;
    let job_id = job_id.to_string();
    let display_name = display_name.to_string();
    // 轮询签名任务：服务端 progress 只有阶段值，界面如实显示
    // 排队/签名中 + 已等秒数，不编百分比；done 才给 100。
    let started = std::time::Instant::now();
    let mut app_id: Option<String> = None;
    loop {
        if started.elapsed() > std::time::Duration::from_secs(20 * 60) {
            return Err("签名等了 20 分钟还没完成，看签名队列确认状态".into());
        }
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        let data = match overview(server.clone(), token.to_string()).await {
            Ok(d) => d,
            Err(_) => continue,
        };
        let job = data.get("jobs").and_then(|j| j.as_array())
            .and_then(|jobs| jobs.iter().find(|j|
                j.get("id").and_then(|v| v.as_str()) == Some(job_id.as_str())));
        let Some(job) = job else { continue };
        if app_id.is_none() {
            app_id = job.get("appId").and_then(|v| v.as_str()).map(str::to_string);
        }
        let st = job.get("status").and_then(|v| v.as_str()).unwrap_or("");
        match st {
            "done" => {
                emit_install(app, "signing", Some(100.0), None, None, "签名完成");
                break;
            }
            "failed" | "cancelled" => {
                let err = job.get("error").and_then(|v| v.as_str()).unwrap_or("未知原因");
                return Err(format!("签名失败：{err}"));
            }
            _ => {
                let stage = job.get("stage").and_then(|v| v.as_str()).unwrap_or("");
                if stage == "downloading" {
                    let pct = job.get("progress").and_then(|v| v.as_i64()).unwrap_or(0);
                    emit_install(app, "download", Some(pct as f64), None, None,
                        &format!("服务器下载 SideBridge 包… {pct}%"));
                    continue;
                }
                let label = if st == "queued" { "排队等签名" } else { "服务器签名中" };
                emit_install(app, "signing", None, None, None,
                    &format!("{label}…（已等 {} 秒）", started.elapsed().as_secs()));
            }
        }
    }

    // 下载已签包（USB 阶段前 15%，真实字节），再 USB 传包+安装
    // （legacy 回调 0..100 映射到 15..100）。
    let signed_path = download_stream(
        app,
        &format!("{server}/helper/api/admin/jobs/{job_id}/signed.ipa"),
        "install", "已签安装包",
        vec![("X-Helper-Admin-Token", token.to_string()),
             ("Authorization", format!("Bearer {token}"))],
        None,
    ).await;
    let signed_path = match signed_path {
        Ok(p) => p,
        Err(e) => {
            if let Ok(c) = client_timeout(30) {
                let _ = c.delete(format!("{server}/helper/api/admin/jobs/{job_id}/signed.ipa"))
                    .header("X-Helper-Admin-Token", token)
                    .header("Authorization", format!("Bearer {token}"))
                    .send().await;
            }
            return Err(e);
        }
    };
    // download_stream 报的是 100%，这里纠正为 USB 阶段 15%。
    emit_install(app, "install", Some(15.0), None, None, "已签包下载完成，USB 安装中…");
    let app2 = app.clone();
    legacy::set_progress_sink(Some(std::sync::Arc::new(move |_pct, stage_pct, msg| {
        let mapped = stage_pct.map(|p| 15.0 + 85.0 * p as f64);
        emit_install(&app2, "install", mapped, None, None, &msg);
    })));
    let result = Box::pin(legacy::install_signed_ipa_usb(udid, &signed_path)).await
        .map_err(|e| legacy::log_redact::redact_text(&format!("{e:#}")));
    legacy::set_progress_sink(None);
    let _ = std::fs::remove_file(&signed_path);
    // USB 装完/失败都让服务端删已签包连临时文件夹，不留残留。
    if let Ok(c) = client_timeout(30) {
        let _ = c.delete(format!("{server}/helper/api/admin/jobs/{job_id}/signed.ipa"))
            .header("X-Helper-Admin-Token", token)
            .header("Authorization", format!("Bearer {token}"))
            .send().await;
    }
    let bundle_id = result?;
    // USB 装完立即回写服务器 installed_at/last_refreshed，
    // 下次到期不再横杠（旧版只调无名单同步，服务器连不上
    // 手机就补不了）。失败不假装，同步兜底仍会跑。
    let mut writeback_ok = false;
    if let Some(aid) = &app_id {
        writeback_ok = admin_post(&server, token,
            &format!("/helper/api/admin/apps/{aid}/local-installed"), None, 60).await.is_ok();
    }
    // 装的是 SideBridge 就自动注入双配对，打开不用选配对文件；
    // 双配对注入成功后再向服务器签发设备令牌（confirmRotate：
    // 旧令牌立即失效），把服务器地址+令牌+UDID 写进 Documents
    // 配置文件回读校验，手机首次打开自动导入不用手填。令牌只
    // 在内存里传，不落盘、不进日志；任一步失败中文报错，
    // 不假装注入成功（签发后写失败时旧令牌已失效，重跑快捷
    // 安装会重新签发补写）。
    emit_install(app, "install", Some(99.0), None, None, "注入配对文件到 SideBridge…");
    let (injected, wifi_warning) =
        Box::pin(legacy::inject_pairing_after_install(udid, &bundle_id)).await
        .map_err(|e| legacy::log_redact::redact_text(&format!("{e:#}")))?;
    if injected {
        emit_install(app, "install", Some(99.0), None, None, "注入设备令牌到 SideBridge…");
        let issued = admin_post(&server, token, "/helper/api/device-token/issue",
            Some(json!({"udid": udid, "confirmRotate": true})), 60).await
            .map_err(|e| format!(
                "SideBridge 已装好、双配对已注入，但设备令牌签发失败：{e}。\
                 请保持数据线连接，重新点快捷安装补上"))?;
        let device_token = issued.get("deviceToken").and_then(|v| v.as_str())
            .map(|t| t.trim().to_string()).filter(|t| !t.is_empty())
            .ok_or_else(|| "SideBridge 已装好、双配对已注入，但服务器没回设备令牌。\
                 请保持数据线连接，重新点快捷安装补上".to_string())?;
        let config = json!({
            "serverBaseURL": server,
            "deviceToken": device_token,
            "udid": udid,
        }).to_string();
        Box::pin(legacy::inject_config_after_install(
            udid, &bundle_id, config.as_bytes())).await
            .map_err(|e| format!(
                "SideBridge 已装好、双配对已注入，但设备令牌没能写进手机：{}。\
                 旧令牌已失效，请保持数据线连接，重新点快捷安装重新签发补写",
                legacy::log_redact::redact_text(&format!("{e:#}"))))?;
    }
    // Wi-Fi 开关警告进安装完成文案与返回 message：只进日志
    // 用户看不到，等于没告知（开关没开直连会被设备掐）。
    let done_msg = match (&wifi_warning, injected) {
        (Some(w), _) => format!("USB 安装完成，配对和令牌已注入；{w}"),
        (None, true) =>
            "USB 安装完成，配对和令牌已注入，Wi-Fi 连接已打开并回读确认".into(),
        (None, false) => "USB 安装完成".into(),
    };
    emit_install(app, "install", Some(100.0), None, None, &done_msg);
    let sync = admin_post(&server, token,
        &format!("/helper/api/admin/devices/{id}/sync"), None, 180).await;
    Ok(json!({
        "ok": true, "jobId": job_id, "displayName": display_name,
        "message": if let Some(w) = &wifi_warning {
            format!("已通过 USB 安装 {display_name}，但{w}")
        } else if sync.is_ok() || writeback_ok {
            format!("已通过 USB 安装 {display_name}，设备记录已同步")
        } else {
            format!("已通过 USB 安装 {display_name}（设备记录同步失败，稍后点刷新）")
        },
    }))
}

/// 安装本地 IPA：有 UDID 走签名+USB（USB-only 设备也能装），
/// 没 UDID 才退回服务端网络安装。
#[tauri::command]
async fn install_ipa(
    app: tauri::AppHandle, server: String, token: String, device_id: String,
    udid: Option<String>, ipa_path: String,
    account_id: Option<String>, store: Option<bool>,
) -> Result<Value, String> {
    let _guard = InstallGuard::acquire()?;
    let udid = udid.filter(|u| !u.trim().is_empty());
    match udid {
        Some(udid) => {
            // 安装前先确认设备已被 USB 识别，没识别到直接提示，
            // 不上传签名才失败。
            Box::pin(legacy::ensure_usb_present(udid.trim())).await
                .map_err(|e| legacy::log_redact::redact_text(&format!("{e:#}")))?;
            let path = std::path::PathBuf::from(ipa_path.trim());
            if !path.is_file() { return Err("IPA 文件不存在，重新选择".into()); }
            Box::pin(sign_and_usb_install(&app, &server, &token, &device_id,
                udid.trim(), &path, store.unwrap_or(true))).await
        }
        None => install_ipa_network(server, token, device_id, ipa_path,
            account_id, store).await,
    }
}

/// SideBridge 快捷安装：服务端直接下载最新 SB 包到临时文件夹
/// 签名（不绕助手下载再上传），助手只下载已签包 USB 安装。
#[tauri::command]
async fn install_sidebridge(
    app: tauri::AppHandle, server: String, token: String,
    device_id: String, udid: String,
) -> Result<Value, String> {
    let _guard = InstallGuard::acquire()?;
    if udid.trim().is_empty() {
        return Err("这台设备没有 UDID 记录，没法 USB 安装，先刷新主页".into());
    }
    // 安装前先确认设备已被 USB 识别，没识别到直接提示，
    // 不先让服务器下载才失败。
    Box::pin(legacy::ensure_usb_present(udid.trim())).await
        .map_err(|e| legacy::log_redact::redact_text(&format!("{e:#}")))?;
    let (server2, id) = check_server_device(&server, &device_id)?;
    emit_install(&app, "download", None, None, None, "服务器下载最新 SideBridge 包…");
    let resp = client_timeout(60)?
        .post(format!("{server2}/helper/api/admin/devices/{id}/sign-sidebridge"))
        .header("X-Helper-Admin-Token", &token)
        .header("Authorization", format!("Bearer {token}"))
        .send().await.map_err(|e| format!("触发服务器下载签名失败：{e}"))?;
    let status = resp.status();
    let body: Value = resp.json().await.unwrap_or_else(|_| json!({}));
    if !status.is_success() { return Err(err_msg(&body, status)); }
    let job_id = body.get("jobId").and_then(|v| v.as_str())
        .ok_or("服务器没回签名任务号")?.to_string();
    Box::pin(poll_sign_and_usb(&app, &server, &token, &device_id,
        udid.trim(), &job_id, "SideBridge")).await
}

// ===== 启动容错（2026-12-31 闪退修复）=====
// 旧版后端并入后，wizard/detect 等命令的 async future 嵌套了
// idevice 大状态机，Tauri 命令分发要在栈上构造/搬移这些 future；
// Windows 主线程默认栈 1MiB、tokio worker 默认 2MiB，都不够，
// 启动即 0xc00000fd 栈溢出闪退（12:25 版无后端正常、12:37 版
// 并入后必崩，事件日志实证）。修法三层：
//   1) build.rs 给 PE 主线程栈预留 64MiB（/STACK）；
//   2) 这里给 Tauri 装 worker/blocking 栈 64MiB 的 tokio runtime；
//   3) 大命令 future Box::pin 到堆上（见各命令）。
// 任一层失败只记日志降级，不许拖垮主程序。
const BIG_STACK: usize = 64 * 1024 * 1024;

fn log_path() -> std::path::PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    base.join("BridgeHelper").join("bridgehelper.log")
}

/// 启动/崩溃日志：写 %LOCALAPPDATA%\BridgeHelper\bridgehelper.log，
/// 超过 1MiB 截断重写。写失败静默，绝不因记日志再崩一次。
fn startup_log(msg: &str) {
    use std::io::Write;
    let path = log_path();
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let line = format!("[{secs}] {msg}\n");
    let too_big = std::fs::metadata(&path).map(|m| m.len() > 1024 * 1024).unwrap_or(false);
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).write(true);
    if too_big { opts.truncate(true); } else { opts.append(true); }
    if let Ok(mut f) = opts.open(&path) {
        let _ = f.write_all(line.as_bytes());
    }
}

fn install_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        let bt = std::backtrace::Backtrace::force_capture();
        startup_log(&format!("PANIC: {info}\n{bt}"));
    }));
}

/// 给 Tauri 装大栈 tokio runtime。建不出来（资源耗尽）就记日志、
/// 回退 Tauri 默认 runtime 继续启动，不 expect 硬崩。
fn install_big_stack_runtime() {
    match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_stack_size(BIG_STACK)
        .thread_name("bridge-helper-worker")
        .build()
    {
        Ok(runtime) => {
            tauri::async_runtime::set(runtime.handle().clone());
            // runtime 须活到进程结束，drop 会关掉 Tauri 依赖的 worker。
            std::mem::forget(runtime);
            startup_log("big-stack tokio runtime installed (64MiB worker stacks)");
        }
        Err(e) => {
            startup_log(&format!("big-stack runtime build failed, fallback to default: {e}"));
        }
    }
}


/// 多副本自愈（Nolan 2027-01-02）：旧版更新曾把新版装到
/// %LOCALAPPDATA%\BridgeHelper，桌面旧 exe 关掉重开又变回旧版。
/// 当前这份不在装机目录、且装机目录那份更新（修改时间更新）时，
/// 直接转去打开新版并退出，不再让用户对着旧版。--portable 可绕过。
fn redirect_to_newer_installed() {
    if std::env::args().any(|a| a == "--portable") { return; }
    let Ok(cur) = std::env::current_exe() else { return };
    let Ok(local) = std::env::var("LOCALAPPDATA") else { return };
    // NSIS 装机目录里的文件名是 bridge-helper-tauri.exe，不是 BridgeHelper.exe
    let installed = ["bridge-helper-tauri.exe", "BridgeHelper.exe"].iter()
        .map(|n| std::path::Path::new(&local).join("BridgeHelper").join(n))
        .find(|p| p.exists())
        .unwrap_or_else(|| std::path::Path::new(&local).join("BridgeHelper").join("bridge-helper-tauri.exe"));
    let same = cur.to_string_lossy().eq_ignore_ascii_case(&installed.to_string_lossy());
    if same || !installed.exists() { return; }
    let mtime = |p: &std::path::Path| std::fs::metadata(p).and_then(|m| m.modified()).ok();
    if let (Some(a), Some(b)) = (mtime(&installed), mtime(&cur)) {
        if a > b {
            startup_log(&format!("newer installed copy found, redirecting: {}", installed.display()));
            if std::process::Command::new(&installed).spawn().is_ok() {
                std::process::exit(0);
            }
        }
    }
}

/// 覆盖更新留下的 .old 在下次启动清掉（旧进程已退出才删得掉，
/// 删不掉就后台重试几秒，不挡启动）。
fn cleanup_old_exe() {
    let Ok(cur) = std::env::current_exe() else { return };
    let old = cur.with_file_name(format!("{}.old",
        cur.file_name().unwrap_or_default().to_string_lossy()));
    if !old.exists() { return; }
    std::thread::spawn(move || {
        for _ in 0..20 {
            if std::fs::remove_file(&old).is_ok() || !old.exists() { return; }
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
    });
}

fn main() {
    install_panic_hook();
    startup_log(&format!("BridgeHelper v{} starting", env!("CARGO_PKG_VERSION")));
    redirect_to_newer_installed();
    cleanup_old_exe();
    install_big_stack_runtime();
    let result = tauri::Builder::default()
        .setup(|app| {
            // 窗口默认隐藏、前端画好检查页再显示，杜绝闪登录页；
            // 前端万一没显示，4 秒后兜底显示，绝不无窗口。
            use tauri::Manager;
            if let Some(win) = app.get_webview_window("main") {
                std::thread::spawn(move || {
                    std::thread::sleep(std::time::Duration::from_secs(4));
                    let _ = win.show();
                });
            }
            Ok(())
        })
        .plugin(tauri_plugin_updater::Builder::new().build())
        .plugin(tauri_plugin_process::init())
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![login,overview,api,app_icon,win_ctl,pick_pairing_file,pick_folder,detect_device,usb_presence,usb_device_present,session_save,session_load,session_clear,wizard_start,wizard_upload_pairing,wizard_generate_pairing,wizard_run,wizard_2fa_action,check_update,install_update,export_pairing,reimport_pairing,export_backup,import_backup,sync_device,install_ipa,install_sidebridge])
        .run(tauri::generate_context!());
    if let Err(e) = result {
        // WebView2 缺失/窗口建不出来等启动失败：记日志后退出，
        // 不再 expect panic（旧版只会闪退无任何线索）。
        startup_log(&format!("tauri run failed: {e}"));
    }
}
