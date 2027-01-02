//! 向导预检：iOS 版本（真机读，配对最低 17.4）、开发者模式、
//! 免费名额、证书。查不到=Unknown 明说；明确不满足=Block。

#[derive(Debug, Clone, PartialEq)]
pub enum CheckLevel { Pass, Warn(String), Unknown(String), Block(String) }

#[derive(Debug, Clone)]
pub struct PreflightInput {
    /// 真机 ProductVersion；None=还没检测/读不到，不拿勾选推导。
    pub ios_version: Option<(u32, u32)>,
    /// 已检测到设备但读不到 iOS 版本（区别于未检测）：
    /// 未知不能默默放行，须强确认才继续（SB-HLP-21）。
    pub ios_detected_unknown: bool,
    pub ios_unknown_confirmed: bool,
    pub developer_mode: bool,
    pub free_slots_used: Option<u32>,
    /// 这台设备已装 SideBridge（占的名额就是它），名额满不阻断。
    pub sb_installed: bool,
    /// 名额满且未装 SB 时用户强确认（会删旧应用/LC）。
    pub free_slot_confirmed: bool,
    pub cert_count: Option<u32>,
    /// 证书上限；Some(0) 就是 0，不当 2。None=服务端没给。
    pub cert_limit: Option<u32>,
    pub english: bool,
}

#[derive(Debug, Clone)]
pub struct PreflightResult {
    pub ios: CheckLevel,
    pub developer_mode: CheckLevel,
    pub free_slots: CheckLevel,
    pub certificates: CheckLevel,
}
impl PreflightResult {
    pub fn can_continue(&self) -> bool {
        [&self.ios, &self.developer_mode, &self.free_slots, &self.certificates]
            .iter().all(|c| !matches!(c, CheckLevel::Block(_)))
    }
}

fn t(en: bool, zh: &str, e: &str) -> String { if en { e.into() } else { zh.into() } }

pub fn run_preflight(input: &PreflightInput) -> PreflightResult {
    let en = input.english;
    let ios = match input.ios_version {
        None if input.ios_detected_unknown && !input.ios_unknown_confirmed =>
            CheckLevel::Block(t(en,
                "已检测到设备但读不到 iOS 版本，无法确认是否满足配对最低 iOS 17.4。请重新检测；仍读不到时勾选强确认再继续（低版本会在隧道阶段失败）。",
                "Device detected but iOS version unreadable; pairing needs iOS 17.4+. Detect again, or tick the strong confirmation to continue.")),
        None if input.ios_detected_unknown =>
            CheckLevel::Warn(t(en,
                "iOS 版本未知（已强确认继续）：若低于 17.4，配对会在隧道阶段失败。",
                "iOS version unknown (strong confirmation given); below 17.4 pairing will fail at the tunnel step.")),
        None => CheckLevel::Unknown(t(en,
            "还没读到真机 iOS 版本，点「检测设备」后按真机版本判断（配对最低 iOS 17.4）。",
            "iOS version not read yet; tap Detect and it is read from the device (pairing needs iOS 17.4+).")),
        Some((maj, min)) if maj > 26 || (maj == 26 && min >= 4) => CheckLevel::Pass,
        Some((maj, min)) if maj > 17 || (maj == 17 && min >= 4) => CheckLevel::Warn(t(en,
            "系统版本较低，免回环直连用不了，只能走回环方式刷新（配对最低 iOS 17.4 已满足）。",
            "Older iOS: direct refresh is unavailable, loopback only (pairing minimum iOS 17.4 is met).")),
        Some((maj, min)) => CheckLevel::Block(format!(
            "{} {maj}.{min}，{}",
            t(en, "系统版本太低：当前 iOS", "iOS too old: current iOS"),
            t(en, "配对最低需要 iOS 17.4，请先升级系统。", "pairing needs iOS 17.4+; update iOS first."))),
    };
    let developer_mode = if input.developer_mode { CheckLevel::Pass } else {
        CheckLevel::Block(t(en,
            "开发者模式没开。去「设置 - 隐私与安全性 - 开发者模式」打开，按提示重启手机后再继续。",
            "Developer Mode is off. Enable it in Settings - Privacy & Security - Developer Mode, restart, then continue."))
    };
    let free_slots = match input.free_slots_used {
        None => CheckLevel::Unknown(t(en,
            "还没从设备读到已装侧载应用数，无法预检免费名额（免费账号最多同时装 3 个侧载应用；点「检测设备」后按真机数，未信任此电脑时读不到）；装不上时删掉一个旧的侧载应用再试。",
            "Sideloaded app count not read from the device yet (free accounts allow 3; tap Detect, trust this computer if asked).")),
        Some(used) if used >= 3 && !input.sb_installed && !input.free_slot_confirmed => {
            CheckLevel::Block(t(en,
                "免费账号最多同时装3个侧载应用，免费名额已满且这台还没装 SideBridge。先删掉一个旧的侧载应用，或勾选强确认（装进 LiveContainer 不占名额）再继续。",
                "Free slots are full (3) and SideBridge is not installed yet. Delete an old sideloaded app, or tick the strong confirmation to continue."))
        }
        Some(used) if used >= 3 => CheckLevel::Warn(format!(
            "{}（{}）",
            t(en, "免费账号最多同时装3个侧载应用，免费名额已满",
                  "Free app slots are full"),
            used)),
        Some(_) => CheckLevel::Pass,
    };
    let certificates = match (input.cert_count, input.cert_limit) {
        (None, _) => CheckLevel::Unknown(t(en,
            "证书数服务端没提供，证书步会再查。", "Certificate count not provided; checked again later.")),
        // Limit 0 is a real limit (at limit), not "unknown":
        // warn like count >= limit instead of waving through.
        (Some(_), Some(0)) => CheckLevel::Warn(t(en,
            "开发证书上限为 0，已达上限。继续签名可能会撤销一张旧证书，旧证书签的应用会打不开，先确认哪些应用还在用。",
            "Development certificate limit is 0 (at limit). Signing may revoke an old certificate; apps signed with it will stop opening.")),
        (Some(count), Some(limit)) if count >= limit => CheckLevel::Warn(format!(
            "{}（{count} / {limit}）{}",
            t(en, "开发证书已达上限", "Development certificates at limit"),
            t(en, "。继续签名可能会撤销一张旧证书，旧证书签的应用会打不开，先确认哪些应用还在用。",
                  ". Signing may revoke an old certificate; apps signed with it will stop opening."))),
        (Some(_), None) => CheckLevel::Unknown(t(en,
            "证书上限服务端没提供，证书步会再查。", "Certificate limit not provided; checked again later.")),
        (Some(_), Some(_)) => CheckLevel::Pass,
    };
    PreflightResult { ios, developer_mode, free_slots, certificates }
}

/// One installed app as reported by InstallationProxy.
#[derive(Debug, Clone, Default)]
pub struct InstalledAppInfo {
    pub bundle_id: String,
    /// SignerIdentity, e.g. "Apple Development: Name (TEAMID)"
    /// for development-signed (sideloaded) apps,
    /// "Apple iPhone OS Application Signing" for App Store apps.
    pub signer_identity: Option<String>,
    pub application_type: Option<String>,
    pub is_placeholder: bool,
}

/// Count apps occupying free-account slots: development-signed
/// user apps. App Store / TestFlight / distribution-signed apps
/// do not consume the 3 free slots. Returns (used, sb_installed),
/// or None when no app carries a signer identity at all — the
/// device did not tell us, and reporting 0 would be fabricated.
pub fn count_free_slots(apps: &[InstalledAppInfo]) -> Option<(u32, bool)> {
    let mut any_signer = false;
    let mut used = 0u32;
    let mut sb_installed = false;
    for app in apps {
        if app.is_placeholder {
            continue;
        }
        if let Some(t) = &app.application_type {
            if t != "User" {
                continue;
            }
        }
        let Some(signer) = app.signer_identity.as_deref().map(str::trim)
            .filter(|x| !x.is_empty()) else { continue };
        any_signer = true;
        let development = signer.starts_with("Apple Development:")
            || signer.starts_with("iPhone Developer:")
            || signer.starts_with("Apple Developer:");
        if development {
            used += 1;
            // SideBridge/SideStore bundle ids end in .SideStore
            // (optionally .SideStore.<TEAMID> in debug builds).
            if app.bundle_id.split('.').any(|seg| seg == "SideStore") {
                sb_installed = true;
            }
        }
    }
    any_signer.then_some((used, sb_installed))
}
