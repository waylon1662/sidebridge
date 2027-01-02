//! 小助手版本检查与更新提示模块（新建文件，独立可做，待接入）
//! 查 GitHub Releases 最新版、版本比较、主页提示下载链接。
//! 查不到不报错打扰；检查频率限制每天最多一次。

pub const CHECK_INTERVAL_SECS: i64 = 24 * 3600;

#[derive(Debug, Clone, PartialEq)]
pub enum UpdateStatus {
    UpToDate,
    NewVersion { version: String, download_url: String },
    Unknown, // 查不到，安静不打扰
}

/// 版本比较：忽略单个 v/V 前缀与 +build 后缀；核心段逐段比数字
/// （段内取前导数字，0.7.0-beta 的 0 不再把整段打成 0）；
/// 核心相同则正式版 > 预发布版，预发布标识逐个比
/// （纯数字按数值、数字 < 字母、字母按字典序，段少者小）。
pub fn is_newer(latest: &str, current: &str) -> bool {
    fn parse(s: &str) -> (Vec<u64>, Vec<String>) {
        let s = s.trim();
        let s = s.strip_prefix(['v', 'V']).unwrap_or(s);
        let s = s.split('+').next().unwrap_or(s);
        let (core, pre) = match s.split_once('-') {
            Some((c, p)) => (c, p),
            None => (s, ""),
        };
        let nums = core
            .split('.')
            .map(|part| {
                let digits: String = part.chars().take_while(|c| c.is_ascii_digit()).collect();
                digits.parse().unwrap_or(0)
            })
            .collect();
        let pres = if pre.is_empty() {
            Vec::new()
        } else {
            pre.split('.').map(|x| x.to_string()).collect()
        };
        (nums, pres)
    }
    let (a, a_pre) = parse(latest);
    let (b, b_pre) = parse(current);
    for i in 0..a.len().max(b.len()) {
        let (x, y) = (a.get(i).copied().unwrap_or(0), b.get(i).copied().unwrap_or(0));
        if x != y {
            return x > y;
        }
    }
    match (a_pre.is_empty(), b_pre.is_empty()) {
        (true, true) => false,
        (true, false) => true,  // 正式版比预发布新
        (false, true) => false,
        (false, false) => {
            for i in 0..a_pre.len().max(b_pre.len()) {
                let (x, y) = (a_pre.get(i), b_pre.get(i));
                match (x, y) {
                    (None, Some(_)) => return false,
                    (Some(_), None) => return true,
                    (Some(x), Some(y)) if x != y => {
                        return match (x.parse::<u64>(), y.parse::<u64>()) {
                            (Ok(xn), Ok(yn)) => xn > yn,
                            (Ok(_), Err(_)) => false,
                            (Err(_), Ok(_)) => true,
                            _ => x > y,
                        };
                    }
                    _ => {}
                }
            }
            false
        }
    }
}

/// 是否该检查：距上次检查超过一天才查
pub fn should_check(last_check_unix: Option<i64>, now_unix: i64) -> bool {
    match last_check_unix {
        None => true,
        Some(last) => now_unix - last >= CHECK_INTERVAL_SECS,
    }
}

pub fn update_hint(status: &UpdateStatus) -> Option<String> {
    match status {
        UpdateStatus::NewVersion { version, download_url } => Some(format!(
            "小助手有新版 {version}，下载：{download_url}。升级保数据：直接覆盖安装新版即可，不要先卸载、不要删服务器数据卷；登录态、配对与设备数据都在数据卷里，覆盖升级不会清掉。"
        )),
        _ => None,
    }
}

/// 解析 GitHub Releases latest 响应（tag_name / html_url）；
/// 解析不出或不比当前新都安静返回 UpToDate/Unknown，不打扰。
pub fn parse_latest_release(body: &serde_json::Value, current: &str) -> UpdateStatus {
    let tag = body.get("tag_name").and_then(|v| v.as_str()).unwrap_or("");
    // 标签只收版本字符且限长，脏响应不进界面。
    let core = tag.strip_prefix(['v', 'V']).unwrap_or(tag);
    if tag.is_empty() || tag.len() > 32 || core.contains("..")
        || core.ends_with(['.', '-', '+'])
        || !core.as_bytes().first().map(|b| b.is_ascii_digit()).unwrap_or(false)
        || !tag.bytes().all(|b| b.is_ascii_alphanumeric() || b"vV.+-".contains(&b)) {
        return UpdateStatus::Unknown;
    }
    if is_newer(tag, current) {
        UpdateStatus::NewVersion {
            version: tag.strip_prefix(['v', 'V']).unwrap_or(tag).to_string(),
            // 下载链接只认 github.com 的 https，防响应被污染带去别处。
            download_url: body
                .get("html_url")
                .and_then(|v| v.as_str())
                .filter(|u| (u == &"https://github.com/waylon1662/sidebridge/releases" || u.starts_with("https://github.com/waylon1662/sidebridge/releases/")) && u.len() <= 512 && !u.contains(char::is_whitespace))
                .unwrap_or("https://github.com/waylon1662/sidebridge/releases")
                .to_string(),
        }
    } else {
        UpdateStatus::UpToDate
    }
}
