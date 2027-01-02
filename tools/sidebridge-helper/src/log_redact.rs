//! 日志脱敏：配对/Apple ID/UDID/令牌/密码/验证码不进日志与界面。
//! 状态机跨空白处理 `token = abc123`、`令牌：abc123`、JSON
//! `"loginKey": "abc"`、Bearer abc；裸短串（abc123、6 位纯数字）
//! 也打码。机型/版本白名单保留，其余标识打码。

pub fn mask_tail(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= 4 { return "****".into(); }
    let tail: String = chars[chars.len()-4..].iter().collect();
    format!("****{tail}")
}

pub fn mask_apple_id(email: &str) -> String {
    // 与手机端统一：邮箱全掩，不露首字母与域名。
    let _ = email;
    "****".into()
}

const SENSITIVE_KEYS: &[&str] = &[
    "token","password","passwd","secret","otp","pairing","udid","authorization",
    "loginkey","apikey","session","cookie","setcookie","code","credential",
    "privatekey","admintoken","helpertoken","onboardtoken","devicetoken",
    "sessiontoken","accesskey","auth","digest","proxy-authorization",
    "x-api-key","apikey","private","signature","signingkey",
    "username","nonce","cnonce","otpcode","verificationcode",
];
/// 只认整词的键：usernameCount/cookieName/privateMode/
/// digestAlgorithm 之类普通字段不因前缀过掩。response 不进
/// 通用表（response=200 是诊断信息）：只在 Digest 上下文
/// 或哈希形态时掩，见 is_sensitive_key_ctx。
const EXACT_ONLY_KEYS: &[&str] = &[
    "username","nonce","cnonce","cookie","private","digest",
];
/// Digest 头里的敏感键（整词）：脱离 Digest 上下文不通用掩。
const DIGEST_KEYS: &[&str] = &["username","response","nonce","cnonce"];
const SENSITIVE_KEYS_ZH: &[&str] = &[
    "令牌","密码","验证码","配对码","会话","密钥","凭证","私钥","授权码","登录键",
];

fn norm_key(s: &str) -> String {
    s.chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>().to_ascii_lowercase()
}
fn is_sensitive_key_ctx(raw: &str, digest_ctx: bool) -> bool {
    let trimmed = raw.trim_matches(|c: char| "\"'([{<".contains(c) || c.is_whitespace());
    if SENSITIVE_KEYS_ZH.iter().any(|k| trimmed.contains(k)) { return true; }
    let k = norm_key(trimmed);
    if k.is_empty() { return false; }
    if digest_ctx && DIGEST_KEYS.contains(&k.as_str()) { return true; }
    // decode/barcode/encode 只是以 code 结尾的普通词，不是验证码，
    // 不因 code 后缀过掩（authCode/pairingCode 等仍照掩）。
    if matches!(k.as_str(), "decode" | "barcode" | "encode") { return false; }
    if EXACT_ONLY_KEYS.contains(&k.as_str()) { return true; }
    // 精确或以敏感词结尾/开头（loginKey->loginkey、x-helper-token 等），
    // 不用子串误伤 codeName 之类普通词：code 必须整词或后缀。
    // EXACT_ONLY_KEYS 不参与前缀/后缀（usernameCount 不掩）。
    SENSITIVE_KEYS.iter()
        .filter(|s| !EXACT_ONLY_KEYS.contains(s))
        .any(|s| k == *s || k.ends_with(s) || (s.len() >= 6 && k.starts_with(s)))
}

/// response 值像哈希（>=16 位十六进制/字母数字长串）才掩；
/// response=200/ok 之类诊断值保留。Digest 上下文另行全掩。
fn response_value_secret(v: &str) -> bool {
    let core = v.trim_matches(|c: char| "\"'([{<".contains(c)
        || "\"')]}>.,;:!?".contains(c));
    core.len() >= 16
        && core.chars().all(|c| c.is_ascii_alphanumeric() || "-_".contains(c))
        && core.chars().any(|c| c.is_ascii_digit())
}

/// 方案词判定：Digest,/Bearer; 这类带尾随标点的词也认，
/// 否则 Digest, 建不起上下文，后面短 response 会漏。
fn scheme_word(token: &str) -> &str {
    token.trim_matches(|c: char| "\"'([{<".contains(c)
        || "\"')]}>.,;:!?".contains(c))
}
fn is_digest_word(token: &str) -> bool {
    scheme_word(token).eq_ignore_ascii_case("digest")
}

fn mask_value(v: &str) -> String {
    let lead = v.len() - v.trim_start_matches(|c: char| "\"'([{<".contains(c)).len();
    let trail = v.len() - v.trim_end_matches(|c: char| "\"')]}>.,;:!?".contains(c)).len();
    if lead + trail >= v.len() { return "****".into(); }
    // 令牌/密码类全掩，不露后四位（与手机端同一口径）。
    let masked = "****".to_string();
    format!("{}{}{}", &v[..lead], masked, &v[v.len()-trail..])
}

/// 裸串是否像秘密：混合字母数字>=6、纯数字>=6、纯字母>=14、
/// 中文+字母数字>=6。普通英文词/中文句不误伤。
fn looks_secret(core: &str) -> bool {
    if core.contains('@') { return false; }
    let alnum: String = core.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
    let has_alpha = alnum.chars().any(|c| c.is_ascii_alphabetic());
    let has_digit = alnum.chars().any(|c| c.is_ascii_digit());
    let has_cjk = core.chars().any(|c| ('\u{4e00}'..='\u{9fff}').contains(&c));
    let charset_ok = core.chars().all(|c| c.is_ascii_alphanumeric()
        || "-_./+=~".contains(c) || ('\u{4e00}'..='\u{9fff}').contains(&c));
    if !charset_ok { return false; }
    // 版本号 1.2.3 / 日期不打码（纯数字带点且段短）。
    if core.contains('.') && core.chars().all(|c| c.is_ascii_digit() || c == '.')
        && core.split('.').all(|p| p.len() <= 4) { return false; }
    // 短秘密：字母数字混合 >=4 即打码；白名单只认严格形态：
    // ios17/ipados17.4/macos14/step1/v1.2（前缀后须纯数字/点）。
    // 不再 ios*/step* 前缀放行、不再含点就放行（a1.b2 是秘密
    // 形态照掩，ios1a/step1a 不借白名单漏）。
    if has_alpha && has_digit && alnum.len() >= 4 {
        let lower = core.to_ascii_lowercase();
        // 版本尾每段 1-3 位、至多 4 段（ios17.4.1/macos14.4）；
        // step 后至多 2 位。严格形态直接放行，不再被下方
        // >=6 混合规则反掩（macos14 曾如此）。
        let version_tail = |rest: &str| {
            let parts: Vec<&str> = rest.split('.').collect();
            !rest.is_empty() && parts.len() <= 4
                && parts.iter().all(|p| !p.is_empty() && p.len() <= 3
                    && p.chars().all(|c| c.is_ascii_digit()))
        };
        let whitelisted = ["ios", "ipados", "macos", "v"].iter()
            .any(|p| lower.strip_prefix(p).map(version_tail).unwrap_or(false))
            || lower.strip_prefix("step")
                .map(|rest| !rest.is_empty() && rest.len() <= 2
                    && rest.chars().all(|c| c.is_ascii_digit()))
                .unwrap_or(false);
        if whitelisted { return false; }
        return true;
    }
    (has_alpha && has_digit && alnum.len() >= 6)
        || (!has_alpha && has_digit && alnum.len() >= 6)
        || (has_alpha && !has_digit && alnum.len() >= 14)
        || (has_cjk && (has_alpha || has_digit) && core.chars().count() >= 6)
}

fn redact_bare(token: &str) -> String {
    let lead = token.len() - token.trim_start_matches(|c: char| "\"'([{<".contains(c)).len();
    let trail = token.len() - token.trim_end_matches(|c: char| "\"')]}>.,;:!?".contains(c)).len();
    if lead + trail >= token.len() { return token.to_string(); }
    let core = &token[lead..token.len()-trail];
    // URL 先处理：userinfo 整段打码、fragment 整段打码、查询串
    // 所有值打码（短秘密不漏）、路径秘密段打码；主机保留。
    if core.contains("://") {
        let (before_frag, fragment) = match core.split_once('#') {
            Some((a, _)) => (a, "#****"),
            None => (core, ""),
        };
        let (before_query, query) = match before_frag.split_once('?') {
            Some((a, q)) => {
                let masked = q.split('&').map(|part| match part.split_once('=') {
                    Some((k, _)) => format!("{k}=****"),
                    None => if part.is_empty() { String::new() } else { "****".into() },
                }).collect::<Vec<_>>().join("&");
                (a, format!("?{masked}"))
            }
            None => (before_frag, String::new()),
        };
        let mut segments: Vec<String> = before_query.split('/').map(|x| x.to_string()).collect();
        // segments: [scheme:, "", authority, path...]
        if segments.len() >= 3 {
            if let Some(at) = segments[2].rfind('@') {
                segments[2] = format!("****@{}", &segments[2][at + 1..]);
            }
        }
        let masked = segments.iter().enumerate().map(|(i, seg)| {
            if i < 3 { return seg.clone(); }
            let alnum: String = seg.chars()
                .filter(|c| c.is_ascii_alphanumeric()).collect();
            let has_alpha = alnum.chars().any(|c| c.is_ascii_alphabetic());
            let has_digit = alnum.chars().any(|c| c.is_ascii_digit());
            let secret = (has_alpha && has_digit && alnum.len() >= 6)
                || (!has_alpha && has_digit && alnum.len() >= 6)
                || (has_alpha && !has_digit && alnum.len() >= 16);
            if secret { "****".to_string() } else { seg.clone() }
        }).collect::<Vec<_>>().join("/");
        return format!("{}{}{}{}{}", &token[..lead], masked, query, fragment,
            &token[token.len()-trail..]);
    }
    if core.contains('@') {
        return format!("{}{}{}", &token[..lead], mask_apple_id(core), &token[token.len()-trail..]);
    }
    // 非 URL 查询串：所有值打码，短秘密不漏。
    if core.contains('=') && (core.contains('?') || core.contains('&')) {
        let mut out = String::new();
        for (i, part) in core.split('&').enumerate() {
            if i > 0 { out.push('&'); }
            match part.split_once('=') {
                Some((k, v)) => {
                    out.push_str(k); out.push('='); out.push_str(&mask_value(v));
                }
                None => out.push_str(part),
            }
        }
        return format!("{}{}{}", &token[..lead], out, &token[token.len()-trail..]);
    }
    // 中文敏感词与值粘连：配对码123456 / 令牌abc123 / 码123456。
    for key in SENSITIVE_KEYS_ZH.iter().chain(["码"].iter()) {
        if let Some(pos) = core.find(key) {
            let after = &core[pos + key.len()..];
            let after = after.trim_start_matches(['=', ':', '：', '＝']);
            if after.chars().any(|c| c.is_ascii_alphanumeric()) {
                return format!("{}{}****{}",
                    &token[..lead], &core[..pos + key.len()],
                    &token[token.len()-trail..]);
            }
        }
    }
    // 任意位置连续 >=6 位数字打码。
    {
        let mut masked = String::new();
        let mut run = String::new();
        for c in core.chars() {
            if c.is_ascii_digit() {
                run.push(c);
            } else {
                if run.len() >= 6 { masked.push_str("****"); } else { masked.push_str(&run); }
                run.clear();
                masked.push(c);
            }
        }
        if run.len() >= 6 { masked.push_str("****"); } else { masked.push_str(&run); }
        if masked != core {
            return format!("{}{}{}", &token[..lead], masked, &token[token.len()-trail..]);
        }
    }
    if looks_secret(core) {
        return format!("{}{}{}", &token[..lead], mask_value(core), &token[token.len()-trail..]);
    }
    token.to_string()
}


/// 引号值预处理：password="带 空格 的秘密" / "token": 'a b' /
/// Digest response="..." 整段打码，空格不断词漏尾巴。
fn redact_quoted_sensitive(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    // Digest 头上下文（到行尾）：response/username 等只在此掩。
    let mut digest_ctx = false;
    while i < text.len() {
        // 找词边界处的键名（字母/中文/下划线/连字符序列）。
        let rest = &text[i..];
        let word_len = rest.char_indices()
            .take_while(|(_, c)| c.is_ascii_alphanumeric() || *c == '_' || *c == '-'
                || ('\u{4e00}'..='\u{9fff}').contains(c))
            .map(|(j, c)| j + c.len_utf8()).last().unwrap_or(0);
        if word_len > 0 {
            let word = &rest[..word_len];
            let after = &rest[word_len..];
            // 分隔符：可选键闭合引号 + 空格 + 可选 =/: + 空格。
            // password="x" 的开引号不吃，{"token": "x"} 的
            // 键闭合引号要吃。
            let sep_len = {
                let mut n = 0usize;
                let mut chars = after.char_indices().peekable();
                if let Some((_, c)) = chars.peek() {
                    if *c == '"' || *c == '\'' {
                        // 后面跟分隔符才是键闭合引号。
                        let rest2 = &after[c.len_utf8()..];
                        if rest2.trim_start().starts_with(
                            ['=', ':', '\u{ff1a}', '\u{ff1d}']) {
                            n += c.len_utf8();
                            chars.next();
                        }
                    }
                }
                for (j, c) in chars {
                    if c.is_whitespace()
                        || "=:\u{ff1a}\u{ff1d}".contains(c) {
                        n = j + c.len_utf8();
                    } else { break; }
                }
                n
            };
            let tail = &after[sep_len..];
            let quote = tail.chars().next().filter(|c| *c == '"' || *c == '\'');
            if is_sensitive_key_ctx(word, digest_ctx) {
                if let Some(q) = quote {
                    // 找闭合引号（反斜杠转义跳过）；找不到掩到行尾。
                    let inner = &tail[q.len_utf8()..];
                    let mut end = inner.len();
                    let mut esc = false;
                    for (j, c) in inner.char_indices() {
                        if esc { esc = false; continue; }
                        if c == '\\' { esc = true; continue; }
                        if c == q { end = j; break; }
                        if c == '\n' { end = j; break; }
                    }
                    out.push_str(word);
                    out.push_str(&after[..sep_len]);
                    out.push(q);
                    out.push_str("****");
                    if end < inner.len() && inner[end..].starts_with(q) {
                        out.push(q);
                        i += word_len + sep_len + q.len_utf8() + end + q.len_utf8();
                    } else {
                        i += word_len + sep_len + q.len_utf8() + end;
                    }
                    continue;
                }
            }
            if word.eq_ignore_ascii_case("digest") { digest_ctx = true; }
            out.push_str(word);
            i += word_len;
            continue;
        }
        let c = rest.chars().next().unwrap();
        if c == '\n' { digest_ctx = false; }
        out.push(c);
        i += c.len_utf8();
    }
    out
}

pub fn redact_text(text: &str) -> String {
    let text_owned = redact_quoted_sensitive(text);
    let text = &text_owned;
    let mut out = String::with_capacity(text.len());
    let mut rest: &str = text;
    // 状态：刚见敏感键，等分隔符（= : ：）或直接等值。
    let mut pending_key = false;
    let mut pending_value = false; // 已过分隔符，下一个词是值
    let mut digest_ctx = false; // Digest 头内（到行尾）
    while !rest.is_empty() {
        let ws = rest.len() - rest.trim_start_matches(|c: char| c.is_whitespace()).len();
        if ws > 0 {
            if rest[..ws].contains('\n') { digest_ctx = false; }
            out.push_str(&rest[..ws]); rest = &rest[ws..]; continue;
        }
        let tok_len = rest.find(|c: char| c.is_whitespace()).unwrap_or(rest.len());
        let token = &rest[..tok_len];
        rest = &rest[tok_len..];
        // 纯分隔符词：= : ：
        if matches!(token, "=" | ":" | "：" | "＝") {
            out.push_str(token);
            if pending_key { pending_value = true; pending_key = false; }
            continue;
        }
        if pending_value {
            // Authorization: Bearer abc —— Bearer/Basic 是方案名
            // 不是值，保留词面，下一个词才是秘密。带尾随标点
            // （Digest,）也认，否则建不起 Digest 上下文。
            let scheme = scheme_word(token);
            if scheme.eq_ignore_ascii_case("bearer")
                || scheme.eq_ignore_ascii_case("basic")
                || scheme.eq_ignore_ascii_case("digest") {
                if scheme.eq_ignore_ascii_case("digest") {
                    // Digest 后是 key=value 串，不是单个值：
                    // 进 Digest 上下文逐键掩，不吞第一对。
                    digest_ctx = true;
                    pending_value = false;
                }
                out.push_str(token);
                continue;
            }
            // Digest,response=... 粘连一词：建上下文后落到下方
            // 键值处理逐键掩，不整词吞掉丢上下文。
            if token.len() > 7
                && token.get(..6).map(|p| p.eq_ignore_ascii_case("digest")).unwrap_or(false)
                && matches!(token.as_bytes()[6], b',' | b';')
                && token.contains('=') {
                digest_ctx = true;
                pending_value = false;
            } else {
                out.push_str(&mask_value(token));
                pending_value = false;
                continue;
            }
        }
        // key=value / key:value / key：value / "key":"value"（同词内）
        if let Some(idx) = token.find(['=', ':', '：', '＝']) {
            let (key, restv) = token.split_at(idx);
            let sep_len = restv.chars().next().map(|c| c.len_utf8()).unwrap_or(1);
            let value = &restv[sep_len..];
            // Digest,response=... 粘连：逗号后才是真键，先建上下文。
            let key_trim = key.trim_start_matches(|c: char| "\"'([{<".contains(c));
            let eff_key = if key_trim.len() > 7
                && key_trim.get(..6).map(|p| p.eq_ignore_ascii_case("digest")).unwrap_or(false)
                && matches!(key_trim.as_bytes()[6], b',' | b';') {
                digest_ctx = true;
                &key_trim[7..]
            } else { key };
            // Authorization:Digest, / scheme=Digest, ：值是方案名
            // 不是秘密，保留并建上下文，后面短 response 才掩得住。
            if is_digest_word(value)
                && matches!(norm_key(eff_key).as_str(),
                    "authorization" | "proxyauthorization" | "wwwauthenticate"
                    | "scheme" | "auth" | "authtype") {
                digest_ctx = true;
                out.push_str(key);
                out.push_str(&restv[..sep_len]);
                out.push_str(value);
                pending_key = false;
                continue;
            }
            // URL scheme:// 不是键值。
            if !value.starts_with("//") && is_sensitive_key_ctx(eff_key, digest_ctx) {
                out.push_str(key);
                out.push_str(&restv[..sep_len]);
                if value.is_empty() {
                    pending_value = true;
                } else {
                    out.push_str(&mask_value(value));
                }
                pending_key = false;
                continue;
            }
            // 普通键值（response=200、count=3）：键保留，值像
            // 秘密才掩值，不整词打码丢诊断信息。response 哈希
            // 形态（无 Digest 上下文）也掩。
            let sep = restv.chars().next().unwrap_or('=');
            if !value.starts_with("//") && !value.is_empty()
                && (sep == '=' || sep == '＝' || !value.contains('/'))
                && key.chars().any(|c| c.is_ascii_alphabetic()) {
                out.push_str(key);
                out.push_str(&restv[..sep_len]);
                if norm_key(eff_key) == "response" && response_value_secret(value) {
                    out.push_str(&mask_value(value));
                } else {
                    out.push_str(&redact_bare(value));
                }
                pending_key = false;
                continue;
            }
        }
        if pending_key {
            // token abc123 / Bearer abc / 令牌 abc123：值打码。
            // 但若这个词本身是新敏感键，先处理键。
            if is_sensitive_key_ctx(token, digest_ctx)
                || scheme_word(token).eq_ignore_ascii_case("bearer")
                || is_digest_word(token) {
                if is_digest_word(token) { digest_ctx = true; }
                out.push_str(token);
                continue;
            }
            if token.chars().any(|c| c.is_ascii_alphanumeric()
                || ('\u{4e00}'..='\u{9fff}').contains(&c)) {
                out.push_str(&mask_value(token));
                pending_key = false;
                continue;
            }
            out.push_str(token);
            continue;
        }
        if scheme_word(token).eq_ignore_ascii_case("bearer")
            || is_digest_word(token)
            || is_sensitive_key_ctx(token, digest_ctx) {
            if is_digest_word(token) { digest_ctx = true; }
            out.push_str(token);
            pending_key = true;
            continue;
        }
        out.push_str(&redact_bare(token));
    }
    out
}

fn identity_whitelisted(seg: &str) -> bool {
    let s = seg.trim();
    // 机型 Mac15,7 / iPhone16,2 / iPad14,5
    if let Some((a, b)) = s.split_once(',') {
        let letters: String = a.chars().take_while(|c| c.is_ascii_alphabetic()).collect();
        let digits: String = a.chars().skip(letters.len()).collect();
        if matches!(letters.as_str(), "Mac"|"iPhone"|"iPad"|"iMac"|"MacBook"|"Watch")
            && !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit())
            && !b.is_empty() && b.chars().all(|c| c.is_ascii_digit()) { return true; }
    }
    // 版本 14.4 / 1.0 / 26.4.1
    if s.contains('.') && s.chars().all(|c| c.is_ascii_digit() || c == '.')
        && s.split('.').all(|p| !p.is_empty() && p.len() <= 3) { return true; }
    // 构建号 23E237
    let ch: Vec<char> = s.chars().collect();
    if ch.len() >= 6 && ch.len() <= 8 && ch[0].is_ascii_digit() && ch[1].is_ascii_digit()
        && ch[2].is_ascii_uppercase() && ch[3..].iter().all(|c| c.is_ascii_digit()) { return true; }
    // 已知短词
    if matches!(s, "macOS"|"iOS"|"iPadOS"|"akd"|"AuthKit"|"***") { return true; }
    if s.starts_with("com.apple.") && s.len() <= 32
        && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '.') { return true; }
    false
}

pub fn mask_identity(s: &str) -> String {
    let s = s.trim();
    let mut out = String::new();
    let mut segment = String::new();
    let flush = |segment: &mut String, out: &mut String| {
        if segment.is_empty() { return; }
        let seg = segment.clone();
        let core: String = seg.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
        let has_alpha = core.chars().any(|c| c.is_ascii_alphabetic());
        let has_digit = core.chars().any(|c| c.is_ascii_digit());
        let masked = if seg.contains('@') {
            mask_apple_id(&seg)
        } else if identity_whitelisted(&seg) {
            seg.clone()
        } else if (has_alpha && has_digit && core.len() >= 6)
            || (!has_alpha && has_digit && core.len() >= 6)
            || (has_alpha && !has_digit && core.len() >= 12) {
            mask_tail(&seg)
        } else {
            seg.clone()
        };
        out.push_str(&masked);
        segment.clear();
    };
    for c in s.chars() {
        if c.is_whitespace() || ";<>()/".contains(c) {
            flush(&mut segment, &mut out);
            out.push(c);
        } else { segment.push(c); }
    }
    flush(&mut segment, &mut out);
    out.chars().take(160).collect()
}

pub fn error_message(code: &str) -> String {
    match code {
        "not_found" => "要找的内容已经不在了，刷新列表后再试。".into(),
        "not_logged_in" => "服务器还没登录 Apple ID，先在向导里登录。".into(),
        "session_expired" => "登录态过期了，重新登录 Apple ID。".into(),
        "app_id_limit" => "免费 App ID 名额用完了（10 个/7 天），等几天或删掉不用的应用再试。".into(),
        "certificate_revoked" => "签名证书被撤销了，重新签名安装一次。".into(),
        "device_not_registered" => "这台设备还没注册到团队，先走一遍首次接入。".into(),
        "portal_rate_limited" => "苹果服务器限流。服务器正在自动重试，请稍等，不要反复点登录。".into(),
        "token_expired" => "小助手登录过期了，重新输入管理员密码。".into(),
        "portal_busy" | "server_busy" | "backup_busy" | "download_busy" | "sign_queue_full" =>
            "服务器正忙，稍后再试。".into(),
        "rate_limited" => "请求太频繁，稍后再试。".into(),
        "pairing_invalid" | "pairing_code_missing" =>
            "配对码不对或已过期，重新生成后再试。".into(),
        "helper_token_invalid" | "helper_token_missing" |
        "onboard_session_expired" | "pairing_window_expired" =>
            "向导会话已过期，重新开始向导。".into(),
        "team_not_registered" | "device_not_identified" =>
            "设备还没注册/锁定，先走首次接入。".into(),
        "install_link_expired" => "安装链接已过期，回向导重新签名。".into(),
        "job_not_found" => "签名任务不存在（服务器可能重启过），请重新提交签名。".into(),
        "job_expired" => "签名任务已过期，请重新提交签名。".into(),
        "disk_full" | "payload_too_large" => "服务器空间不足或安装包太大。".into(),
        _ => "出了点问题，请重试；还不行就导出诊断信息发给维护者。".into(),
    }
}
