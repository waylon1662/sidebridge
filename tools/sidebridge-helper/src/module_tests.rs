//! 芬奇模块单元测试（已接入主体模块路径）
//! 覆盖：预检分级、进度合并、脱敏不漏明文、设置三档、收尾文案。

#[cfg(test)]
mod tests {
    use crate::finish_verify::FinishStep;
    use crate::log_redact::{error_message, mask_apple_id, mask_identity, mask_tail, redact_text};
    use crate::update_check::{is_newer, parse_latest_release, update_hint, UpdateStatus};
    use crate::preflight::{count_free_slots, run_preflight, CheckLevel,
        InstalledAppInfo, PreflightInput};
    use crate::settings_page::TransportMode;
    use crate::wizard_progress::{WizardProgress, WizardStep};

    fn input() -> PreflightInput {
        PreflightInput { ios_version: Some((27, 0)),
            ios_detected_unknown: false, ios_unknown_confirmed: false,
            developer_mode: true,
            free_slots_used: Some(0), sb_installed: false, free_slot_confirmed: false,
            cert_count: Some(0), cert_limit: Some(2), english: false }
    }

    #[test]
    fn preflight_blocks_old_ios_and_no_developer_mode() {
        let mut i = input(); i.ios_version = Some((17, 3));
        assert!(!run_preflight(&i).can_continue()); // 配对最低 17.4
        let mut i = input(); i.ios_version = Some((17, 4));
        assert!(run_preflight(&i).can_continue());
        let mut i = input(); i.ios_version = None;
        assert!(matches!(run_preflight(&i).ios, CheckLevel::Unknown(_)));
        let mut i = input(); i.developer_mode = false;
        assert!(!run_preflight(&i).can_continue());
        // 名额满未装 SB 阻断，强确认后警告放行，已装不阻断。
        let mut i = input(); i.free_slots_used = Some(3);
        assert!(!run_preflight(&i).can_continue());
        i.free_slot_confirmed = true;
        let r = run_preflight(&i);
        assert!(r.can_continue());
        match r.free_slots { CheckLevel::Warn(m) => assert!(m.starts_with("免费账号最多同时装3个侧载应用")), _ => panic!("应为警告") }
        let mut i = input(); i.free_slots_used = Some(3); i.sb_installed = true;
        assert!(run_preflight(&i).can_continue());
        // 证书上限 0 按 0。
        let mut i = input(); i.cert_count = Some(0); i.cert_limit = Some(0);
        assert!(matches!(run_preflight(&i).certificates, CheckLevel::Warn(_)));
    }

    #[test]
    fn free_slots_count_development_signed_only() {
        let app = |bundle: &str, signer: Option<&str>| InstalledAppInfo {
            bundle_id: bundle.into(),
            signer_identity: signer.map(|x| x.into()),
            application_type: Some("User".into()),
            is_placeholder: false,
        };
        let apps = vec![
            app("com.example.store", Some("Apple iPhone OS Application Signing")),
            app("com.example.dev1", Some("Apple Development: A (TEAM1)")),
            app("com.example.dev2", Some("iPhone Developer: B (TEAM2)")),
            app("com.example.dist", Some("iPhone Distribution: C (TEAM3)")),
            app("org.example.SideStore.TEAM1", Some("Apple Development: A (TEAM1)")),
        ];
        assert_eq!(count_free_slots(&apps), Some((3, true)));
        // No signer info at all: unknown, never a fabricated 0.
        assert_eq!(count_free_slots(&[app("com.example.x", None)]), None);
        assert_eq!(count_free_slots(&[]), None);
        // Signer info present, none development-signed: real 0.
        assert_eq!(count_free_slots(&[
            app("com.example.store", Some("Apple iPhone OS Application Signing")),
        ]), Some((0, false)));
        // Placeholders and non-User entries do not consume slots.
        let mut ph = app("com.example.ph", Some("Apple Development: A (TEAM1)"));
        ph.is_placeholder = true;
        let mut plugin = app("com.example.ext", Some("Apple Development: A (TEAM1)"));
        plugin.application_type = Some("PlugIn".into());
        assert_eq!(count_free_slots(&[ph, plugin,
            app("com.example.store", Some("Apple iPhone OS Application Signing")),
        ]), Some((0, false)));
    }

    #[test]
    fn preflight_ios_detected_unknown_needs_confirm() {
        // SB-HLP-21：已检测但版本未知阻断，强确认后警告；
        // 未检测仍是 Unknown 不阻断。
        let mut i = input();
        i.ios_version = None; i.ios_detected_unknown = true;
        assert!(!run_preflight(&i).can_continue());
        i.ios_unknown_confirmed = true;
        let r = run_preflight(&i);
        assert!(r.can_continue());
        assert!(matches!(r.ios, CheckLevel::Warn(_)));
        let mut i = input(); i.ios_version = None;
        assert!(matches!(run_preflight(&i).ios, CheckLevel::Unknown(_)));
    }

    #[test]
    fn gui_pure_guards_fresh_import_notices_tail() {
        use crate::gui::{
            import_intent_satisfied, merge_notices, status_is_fresh,
            tail_match_is_unique,
        };
        // SB-HLP-05：120 秒新鲜窗，失败清零即不新鲜。
        assert!(status_is_fresh(1000, 1120));
        assert!(!status_is_fresh(1000, 1121));
        assert!(!status_is_fresh(0, 1000));
        // SB-HLP-10：填路径未校验不满足，清空或已校验才满足。
        assert!(!import_intent_satisfied("/a.plist", "", false));
        assert!(import_intent_satisfied("", "  ", false));
        assert!(import_intent_satisfied("/a.plist", "/b.plist", true));
        // SB-HLP-11：多失败合并、去空去重、不遮蔽。
        assert_eq!(merge_notices(&["墓碑失败", "", "吊销未确认", "墓碑失败"]),
                   "墓碑失败 吊销未确认");
        // SB-HLP-02/HLP-N2：任何 busy（含可取消步）、已取消
        // 检测后台碰设备、令牌未复制、游离未发完都拦关窗；
        // 全空闲才直接关。
        use crate::gui::close_needs_confirm;
        assert!(close_needs_confirm(true, false, false, false, 0));
        assert!(close_needs_confirm(false, true, false, false, 0));
        assert!(close_needs_confirm(false, false, true, false, 0));
        assert!(close_needs_confirm(false, false, false, false, 1));
        assert!(!close_needs_confirm(false, false, true, true, 0));
        assert!(!close_needs_confirm(false, false, false, false, 0));
        // SB-HLP-21：同尾号多台不算已装。
        assert!(tail_match_is_unique(&["1234", "5678"], "1234"));
        assert!(!tail_match_is_unique(&["1234", "1234"], "1234"));
        assert!(!tail_match_is_unique(&["1234"], ""));
    }

    #[test]
    fn progress_merge_server_completed() {
        let mut p = WizardProgress::default();
        p.mark_done(WizardStep::Preflight);
        p.merge_server(&[WizardStep::Pairing]);
        assert_eq!(p.current(), Some(WizardStep::AppleId));
        for s in WizardStep::all() { p.mark_done(s); }
        assert!(p.is_finished());
        assert_eq!(p.summary_line().matches('✓').count(), 5);
    }

    #[test]
    fn redact_never_leaks_plaintext() {
        assert_eq!(mask_tail("12345678"), "****5678");
        assert_eq!(mask_tail("abc"), "****");
        let m = mask_apple_id("waylon@example.com");
        assert_eq!(m, "****"); // 邮箱全掩，与手机端统一
        let r = redact_text("user waylon@example.com token abcdefghijklmnopqrstuvwxyz0123456789");
        assert!(!r.contains("waylon@example.com"));
        assert!(!r.contains("abcdefghijklmnopqrstuvwxyz0123456789"));
        assert!(error_message("token_expired").contains("重新输入管理员密码"));
    }

    #[test]
    fn identity_mask_keeps_change_visible() {
        let a = mask_identity("<Mac15,7> <macOS;14.4;23E237> <com.apple.AuthKit/1 (com.apple.akd/1.0)> ABCDEFGHIJKLMNOP1234");
        assert!(a.contains("Mac15,7") && a.contains("macOS;14.4"));
        assert!(!a.contains("ABCDEFGHIJKLMNOP1234"));
        // 服务端已脱敏的原样显示
        assert_eq!(mask_identity("Mac15,7 ***"), "Mac15,7 ***");
        assert!(!mask_identity("ABC12345678").contains("ABC12345678")); // 11 位混合
        assert!(!mask_identity("123456789").contains("123456789")); // 纯数字
        assert_eq!(mask_apple_id("a@b.co"), "****"); // 短邮箱全打码
    }

    #[test]
    fn update_hint_keeps_data_volume() {
        assert!(is_newer("v0.7.0", "0.6.0") && !is_newer("0.6.0", "0.6.0"));
        let body = serde_json::json!({"tag_name": "v0.7.0", "html_url": "https://example.com/r"});
        let hint = update_hint(&parse_latest_release(&body, "0.6.0")).unwrap();
        assert!(hint.contains("0.7.0") && hint.contains("数据卷") && hint.contains("不要先卸载"));
        assert_eq!(update_hint(&UpdateStatus::Unknown), None);
    }

    #[test]
    fn settings_transport_roundtrip() {
        for m in TransportMode::all() {
            assert_eq!(TransportMode::from_str(m.as_str()), m);
            assert!(!m.label().is_empty() && !m.hint().is_empty());
        }
        assert_eq!(TransportMode::from_str("未知"), TransportMode::Auto);
    }

    #[test]
    fn finish_steps_chain() {
        let mut n = 0;
        let mut s = Some(FinishStep::TrustDeveloper);
        while let Some(step) = s {
            assert!(!step.title().is_empty() && !step.guide().is_empty());
            n += 1;
            s = step.next();
        }
        assert_eq!(n, 4);
    }

    #[test]
    fn redact_punctuated_tokens() {
        // 带标点/带点/key=value 的令牌不能漏。
        let secret = "abcdefghijklmnopqrstuvwxyz0123456789";
        for text in [
            format!("token={secret}"),
            format!("\"{secret}\""),
            format!("({secret})."),
            format!("Authorization: Bearer{secret}"),
            "jwt aaaaaaaaaaaaaaaaaaaa.bbbbbbbbbbbbbbbbbbbb.cccccccccccccccc".to_string(),
            format!("code: {secret}"),
        ] {
            let r = redact_text(&text);
            assert!(!r.contains(secret), "leaked: {text} -> {r}");
            assert!(!r.contains("aaaaaaaaaaaaaaaaaaaa"), "leaked jwt: {r}");
        }
        // 裸纯数字/短混合串也打码。
        assert!(!redact_text("code 123456").contains("123456"));
        assert!(!redact_text("abc123").contains("abc123"));
    }

    #[test]
    fn redact_bearer_and_url_secrets() {
        // Authorization: Bearer abc 只打码值，不打码 Bearer 后漏 abc。
        let r = redact_text("Authorization: Bearer abc");
        assert!(r.contains("Bearer") && !r.contains("abc"), "{r}");
        let r = redact_text("Authorization: Basic dXNlcjpwYXNz");
        assert!(!r.contains("dXNlcjpwYXNz"), "{r}");
        // URL userinfo/fragment/短查询值不漏。
        let r = redact_text("https://user:s3cret@host.example.com/path?x=abc#tok123");
        assert!(!r.contains("s3cret") && !r.contains("user:")
            && !r.contains("abc") && !r.contains("tok123"), "{r}");
        assert!(r.contains("host.example.com"), "{r}");
        // 码123456 粘连打码。
        assert!(!redact_text("码123456").contains("123456"));
        // Digest 头：username/response/nonce 全掩。
        let r = redact_text(
            "Authorization: Digest username=\"alice\", response=\"deadbeefcafe\", nonce=\"abc123nonce\"");
        assert!(!r.contains("alice") && !r.contains("deadbeefcafe")
            && !r.contains("abc123nonce"), "{r}");
        // 带空格引号密码整段掩，不漏后半截。
        let r = redact_text("password=\"my secret phrase\" ok");
        assert!(!r.contains("secret") && !r.contains("phrase"), "{r}");
        let r = redact_text("{\"token\": \"ab cd ef\"}");
        assert!(!r.contains("ab cd"), "{r}");
        // 短秘密（字母数字混合 4 位）裸串也掩。
        assert!(!redact_text("value a1b2 end").contains("a1b2"));
        // 邮箱全掩不露域名。
        assert!(!redact_text("mail waylon@example.com").contains("example.com"));
        // response 等不过掩：诊断值/普通字段保留，Digest 内全掩，
        // 无上下文哈希形态 response 也掩。
        assert_eq!(redact_text("response=200"), "response=200");
        assert_eq!(redact_text("responseTime=123"), "responseTime=123");
        assert_eq!(redact_text("usernameCount=3"), "usernameCount=3");
        assert_eq!(redact_text("cookieName=session"), "cookieName=session");
        assert_eq!(redact_text("privateMode=true"), "privateMode=true");
        let r = redact_text(
            "Authorization: Digest username=alice, response=deadbeefcafe, nonce=abc123nonce");
        assert!(!r.contains("alice") && !r.contains("deadbeefcafe")
            && !r.contains("abc123nonce"), "{r}");
        let r = redact_text("response=0123456789abcdef0123456789abcdef");
        assert!(!r.contains("0123456789abcdef"), "{r}");
        // 下一行脱离 Digest 上下文，response 诊断值恢复保留。
        let r = redact_text("Authorization: Digest response=deadbeefcafe\nresponse=200");
        assert!(!r.contains("deadbeefcafe") && r.contains("response=200"), "{r}");
        // 白名单严格形态：版本/步号保留，借前缀/含点的秘密照掩。
        assert_eq!(redact_text("ios17 step1 v1.2 macos14"), "ios17 step1 v1.2 macos14");
        assert!(!redact_text("value a1.b2 end").contains("a1.b2"));
        assert!(!redact_text("value ios1a end").contains("ios1a"));
        assert!(!redact_text("value step1a end").contains("step1a"));
        // decode/barcode/encode 以 code 结尾不过掩，真验证码仍掩。
        assert_eq!(redact_text("decode=enabled"), "decode=enabled");
        assert_eq!(redact_text("barcode=present"), "barcode=present");
        assert_eq!(redact_text("encode=enabled"), "encode=enabled");
        assert!(!redact_text("authCode=deadbeef").contains("deadbeef"));
        assert!(!redact_text("pairingCode=deadbeef").contains("deadbeef"));
        // Digest 带逗号也建上下文：短 response 不漏（各粘连形态）。
        for text in [
            "Authorization: Digest, response=deadbeef",
            "Authorization:Digest, response=deadbeef",
            "scheme=Digest, response=deadbeef",
            "Digest,response=deadbeef",
            "Authorization: Digest,response=deadbeef, nonce=xyzabc",
        ] {
            let r = redact_text(text);
            assert!(!r.contains("deadbeef"), "leaked: {text} -> {r}");
        }
        // 上下文只到行尾，下一行 response 诊断值仍保留。
        let r = redact_text("Authorization: Digest, response=deadbeef\nresponse=200");
        assert!(!r.contains("deadbeef") && r.contains("response=200"), "{r}");
    }

    #[test]
    fn validate_server_strict_host() {
        use crate::validate_server;
        assert!(validate_server("https://sr.example.com").is_ok());
        assert!(validate_server("https://sr.example.com:8443/").is_ok());
        assert!(validate_server("http://127.0.0.1:18786").is_ok());
        assert!(validate_server("http://localhost:18786").is_ok());
        assert!(validate_server("http://[::1]:18786").is_ok());
        // 伪装本机的一律拒。
        assert!(validate_server("http://127.0.0.1.evil.com").is_err());
        assert!(validate_server("http://127.0.0.1@evil.com").is_err());
        assert!(validate_server("http://localhost.evil.com").is_err());
        assert!(validate_server("http://evil.com").is_err());
        assert!(validate_server("https://").is_err());
        assert!(validate_server("sr.example.com").is_err());
    }

    #[test]
    fn preflight_unknown_not_pass() {
        let mut i = input();
        i.free_slots_used = None;
        i.cert_count = None;
        let r = run_preflight(&i);
        assert!(matches!(r.free_slots, CheckLevel::Unknown(_)));
        assert!(matches!(r.certificates, CheckLevel::Unknown(_)));
        assert!(r.can_continue());
        // 证书上限用服务端值，不写死 2。
        let mut i = input();
        i.cert_count = Some(2);
        i.cert_limit = Some(3);
        assert_eq!(run_preflight(&i).certificates, CheckLevel::Pass);
    }

    #[test]
    fn redact_short_tokens_and_newlines() {
        for text in [
            "code=123456",
            "token=abc123",
            "Bearer abc12345",
            "pairing: xyz789",
            "udid 00008030-001A2B3C",
        ] {
            let r = redact_text(text);
            assert!(!r.contains("123456") && !r.contains("abc123") && !r.contains("xyz789")
                && !r.contains("001A2B3C"), "leaked: {text} -> {r}");
        }
        // 换行保留，普通词不误伤。
        let r = redact_text("第一行 ok\n第二行 done");
        assert_eq!(r, "第一行 ok\n第二行 done");
        // mask_identity：*** 不能整段放行，带点长串也打码。
        let m = mask_identity("Mac15,7 *** ABCDEFGHIJKLMNOP1234 aaaa.bbbb.cccc.dddd.eeee");
        assert!(m.contains("Mac15,7") && !m.contains("ABCDEFGHIJKLMNOP1234")
            && !m.contains("aaaa.bbbb"), "leaked: {m}");
    }

    #[test]
    fn version_compare_prerelease() {
        assert!(is_newer("v0.7.0", "0.7.0-beta.1"));
        assert!(!is_newer("0.7.0-beta.2", "0.7.0"));
        assert!(is_newer("0.7.0-beta.2", "0.7.0-beta.1"));
        assert!(is_newer("V1.2", "1.1.9"));
        assert!(!is_newer("1.2.0+build5", "1.2.0"));
        assert!(is_newer("1.2.1", "1.2"));
    }

    #[test]
    fn validate_server_only_host_port() {
        use crate::validate_server;
        assert_eq!(validate_server("HTTPS://SR.Example.COM:8443/").unwrap(), "https://sr.example.com:8443");
        assert!(validate_server("https://sr.example.com/onboard").is_err());
        assert!(validate_server("https://sr.example.com?x=1").is_err());
        assert!(validate_server("https://sr.example.com:99999").is_err());
        assert!(validate_server("https://sr.example.com:0").is_err());
        assert!(validate_server("https://999.999.1.1").is_err());
        assert!(validate_server("https://a.-b.com").is_err());
        assert!(validate_server("https://[999.999]").is_err());
        assert!(validate_server("https://a_b.example.com").is_err());
        // 归一化：尾点/默认端口/前导零端口/IPv6 规范形。
        assert_eq!(validate_server("https://SR.example.com.:0443/").unwrap(), "https://sr.example.com");
        assert_eq!(validate_server("https://[0:0:0:0:0:0:0:1]:8443").unwrap(), "https://[::1]:8443");
        // 中文域名转 punycode。
        assert!(validate_server("https://中文.example.com").unwrap().contains("xn--"));
    }

    #[test]
    fn unauthorized_distinguishes_session() {
        use crate::api::ApiError;
        let admin = ApiError { status: Some(401), code: Some("token_expired".into()), message: String::new(), is_timeout: false };
        assert!(admin.is_admin_unauthorized() && !admin.is_session_expired());
        let sess = ApiError { status: Some(401), code: Some("onboard_session_expired".into()), message: String::new(), is_timeout: false };
        assert!(!sess.is_admin_unauthorized() && sess.is_session_expired());
        // Apple session_expired 两边都不误判；子串不算。
        let apple = ApiError { status: Some(401), code: Some("session_expired".into()), message: String::new(), is_timeout: false };
        assert!(!apple.is_admin_unauthorized() && !apple.is_session_expired());
        let sub = ApiError { status: Some(401), code: Some("x_token_expired_y".into()), message: String::new(), is_timeout: false };
        assert!(!sub.is_admin_unauthorized());
        let forbidden = ApiError { status: Some(403), code: None, message: String::new(), is_timeout: false };
        assert!(!forbidden.is_admin_unauthorized());
    }

    #[test]
    fn rev16_flow_error_server_unavailable() {
        use crate::FlowError;
        // 上传流程拿到 500 内部错误：不算会话失效/管理员
        // 失效，GUI 不进过期门控、令牌与会话保留重试。
        let e = FlowError {
            message: String::new(), session_invalid: false,
            status: Some(500), code: Some("internal".into()),
        };
        assert!(e.is_server_unavailable());
        assert!(!e.is_admin_unauthorized() && !e.is_session_expired());
        // server_message 对内部错误不回显原文。
        let msg = crate::server_message(
            r#"{"error":{"code":"db_error","message":"locked /srv/app.db"}}"#);
        assert!(!msg.contains("app.db"), "{msg}");
        assert!(msg.contains("登录状态已保留"), "{msg}");
    }

    #[test]
    fn expires_at_shapes() {
        use crate::api::parse_expires_at;
        assert_eq!(parse_expires_at(&serde_json::json!({"expiresAt": 1700000000})), Some(1700000000));
        assert_eq!(parse_expires_at(&serde_json::json!({"expiresAt": "1700000000000"})), Some(1700000000));
        assert_eq!(
            parse_expires_at(&serde_json::json!({"expiresAt": "2023-11-14T22:13:20Z"})),
            Some(1700000000)
        );
        assert_eq!(
            parse_expires_at(&serde_json::json!({"expiresAt": "2023-11-15T06:13:20+08:00"})),
            Some(1700000000)
        );
        assert_eq!(parse_expires_at(&serde_json::json!({})), None);
        assert_eq!(parse_expires_at(&serde_json::json!({"expiresAt": 0})), None);
        assert_eq!(parse_expires_at(&serde_json::json!({"expiresAt": -5})), None);
        assert_eq!(parse_expires_at(&serde_json::json!({"expiresAt": "2023-13-40T99:99:99Z"})), None);
        assert_eq!(parse_expires_at(&serde_json::json!({"expiresAt": "2023-02-29T00:00:00Z"})), None);
        assert_eq!(parse_expires_at(&serde_json::json!({"expiresAt": "9999-12-31T00:00:00Z"})), None);
    }
    #[test]
    fn round4_admin_codes_and_status_shapes() {
        use crate::api::ApiError;
        for code in ["helper_admin_token_missing", "helper_admin_token_invalid"] {
            let e = ApiError { status: Some(401), code: Some(code.into()),
                message: String::new(), is_timeout: false };
            assert!(e.is_admin_unauthorized(), "{code}");
        }
        // 十进制 IP 伪装与 0x 标签拒绝。
        assert!(crate::validate_server("https://2130706433").is_err());
        assert!(crate::validate_server("https://0x7f.1").is_err());
        // 脏标签不进更新提示。
        let body = serde_json::json!({"tag_name": "v999.0.0<script>",
            "html_url": "https://github.com/waylon1662/sidebridge/releases"});
        assert_eq!(parse_latest_release(&body, "0.6.0"), UpdateStatus::Unknown);
    }

    #[test]
    fn round5_token_and_update_shapes() {
        assert!(crate::api::valid_token("abc-123_XYZ"));
        assert!(!crate::api::valid_token("abc def"));
        assert!(!crate::api::valid_token("abc\nxyz"));
        assert!(!crate::api::valid_token(""));
        // 标签须以数字版本开头；下载链接只认本仓库 releases。
        let body = serde_json::json!({"tag_name": "v",
            "html_url": "https://github.com/waylon1662/sidebridge/releases"});
        assert_eq!(parse_latest_release(&body, "0.6.0"), UpdateStatus::Unknown);
        let body = serde_json::json!({"tag_name": "v999.0.0",
            "html_url": "https://github.com/evil/repo/releases"});
        match parse_latest_release(&body, "0.6.0") {
            UpdateStatus::NewVersion { download_url, .. } => {
                assert!(download_url.contains("waylon1662/sidebridge"));
            }
            other => panic!("expected new version, got {other:?}"),
        }
        // 查询串里非敏感键的秘密值也打码。
        let out = redact_text("https://x.example.com/cb?next=abc123456&ok=1");
        assert!(!out.contains("abc123456"), "{out}");
    }
    #[test]
    fn temp_ipa_name_and_body_read_classification() {
        // SB-HLP-09：只认本程序 UUID 临时包名。
        assert!(crate::is_stale_temp_ipa_name(
            "sidebridge-helper-123e4567-e89b-12d3-a456-426614174000.ipa"));
        assert!(!crate::is_stale_temp_ipa_name("sidebridge-helper-x.ipa"));
        assert!(!crate::is_stale_temp_ipa_name("my.ipa"));
        // SB-HLP-17/X-08：401/403/404/410 读失败按会话可能
        // 失效；409 无码可能是业务冲突、5xx/200 不误清会话。
        for status in [401u16, 403, 404, 410] {
            assert!(crate::body_read_flow_error(status, "核对")
                .session_invalid);
        }
        for status in [200u16, 409, 500] {
            let e = crate::body_read_flow_error(status, "上传");
            assert!(!e.session_invalid);
            assert!(e.message.contains("凭证未取到"));
        }
    }

    #[test]
    fn launch_args_and_std_handle_plan() {
        use crate::{parse_launch_args, std_handle_plan, LaunchArgs, StdHandleAction};
        let v = |items: &[&str]| items.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        // 无参数/单独 --gui 走 GUI；--gui 混参（含重复）报错。
        assert_eq!(parse_launch_args(&v(&[])), Ok(LaunchArgs::Gui));
        assert_eq!(parse_launch_args(&v(&["--gui"])), Ok(LaunchArgs::Gui));
        for bad in [
            v(&["--gui", "--gui"]),
            v(&["--gui", "--cli"]),
            v(&["--cli", "--gui"]),
            v(&["--gui", "https://sr.example.com"]),
            v(&["--cli", "--cli"]),
            v(&["--pair-only", "--pair-only"]),
            v(&["-x"]),
            v(&["--unknown"]),
            v(&[""]),
            v(&["  "]),
            v(&["https://a.example.com", "https://b.example.com"]),
        ] {
            assert!(parse_launch_args(&bad).is_err(), "{bad:?}");
        }
        assert_eq!(
            parse_launch_args(&v(&["--cli", "--pair-only", "https://sr.example.com"])),
            Ok(LaunchArgs::Cli {
                pair_only: true,
                server: Some("https://sr.example.com".to_string()),
            }));
        assert_eq!(
            parse_launch_args(&v(&["https://sr.example.com"])),
            Ok(LaunchArgs::Cli {
                pair_only: false,
                server: Some("https://sr.example.com".to_string()),
            }));
        // 部分重定向：有效的恢复快照，缺失的才补控制台。
        assert_eq!(
            std_handle_plan([true, true, true]),
            [StdHandleAction::Restore; 3]);
        assert_eq!(
            std_handle_plan([false, true, false]),
            [StdHandleAction::FillFromConsole,
             StdHandleAction::Restore,
             StdHandleAction::FillFromConsole]);
        assert_eq!(
            std_handle_plan([false, false, false]),
            [StdHandleAction::FillFromConsole; 3]);
    }

    #[test]
    fn session_expired_codes_and_password_limit() {
        use crate::api::{is_session_expired_code, password_len_ok, ApiError};
        // SB-X-08：409/410 语义码判失效，格式/已知设备/签名中不清。
        assert!(is_session_expired_code(Some(409), Some("pairing_code_used")));
        assert!(is_session_expired_code(Some(410), Some("pairing_window_expired")));
        assert!(is_session_expired_code(Some(409), Some("udid_locked")));
        assert!(is_session_expired_code(Some(401), Some("onboard_code_mismatch")));
        assert!(!is_session_expired_code(Some(400), Some("pairing_invalid")));
        assert!(!is_session_expired_code(Some(409), Some("pairing_device_known")));
        assert!(!is_session_expired_code(Some(409), Some("sign_in_progress")));
        assert!(!is_session_expired_code(Some(500), Some("pairing_code_used")));
        assert!(!is_session_expired_code(None, Some("pairing_code_used")));
        // SB-X-16：1024 字节上限（字节不是字符数）。
        assert!(password_len_ok(&"a".repeat(256)));
        assert!(password_len_ok(&"a".repeat(257)));
        assert!(password_len_ok(&"a".repeat(1024)));
        assert!(!password_len_ok(&"a".repeat(1025)));
        assert!(!password_len_ok(""));
        assert!(password_len_ok(&"密".repeat(341))); // 1023 字节
        assert!(!password_len_ok(&"密".repeat(342))); // 1026 字节
        // SB-X-09：无状态传输错误与 sign_in_progress 对账，
        // 明确业务拒绝不转对账。
        let transport = ApiError {
            status: None, code: None, message: "x".into(), is_timeout: false };
        assert!(transport.sign_outcome_uncertain());
        let in_progress = ApiError {
            status: Some(409), code: Some("sign_in_progress".into()),
            message: "x".into(), is_timeout: false };
        assert!(in_progress.sign_outcome_uncertain());
        let rejected = ApiError {
            status: Some(409), code: Some("cert_risk_not_confirmed".into()),
            message: "x".into(), is_timeout: false };
        assert!(!rejected.sign_outcome_uncertain());
    }

    #[test]
    fn pairing_code_hints_and_cert_limit_zero() {
        use crate::api::pairing_code_hint;
        // 契约码表（signbridge onboard.rs 当前码）都有指引，
        // 未知码不猜。
        for code in [
            "pairing_device_known",
            "pairing_recovery_confirmation_required",
            "pairing_recovery_admin_required",
            "pairing_recovery_udid_mismatch",
            "pairing_unverified_confirmation_required",
            "pairing_incomplete", "pairing_already_uploaded",
            "cert_risk_not_confirmed", "disk_unknown", "disk_full",
        ] {
            assert!(pairing_code_hint(Some(code)).is_some(), "{code}");
        }
        assert_eq!(pairing_code_hint(Some("whatever_new")), None);
        assert_eq!(pairing_code_hint(None), None);
        assert!(pairing_code_hint(Some("disk_unknown")).unwrap()
            .contains("不是登录失效"));
    }

    #[test]
    fn udid_strict_and_device_exact_match() {
        use crate::gui::device_matches_expected;
        // SB-X-12：现代/旧式规范化，异形拒绝。
        assert_eq!(
            crate::normalize_udid_strict(" 00008110-000a1b2c3d4e5f60 "),
            Some("00008110-000A1B2C3D4E5F60".to_string()));
        assert_eq!(
            crate::normalize_udid_strict(&"a".repeat(40)),
            Some("A".repeat(40)));
        assert!(crate::normalize_udid_strict("00008110-0001").is_none());
        assert!(crate::normalize_udid_strict("00008110000A1B2C3D4E5F60").is_none());
        assert!(crate::normalize_udid_strict("zzzzzzzz-000A1B2C3D4E5F60").is_none());
        // SB-X-11：完整 UDID 精确匹配，尾号撞车不误判；
        // 无完整 UDID 且全表无完整值时退回尾号。
        assert!(device_matches_expected(
            "00008110-000A1B2C3D4E5F60", "5F60",
            "00008110-000a1b2c3d4e5f60", "5F60", true));
        assert!(!device_matches_expected(
            "00008110-111A1B2C3D4E5F60", "5F60",
            "00008110-000A1B2C3D4E5F60", "5F60", true));
        assert!(device_matches_expected(
            "", "5F60", "00008110-000A1B2C3D4E5F60", "5F60", false));
        assert!(!device_matches_expected(
            "", "5F60", "00008110-000A1B2C3D4E5F60", "5F60", true));
    }

    #[test]
    fn imported_pairing_validation() {
        // 没检测设备（expected None）不放行，他人配对不标本机。
        let rp = format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict>\n<key>alt_irk</key><data>BwcHBwcHBwcHBwcHBwcHBw==</data>\n<key>public_key</key><data>PIEERi3czb8OzI6nzcDRrErES/LUqDDoHkEcSsXTe1g=</data>\n<key>private_key</key><data>UNhLd5J8obSYHjrqwNhlCFLDNO9lQrRTUS48j9D0708=</data>\n<key>identifier</key><string>123E4567-E89B-12D3-A456-426614174000</string>\n</dict></plist>");
        assert!(crate::validate_imported_pairing(
            rp.as_bytes(), "rppairing", None).is_err());
        // RP 格式严格通过（归属靠实连验证，文件无 UDID）。
        assert!(crate::validate_imported_pairing(
            rp.as_bytes(), "rppairing",
            Some("00008110-0000000000000001")).is_ok());
        // 类型冒充拒绝：alt_irk 是字符串/长度不对。
        let bad = rp.replace("<data>BwcHBwcHBwcHBwcHBwcHBw==</data>", "<string>irk</string>");
        assert!(crate::validate_imported_pairing(
            bad.as_bytes(), "rppairing",
            Some("00008110-0000000000000001")).is_err());
        // UDID 不一致/类型不对拒绝。
        let wrong = rp.replace("</dict>",
            "<key>UDID</key><string>00008110-0000000000000002</string></dict>");
        assert!(crate::validate_imported_pairing(
            wrong.as_bytes(), "rppairing",
            Some("00008110-0000000000000001")).is_err());
        let wrong_type = rp.replace("</dict>",
            "<key>UDID</key><integer>123</integer></dict>");
        assert!(crate::validate_imported_pairing(
            wrong_type.as_bytes(), "rppairing",
            Some("00008110-0000000000000001")).is_err());
        // lockdown 假材料/缺字段拒绝（严格解析）。
        let lockdown = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>HostID</key><string>ABC</string>
<key>HostPrivateKey</key><data>a2V5</data>
<key>HostCertificate</key><data>Y2VydA==</data>
<key>UDID</key><string>00008110-0000000000000001</string>
</dict></plist>"#;
        assert!(crate::validate_imported_pairing(
            lockdown, "lockdown",
            Some("00008110-0000000000000001")).is_err());
        assert!(crate::validate_imported_pairing(
            b"not plist", "rppairing",
            Some("00008110-0000000000000001")).is_err());
        // SB-HIST-02：RP 文件混入 lockdown 键集（双协议歧义）
        // 拒绝；证书材料太短/不像 PEM-DER 拒绝。
        let der = {
            // 64 字节以 0x30 开头的 DER 形态材料（base64）。
            let mut raw = vec![0x30u8; 64];
            raw[1] = 62;
            // 简单 base64 编码避免引入依赖。
            const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            let mut out = String::new();
            for chunk in raw.chunks(3) {
                let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
                out.push(T[(b[0] >> 2) as usize] as char);
                out.push(T[(((b[0] & 3) << 4) | (b[1] >> 4)) as usize] as char);
                out.push(if chunk.len() > 1 { T[(((b[1] & 15) << 2) | (b[2] >> 6)) as usize] as char } else { '=' });
                out.push(if chunk.len() > 2 { T[(b[2] & 63) as usize] as char } else { '=' });
            }
            out
        };
        let ambiguous = rp.replace("</dict>", &format!(
            "<key>HostPrivateKey</key><data>{der}</data><key>HostCertificate</key><data>{der}</data><key>RootCertificate</key><data>{der}</data><key>DeviceCertificate</key><data>{der}</data></dict>"));
        assert!(crate::validate_imported_pairing(
            ambiguous.as_bytes(), "rppairing",
            Some("00008110-0000000000000001")).is_err());
        // WiFiMACAddress/EscrowBag 类型不对拒绝（lockdown 侧）。
        let bad_optional = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict>\n<key>HostPrivateKey</key><data>{der}</data>\n<key>HostCertificate</key><data>{der}</data>\n<key>RootCertificate</key><data>{der}</data>\n<key>DeviceCertificate</key><data>{der}</data>\n<key>WiFiMACAddress</key><integer>7</integer>\n</dict></plist>");
        assert!(crate::validate_imported_pairing(
            bad_optional.as_bytes(), "lockdown",
            Some("00008110-0000000000000001")).is_err());
    }

    #[test]
    fn helper_n1_n3_n5_guards() {
        // HLP-N1：只有交互终端等回车，管道/重定向不等。
        assert!(crate::should_wait_enter(true));
        assert!(!crate::should_wait_enter(false));
        // HLP-N3：旧剪贴板结果仅在仍是槽内最新时复位 pending。
        assert!(crate::gui::stale_clipboard_resets_pending(true));
        assert!(!crate::gui::stale_clipboard_resets_pending(false));
        // HLP-N5：AppleScript 转义引号/反斜杠/换行，不拼坏脚本。
        assert_eq!(crate::applescript_escape("a\"b\\c\nd"),
                   "a\\\"b\\\\c d");
    }

    #[test]
    fn admin_management_labels() {
        use crate::gui::{
            admin_ago_label, admin_job_status_label,
            admin_remaining_label,
        };
        // 到期文案以服务端 remainingSecs/expiryStatus 为准。
        assert_eq!(
            admin_remaining_label(Some(2 * 86_400 + 3 * 3_600), "ok", false),
            "还剩 2 天 3 小时");
        assert_eq!(
            admin_remaining_label(Some(5 * 3_600), "expiring_soon", false),
            "还剩 5 小时");
        assert_eq!(
            admin_remaining_label(Some(-10), "expired", false), "已过期");
        assert_eq!(
            admin_remaining_label(None, "not_installed", false), "未安装");
        // 队列状态中文，未知状态原样显示不编造。
        assert_eq!(admin_job_status_label("running", false), "运行中");
        assert_eq!(admin_job_status_label("failed", false), "失败");
        assert_eq!(admin_job_status_label("weird", false), "weird");
        // 相对时间：无时间不显示，未来时间钳到刚刚。
        assert_eq!(admin_ago_label(None, 1_000_000, false), None);
        assert_eq!(
            admin_ago_label(Some(1_000_000 - 7_200), 1_000_000, false)
                .as_deref(),
            Some("2 小时前"));
        assert_eq!(
            admin_ago_label(Some(1_000_100), 1_000_000, false).as_deref(),
            Some("刚刚"));
    }
}
