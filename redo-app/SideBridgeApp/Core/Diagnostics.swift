import Foundation

/// 脱敏诊断文本：供用户复制后发给维护者排查问题。
///
/// 只包含版本、传输模式、通道检测结果、设备/应用数量、最近任务
/// 与最近错误。绝不包含令牌、密码、配对内容、UDID 全号、Apple ID：
/// - 数量只报数字，不报设备名、IP、账号；
/// - 服务器版本只取版本号与提交号前 7 位；
/// - 任务标题、失败原因、错误文案这类自由文本（可能混入服务端
///   回显的邮箱、设备标识或长令牌）统一过一遍脱敏再输出，
///   并截断长度，疑似配对/证书内容整段隐藏。
@MainActor
enum Diagnostics {
    /// 生成诊断文本。`state` 是 @MainActor 的 AppState，
    /// 本函数同样隔离在主线程，调用方在主线程直接取即可。
    static func text(state: AppState) -> String {
        var lines: [String] = []
        lines.append("SideBridge 诊断信息")
        lines.append("生成时间：\(dateTimeText(Date()))")
        lines.append("SideBridge 版本：\(appVersionText())")
        lines.append("系统版本：\(systemVersionText())")
        lines.append("服务器版本：\(serverVersionText(state: state))")
        lines.append("")

        lines.append("传输模式（偏好）：\(scrub(state.transportMode.displayName))")
        lines.append("传输模式（服务器）：\(state.serverTransportMode.map { scrub($0.displayName) } ?? "未知")")
        lines.append("当前通道：\(scrub(state.currentChannelText))")
        lines.append("直连检测：\(state.directAvailabilityText)")
        lines.append("回环检测：\(state.loopbackAvailabilityText)")
        lines.append("最近通道检测：\(state.lastChannelCheck.map { dateTimeText($0) } ?? "未检测过")")
        lines.append("")

        lines.append("设备数：\(state.devices.count)")
        let expiredCount = state.apps.filter(\.isExpired).count
        lines.append("应用数：\(state.apps.count)（已到期 \(expiredCount) 个）")
        lines.append("")

        lines.append("最近任务（最多 5 个）：")
        let recentJobs = recentJobs(state.jobs, limit: 5)
        if recentJobs.isEmpty {
            lines.append("无")
        } else {
            for (index, job) in recentJobs.enumerated() {
                lines.append("\(index + 1). \(jobLine(job))")
            }
        }
        lines.append("")

        if let error = state.errorMessage, !error.isEmpty {
            lines.append("最近错误：\(scrub(error))")
        } else {
            lines.append("最近错误：无")
        }

        return lines.joined(separator: "\n")
    }

    // MARK: - 版本

    private static func appVersionText() -> String {
        let info = Bundle.main.infoDictionary
        let version = info?["CFBundleShortVersionString"] as? String
        let build = info?["CFBundleVersion"] as? String
        switch (version, build) {
        case let (.some(version), .some(build)) where !version.isEmpty && !build.isEmpty:
            return "\(scrub(version))（构建 \(scrub(build))）"
        case let (.some(version), _) where !version.isEmpty:
            return scrub(version)
        default:
            return "未知"
        }
    }

    private static func systemVersionText() -> String {
        let version = ProcessInfo.processInfo.operatingSystemVersion
        return "iOS \(version.majorVersion).\(version.minorVersion).\(version.patchVersion)"
    }

    private static func serverVersionText(state: AppState) -> String {
        // status 与 settings 都带服务器版本，哪个先拿到用哪个；
        // 都没有说明还没连上服务器，如实写未知不编造。
        let version = state.status?.version ?? state.settings?.version
        let gitSha = state.status?.versionGitSha ?? state.settings?.versionGitSha
        let shaText = gitSha.flatMap { $0.isEmpty ? nil : String($0.prefix(7)) }
        switch (version, shaText) {
        case let (.some(version), .some(sha)) where !version.isEmpty:
            return "\(scrub(version))（提交 \(sha)）"
        case let (.some(version), _) where !version.isEmpty:
            return scrub(version)
        case let (_, .some(sha)):
            return "未知（提交 \(sha)）"
        default:
            return "未知（尚未连上服务器）"
        }
    }

    // MARK: - 任务

    /// 按更新时间（没有则创建时间）倒序取最近几个；
    /// 时间相同或都没有时保持服务端列表顺序（靠前视为较新）。
    private static func recentJobs(_ jobs: [JobItem], limit: Int) -> [JobItem] {
        jobs.enumerated()
            .sorted { lhs, rhs in
                let leftDate = lhs.element.updatedAt ?? lhs.element.createdAt ?? .distantPast
                let rightDate = rhs.element.updatedAt ?? rhs.element.createdAt ?? .distantPast
                if leftDate != rightDate { return leftDate > rightDate }
                return lhs.offset < rhs.offset
            }
            .prefix(limit)
            .map(\.element)
    }

    private static func jobLine(_ job: JobItem) -> String {
        var parts = ["\(scrub(job.title))｜状态：\(scrub(job.statusText))"]
        let stage = job.stageText
        if !stage.isEmpty, stage != job.statusText {
            parts.append("阶段：\(scrub(stage))")
        }
        if let date = job.updatedAt ?? job.createdAt {
            parts.append("时间：\(dateTimeText(date))")
        }
        if job.isFailed || job.isCancelled {
            let reason = job.detail.isEmpty ? "服务器未给出原因" : scrub(job.detail)
            parts.append("失败原因：\(reason)")
        }
        return parts.joined(separator: "｜")
    }

    // MARK: - 脱敏

    /// 自由文本脱敏：隐藏邮箱（Apple ID）、UDID、令牌/密码类
    /// 键值与长字符串，并压成一行、截断到 300 字。
    /// 疑似配对文件或证书内容整段隐藏，不逐行打码。
    private static func scrub(_ raw: String) -> String {
        let lowered = raw.lowercased()
        if lowered.contains("<plist")
            || lowered.contains("begin certificate")
            || lowered.contains("begin private key")
            || lowered.contains("pairingrecord") {
            return "[疑似配对/证书内容，已隐藏]"
        }

        var text = raw
        // 邮箱（Apple ID 多为邮箱形式）。
        text = replace(
            in: text,
            pattern: #"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"#,
            with: "[邮箱已隐藏]"
        )
        // Authorization: Bearer xxx。
        text = replace(
            in: text,
            pattern: #"(?i)bearer\s+\S+"#,
            with: "Bearer [已隐藏]"
        )
        // token=xxx / 密码：xxx 这类键值。
        text = replace(
            in: text,
            pattern: #"(?i)(token|password|passwd|pwd|secret|authorization|api[_-]?key|令牌|密码)\s*[:=：]\s*\S+"#,
            with: "$1：[已隐藏]"
        )
        // UDID 两种形态：8 位-16 位十六进制、40 位十六进制。
        text = replace(
            in: text,
            pattern: #"\b[0-9A-Fa-f]{8}-[0-9A-Fa-f]{16}\b"#,
            with: "[设备标识已隐藏]"
        )
        text = replace(
            in: text,
            pattern: #"\b[0-9A-Fa-f]{40}\b"#,
            with: "[设备标识已隐藏]"
        )
        // 其余 32 位以上连续长字符串按令牌类处理。
        text = replace(
            in: text,
            pattern: #"\b[A-Za-z0-9+/=_-]{32,}\b"#,
            with: "[长字符串已隐藏]"
        )

        // 压成一行，避免多行日志把诊断文本撑乱。
        text = text
            .components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
            .joined(separator: " ")
        if text.count > 300 {
            text = String(text.prefix(300)) + "…"
        }
        return text.isEmpty ? "（空）" : text
    }

    private static func replace(
        in text: String,
        pattern: String,
        with template: String
    ) -> String {
        guard let regex = try? NSRegularExpression(pattern: pattern) else {
            return text
        }
        return regex.stringByReplacingMatches(
            in: text,
            range: NSRange(text.startIndex..., in: text),
            withTemplate: template
        )
    }

    private static func dateTimeText(_ date: Date) -> String {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "zh_CN")
        formatter.dateFormat = "yyyy-MM-dd HH:mm:ss"
        return formatter.string(from: date)
    }
}
