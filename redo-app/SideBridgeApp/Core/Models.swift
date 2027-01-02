import Foundation

// MARK: - 传输模式

/// 设备连接方式。服务端 `transport` / `transportMode` 字段的取值尚未与芬奇最终对齐，
/// 这里对未知取值做保留，避免服务端新增模式时整页解码失败。
enum TransportMode: Equatable, Hashable {
    /// 直连 lockdown（62078）优先。
    case direct
    /// minimuxer 回环（49152）兜底。
    case loopback
    /// 自动：先直连，失败再回环。
    case auto
    /// 服务端返回了本版不认识的取值，原样保留以便排查。
    case unknown(String)

    var rawValue: String {
        switch self {
        case .direct: return "direct"
        case .loopback: return "loopback"
        case .auto: return "auto"
        case .unknown(let value): return value
        }
    }

    var displayName: String {
        switch self {
        case .direct: return "直连"
        case .loopback: return "回环"
        case .auto: return "自动"
        case .unknown(let value): return "未知模式（\(value)）"
        }
    }

    init(rawValue: String) {
        switch rawValue.lowercased() {
        case "direct", "lockdown": self = .direct
        case "loopback", "minimuxer", "muxer": self = .loopback
        case "auto", "automatic": self = .auto
        default: self = .unknown(rawValue)
        }
    }
}

extension TransportMode: Codable {
    init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        self.init(rawValue: try container.decode(String.self))
    }

    func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(rawValue)
    }
}

// MARK: - 灵活解码小工具（服务端字段类型未完全定版时容错）

/// 兼容 Int / String 两种 id 写法。
struct FlexibleID: Codable, Equatable, Hashable, CustomStringConvertible {
    let value: String
    var description: String { value }

    init(_ value: String) { self.value = value }

    init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        if let int = try? container.decode(Int.self) {
            value = String(int)
        } else if let double = try? container.decode(Double.self) {
            value = String(Int(double))
        } else {
            value = try container.decode(String.self)
        }
    }

    func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        if let int = Int(value) {
            try container.encode(int)
        } else {
            try container.encode(value)
        }
    }
}

/// 把 ISO8601 字符串或 epoch 秒统一解析成 Date；解析不了返回 nil，不抛错。
enum FlexibleDate {
    static func parse(_ raw: String?) -> Date? {
        guard let raw, !raw.isEmpty else { return nil }
        if let epoch = Double(raw), epoch > 0 {
            // 毫秒级 epoch 做一次归一。
            return Date(timeIntervalSince1970: epoch > 10_000_000_000 ? epoch / 1000 : epoch)
        }
        let iso = ISO8601DateFormatter()
        iso.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let date = iso.date(from: raw) { return date }
        iso.formatOptions = [.withInternetDateTime]
        return iso.date(from: raw)
    }
}

/// 服务端 version 是对象 {name, version, gitSha, upgrade}（ops::version_info），
/// 不是字符串；也兼容纯字符串写法。按 String 解会让 overview/settings 整页失败。
struct FlexibleVersion: Decodable, Equatable {
    var version: String?
    var gitSha: String?
    private enum Keys: String, CodingKey { case version, gitSha }
    init(from decoder: Decoder) throws {
        if let single = try? decoder.singleValueContainer(),
           let text = try? single.decode(String.self) {
            version = text; gitSha = nil; return
        }
        let c = try decoder.container(keyedBy: Keys.self)
        version = try c.decodeIfPresent(String.self, forKey: .version)
        gitSha = try c.decodeIfPresent(String.self, forKey: .gitSha)
    }
}

extension KeyedDecodingContainer {
    /// 字段可能是字符串、epoch 整数/浮点或 null（服务端时间多为 epoch 秒），
    /// 统一转成字符串；按 String 硬解会在有任务/设备时整页失败。
    func decodeFlexibleString(forKey key: Key) throws -> String? {
        // try? + if let 会把双层 Optional 压平，绑到的已是非 Optional 值。
        if let text = try? decodeIfPresent(String.self, forKey: key) { return text }
        if let int = try? decodeIfPresent(Int.self, forKey: key) { return String(int) }
        if let double = try? decodeIfPresent(Double.self, forKey: key) {
            return String(Int(double))
        }
        return nil
    }
}

// MARK: - 应用

struct AppItem: Identifiable, Equatable {
    let id: FlexibleID
    var bundleId: String?
    var displayName: String
    var version: String?
    var deviceId: FlexibleID?
    var accountId: FlexibleID?
    /// 到期时间原文（ISO8601 或 epoch 字符串），展示层用 `expiresDate`。
    /// 服务端 overview 目前不给 expiresAt，只有 remainingSecs，
    /// 此时 `expiresDate` 用剩余秒数推导，不编造服务端没给的原文。
    var expiresAtRaw: String?
    var remainingSecs: Int?
    /// 安装时间原文（服务端 installedAt，epoch 秒），展示层用 `installedAtDate`。
    var installedAtRaw: String?
    /// 上次续签时间原文（服务端 lastRefreshed，epoch 秒），
    /// 展示层用 `lastRefreshedDate`；没续签过时为 nil。
    var lastRefreshedRaw: String?
    /// 服务端到期状态原文 expiryStatus，容错展示。
    var expiryStatus: String?
    var refreshEnabled: Bool
    var installed: Bool?
    var hasIpa: Bool?
    var deviceName: String?
    var iconURL: String?
    /// 是否启用中（停用腾名额后为 false）；服务器没给时 nil，按启用展示。
    var active: Bool?
    /// 安装包大小（字节，服务器给了才有）。
    var sizeBytes: Int64?
    var isActiveApp: Bool { active != false }

    /// 到期时间：有服务端原文按原文解析；没有原文时用
    /// remainingSecs 推导（现在 + 剩余秒数），剩余为负时
    /// 推导结果在过去，与已到期一致。两者都没有返回 nil。
    var expiresDate: Date? {
        if let parsed = FlexibleDate.parse(expiresAtRaw) { return parsed }
        if let remainingSecs {
            return Date().addingTimeInterval(TimeInterval(remainingSecs))
        }
        return nil
    }

    var installedAtDate: Date? { FlexibleDate.parse(installedAtRaw) }
    var lastRefreshedDate: Date? { FlexibleDate.parse(lastRefreshedRaw) }

    var isExpired: Bool {
        if let expiryStatus, expiryStatus.lowercased().contains("expired") { return true }
        if let remainingSecs { return remainingSecs <= 0 }
        if let expiresDate { return expiresDate <= Date() }
        return false
    }

    /// 剩余天数文案，全中文。
    var remainingText: String {
        if isExpired { return "已到期" }
        let secs: Int?
        if let remainingSecs {
            secs = remainingSecs
        } else if let expiresDate {
            secs = Int(expiresDate.timeIntervalSinceNow)
        } else {
            secs = nil
        }
        guard let secs else { return "到期时间未知" }
        if secs < 3600 { return "剩余不到 1 小时" }
        if secs < 86_400 { return "剩余 \(secs / 3600) 小时" }
        return "剩余 \(secs / 86_400) 天"
    }
}

extension AppItem: Decodable {
    private enum CodingKeys: String, CodingKey {
        case id, bundleId, displayName, name, version, deviceId, accountId
        case expiresAt, expiryAt, remainingSecs, expiryStatus
        case refreshEnabled, autoRefresh, refresh_enabled
        case installed, installedAt, lastRefreshed, lastRefreshedAt
        case hasIpa, deviceName, iconUrl, iconURL, active, enabled, deactivated, size, sizeBytes
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(FlexibleID.self, forKey: .id)
        bundleId = try c.decodeIfPresent(String.self, forKey: .bundleId)
        displayName = try c.decodeIfPresent(String.self, forKey: .displayName)
            ?? c.decodeIfPresent(String.self, forKey: .name)
            ?? bundleId
            ?? "未命名应用"
        version = try c.decodeIfPresent(String.self, forKey: .version)
        deviceId = try c.decodeIfPresent(FlexibleID.self, forKey: .deviceId)
        accountId = try c.decodeIfPresent(FlexibleID.self, forKey: .accountId)
        if let text = try? c.decodeIfPresent(String.self, forKey: .expiresAt) {
            expiresAtRaw = text
        } else if let number = try? c.decodeIfPresent(Double.self, forKey: .expiresAt) {
            expiresAtRaw = String(number)
        } else {
            expiresAtRaw = try c.decodeIfPresent(String.self, forKey: .expiryAt)
        }
        remainingSecs = try c.decodeIfPresent(Int.self, forKey: .remainingSecs)
        expiryStatus = try c.decodeIfPresent(String.self, forKey: .expiryStatus)
        // installedAt / lastRefreshed 服务端给 epoch 秒（也兼容字符串），
        // 统一转原文保存，展示层再解析成 Date。
        installedAtRaw = try c.decodeFlexibleString(forKey: .installedAt)
        lastRefreshedRaw = try c.decodeFlexibleString(forKey: .lastRefreshed)
            ?? c.decodeFlexibleString(forKey: .lastRefreshedAt)
        refreshEnabled = try c.decodeIfPresent(Bool.self, forKey: .refreshEnabled)
            ?? c.decodeIfPresent(Bool.self, forKey: .autoRefresh)
            ?? c.decodeIfPresent(Bool.self, forKey: .refresh_enabled)
            ?? false
        installed = try c.decodeIfPresent(Bool.self, forKey: .installed)
            ?? (installedAtRaw != nil ? true : nil)
        hasIpa = try c.decodeIfPresent(Bool.self, forKey: .hasIpa)
        deviceName = try c.decodeIfPresent(String.self, forKey: .deviceName)
        iconURL = try c.decodeIfPresent(String.self, forKey: .iconUrl)
            ?? c.decodeIfPresent(String.self, forKey: .iconURL)
        if let deactivated = try c.decodeIfPresent(Bool.self, forKey: .deactivated) {
            active = !deactivated
        } else {
            active = try c.decodeIfPresent(Bool.self, forKey: .active)
                ?? c.decodeIfPresent(Bool.self, forKey: .enabled)
        }
        sizeBytes = try c.decodeIfPresent(Int64.self, forKey: .sizeBytes)
            ?? c.decodeIfPresent(Int64.self, forKey: .size)
    }
}

// MARK: - 任务

struct JobItem: Identifiable, Equatable {
    let id: FlexibleID
    var appId: FlexibleID?
    var bundleId: String?
    var displayName: String?
    /// 状态原文，服务端定版 queued / running / done / failed（cancelled 兼容）。
    var statusRaw: String
    var message: String?
    var createdAtRaw: String?
    var updatedAtRaw: String?
    /// 进度 0…1。服务端 jobs 带 progress（0…100 整数）与 stage，已归一。
    var progress: Double?
    var kind: String?
    var stage: String?
    var deviceId: FlexibleID?
    var deviceName: String?
    var attempts: Int?

    private var normalizedStatus: String { statusRaw.lowercased() }

    /// 展示标题：优先服务端名称，退到 bundleId，再退到任务号。
    var title: String {
        if let displayName, !displayName.isEmpty { return displayName }
        if let bundleId, !bundleId.isEmpty { return bundleId }
        return "任务 \(id.value)"
    }

    /// 展示说明：服务端 message / error 原文，没有为空串。
    /// stage 是英文机器码，不直接展示，走 stageText 中文阶段。
    var detail: String { message ?? "" }

    /// 中文阶段文案（进度条旁显示，像 SideStore 那样说清在干什么）。
    var stageText: String {
        switch (stage ?? "").lowercased() {
        case "queued", "pending", "waiting": return "排队中"
        case "refreshing": return "正在续签"
        case "connecting": return "正在连接设备"
        case "signing": return "正在签名"
        case "downloading": return "正在下载安装包"
        case "zipping": return "正在打包"
        case "uploading": return "正在传到手机"
        case "installing": return "正在安装"
        case "signed": return "已签名"
        case "done", "completed", "success": return "已完成"
        case "failed", "error": return "失败"
        case "cancelled", "canceled": return "已取消"
        default:
            if (stage ?? "").hasPrefix("refresh_retry") { return "正在重试续签" }
            return isActive ? "正在处理" : statusText
        }
    }

    var createdAt: Date? { FlexibleDate.parse(createdAtRaw) }
    var updatedAt: Date? { FlexibleDate.parse(updatedAtRaw) }

    var statusText: String {
        switch normalizedStatus {
        case "queued", "pending", "waiting": return "排队中"
        case "running", "in_progress", "processing": return "进行中"
        case "succeeded", "success", "done", "completed", "ok": return "已完成"
        case "failed", "error": return "失败"
        case "cancelled", "canceled": return "已取消"
        default: return statusRaw.isEmpty ? "状态未知" : statusRaw
        }
    }

    var isActive: Bool {
        ["queued", "pending", "waiting", "running", "in_progress", "processing"]
            .contains(normalizedStatus)
    }

    var isFailed: Bool {
        ["failed", "error", "failure"].contains(normalizedStatus)
    }

    var isCancelled: Bool {
        ["cancelled", "canceled"].contains(normalizedStatus)
    }

    /// 是否已到终态。未知状态既不算进行中、也不算已结束，避免误报完成。
    var isFinished: Bool {
        ["succeeded", "success", "done", "completed", "ok"].contains(normalizedStatus)
            || isFailed || isCancelled
    }
}

extension JobItem: Decodable {
    private enum CodingKeys: String, CodingKey {
        case id, jobId, appId, bundleId, displayName, name, title, appName, status, state
        case message, error, detail, createdAt, updatedAt, finishedAt, startedAt, progress, kind, stage, deviceId, deviceName, attempts
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        if let jobId = try c.decodeIfPresent(FlexibleID.self, forKey: .jobId) {
            id = jobId
        } else {
            id = try c.decode(FlexibleID.self, forKey: .id)
        }
        appId = try c.decodeIfPresent(FlexibleID.self, forKey: .appId)
        bundleId = try c.decodeIfPresent(String.self, forKey: .bundleId)
        displayName = try c.decodeIfPresent(String.self, forKey: .displayName)
            ?? c.decodeIfPresent(String.self, forKey: .name)
            ?? c.decodeIfPresent(String.self, forKey: .title)
            ?? c.decodeIfPresent(String.self, forKey: .appName)
        statusRaw = try c.decodeIfPresent(String.self, forKey: .status)
            ?? c.decodeIfPresent(String.self, forKey: .state)
            ?? ""
        message = try c.decodeIfPresent(String.self, forKey: .message)
            ?? c.decodeIfPresent(String.self, forKey: .error)
            ?? c.decodeIfPresent(String.self, forKey: .detail)
        createdAtRaw = try c.decodeFlexibleString(forKey: .createdAt)
            ?? c.decodeFlexibleString(forKey: .startedAt)
        updatedAtRaw = try c.decodeFlexibleString(forKey: .updatedAt)
            ?? c.decodeFlexibleString(forKey: .finishedAt)
        kind = try c.decodeIfPresent(String.self, forKey: .kind)
        stage = try c.decodeIfPresent(String.self, forKey: .stage)
        deviceId = try c.decodeIfPresent(FlexibleID.self, forKey: .deviceId)
        deviceName = try c.decodeIfPresent(String.self, forKey: .deviceName)
        attempts = try c.decodeIfPresent(Int.self, forKey: .attempts)
        // progress 可能是 0…1，也可能是 0…100 的百分比，统一归一到 0…1。
        if let raw = try c.decodeIfPresent(Double.self, forKey: .progress) {
            progress = min(max(raw > 1 ? raw / 100 : raw, 0), 1)
        } else {
            progress = nil
        }
    }
}

// MARK: - 设备 / 账号（overview 附带，最小版只读展示）

struct DeviceItem: Identifiable, Equatable {
    let id: FlexibleID
    var name: String?
    var udid: String?
    var udidTail: String?
    var ip: String?
    var port: Int?
    var appCount: Int?
    var expiringSoonCount: Int?
    var expiredCount: Int?
    var nextExpiresAt: String?
    var pairingOnly: Bool?

    var displayName: String { name ?? udidTail ?? "未命名设备" }
    /// 只有配对、服务端还没建设备记录：不能拿它调续签/安装（没有真设备 id）。
    var isPairingOnly: Bool { pairingOnly == true || id.value.hasPrefix("pairing:") }
}

extension DeviceItem: Decodable {
    private enum CodingKeys: String, CodingKey {
        case id, name, udid, udidTail, ip, port, appCount
        case expiringSoonCount, expiredCount, nextExpiresAt, pairingOnly
    }
    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        udid = try c.decodeIfPresent(String.self, forKey: .udid)
        // pairingOnly 设备服务端给 id: null；合成稳定 id 供列表 Identifiable，
        // 前缀 pairing: 标记不可调设备接口，绝不冒充真 id。
        id = try c.decodeIfPresent(FlexibleID.self, forKey: .id)
            ?? FlexibleID("pairing:\(udid ?? "unknown")")
        name = try c.decodeIfPresent(String.self, forKey: .name)
        udidTail = try c.decodeIfPresent(String.self, forKey: .udidTail)
        ip = try c.decodeIfPresent(String.self, forKey: .ip)
        port = try c.decodeIfPresent(Int.self, forKey: .port)
        appCount = try c.decodeIfPresent(Int.self, forKey: .appCount)
        expiringSoonCount = try c.decodeIfPresent(Int.self, forKey: .expiringSoonCount)
        expiredCount = try c.decodeIfPresent(Int.self, forKey: .expiredCount)
        nextExpiresAt = try c.decodeFlexibleString(forKey: .nextExpiresAt)
        pairingOnly = try c.decodeIfPresent(Bool.self, forKey: .pairingOnly)
    }
}

struct AccountItem: Identifiable, Equatable, Decodable {
    let id: FlexibleID
    var appleId: String?
    var isPrimary: Bool?
    var teamId: String?
    var teamName: String?
    var sessionMissing: Bool?
    var appCount: Int?
}

/// AppID 用量（overview 的 appIdUsage）：used/max/available
/// 恒有具体数值；maxKnown=false 表示苹果没给上限（付费团队），
/// max=0 不能当真上限展示。estimated=true 是服务器按已记录
/// 应用估算的，不是苹果真查值，界面须标明。
struct AppIdUsage: Equatable, Decodable {
    var used: Int = 0
    var max: Int = 0
    var available: Int = 0
    var freeLimit: Int?
    var windowDays: Int?
    var warning: Bool = false
    var maxKnown: Bool = false
    var stale: Bool = false
    var estimated: Bool = false
    var message: String?
    var checkedAt: Int?

    private enum CodingKeys: String, CodingKey {
        case used, max, available, freeLimit, windowDays
        case warning, maxKnown, stale, estimated, message, checkedAt
    }
    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        used = try c.decodeIfPresent(Int.self, forKey: .used) ?? 0
        max = try c.decodeIfPresent(Int.self, forKey: .max) ?? 0
        available = try c.decodeIfPresent(Int.self, forKey: .available) ?? 0
        freeLimit = try c.decodeIfPresent(Int.self, forKey: .freeLimit)
        windowDays = try c.decodeIfPresent(Int.self, forKey: .windowDays)
        warning = try c.decodeIfPresent(Bool.self, forKey: .warning) ?? false
        maxKnown = try c.decodeIfPresent(Bool.self, forKey: .maxKnown) ?? false
        stale = try c.decodeIfPresent(Bool.self, forKey: .stale) ?? false
        estimated = try c.decodeIfPresent(Bool.self, forKey: .estimated) ?? false
        message = try c.decodeIfPresent(String.self, forKey: .message)
        checkedAt = try c.decodeIfPresent(Int.self, forKey: .checkedAt)
    }
}

// MARK: - 服务端状态 / 总览

/// `GET /helper/api/admin/overview` 的解码结果。
/// 字段按 2026-12-31 服务端补齐记录（devices/accounts/apps/jobs/transport/version 等），
/// 未知字段忽略，缺字段给默认值，避免服务端小改就整页报错。
struct ServerStatus: Equatable {
    var devices: [DeviceItem] = []
    var accounts: [AccountItem] = []
    var apps: [AppItem] = []
    var jobs: [JobItem] = []
    var transport: TransportMode?
    var version: String?
    var versionGitSha: String?
    var intervalHours: Double?
    var refreshWindowDays: Double?
    var mdnsEnabled: Bool?
    var notices: [String] = []
    /// 证书数/上限：overview 只读服务器缓存真值（助手查苹果后回填），
    /// 没缓存时为 nil，界面如实写未知，不编数字。
    var certCount: Int?
    var certLimit: Int?
    var appIdUsage: AppIdUsage?

    var isEmpty: Bool { devices.isEmpty && apps.isEmpty && jobs.isEmpty }
}

extension ServerStatus: Decodable {
    private enum CodingKeys: String, CodingKey {
        case devices, accounts, apps, jobs, notices
        case transport, transportMode, version
        case intervalHours, refreshWindowDays, mdnsEnabled
        case certCount, certLimit, appIdUsage
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        devices = try c.decodeIfPresent([DeviceItem].self, forKey: .devices) ?? []
        accounts = try c.decodeIfPresent([AccountItem].self, forKey: .accounts) ?? []
        apps = try c.decodeIfPresent([AppItem].self, forKey: .apps) ?? []
        jobs = try c.decodeIfPresent([JobItem].self, forKey: .jobs) ?? []
        transport = try c.decodeIfPresent(TransportMode.self, forKey: .transport)
            ?? c.decodeIfPresent(TransportMode.self, forKey: .transportMode)
        let versionInfo = try c.decodeIfPresent(FlexibleVersion.self, forKey: .version)
        version = versionInfo?.version
        versionGitSha = versionInfo?.gitSha
        intervalHours = try c.decodeIfPresent(Double.self, forKey: .intervalHours)
        refreshWindowDays = try c.decodeIfPresent(Double.self, forKey: .refreshWindowDays)
        mdnsEnabled = try c.decodeIfPresent(Bool.self, forKey: .mdnsEnabled)
        certCount = try c.decodeIfPresent(Int.self, forKey: .certCount)
        certLimit = try c.decodeIfPresent(Int.self, forKey: .certLimit)
        appIdUsage = try c.decodeIfPresent(AppIdUsage.self, forKey: .appIdUsage)
        // notices 可能是字符串数组，也可能是对象数组；对象时取 message/text 字段。
        if let texts = try? c.decodeIfPresent([String].self, forKey: .notices) {
            notices = texts
        } else if let objects = try? c.decodeIfPresent([NoticeObject].self, forKey: .notices) {
            notices = objects.compactMap { $0.message ?? $0.text }
        }
    }

    private struct NoticeObject: Decodable {
        var message: String?
        var text: String?
    }
}

// MARK: - 设置

/// `GET /helper/api/admin/settings` 的解码结果。
struct ServerSettings: Equatable {
    var anisetteUrl: String?
    var transport: TransportMode?
    var transportMode: TransportMode?
    var intervalHours: Double?
    var refreshWindowDays: Double?
    var mdnsEnabled: Bool?
    var version: String?
    var versionGitSha: String?

    var effectiveTransport: TransportMode? { transportMode ?? transport }
}

extension ServerSettings: Decodable {
    private enum CodingKeys: String, CodingKey {
        case anisetteUrl, transport, transportMode
        case intervalHours, refreshWindowDays, mdnsEnabled, version
    }
    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        anisetteUrl = try c.decodeIfPresent(String.self, forKey: .anisetteUrl)
        transport = try c.decodeIfPresent(TransportMode.self, forKey: .transport)
        transportMode = try c.decodeIfPresent(TransportMode.self, forKey: .transportMode)
        intervalHours = try c.decodeIfPresent(Double.self, forKey: .intervalHours)
        refreshWindowDays = try c.decodeIfPresent(Double.self, forKey: .refreshWindowDays)
        mdnsEnabled = try c.decodeIfPresent(Bool.self, forKey: .mdnsEnabled)
        let versionInfo = try c.decodeIfPresent(FlexibleVersion.self, forKey: .version)
        version = versionInfo?.version
        versionGitSha = versionInfo?.gitSha
    }
}

// MARK: - 安装 IPA 结果

/// POST .../install-ipa 或 .../sign-ipa 成功 202 的返回。
/// 只是已入队，不等于装好；结果看 overview 的 jobs 轮询到 done/failed。
struct InstallIPAResult: Decodable, Equatable {
    var ok: Bool?
    var jobId: FlexibleID?
    var appId: FlexibleID?
    var deviceId: FlexibleID?
    var accountId: FlexibleID?
    var bundleId: String?
    var displayName: String?
    var version: String?
    var stored: Bool?
}


// MARK: - 证书（GET /helper/api/admin/certificates）

struct CertificateItem: Identifiable, Equatable {
    var serialNumber: String?
    var name: String?
    var machineName: String?
    var expiresAtRaw: String?
    var status: String?
    var id: String { serialNumber ?? name ?? UUID().uuidString }
    var isServerOwn: Bool { machineName == "jas" }
    var expiresDate: Date? { FlexibleDate.parse(expiresAtRaw) }
    var displayName: String {
        if let name, !name.isEmpty { return name }
        return "证书"
    }
}

extension CertificateItem: Decodable {
    private enum CodingKeys: String, CodingKey {
        case serialNumber, serial, name, machineName, expiresAt, status
    }
    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        serialNumber = try c.decodeIfPresent(String.self, forKey: .serialNumber)
            ?? c.decodeIfPresent(String.self, forKey: .serial)
        name = try c.decodeIfPresent(String.self, forKey: .name)
        machineName = try c.decodeIfPresent(String.self, forKey: .machineName)
        expiresAtRaw = try c.decodeFlexibleString(forKey: .expiresAt)
        status = try c.decodeIfPresent(String.self, forKey: .status)
    }
}

struct CertificatesResult: Decodable {
    var certificates: [CertificateItem] = []
    var certCount: Int?
    var certLimit: Int?
    var appleId: String?
    private enum CodingKeys: String, CodingKey {
        case certificates, certCount, certLimit, appleId
    }
    init(from decoder: Decoder) throws {
        if let list = try? decoder.singleValueContainer().decode([CertificateItem].self) {
            certificates = list
            return
        }
        let c = try decoder.container(keyedBy: CodingKeys.self)
        certificates = try c.decodeIfPresent([CertificateItem].self, forKey: .certificates) ?? []
        certCount = try c.decodeIfPresent(Int.self, forKey: .certCount)
        certLimit = try c.decodeIfPresent(Int.self, forKey: .certLimit)
        appleId = try c.decodeIfPresent(String.self, forKey: .appleId)
    }
}
