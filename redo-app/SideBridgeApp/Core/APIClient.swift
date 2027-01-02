import Foundation
import Security

// MARK: - 错误（全中文文案，直接展示给用户）

enum APIError: LocalizedError {
    /// 请求被系统/界面取消（如下拉刷新收起、切页），不是连不上服务器，不报错。
    case cancelled
    case missingToken
    case unauthorized(String? = nil)
    case invalidIPA(String)
    case httpStatus(Int, String?)
    case network(String)
    case decoding(String)
    case invalidURL
    case keychain(OSStatus)
    /// 管理员密码解锁失败（密码错 / 服务端拒绝 / 没给临时令牌），文案可直接展示。
    case loginFailed(String?)

    var isCancelled: Bool {
        if case .cancelled = self { return true }
        return false
    }

    /// URLError.cancelled / CancellationError 统一识别，界面层据此静默。
    static func isCancellation(_ error: Error) -> Bool {
        if error is CancellationError { return true }
        if let api = error as? APIError, api.isCancelled { return true }
        let ns = error as NSError
        return ns.domain == NSURLErrorDomain && ns.code == NSURLErrorCancelled
    }

    var errorDescription: String? {
        switch self {
        case .cancelled:
            return nil
        case .missingToken:
            return APIClient.missingTokenMessage
        case .unauthorized(let detail):
            if let detail, !detail.isEmpty { return detail }
            return "令牌无效或已过期。还没完成配对注入，请连电脑打开签名助手，用快捷安装/添加设备补一次，不用手填令牌；也可以用管理员密码重新登录。"
        case .invalidIPA(let detail):
            return detail
        case .httpStatus(let code, let detail):
            if let detail, !detail.isEmpty {
                return "服务器返回错误（\(code)）：\(detail)"
            }
            return "服务器返回错误（\(code)），请稍后再试。"
        case .network(let detail):
            return "连不上服务器，请检查网络后重试。\(detail)"
        case .decoding:
            return "服务器返回的数据看不懂，可能是服务端版本与本版不匹配。"
        case .invalidURL:
            return "服务器地址不对，请检查设置里的地址。"
        case .keychain:
            return "令牌保存失败，请重试；如果一直失败，请重启应用再试。"
        case .loginFailed(let detail):
            if let detail, !detail.isEmpty { return detail }
            return "管理员密码不正确或解锁失败，请检查后重试。"
        }
    }
}

// MARK: - Keychain（设备令牌 / 管理员临时令牌）

/// 只存令牌本身，不存管理员密码。密码只在登录那一次请求里出现，用完即弃。
enum KeychainStore {
    private static let service = "com.sidebridge.redo"

    enum Account: String {
        case deviceToken = "device-token"
        case adminTempToken = "admin-temp-token"
    }

    static func save(_ value: String, for account: Account) throws {
        let data = Data(value.utf8)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account.rawValue,
        ]
        SecItemDelete(query as CFDictionary)
        var add = query
        add[kSecValueData as String] = data
        add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let status = SecItemAdd(add as CFDictionary, nil)
        guard status == errSecSuccess else { throw APIError.keychain(status) }
    }

    static func read(_ account: Account) -> String? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account.rawValue,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess,
              let data = item as? Data,
              let value = String(data: data, encoding: .utf8),
              !value.isEmpty
        else { return nil }
        return value
    }

    static func delete(_ account: Account) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account.rawValue,
        ]
        SecItemDelete(query as CFDictionary)
    }
}

// MARK: - 接口返回小结构

struct RefreshAppResult: Decodable {
    var ok: Bool?
    var jobId: FlexibleID?
    var alreadyQueued: Bool?
}

struct RefreshDeviceResult: Decodable {
    var ok: Bool?
    var queued: Int?
    var skipped: Int?
    var jobIds: [FlexibleID]?
}

struct ReportIPResult: Decodable {
    var ok: Bool?
    var ip: String?
    var fallbackIp: String?
}

struct OKResult: Decodable {
    var ok: Bool?
    var message: String?
}

/// 管理员密码换临时令牌的返回：服务端定版 {token, expiresAt}。
struct LoginResult: Decodable {
    var ok: Bool?
    var token: String?
    var adminToken: String?
    var tempToken: String?
    /// 服务端 expiresAt 是 epoch 秒整数，统一转字符串保存展示。
    var expiresAt: String?
    var message: String?

    var effectiveToken: String? { token ?? adminToken ?? tempToken }

    private enum CodingKeys: String, CodingKey {
        case ok, token, adminToken, tempToken, expiresAt, message
    }
    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        ok = try c.decodeIfPresent(Bool.self, forKey: .ok)
        token = try c.decodeIfPresent(String.self, forKey: .token)
        adminToken = try c.decodeIfPresent(String.self, forKey: .adminToken)
        tempToken = try c.decodeIfPresent(String.self, forKey: .tempToken)
        expiresAt = try c.decodeFlexibleString(forKey: .expiresAt)
        message = try c.decodeIfPresent(String.self, forKey: .message)
    }
}

/// Apple 登录异步状态：done 才算添加成功，needs2fa 等验证码，
/// finished+error 如实报错；attempt 是服务器第几次尝试（上限 10）。
struct AppleLoginStatus: Decodable {
    var ok: Bool?
    var done: Bool?
    var needs2fa: Bool?
    var finished: Bool?
    var loginKey: String?
    var error: String?
    var message: String?
    var attempt: Int?
    var maxAttempts: Int?
    var prompt: Prompt?
    struct Prompt: Decodable {
        var sms: Bool?
        var selectedNumberId: Int?
        var numbers: [Number]?
        struct Number: Decodable {
            var id: Int?
            var lastTwoDigits: String?
        }
    }
}

// MARK: - API 客户端

/// 连 SignBridge 服务端。地址由签名助手配对注入时写入并持久化，
/// 没注入过时用默认地址 https://sr.aurorlab.com；设置里不手填地址和令牌。
///
/// 鉴权口径（已与服务端定版对齐）：
/// - 管理员临时令牌走 `X-Helper-Admin-Token`，`POST /helper/api/login {password}`
///   换取，30 天有效；overview/settings/续签等 admin 接口验这个头。
/// - 设备令牌走 `X-Device-Token`，365 天，日常设备接口用；两个令牌都带上互不干扰。
final class APIClient {
    static let defaultBaseURL = URL(string: "https://sr.aurorlab.com")!

    /// 缺令牌统一提示（全仓一致）：令牌只由签名助手配对注入，不手填。
    static let missingTokenMessage = "还没完成配对注入，请连电脑打开签名助手，用快捷安装/添加设备补一次，不用手填令牌"

    /// 注入的服务器地址持久化键；init 时读，没存过用默认地址。
    static let serverBaseURLDefaultsKey = "sidebridgeServerBaseURL"
    /// 注入的设备 UDID 持久化键（助手写配置时带上，留作本机识别）。
    static let deviceUDIDDefaultsKey = "sidebridgeDeviceUDID"
    /// 旧版设备令牌在 UserDefaults 的键，启动时迁移进钥匙串后删除。
    static let legacyDeviceTokenDefaultsKey = "jasDeviceToken"
    /// 签名助手配对注入的配置文件名（写进本应用 Documents）。
    static let injectedConfigFileName = "SideBridgeConfig.json"

    var baseURL: URL
    private let session: URLSession

    init(baseURL: URL? = nil, session: URLSession = .shared) {
        self.baseURL = baseURL ?? Self.persistedBaseURL() ?? Self.defaultBaseURL
        self.session = session
    }

    private static func persistedBaseURL() -> URL? {
        guard let raw = UserDefaults.standard.string(forKey: serverBaseURLDefaultsKey)
        else { return nil }
        return validatedBaseURL(raw)
    }

    /// 只接受 http/https 且带主机名的地址，防注入文件写坏地址把请求带偏。
    private static func validatedBaseURL(_ raw: String) -> URL? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let url = URL(string: trimmed),
              let scheme = url.scheme?.lowercased(),
              scheme == "https" || scheme == "http",
              url.host != nil
        else { return nil }
        return url
    }

    // MARK: 配对注入导入 / 旧令牌迁移

    /// 启动时（loadOverview 前）自动补齐凭据，幂等、可重复调用：
    /// 1) Documents/SideBridgeConfig.json 存在（签名助手快捷安装/添加设备
    ///    时注入 {serverBaseURL, deviceToken, udid}）就把令牌存钥匙串、
    ///    地址持久化并立即生效，导入成功立即删文件，不留明文令牌；
    /// 2) 钥匙串里还没有设备令牌时，把旧版 UserDefaults 的 jasDeviceToken
    ///    迁移进钥匙串并删旧键（覆盖安装保 Documents/UserDefaults，
    ///    旧令牌就是这样带过来的）。
    /// 导入/迁移失败不删源文件/旧键，下次启动再试；也不抛错挡住启动，
    /// 真没令牌时由后续请求报 missingToken 统一提示。
    func bootstrapCredentials() {
        importInjectedConfigIfNeeded()
        migrateLegacyDeviceTokenIfNeeded()
    }

    private struct InjectedConfig: Decodable {
        var serverBaseURL: String?
        var deviceToken: String?
        var udid: String?
    }

    private func importInjectedConfigIfNeeded() {
        guard let documents = FileManager.default.urls(
            for: .documentDirectory, in: .userDomainMask
        ).first else { return }
        let fileURL = documents.appendingPathComponent(Self.injectedConfigFileName)
        guard FileManager.default.fileExists(atPath: fileURL.path),
              let data = try? Data(contentsOf: fileURL),
              let config = try? JSONDecoder().decode(InjectedConfig.self, from: data),
              let token = config.deviceToken?
                  .trimmingCharacters(in: .whitespacesAndNewlines),
              !token.isEmpty
        else { return }
        do {
            try KeychainStore.save(token, for: .deviceToken)
        } catch {
            return
        }
        if let raw = config.serverBaseURL, let url = Self.validatedBaseURL(raw) {
            UserDefaults.standard.set(url.absoluteString, forKey: Self.serverBaseURLDefaultsKey)
            baseURL = url
        }
        if let udid = config.udid?.trimmingCharacters(in: .whitespacesAndNewlines),
           !udid.isEmpty {
            UserDefaults.standard.set(udid, forKey: Self.deviceUDIDDefaultsKey)
        }
        // 导入成功立即删文件：明文令牌不留在 Documents 里。
        try? FileManager.default.removeItem(at: fileURL)
    }

    private func migrateLegacyDeviceTokenIfNeeded() {
        let defaults = UserDefaults.standard
        guard let legacy = defaults.string(forKey: Self.legacyDeviceTokenDefaultsKey)?
            .trimmingCharacters(in: .whitespacesAndNewlines),
            !legacy.isEmpty
        else {
            // 空值旧键也清掉，不留无用残留。
            defaults.removeObject(forKey: Self.legacyDeviceTokenDefaultsKey)
            return
        }
        if KeychainStore.read(.deviceToken) == nil {
            do {
                try KeychainStore.save(legacy, for: .deviceToken)
            } catch {
                return
            }
        }
        // 钥匙串已有（注入的新令牌优先）或刚迁移成功，旧明文键都删掉。
        defaults.removeObject(forKey: Self.legacyDeviceTokenDefaultsKey)
    }

    // MARK: 令牌

    var hasToken: Bool {
        KeychainStore.read(.adminTempToken) != nil || KeychainStore.read(.deviceToken) != nil
    }

    var hasDeviceToken: Bool {
        KeychainStore.read(.deviceToken) != nil
    }

    /// 配对注入时保存的本机 UDID（识别 overview 里哪台是本机）。
    var storedDeviceUDID: String? {
        UserDefaults.standard.string(forKey: Self.deviceUDIDDefaultsKey)
    }

    /// 内部写令牌入口（配对注入导入用）；界面上没有手填令牌入口。
    func saveDeviceToken(_ token: String) throws {
        let trimmed = token.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { throw APIError.missingToken }
        try KeychainStore.save(trimmed, for: .deviceToken)
    }

    func clearTokens() {
        KeychainStore.delete(.deviceToken)
        KeychainStore.delete(.adminTempToken)
    }

    /// 只清管理员临时令牌（重新锁定时用），不动设备令牌。
    func clearAdminTempToken() {
        KeychainStore.delete(.adminTempToken)
    }

    private var currentToken: String? {
        KeychainStore.read(.adminTempToken) ?? KeychainStore.read(.deviceToken)
    }

    // MARK: 接口

    /// GET /helper/api/admin/overview
    func overview() async throws -> ServerStatus {
        try await request(path: "/helper/api/admin/overview", method: "GET")
    }

    /// POST /helper/api/admin/apps/{id}/refresh
    @discardableResult
    func refreshApp(id: FlexibleID) async throws -> RefreshAppResult {
        try await request(
            path: "/helper/api/admin/apps/\(Self.pathSegment(id.value))/refresh",
            method: "POST",
            body: [String: String]()
        )
    }

    /// POST /helper/api/admin/apps/{id}/sign-refresh：手机本地
    /// 直连/回环续签，服务器只签名，装回本机由手机自己做。
    @discardableResult
    func signRefreshApp(id: FlexibleID) async throws -> RefreshAppResult {
        try await request(
            path: "/helper/api/admin/apps/\(Self.pathSegment(id.value))/sign-refresh",
            method: "POST", body: [String: String]()
        )
    }

    /// POST /helper/api/admin/apps/{id}/local-installed：本地装好后
    /// 回写服务器，剩余天数刷新。
    @discardableResult
    func reportLocalInstalled(
        id: FlexibleID, jobId: FlexibleID? = nil
    ) async throws -> OKResult {
        var body: [String: Any] = [:]
        if let jobId { body["jobId"] = jobId.value }
        return try await request(
            path: "/helper/api/admin/apps/\(Self.pathSegment(id.value))/local-installed",
            method: "POST", body: body
        )
    }

    /// 本地安装失败回写：队列与上次结果同源显示失败。
    @discardableResult
    func reportLocalInstallFailed(
        id: FlexibleID, jobId: FlexibleID?, error: String
    ) async throws -> OKResult {
        var body: [String: Any] = ["error": error]
        if let jobId { body["jobId"] = jobId.value }
        return try await request(
            path: "/helper/api/admin/apps/\(Self.pathSegment(id.value))/local-install-failed",
            method: "POST", body: body
        )
    }

    /// POST /helper/api/admin/devices/{id}/refresh
    @discardableResult
    func refreshDevice(id: FlexibleID) async throws -> RefreshDeviceResult {
        try await request(
            path: "/helper/api/admin/devices/\(Self.pathSegment(id.value))/refresh",
            method: "POST",
            body: [String: String]()
        )
    }

    /// POST /helper/api/admin/devices/{id}/ip  {ips:[候选地址]}
    /// 手机自动上报本机直连候选 IP（Tailscale/Wi-Fi），续签前
    /// 先调这个，服务器不再拿空 IP 连设备；不用用户手填。
    @discardableResult
    func reportDeviceIP(
        deviceId: FlexibleID, ips: [String], tsAddress: String? = nil
    ) async throws -> ReportIPResult {
        var body: [String: Any] = ["ips": ips]
        // TS 组网地址单独字段 device_ts_address（与服务器端约定），
        // 服务器重试时拨这个地址；没连 TS 就不带，不编造。
        if let tsAddress, !tsAddress.isEmpty {
            body["device_ts_address"] = tsAddress
        }
        return try await request(
            path: "/helper/api/admin/devices/\(Self.pathSegment(deviceId.value))/ip",
            method: "POST",
            body: body
        )
    }

    /// POST /helper/api/admin/apps/{id}/refresh-enabled  {enabled}
    @discardableResult
    func setRefreshEnabled(appId: FlexibleID, enabled: Bool) async throws -> OKResult {
        try await request(
            path: "/helper/api/admin/apps/\(Self.pathSegment(appId.value))/refresh-enabled",
            method: "POST",
            body: ["enabled": enabled]
        )
    }

    /// POST /helper/api/admin/apps/{id}/delete {adminPassword}
    /// 从设备卸载并删服务器记录；管理员密码复核，失败原样抛错。
    @discardableResult
    func deleteApp(id: FlexibleID, adminPassword: String) async throws -> OKResult {
        try await request(
            path: "/helper/api/admin/apps/\(Self.pathSegment(id.value))/delete",
            method: "POST", body: ["adminPassword": adminPassword]
        )
    }

    /// POST /helper/api/admin/apps/{id}/deactivate | /activate
    /// 停用腾免费名额（不删数据）/重新启用。服务器接口芬奇同步补，
    /// 没上线时服务器报错原样展示，不假成功。
    @discardableResult
    func setAppActive(id: FlexibleID, active: Bool) async throws -> OKResult {
        try await request(
            path: "/helper/api/admin/apps/\(Self.pathSegment(id.value))/\(active ? "activate" : "deactivate")",
            method: "POST", body: [String: String]()
        )
    }

    /// POST /helper/api/admin/jobs/{id}/cancel：取消未完成任务。
    @discardableResult
    func cancelJob(id: FlexibleID) async throws -> OKResult {
        try await request(
            path: "/helper/api/admin/jobs/\(Self.pathSegment(id.value))/cancel",
            method: "POST", body: [String: String]()
        )
    }

    /// POST /helper/api/admin/jobs/{id}/delete：删除已结束任务记录。
    @discardableResult
    func deleteJob(id: FlexibleID) async throws -> OKResult {
        try await request(
            path: "/helper/api/admin/jobs/\(Self.pathSegment(id.value))/delete",
            method: "POST", body: [String: String]()
        )
    }

    /// GET /helper/api/admin/certificates：证书明细与数量。
    func certificates() async throws -> CertificatesResult {
        try await request(path: "/helper/api/admin/certificates", method: "GET")
    }

    /// POST /helper/api/admin/certificates/delete {adminPassword, serialNumber}
    @discardableResult
    func deleteCertificate(serialNumber: String, adminPassword: String) async throws -> OKResult {
        try await request(
            path: "/helper/api/admin/certificates/delete",
            method: "POST",
            body: ["adminPassword": adminPassword, "serialNumber": serialNumber]
        )
    }

    /// POST /helper/api/admin/accounts/{id}/primary：切换主 ID。
    @discardableResult
    func setPrimaryAccount(id: FlexibleID) async throws -> OKResult {
        try await request(
            path: "/helper/api/admin/accounts/\(Self.pathSegment(id.value))/primary",
            method: "POST", body: [String: String]()
        )
    }

    /// POST /helper/api/admin/accounts/{id}/delete {adminPassword}
    @discardableResult
    func deleteAccount(id: FlexibleID, adminPassword: String) async throws -> OKResult {
        try await request(
            path: "/helper/api/admin/accounts/\(Self.pathSegment(id.value))/delete",
            method: "POST", body: ["adminPassword": adminPassword]
        )
    }

    /// Apple ID 登录添加：begin 只启动，轮询 status 到 done 才算成功，
    /// needs2fa 时用 loginKey 提交验证码。密码只发给自家服务器。
    func appleLoginBegin(appleId: String, password: String) async throws -> AppleLoginStatus {
        try await request(
            path: "/helper/api/apple-login", method: "POST",
            body: ["appleId": appleId, "password": password]
        )
    }

    func appleLoginStatus(loginKey: String) async throws -> AppleLoginStatus {
        let key = loginKey.addingPercentEncoding(
            withAllowedCharacters: .urlQueryAllowed) ?? loginKey
        return try await request(
            path: "/helper/api/apple-login/status?loginKey=\(key)", method: "GET"
        )
    }

    func appleLogin2FA(loginKey: String, code: String) async throws -> AppleLoginStatus {
        try await request(
            path: "/helper/api/apple-login/2fa", method: "POST",
            body: ["loginKey": loginKey, "code": code]
        )
    }

    func appleLoginResend(loginKey: String, action: String, numberId: Int?) async throws -> AppleLoginStatus {
        var body: [String: Any] = ["loginKey": loginKey, "action": action]
        if let numberId { body["numberId"] = numberId }
        return try await request(
            path: "/helper/api/apple-login/2fa", method: "POST", body: body
        )
    }

    /// 应用图标缓存（按 iconUrl）；图标接口要令牌头，裸 AsyncImage 带不了。
    private static let iconCache = NSCache<NSString, NSData>()

    /// GET iconUrl（服务端下发的相对路径）：带管理员/设备令牌头取 PNG，
    /// 成功缓存；失败返回 nil，界面回退占位图，不报错刷屏。
    func appIconData(iconURL: String?) async -> Data? {
        guard let iconURL, !iconURL.isEmpty,
              let url = URL(string: iconURL, relativeTo: baseURL)?.absoluteURL,
              url.host == baseURL.host
        else { return nil }
        let key = url.absoluteString as NSString
        if let cached = Self.iconCache.object(forKey: key) {
            return cached as Data
        }
        guard var request = try? makeRequest(
            path: url.path, method: "GET", requiresToken: true
        ) else { return nil }
        request.setValue("image/png", forHTTPHeaderField: "Accept")
        guard let (data, response) = try? await session.data(for: request),
              let http = response as? HTTPURLResponse,
              (200..<300).contains(http.statusCode),
              !data.isEmpty
        else { return nil }
        Self.iconCache.setObject(data as NSData, forKey: key)
        return data
    }

    /// GET /helper/api/admin/settings
    func settings() async throws -> ServerSettings {
        try await request(path: "/helper/api/admin/settings", method: "GET")
    }

    /// POST /helper/api/settings/transport  {transport: auto|direct|loopback}（服务端定版）
    @discardableResult
    func setTransport(mode: TransportMode) async throws -> OKResult {
        try await request(
            path: "/helper/api/settings/transport",
            method: "POST",
            body: ["transport": mode.rawValue]
        )
    }

    /// POST /helper/api/logout：服务端撤销当前管理员临时令牌。
    /// 成功才清本机令牌；失败抛错，不假装已在服务端撤销。
    func logout() async throws {
        let _: OKResult = try await request(
            path: "/helper/api/logout", method: "POST", body: [String: String]()
        )
        clearAdminTempToken()
    }

    /// 上传 IPA 签名安装（install-ipa）或只签名（sign-ipa）。
    ///
    /// 服务端 multipart 字段：ipa 文件必填，accountId 可选（默认主 ID），
    /// store 可选（默认 true 存下供续签）。成功 202 只代表已入队，
    /// 装没装好必须轮询 overview 的 jobs 到 done/failed，不能报已装好。
    /// 文件分块拼进临时 multipart 文件再上传，不把大包读进内存。
    @discardableResult
    func installIPA(
        deviceId: FlexibleID,
        fileURL: URL,
        accountId: FlexibleID? = nil,
        store: Bool = true,
        signOnly: Bool = false,
        onProgress: (@Sendable (Double) -> Void)? = nil
    ) async throws -> InstallIPAResult {
        let scoped = fileURL.startAccessingSecurityScopedResource()
        defer { if scoped { fileURL.stopAccessingSecurityScopedResource() } }
        guard fileURL.pathExtension.lowercased() == "ipa" else {
            throw APIError.invalidIPA("选的不是 IPA 文件，请重新选择 .ipa 安装包。")
        }
        let size = (try? FileManager.default.attributesOfItem(atPath: fileURL.path)[.size] as? NSNumber)?
            .int64Value ?? 0
        guard size > 0 else {
            throw APIError.invalidIPA("IPA 文件读不到或大小为 0，请重新选择。")
        }
        guard size <= 512 * 1024 * 1024 else {
            throw APIError.invalidIPA("IPA 超过服务器 512MB 上限，无法上传。")
        }
        let boundary = "SideBridge-\(UUID().uuidString)"
        let bodyURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("sb-upload-\(UUID().uuidString).multipart")
        defer { try? FileManager.default.removeItem(at: bodyURL) }
        try Self.writeMultipartBody(
            to: bodyURL, boundary: boundary, fileURL: fileURL,
            accountId: accountId, store: store
        )
        let endpoint = signOnly ? "sign-ipa" : "install-ipa"
        var request = try makeRequest(
            path: "/helper/api/admin/devices/\(Self.pathSegment(deviceId.value))/\(endpoint)",
            method: "POST", requiresToken: true
        )
        request.setValue(
            "multipart/form-data; boundary=\(boundary)",
            forHTTPHeaderField: "Content-Type"
        )
        request.timeoutInterval = 600
        let data: Data
        let response: URLResponse
        do {
            let delegate = UploadProgressDelegate(onProgress: onProgress)
            (data, response) = try await session.upload(
                for: request, fromFile: bodyURL, delegate: delegate
            )
        } catch let error as APIError {
            throw error
        } catch {
            throw APIError.isCancellation(error) ? APIError.cancelled
                : APIError.network("（\(error.localizedDescription)）")
        }
        return try Self.decodeResponse(data: data, response: response)
    }

    /// GET /helper/api/admin/jobs/{jobId}/signed.ipa：下载只签名任务的已签包。
    /// 任务没 done 时服务端 404 带中文说明，原样抛给用户，不返回空文件冒充成功。
    func downloadSignedIPA(jobId: FlexibleID) async throws -> URL {
        var request = try makeRequest(
            path: "/helper/api/admin/jobs/\(Self.pathSegment(jobId.value))/signed.ipa",
            method: "GET", requiresToken: true
        )
        request.timeoutInterval = 600
        let tempURL: URL
        let response: URLResponse
        do {
            (tempURL, response) = try await session.download(for: request)
        } catch {
            throw APIError.isCancellation(error) ? APIError.cancelled
                : APIError.network("（\(error.localizedDescription)）")
        }
        guard let http = response as? HTTPURLResponse else {
            try? FileManager.default.removeItem(at: tempURL)
            throw APIError.network("（服务器响应异常）")
        }
        guard (200..<300).contains(http.statusCode) else {
            let data = (try? Data(contentsOf: tempURL)) ?? Data()
            try? FileManager.default.removeItem(at: tempURL)
            if http.statusCode == 401 || http.statusCode == 403 {
                throw APIError.unauthorized(Self.serverMessage(from: data))
            }
            throw APIError.httpStatus(http.statusCode, Self.serverMessage(from: data))
        }
        let dest = FileManager.default.temporaryDirectory
            .appendingPathComponent("signed-\(jobId.value).ipa")
        try? FileManager.default.removeItem(at: dest)
        do {
            try FileManager.default.moveItem(at: tempURL, to: dest)
        } catch {
            throw APIError.invalidIPA("已签安装包下载后保存失败，请重试。")
        }
        return dest
    }

    private static func writeMultipartBody(
        to bodyURL: URL, boundary: String, fileURL: URL,
        accountId: FlexibleID?, store: Bool
    ) throws {
        FileManager.default.createFile(atPath: bodyURL.path, contents: nil)
        guard let out = try? FileHandle(forWritingTo: bodyURL),
              let input = try? FileHandle(forReadingFrom: fileURL)
        else { throw APIError.invalidIPA("IPA 文件打不开，请重新选择。") }
        defer { try? out.close(); try? input.close() }
        func write(_ text: String) throws { try out.write(contentsOf: Data(text.utf8)) }
        do {
            if let accountId {
                try write("--\(boundary)\r\nContent-Disposition: form-data; name=\"accountId\"\r\n\r\n\(accountId.value)\r\n")
            }
            try write("--\(boundary)\r\nContent-Disposition: form-data; name=\"store\"\r\n\r\n\(store ? "true" : "false")\r\n")
            let filename = fileURL.lastPathComponent.replacingOccurrences(of: "\"", with: "_")
            try write("--\(boundary)\r\nContent-Disposition: form-data; name=\"ipa\"; filename=\"\(filename)\"\r\nContent-Type: application/octet-stream\r\n\r\n")
            while let chunk = try input.read(upToCount: 1_048_576), !chunk.isEmpty {
                try out.write(contentsOf: chunk)
            }
            try write("\r\n--\(boundary)--\r\n")
        } catch let error as APIError {
            throw error
        } catch {
            throw APIError.invalidIPA("读取 IPA 文件失败，请确认文件还在后重试。")
        }
    }

    /// 管理员密码换临时令牌。
    ///
    /// 服务端定版：`POST /helper/api/login {password}` -> `{token, expiresAt}`。
    /// 密码不落盘、不进 Keychain，只换临时令牌存钥匙串。
    @discardableResult
    func login(adminPassword: String) async throws -> LoginResult {
        let result: LoginResult
        do {
            result = try await request(
                path: "/helper/api/login",
                method: "POST",
                body: ["password": adminPassword],
                requiresToken: false
            )
        } catch APIError.unauthorized(let detail) {
            // 登录接口的 401/403 是密码不对，不是令牌过期，别用通用令牌文案误导。
            throw APIError.loginFailed(detail ?? "管理员密码不正确，请重新输入。")
        }
        if result.ok == false {
            throw APIError.loginFailed(result.message ?? "服务器拒绝了这次解锁，请检查密码后重试。")
        }
        guard let token = result.effectiveToken, !token.isEmpty else {
            throw APIError.loginFailed(result.message ?? "服务器没有返回临时令牌，解锁未完成，请确认服务端接口。")
        }
        try KeychainStore.save(token, for: .adminTempToken)
        return result
    }

    // MARK: 请求底座

    private func makeRequest(path: String, method: String, requiresToken: Bool) throws -> URLRequest {
        guard let url = URL(string: path, relativeTo: baseURL) else {
            throw APIError.invalidURL
        }
        var request = URLRequest(url: url)
        request.httpMethod = method
        request.timeoutInterval = 30
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        if requiresToken {
            guard currentToken != nil else { throw APIError.missingToken }
            if let admin = KeychainStore.read(.adminTempToken) {
                request.setValue(admin, forHTTPHeaderField: "X-Helper-Admin-Token")
            }
            if let device = KeychainStore.read(.deviceToken) {
                request.setValue(device, forHTTPHeaderField: "X-Device-Token")
            }
        }
        return request
    }

    private func request<T: Decodable>(
        path: String,
        method: String,
        body: [String: Any]? = nil,
        requiresToken: Bool = true
    ) async throws -> T {
        var request = try makeRequest(path: path, method: method, requiresToken: requiresToken)
        if let body {
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            request.httpBody = try JSONSerialization.data(withJSONObject: body)
        }

        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await session.data(for: request)
        } catch {
            throw APIError.isCancellation(error) ? APIError.cancelled
                : APIError.network("（\(error.localizedDescription)）")
        }

        return try Self.decodeResponse(data: data, response: response)
    }

    /// 统一响应处理：错误定版 {error:{code,message}}，401/403 也保留服务端
    /// 中文说明（如初始密码未改的 password_change_required），不吞成通用文案。
    private static func decodeResponse<T: Decodable>(data: Data, response: URLResponse) throws -> T {
        guard let http = response as? HTTPURLResponse else {
            throw APIError.network("（服务器响应异常）")
        }
        if http.statusCode == 401 || http.statusCode == 403 {
            throw APIError.unauthorized(serverMessage(from: data))
        }
        guard (200..<300).contains(http.statusCode) else {
            throw APIError.httpStatus(http.statusCode, serverMessage(from: data))
        }
        if data.isEmpty, T.self == OKResult.self {
            return OKResult(ok: true, message: nil) as! T
        }
        do {
            return try JSONDecoder().decode(T.self, from: data)
        } catch {
            throw APIError.decoding(String(describing: error))
        }
    }

    private static func pathSegment(_ value: String) -> String {
        value.addingPercentEncoding(withAllowedCharacters: CharacterSet.urlPathAllowed.subtracting(CharacterSet(charactersIn: "/"))) ?? value
    }

    /// 从错误响应里尽量抠出服务端给的人话（message / error 字段），抠不到返回 nil。
    private static func serverMessage(from data: Data) -> String? {
        guard let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
        else { return nil }
        // 服务端错误定版 {error: {code, message}}，也兼容平铺字段。
        if let nested = object["error"] as? [String: Any],
           let text = nested["message"] as? String, !text.isEmpty { return text }
        for key in ["message", "error", "detail"] {
            if let text = object[key] as? String, !text.isEmpty { return text }
        }
        return nil
    }
}

/// 上传进度回调（0…1）。只报已发送字节比例，不代表服务端已签名/安装。
private final class UploadProgressDelegate: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    private let onProgress: (@Sendable (Double) -> Void)?
    init(onProgress: (@Sendable (Double) -> Void)?) { self.onProgress = onProgress }
    func urlSession(
        _ session: URLSession, task: URLSessionTask,
        didSendBodyData bytesSent: Int64,
        totalBytesSent: Int64, totalBytesExpectedToSend: Int64
    ) {
        guard totalBytesExpectedToSend > 0 else { return }
        onProgress?(min(max(Double(totalBytesSent) / Double(totalBytesExpectedToSend), 0), 1))
    }
}
