import Foundation
import Combine

// MARK: - AltStore / SideStore 软件源格式（自有解码，容错）

struct AltSource: Decodable, Equatable {
    var name: String
    var identifier: String?
    var subtitle: String?
    var description: String?
    var iconURL: String?
    var apps: [AltSourceApp]

    private enum CodingKeys: String, CodingKey {
        case name, identifier, subtitle, description, iconURL, apps
    }
    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        name = try c.decodeIfPresent(String.self, forKey: .name) ?? "未命名软件源"
        identifier = try c.decodeIfPresent(String.self, forKey: .identifier)
        subtitle = try c.decodeIfPresent(String.self, forKey: .subtitle)
        description = try c.decodeIfPresent(String.self, forKey: .description)
        iconURL = try c.decodeIfPresent(String.self, forKey: .iconURL)
        apps = try c.decodeIfPresent([AltSourceApp].self, forKey: .apps) ?? []
    }
}

struct AltSourceVersion: Decodable, Equatable, Identifiable {
    var version: String
    var date: String?
    var downloadURL: String
    var size: Int64?
    var localizedDescription: String?
    var id: String { version + "|" + downloadURL }
    var sizeText: String? {
        size.map { ByteCountFormatter.string(fromByteCount: $0, countStyle: .file) }
    }
    private enum CodingKeys: String, CodingKey {
        case version, date, downloadURL, size, localizedDescription
    }
    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        version = try c.decodeIfPresent(String.self, forKey: .version) ?? "未知版本"
        date = try c.decodeIfPresent(String.self, forKey: .date)
        downloadURL = try c.decodeIfPresent(String.self, forKey: .downloadURL) ?? ""
        if let value = try? c.decodeIfPresent(Int64.self, forKey: .size) {
            size = value
        } else if let text = try? c.decodeIfPresent(String.self, forKey: .size) {
            size = Int64(text)
        } else { size = nil }
        localizedDescription = try c.decodeIfPresent(String.self, forKey: .localizedDescription)
    }
}

struct AltSourceApp: Decodable, Equatable, Identifiable {
    var name: String
    var bundleIdentifier: String
    var developerName: String?
    var subtitle: String?
    var localizedDescription: String?
    var iconURL: String?
    var versions: [AltSourceVersion]
    var id: String { bundleIdentifier }
    var latest: AltSourceVersion? { versions.first }

    /// 真正的最新版：按数字段版本比较在全部版本里挑最大者，不假设源把
    /// 版本排好序（`latest` 只是列表第一个）。版本号都比不了时退回
    /// `latest`，保证展示/安装仍有得选；更新判断另走
    /// `SourceStore.updateInfo`，比不了绝不误报有更新。
    var newestVersion: AltSourceVersion? {
        var best: AltSourceVersion?
        for version in versions where !version.downloadURL.isEmpty {
            guard SourceStore.versionComponents(version.version) != nil else { continue }
            if let current = best,
               SourceStore.compareVersion(version.version, current.version)
                   != .orderedDescending {
                continue
            }
            best = version
        }
        return best ?? latest
    }

    private enum CodingKeys: String, CodingKey {
        case name, bundleIdentifier, developerName, subtitle
        case localizedDescription, iconURL, versions
        case version, versionDate, downloadURL, size
    }
    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        name = try c.decodeIfPresent(String.self, forKey: .name) ?? "未命名应用"
        bundleIdentifier = try c.decodeIfPresent(String.self, forKey: .bundleIdentifier) ?? ""
        developerName = try c.decodeIfPresent(String.self, forKey: .developerName)
        subtitle = try c.decodeIfPresent(String.self, forKey: .subtitle)
        localizedDescription = try c.decodeIfPresent(String.self, forKey: .localizedDescription)
        iconURL = try c.decodeIfPresent(String.self, forKey: .iconURL)
        var list = try c.decodeIfPresent([AltSourceVersion].self, forKey: .versions) ?? []
        if list.isEmpty, let url = try c.decodeIfPresent(String.self, forKey: .downloadURL) {
            // 老格式：版本信息平铺在应用层。
            let legacy = """
            {"version":\(Self.jsonString(try c.decodeIfPresent(String.self, forKey: .version) ?? "未知版本")),\
            "date":\(Self.jsonString(try c.decodeIfPresent(String.self, forKey: .versionDate))),\
            "downloadURL":\(Self.jsonString(url))}
            """
            if let decoded = try? JSONDecoder().decode(
                AltSourceVersion.self, from: Data(legacy.utf8)) {
                list = [decoded]
            }
        }
        versions = list.filter { !$0.downloadURL.isEmpty }
    }
    private static func jsonString(_ value: String?) -> String {
        guard let value,
              let data = try? JSONEncoder().encode(value),
              let text = String(data: data, encoding: .utf8) else { return "null" }
        return text
    }
}

/// 一条「已装应用在软件源里有新版」的结果，列表/详情/「我的应用」共用。
/// `version` 是源里比已装版本新的最新版，点更新时直接拿它走
/// `SourceStore.install(app:version:device:state:)` 现有安装流程。
struct SourceUpdateInfo: Equatable, Identifiable {
    /// 源里的应用（更新时下载它的安装包）。
    let sourceApp: AltSourceApp
    /// 源里的最新版（已确认比已装版本新）。
    let version: AltSourceVersion
    /// 命中的已装应用记录（`AppState.apps` 里的一条）。
    let installedApp: AppItem
    /// 新版来自哪个软件源；只比单个源应用、不知道来源时为 nil。
    let sourceName: String?

    var id: String {
        installedApp.id.value + "|" + sourceApp.bundleIdentifier + "|" + version.id
    }
    /// 已装版本号原文（能走到这里说明它可比较，不会是空的）。
    var installedVersion: String? { installedApp.version }
    /// 可更新到的版本号原文。
    var latestVersion: String { version.version }
}

struct SourceEntry: Identifiable, Equatable {
    var url: String
    var source: AltSource?
    var error: String?
    var lastUpdated: Date?
    var id: String { url }
    var displayName: String { source?.name ?? url }
}

// MARK: - 软件源存储

/// 软件源列表存本机（UserDefaults 只存地址），每次打开/刷新真拉源 JSON。
/// 添加时先拉取校验成功才保存，坏地址不进列表；删除只删本机记录。
@MainActor
final class SourceStore: ObservableObject {
    @Published var entries: [SourceEntry] = []
    @Published var isLoading = false
    @Published var errorMessage: String?
    @Published var installingAppId: String?
    @Published var downloadProgress: Double = 0

    private static let urlsKey = "sidebridgeSourceURLs"
    private var loaded = false

    init() {
        let urls = UserDefaults.standard.stringArray(forKey: Self.urlsKey) ?? []
        entries = urls.map { SourceEntry(url: $0) }
    }

    private func persist() {
        UserDefaults.standard.set(entries.map(\.url), forKey: Self.urlsKey)
    }

    func loadIfNeeded() async {
        guard !loaded else { return }
        loaded = true
        await refreshAll()
    }

    func refreshAll() async {
        guard !entries.isEmpty, !isLoading else { return }
        isLoading = true
        defer { isLoading = false }
        for index in entries.indices {
            await refresh(at: index)
        }
    }

    func refresh(_ entry: SourceEntry) async {
        guard let index = entries.firstIndex(where: { $0.id == entry.id }) else { return }
        isLoading = true
        defer { isLoading = false }
        await refresh(at: index)
    }

    private func refresh(at index: Int) async {
        let url = entries[index].url
        do {
            let source = try await Self.fetchSource(urlString: url)
            guard let current = entries.firstIndex(where: { $0.url == url }) else { return }
            entries[current].source = source
            entries[current].error = nil
            entries[current].lastUpdated = Date()
        } catch {
            guard let current = entries.firstIndex(where: { $0.url == url }) else { return }
            entries[current].error = (error as? LocalizedError)?.errorDescription
                ?? "刷新失败，请检查网络后重试。"
        }
    }

    @discardableResult
    func add(_ rawText: String) async -> Bool {
        var text = rawText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty else {
            errorMessage = "请先填软件源地址。"
            return false
        }
        if !text.contains("://") { text = "https://" + text }
        guard let url = URL(string: text),
              let scheme = url.scheme?.lowercased(),
              scheme == "https" || scheme == "http",
              url.host != nil else {
            errorMessage = "软件源地址不对，请填完整的 https:// 地址。"
            return false
        }
        let normalized = url.absoluteString
        guard !entries.contains(where: { $0.url == normalized }) else {
            errorMessage = "这个软件源已经添加过了。"
            return false
        }
        isLoading = true
        defer { isLoading = false }
        do {
            let source = try await Self.fetchSource(urlString: normalized)
            entries.append(SourceEntry(
                url: normalized, source: source, error: nil, lastUpdated: Date()))
            persist()
            loaded = true
            return true
        } catch {
            errorMessage = (error as? LocalizedError)?.errorDescription
                ?? "添加失败，这个地址拉不到软件源。"
            return false
        }
    }

    func remove(_ entry: SourceEntry) {
        entries.removeAll { $0.id == entry.id }
        persist()
    }

    private static func fetchSource(urlString: String) async throws -> AltSource {
        guard let url = URL(string: urlString) else {
            throw APIError.invalidIPA("软件源地址不对。")
        }
        var request = URLRequest(url: url)
        request.timeoutInterval = 30
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await URLSession.shared.data(for: request)
        } catch {
            throw APIError.network("（\(error.localizedDescription)）")
        }
        if let http = response as? HTTPURLResponse,
           !(200..<300).contains(http.statusCode) {
            throw APIError.httpStatus(http.statusCode, "软件源拉取失败")
        }
        do {
            let source = try JSONDecoder().decode(AltSource.self, from: data)
            guard !source.apps.isEmpty else {
                throw APIError.invalidIPA("这个地址是软件源，但里面没有应用。")
            }
            return source
        } catch let error as APIError {
            throw error
        } catch {
            throw APIError.invalidIPA("这个地址不是 AltStore/SideStore 格式的软件源。")
        }
    }

    /// 从源下载 IPA 到临时文件（真实下载进度），再走既有签名安装队列。
    /// 安装前由 AppState 探直连/回环并选路；下载失败如实报错，不假装入队。
    func install(
        app: AltSourceApp, version: AltSourceVersion,
        device: DeviceItem, state: AppState
    ) async {
        guard installingAppId == nil else {
            errorMessage = "已有应用正在下载安装，请等它完成。"
            return
        }
        guard let url = URL(string: version.downloadURL),
              let scheme = url.scheme?.lowercased(),
              scheme == "https" || scheme == "http" else {
            errorMessage = "这个版本的下载地址不对，无法安装。"
            return
        }
        installingAppId = app.id
        downloadProgress = 0
        errorMessage = nil
        defer { installingAppId = nil }
        do {
            let tempURL = try await downloadIPA(from: url)
            defer { try? FileManager.default.removeItem(at: tempURL) }
            let result = await state.installIPA(fileURL: tempURL, device: device)
            if result == nil {
                errorMessage = state.errorMessage ?? "安装入队失败，请到队列页核对。"
                state.errorMessage = nil
            }
        } catch {
            errorMessage = (error as? LocalizedError)?.errorDescription
                ?? "下载安装包失败，请检查网络后重试。"
        }
    }

    private func downloadIPA(from url: URL) async throws -> URL {
        var request = URLRequest(url: url)
        request.timeoutInterval = 600
        let delegate = SourceDownloadDelegate { [weak self] value in
            Task { @MainActor in self?.downloadProgress = value }
        }
        let downloaded: URL
        let response: URLResponse
        do {
            (downloaded, response) = try await URLSession.shared.download(
                for: request, delegate: delegate)
        } catch {
            throw APIError.network("（\(error.localizedDescription)）")
        }
        if let http = response as? HTTPURLResponse,
           !(200..<300).contains(http.statusCode) {
            try? FileManager.default.removeItem(at: downloaded)
            throw APIError.httpStatus(http.statusCode, "安装包下载失败")
        }
        let dest = FileManager.default.temporaryDirectory
            .appendingPathComponent("source-\(UUID().uuidString).ipa")
        do {
            try FileManager.default.moveItem(at: downloaded, to: dest)
        } catch {
            throw APIError.invalidIPA("安装包下载后保存失败，请重试。")
        }
        let size = (try? FileManager.default.attributesOfItem(atPath: dest.path)[.size] as? NSNumber)?
            .int64Value ?? 0
        guard size > 0 else {
            try? FileManager.default.removeItem(at: dest)
            throw APIError.invalidIPA("下载到的安装包是空的，无法安装。")
        }
        return dest
    }
}

// MARK: - 更新比对（源刷新后与已装应用比版本）

/// 更新判断全部是纯函数式比对：源数据（`entries`）或已装列表
/// （`AppState.apps`）任一刷新，界面重算即自动更新标记，不另存状态。
///
/// 主线（「我的应用」）调用方式：
/// - 手里已有 `SourceStore`：`store.updateInfo(for: appItem)`，
///   非 nil 即有更新，`info.latestVersion` 是可更新到的版本；
/// - 没有现成 store：先 `let store = SourceStore()` 再
///   `await store.loadIfNeeded()` 拉源，然后同上（或把 store 提升到
///   入口共享，避免两页各拉一份）；
/// - 已有源数据时也可走纯静态版
///   `SourceStore.updateInfo(for: appItem, in: entries)`，
///   不依赖实例、不限主线程。
extension SourceStore {

    // MARK: 版本比较

    /// 把版本号拆成数字段：只认开头的数字点分核心，其余一律忽略。
    ///
    /// - `"1.10.2"` → `[1, 10, 2]`，`"v1.2"` → `[1, 2]`；
    /// - 非数字后缀忽略且后缀里的数字不算数：`"1.0-beta2"`、
    ///   `"1.0rc1"`、`"2.0.0+45"`、`"1.2.3 (45)"` 分别按
    ///   `1.0`、`1.0`、`2.0.0`、`1.2.3` 比（与 `AppState.compareVersion`
    ///   把后缀数字拼进段里不同，这里不会把 beta2 读成段值 2）；
    /// - 开头不是数字（`"未知版本"`、空串、nil）返回 nil，表示比不了，
    ///   调用方不得据此提示更新。
    nonisolated static func versionComponents(_ raw: String?) -> [Int]? {
        guard var text = raw?.trimmingCharacters(in: .whitespacesAndNewlines),
              !text.isEmpty else { return nil }
        // 允许 v 前缀，如 v1.2.3；单独一个 v 不算版本号。
        if text.hasPrefix("v") || text.hasPrefix("V") {
            let rest = text.dropFirst()
            guard let first = rest.first, first.isASCII, first.isNumber else {
                return nil
            }
            text = String(rest)
        }
        // 扫描「数字((.|-)数字)*」核心，碰到第一个不合格式的字符就停，
        // 后面的后缀（-beta、+构建号、空格说明等）全部忽略。连字符后
        // 是数字才算分段（如日期型 2024-01-15），是字母就是后缀。
        let characters = Array(text)
        var components: [Int] = []
        var digits = ""
        var expectDigits = true
        for index in characters.indices {
            let character = characters[index]
            if character.isASCII, character.isNumber {
                digits.append(character)
                expectDigits = false
            } else if character == "." || character == "-",
                      !expectDigits,
                      index + 1 < characters.count,
                      characters[index + 1].isASCII,
                      characters[index + 1].isNumber {
                guard let value = Int(digits) else { return nil }
                components.append(value)
                digits = ""
                expectDigits = true
            } else {
                break
            }
        }
        // 末尾是点（如 "1.2."）时最后一段为空，丢掉即可；
        // 一段数字都没有（".5"、"beta"）则比不了。
        if !digits.isEmpty {
            guard let value = Int(digits) else { return nil }
            components.append(value)
        }
        return components.isEmpty ? nil : components
    }

    /// 逐段数字比较两个版本号，缺段按 0 补（`1.0` 等于 `1.0.0`，
    /// `1.10` 大于 `1.9`）。任一版本号比不了（见 `versionComponents`）
    /// 返回 nil，调用方按「不知道有没有更新」处理，不要当成有更新。
    nonisolated static func compareVersion(
        _ lhs: String?, _ rhs: String?
    ) -> ComparisonResult? {
        guard let left = versionComponents(lhs),
              let right = versionComponents(rhs) else { return nil }
        for index in 0..<max(left.count, right.count) {
            let l = index < left.count ? left[index] : 0
            let r = index < right.count ? right[index] : 0
            if l != r { return l > r ? .orderedDescending : .orderedAscending }
        }
        return .orderedSame
    }

    /// `candidate` 是否严格比 `installed` 新；比不了或不新都返回 false，
    /// 绝不因为版本号写得怪就误报更新、更不会提示降级。
    nonisolated static func isNewerVersion(
        _ candidate: String?, than installed: String?
    ) -> Bool {
        compareVersion(candidate, installed) == .orderedDescending
    }

    // MARK: 已装匹配

    /// 源包名与已装包名是否同一个应用：相同算；签名后的包名常是
    /// 「原包名.团队号」，以原包名为前缀也算（与列表「已安装」同口径）。
    nonisolated static func bundleMatches(
        sourceBundleIdentifier: String, installedBundleId: String?
    ) -> Bool {
        let target = sourceBundleIdentifier
            .trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !target.isEmpty,
              let installed = installedBundleId?
                .trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
              !installed.isEmpty else { return false }
        return installed == target || installed.hasPrefix(target + ".")
    }

    /// 在已装列表里找源应用对应的已装记录：包名完全相同优先于
    /// 「原包名.团队号」；同类多条（多设备/多账号）取版本最高的一条，
    /// 避免某条旧记录误报更新。只想比某台设备时，调用方先把
    /// `installedApps` 按设备过滤好再传进来。
    nonisolated static func installedApp(
        forBundleIdentifier bundleIdentifier: String,
        in installedApps: [AppItem]
    ) -> AppItem? {
        let target = bundleIdentifier
            .trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !target.isEmpty else { return nil }
        let exact = installedApps.filter {
            $0.bundleId?
                .trimmingCharacters(in: .whitespacesAndNewlines)
                .lowercased() == target
        }
        let matches = exact.isEmpty
            ? installedApps.filter {
                bundleMatches(
                    sourceBundleIdentifier: target,
                    installedBundleId: $0.bundleId)
            }
            : exact
        var best: AppItem?
        for candidate in matches {
            guard let current = best else {
                best = candidate
                continue
            }
            // 版本比得了的优先于比不了的；都比得了取更高者；
            // 一样高保留先出现的一条，结果稳定。
            switch compareVersion(candidate.version, current.version) {
            case .orderedDescending:
                best = candidate
            case nil where versionComponents(current.version) == nil
                && versionComponents(candidate.version) != nil:
                best = candidate
            default:
                break
            }
        }
        return best
    }

    // MARK: 更新判断（静态版，不依赖实例）

    /// 单个源应用有没有更新：已装且源里最新版严格更新才返回结果；
    /// 没装、已是最新、任一版本号比不了都返回 nil。
    nonisolated static func updateInfo(
        for app: AltSourceApp,
        installedApps: [AppItem],
        sourceName: String? = nil
    ) -> SourceUpdateInfo? {
        guard let newest = app.newestVersion,
              let installed = installedApp(
                  forBundleIdentifier: app.bundleIdentifier,
                  in: installedApps),
              isNewerVersion(newest.version, than: installed.version)
        else { return nil }
        return SourceUpdateInfo(
            sourceApp: app, version: newest,
            installedApp: installed, sourceName: sourceName)
    }

    /// 单个已装应用在全部软件源里有没有更新（「我的应用」标记用）：
    /// 扫所有已刷新的源，同一应用多个源都有新版时取版本最高的一条，
    /// 来源写进结果的 `sourceName`。源还没刷新（`source == nil`）
    /// 的条目跳过，不误报。
    nonisolated static func updateInfo(
        for installedApp: AppItem,
        in entries: [SourceEntry]
    ) -> SourceUpdateInfo? {
        var best: SourceUpdateInfo?
        for entry in entries {
            for app in entry.source?.apps ?? [] {
                guard bundleMatches(
                    sourceBundleIdentifier: app.bundleIdentifier,
                    installedBundleId: installedApp.bundleId),
                      let candidate = updateInfo(
                          for: app, installedApps: [installedApp],
                          sourceName: entry.displayName)
                else { continue }
                if let current = best,
                   compareVersion(candidate.latestVersion, current.latestVersion)
                       != .orderedDescending {
                    continue
                }
                best = candidate
            }
        }
        return best
    }

    /// 全部有更新的已装应用（每个应用只留版本最高的一条），
    /// 顺序按源与源内应用的出现顺序。
    nonisolated static func availableUpdates(
        installedApps: [AppItem],
        in entries: [SourceEntry]
    ) -> [SourceUpdateInfo] {
        var result: [SourceUpdateInfo] = []
        for entry in entries {
            for app in entry.source?.apps ?? [] {
                guard let candidate = updateInfo(
                    for: app, installedApps: installedApps,
                    sourceName: entry.displayName)
                else { continue }
                if let index = result.firstIndex(where: {
                    $0.installedApp.id == candidate.installedApp.id
                        && $0.sourceApp.bundleIdentifier.lowercased()
                            == candidate.sourceApp.bundleIdentifier.lowercased()
                }) {
                    if compareVersion(
                        candidate.latestVersion,
                        result[index].latestVersion) == .orderedDescending {
                        result[index] = candidate
                    }
                } else {
                    result.append(candidate)
                }
            }
        }
        return result
    }

    // MARK: 更新判断（实例版，用本 store 已刷新的源数据）

    /// 源列表/详情用：这个源应用相对已装列表有没有更新。
    func updateInfo(
        for app: AltSourceApp, installedApps: [AppItem]
    ) -> SourceUpdateInfo? {
        let sourceName = entries.first {
            $0.source?.apps.contains(app) == true
        }?.displayName
        return Self.updateInfo(
            for: app, installedApps: installedApps, sourceName: sourceName)
    }

    /// 源列表打「有更新」标记用。
    func hasUpdate(for app: AltSourceApp, installedApps: [AppItem]) -> Bool {
        updateInfo(for: app, installedApps: installedApps) != nil
    }

    /// 「我的应用」用：这个已装应用在本 store 的源里有没有更新。
    /// 调用前须保证源已刷新（`loadIfNeeded()` / `refreshAll()`），
    /// 没拉到源数据时返回 nil，不误报。
    func updateInfo(for installedApp: AppItem) -> SourceUpdateInfo? {
        Self.updateInfo(for: installedApp, in: entries)
    }

    /// 全部有更新的已装应用，口径同静态版。
    func availableUpdates(installedApps: [AppItem]) -> [SourceUpdateInfo] {
        Self.availableUpdates(installedApps: installedApps, in: entries)
    }
}

private final class SourceDownloadDelegate: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    private let onProgress: @Sendable (Double) -> Void
    init(onProgress: @escaping @Sendable (Double) -> Void) { self.onProgress = onProgress }
    func urlSession(
        _ session: URLSession, task: URLSessionTask,
        didWriteData bytesWritten: Int64,
        totalBytesWritten: Int64, totalBytesExpectedToWrite: Int64
    ) {
        guard totalBytesExpectedToWrite > 0 else { return }
        onProgress(min(max(
            Double(totalBytesWritten) / Double(totalBytesExpectedToWrite), 0), 1))
    }
}
