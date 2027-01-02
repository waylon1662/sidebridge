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
