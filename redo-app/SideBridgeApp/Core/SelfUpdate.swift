import Foundation
import CryptoKit

/// 手机端自更新信息：来自 GitHub `nightly-redo` 发布。
///
/// 版本口径：对外只认版本号（MARKETING_VERSION，如 1.0.1，
/// 每次发版递增，界面只显示版本号）。云端构建把版本号写进
/// `CFBundleShortVersionString`，同时把 `github.run_number`
/// 写进 `CFBundleVersion` 作内部单调递增构建标识防降级
/// （见 .github/workflows/redo-app-build.yml），界面不显示构建号。
/// 发布说明同时写 `版本号 <版本>，commit <sha>，run <构建号>`：
/// 新版按版本号比新旧；已装的旧版（1.0.0 构建6）只认 run，
/// 保留 run 字段它才能识别并更新到新版，不会误判或降级。
/// 服务器（SignBridge）版本与手机版无关，检查更新不再查服务器。
struct SelfUpdateInfo: Equatable {
    /// 新版版本号（发布说明里的「版本号」，如 1.0.1）；
    /// 旧格式发布说明没有这一项时为 nil，改按构建号比新旧。
    var version: String?
    /// 新版内部构建标识（发布说明里的 run，单调递增）。
    /// 只作同版本重建的次序与防降级、兼容旧版，界面不显示。
    var build: Int
    /// 新版提交号（发布说明里的 commit，可能缺失）。
    var commit: String?
    /// 无签名 IPA 下载地址（发布资产 SideBridge-redo.ipa）。
    var downloadURL: URL
    /// 资产大小（字节，可能缺失）。
    var size: Int64?
    /// 资产 sha256（GitHub digest，可能缺失）；有就下载后校验。
    var sha256: String?

    var sizeText: String? {
        size.map { ByteCountFormatter.string(fromByteCount: $0, countStyle: .file) }
    }
}

enum SelfUpdater {
    /// 本机版本号（CFBundleShortVersionString，如 1.0.1）；
    /// 读不到为空串，比较时改按内部构建标识比，不假报已最新。
    static var localVersion: String {
        Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? ""
    }

    /// 本机内部构建标识（CFBundleVersion）。读不到按 0 处理。
    /// 只作次序与防降级用，界面不显示。
    static var localBuild: Int {
        let raw = Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? ""
        return Int(raw.filter(\.isNumber)) ?? 0
    }

    /// 发布版与本机比新旧：版本号优先（语义版本逐段数字比，
    /// 如 1.0.10 > 1.0.9、1.0 等于 1.0.0）；版本号相同再比
    /// 内部构建标识，抓住同版本重建、也防降级提示。
    /// 旧格式发布说明没有版本号（或本机版本号读不到）时，
    /// 退回只比构建标识——旧发布都是 1.0.0 时代的包，
    /// 构建标识比本机小就不会提示，装了新版的手机不会被
    /// 旧发布拉回去降级。返回 .orderedDescending 表示发布版更新。
    static func compareToLocal(_ info: SelfUpdateInfo) -> ComparisonResult {
        if let version = info.version,
           let result = compareVersions(version, localVersion),
           result != .orderedSame {
            return result
        }
        if info.build == localBuild { return .orderedSame }
        return info.build > localBuild ? .orderedDescending : .orderedAscending
    }

    /// 逐段数字比较两个版本号；任一不是合法版本号返回 nil。
    static func compareVersions(
        _ lhs: String, _ rhs: String
    ) -> ComparisonResult? {
        guard let left = versionComponents(lhs),
              let right = versionComponents(rhs) else { return nil }
        for index in 0..<max(left.count, right.count) {
            let l = index < left.count ? left[index] : 0
            let r = index < right.count ? right[index] : 0
            if l != r {
                return l > r ? .orderedDescending : .orderedAscending
            }
        }
        return .orderedSame
    }

    /// 合法版本号：1~3 段纯数字，如 1.0.1；其余返回 nil。
    static func versionComponents(_ version: String) -> [Int]? {
        let parts = version.split(separator: ".", omittingEmptySubsequences: false)
        guard (1...3).contains(parts.count) else { return nil }
        var components: [Int] = []
        for part in parts {
            guard !part.isEmpty, part.allSatisfy(\.isNumber),
                  let value = Int(part) else { return nil }
            components.append(value)
        }
        return components
    }

    private static let releaseAPIURL = URL(
        string: "https://api.github.com/repos/waylon1662/sidebridge/releases/tags/nightly-redo"
    )!

    private struct Release: Decodable {
        var body: String?
        var assets: [Asset]
        struct Asset: Decodable {
            var name: String
            var size: Int64?
            var digest: String?
            var browserDownloadURL: String
            enum CodingKeys: String, CodingKey {
                case name, size, digest
                case browserDownloadURL = "browser_download_url"
            }
        }
    }

    /// 拉最新发布信息。拉不到/解析不了就抛中文错误，
    /// 不拿旧缓存冒充刚查过。
    static func fetchLatest() async throws -> SelfUpdateInfo {
        var request = URLRequest(url: releaseAPIURL)
        request.timeoutInterval = 30
        request.setValue("application/vnd.github+json", forHTTPHeaderField: "Accept")
        request.setValue("SideBridge", forHTTPHeaderField: "User-Agent")
        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await URLSession.shared.data(for: request)
        } catch {
            throw APIError.invalidIPA(
                "检查更新失败：连不上发布服务器，请检查网络后重试。（\(error.localizedDescription)）"
            )
        }
        if let http = response as? HTTPURLResponse,
           !(200..<300).contains(http.statusCode) {
            throw APIError.invalidIPA(
                "检查更新失败：发布服务器返回错误（\(http.statusCode)），请稍后再试。"
            )
        }
        let release: Release
        do {
            release = try JSONDecoder().decode(Release.self, from: data)
        } catch {
            throw APIError.invalidIPA("检查更新失败：发布信息看不懂，请稍后再试。")
        }
        guard let asset = release.assets.first(where: { $0.name == "SideBridge-redo.ipa" }),
              let downloadURL = URL(string: asset.browserDownloadURL),
              downloadURL.scheme?.lowercased() == "https" else {
            throw APIError.invalidIPA("检查更新失败：最新发布里没有手机安装包，请稍后再试。")
        }
        let body = release.body ?? ""
        // 构建标识必须有：同版本次序、防降级与旧版兼容都靠它；
        // 版本号旧格式发布说明没有，缺了不报错，比较时退回构建标识。
        guard let build = Self.parseRunNumber(body) else {
            throw APIError.invalidIPA("检查更新失败：发布信息不完整，无法判断新旧，请稍后再试。")
        }
        let digest = asset.digest.flatMap { value -> String? in
            let hex = value.hasPrefix("sha256:") ? String(value.dropFirst(7)) : value
            return hex.count == 64 ? hex.lowercased() : nil
        }
        return SelfUpdateInfo(
            version: Self.parseVersion(body),
            build: build,
            commit: Self.parseCommit(body),
            downloadURL: downloadURL,
            size: asset.size,
            sha256: digest
        )
    }

    /// 发布说明形如「…版本号 1.0.1，commit <40位sha>，run <构建号>。」
    /// 旧格式没有版本号返回 nil；写了但不是合法版本号也按没有处理，
    /// 比较时退回构建标识，不拿怪字符串比新旧。
    static func parseVersion(_ body: String) -> String? {
        let pattern = #"(?:版本号|version)\s*[:：]?\s*v?(\d+(?:\.\d+){1,2})"#
        guard let regex = try? NSRegularExpression(
                pattern: pattern, options: [.caseInsensitive]),
              let match = regex.firstMatch(
                in: body, range: NSRange(body.startIndex..., in: body)),
              match.numberOfRanges > 1,
              let range = Range(match.range(at: 1), in: body)
        else { return nil }
        let version = String(body[range])
        return versionComponents(version) == nil ? nil : version
    }

    static func parseRunNumber(_ body: String) -> Int? {
        guard let range = body.range(of: #"run\s+(\d+)"#, options: .regularExpression)
        else { return nil }
        return Int(body[range].filter(\.isNumber))
    }

    static func parseCommit(_ body: String) -> String? {
        guard let range = body.range(
            of: #"commit\s+([0-9a-fA-F]{40})"#, options: .regularExpression
        ) else { return nil }
        return String(body[range].suffix(40)).lowercased()
    }

    /// 下载新版无签名 IPA 到临时文件（真实进度），下载后按
    /// 大小与 sha256 校验；对不上就删掉报错，不拿坏包去签名。
    static func download(
        _ info: SelfUpdateInfo,
        onProgress: @escaping @Sendable (Double) -> Void
    ) async throws -> URL {
        var request = URLRequest(url: info.downloadURL)
        request.timeoutInterval = 600
        request.setValue("SideBridge", forHTTPHeaderField: "User-Agent")
        let delegate = SelfUpdateDownloadDelegate(onProgress: onProgress)
        let downloaded: URL
        let response: URLResponse
        do {
            (downloaded, response) = try await URLSession.shared.download(
                for: request, delegate: delegate)
        } catch {
            throw APIError.invalidIPA(
                "下载新版失败，请检查网络后重试。（\(error.localizedDescription)）"
            )
        }
        if let http = response as? HTTPURLResponse,
           !(200..<300).contains(http.statusCode) {
            try? FileManager.default.removeItem(at: downloaded)
            throw APIError.invalidIPA("下载新版失败：发布服务器返回错误（\(http.statusCode)）。")
        }
        let dest = FileManager.default.temporaryDirectory
            .appendingPathComponent("sidebridge-update-\(info.build)-\(UUID().uuidString).ipa")
        do {
            try FileManager.default.moveItem(at: downloaded, to: dest)
        } catch {
            try? FileManager.default.removeItem(at: downloaded)
            throw APIError.invalidIPA("新版下载后保存失败，请重试。")
        }
        do {
            try verify(fileURL: dest, info: info)
        } catch {
            try? FileManager.default.removeItem(at: dest)
            throw error
        }
        return dest
    }

    private static func verify(fileURL: URL, info: SelfUpdateInfo) throws {
        let size = (try? FileManager.default.attributesOfItem(atPath: fileURL.path)[.size]
            as? NSNumber)?.int64Value ?? 0
        guard size > 0 else {
            throw APIError.invalidIPA("下载到的新版安装包是空的，已丢弃，请重试。")
        }
        if let expected = info.size, expected > 0, size != expected {
            throw APIError.invalidIPA("新版安装包大小对不上（下载不完整），已丢弃，请重试。")
        }
        guard let expectedHash = info.sha256 else { return }
        let data: Data
        do {
            data = try Data(contentsOf: fileURL)
        } catch {
            throw APIError.invalidIPA("新版安装包读不出来，已丢弃，请重试。")
        }
        let actual = SHA256.hash(data: data)
            .map { String(format: "%02x", $0) }.joined()
        guard actual == expectedHash else {
            throw APIError.invalidIPA("新版安装包校验对不上，已丢弃，请重试。")
        }
    }
}

private final class SelfUpdateDownloadDelegate: NSObject, URLSessionTaskDelegate,
    @unchecked Sendable {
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
