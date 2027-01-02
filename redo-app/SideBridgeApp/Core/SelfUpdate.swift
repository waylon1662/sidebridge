import Foundation
import CryptoKit

/// 手机端自更新信息：来自 GitHub `nightly-redo` 发布。
///
/// 构建号口径：云端构建把 `github.run_number` 写进
/// `CFBundleVersion`（见 .github/workflows/redo-app-build.yml），
/// 发布说明里同时写了 `commit <sha>，run <构建号>`。
/// 营销版本一直是 1.0.0，不拿它比新旧，只比构建号。
/// 服务器（SignBridge）版本与手机版无关，检查更新不再查服务器。
struct SelfUpdateInfo: Equatable {
    /// 新版构建号（发布说明里的 run）。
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
    /// 本机构建号（CFBundleVersion）。读不到按 0 处理，
    /// 这样只要发布里有构建号就会提示更新，不假报已最新。
    static var localBuild: Int {
        let raw = Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? ""
        return Int(raw.filter(\.isNumber)) ?? 0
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
        guard let build = Self.parseRunNumber(body) else {
            throw APIError.invalidIPA("检查更新失败：发布说明里没有构建号，无法判断新旧，请稍后再试。")
        }
        let digest = asset.digest.flatMap { value -> String? in
            let hex = value.hasPrefix("sha256:") ? String(value.dropFirst(7)) : value
            return hex.count == 64 ? hex.lowercased() : nil
        }
        return SelfUpdateInfo(
            build: build,
            commit: Self.parseCommit(body),
            downloadURL: downloadURL,
            size: asset.size,
            sha256: digest
        )
    }

    /// 发布说明形如「…commit <40位sha>，run <构建号>。」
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
