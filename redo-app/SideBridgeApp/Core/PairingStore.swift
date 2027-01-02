import Foundation

// MARK: - 配对种类与状态

enum PairingKind: String, CaseIterable {
    case lockdown
    case rppairing

    var displayName: String {
        switch self {
        case .lockdown: return "lockdown 配对"
        case .rppairing: return "RemotePairing 配对"
        }
    }
}

enum PairingStatus: Equatable {
    /// 两份都在。
    case ready
    /// 只找到其中一份，缺的那份列出来。
    case partial(missing: [PairingKind])
    /// 一份都没有。
    case missing

    var message: String {
        switch self {
        case .ready:
            return "双配对齐全。"
        case .partial(let missing):
            let names = missing.map(\.displayName).joined(separator: "、")
            return "配对不全，还缺\(names)。请把配对文件放到应用的 Documents 目录后再打开。"
        case .missing:
            return "还没找到配对文件。请先用签名助手导出双配对，再放到应用的 Documents 目录。"
        }
    }
}

struct PairingFile: Equatable {
    let kind: PairingKind
    let url: URL
    var fileName: String { url.lastPathComponent }
}

// MARK: - 配对存储

/// 读应用 Documents 目录里的双配对（lockdown + rppairing）。
///
/// 约定（最小版）：
/// - 首次打开只扫描目录、汇报状态：不弹文件选择器、不要求登录、不联网。
/// - 文件由签名助手导出后放入 Documents（文件共享 / 隔空投送到本应用均可），
///   本类只认文件名里带 `lockdown` / `rppairing` 的文件，大小写不敏感，
///   扩展名不限（.plist / .mobiledevicepairing 等都认）。
/// - 配对含私钥：内容只在真正需要时才读进内存，不打印、不上传、不进日志。
final class PairingStore {
    private let fileManager: FileManager
    private let documentsURL: URL?

    /// 最近一次扫描找到的配对文件（每种至多一份，取修改时间最新的一份）。
    private(set) var files: [PairingKind: PairingFile] = [:]

    /// - Parameter documentsURL: 测试或预览时可注入；默认取应用 Documents 目录。
    init(fileManager: FileManager = .default, documentsURL: URL? = nil) {
        self.fileManager = fileManager
        self.documentsURL = documentsURL
            ?? fileManager.urls(for: .documentDirectory, in: .userDomainMask).first
        // 首次打开只扫描，不选文件、不登录。
        refresh()
    }

    var status: PairingStatus {
        let missing = PairingKind.allCases.filter { files[$0] == nil }
        if missing.isEmpty { return .ready }
        if missing.count == PairingKind.allCases.count { return .missing }
        return .partial(missing: missing)
    }

    var isReady: Bool { status == .ready }

    /// 重新扫描 Documents（含一层子目录，方便整文件夹放进来）。
    @discardableResult
    func refresh() -> PairingStatus {
        files = scan()
        return status
    }

    /// 按需读某份配对的内容。找不到或读不了抛中文错误。
    func data(for kind: PairingKind) throws -> Data {
        guard let file = files[kind] ?? scan()[kind] else {
            throw PairingError.notFound(kind)
        }
        do {
            return try Data(contentsOf: file.url)
        } catch {
            throw PairingError.unreadable(kind)
        }
    }

    /// 解析 lockdown 配对记录（直连 StartSession + TLS 客户端证书要用）。
    /// 字段不全或格式不对抛中文错误，绝不拿残缺配对去试连接。
    func lockdownRecord() throws -> LockdownPairingRecord {
        try LockdownPairingRecord.parse(data: data(for: .lockdown))
    }

    // rppairing 配对不在这里解析：它的格式由 minimuxer 库消费
    // （旧工程里是把整份文件路径交给 minimuxer 的 start 接口），
    // 新工程还没接 minimuxer，自研解析没有消费方，先只做存在性扫描。

    // MARK: 扫描

    private func scan() -> [PairingKind: PairingFile] {
        guard let documentsURL else { return [:] }
        var candidates: [PairingKind: [(url: URL, modified: Date)]] = [:]

        let urls = collectFiles(in: documentsURL, depth: 1)
        for url in urls {
            guard let kind = Self.classify(fileName: url.lastPathComponent) else { continue }
            let modified = (try? url.resourceValues(forKeys: [.contentModificationDateKey]))?
                .contentModificationDate ?? .distantPast
            candidates[kind, default: []].append((url, modified))
        }

        var result: [PairingKind: PairingFile] = [:]
        for (kind, list) in candidates {
            if let newest = list.max(by: { $0.modified < $1.modified }) {
                result[kind] = PairingFile(kind: kind, url: newest.url)
            }
        }
        return result
    }

    private func collectFiles(in directory: URL, depth: Int) -> [URL] {
        guard let entries = try? fileManager.contentsOfDirectory(
            at: directory,
            includingPropertiesForKeys: [.isDirectoryKey, .contentModificationDateKey],
            options: [.skipsHiddenFiles]
        ) else { return [] }

        var result: [URL] = []
        for entry in entries {
            let isDirectory = (try? entry.resourceValues(forKeys: [.isDirectoryKey]))?.isDirectory ?? false
            if isDirectory {
                if depth > 0 {
                    result += collectFiles(in: entry, depth: depth - 1)
                }
            } else {
                result.append(entry)
            }
        }
        return result
    }

    /// 按文件名认种类。先认 rppairing，避免名字里同时带 pairing 时误判；
    /// 只带 pairing、认不出种类的文件不猜，忽略掉。
    static func classify(fileName: String) -> PairingKind? {
        let name = fileName.lowercased()
        // 助手注入的文件名是 PairingFile_RemoteRP.plist，必须认 remoterp。
        if name.contains("rppairing") || name.contains("remote_pairing") || name.contains("remotepairing") || name.contains("remoterp") {
            return .rppairing
        }
        if name.contains("lockdown") {
            return .lockdown
        }
        return nil
    }
}

// MARK: - lockdown 配对记录

/// Classic lockdown 配对记录里直连需要的字段。
/// 证书/私钥在文件里是 PEM 文本（Data 形式），这里原样保留，
/// 转 DER、组 TLS 身份在 Transport.swift 里做。
/// 含私钥：不要打印、不要进日志、不要上传。
struct LockdownPairingRecord {
    let udid: String
    let hostID: String
    let systemBUID: String
    let hostCertificate: Data
    let hostPrivateKey: Data
    /// 对端证书（Root/Device）的 DER 形式，TLS 握手时钉住校验，
    /// 防止连到冒充 lockdownd 的服务。至少要有一份。
    let peerCertificatesDER: [Data]

    /// 单个字段的大小上限，挡住把别的文件误当配对塞进来。
    private static let maxFieldBytes = 64 * 1024

    static func parse(data: Data) throws -> LockdownPairingRecord {
        func malformed(_ detail: String) -> PairingError {
            .malformed(.lockdown, detail)
        }
        guard data.count <= 1024 * 1024 else {
            throw malformed("文件过大，不像配对文件")
        }
        guard let plist = try? PropertyListSerialization.propertyList(
                from: data, options: [], format: nil),
              let dict = plist as? [String: Any] else {
            throw malformed("不是 plist 字典")
        }
        func stringField(_ key: String) throws -> String {
            guard let value = dict[key] as? String,
                  !value.isEmpty, value.count <= 128 else {
                throw malformed("缺字段 \(key) 或字段异常")
            }
            return value
        }
        func dataField(_ key: String) throws -> Data {
            guard let value = dict[key] as? Data,
                  !value.isEmpty, value.count <= maxFieldBytes else {
                throw malformed("缺字段 \(key) 或字段异常")
            }
            return value
        }
        let peerDERs = ["RootCertificate", "DeviceCertificate"]
            .compactMap { dict[$0] as? Data }
            .filter { !$0.isEmpty && $0.count <= maxFieldBytes }
            .map { Self.derData(fromPEMOrDER: $0) }
            .filter { !$0.isEmpty }
        guard !peerDERs.isEmpty else {
            throw malformed("缺对端证书（RootCertificate/DeviceCertificate），无法校验 TLS 对端")
        }
        return LockdownPairingRecord(
            udid: try stringField("UDID"),
            hostID: try stringField("HostID"),
            systemBUID: try stringField("SystemBUID"),
            hostCertificate: try dataField("HostCertificate"),
            hostPrivateKey: try dataField("HostPrivateKey"),
            peerCertificatesDER: peerDERs
        )
    }

    /// PEM 文本转 DER；本来就是 DER 的原样返回。解不出返回空 Data。
    static func derData(fromPEMOrDER data: Data) -> Data {
        guard let text = String(data: data, encoding: .utf8),
              text.contains("-----BEGIN") else {
            return data
        }
        let base64 = text
            .components(separatedBy: .newlines)
            .filter { !$0.hasPrefix("-----") && !$0.isEmpty }
            .joined()
        return Data(base64Encoded: base64) ?? Data()
    }

    /// 私钥 DER 归一成 PKCS#1（SecKeyCreateWithData 对 RSA 私钥要这个形式）。
    /// 配对文件里常见 PKCS#8 包装：SEQUENCE { version, algorithm, OCTET STRING }，
    /// 取出 OCTET STRING 内容；本来就是 PKCS#1（第二个元素是 INTEGER）则原样返回。
    /// 解析不顺时原样返回，交给 SecKeyCreateWithData 报错，不在这里猜。
    static func pkcs1Data(fromPrivateKeyDER der: Data) -> Data {
        let bytes = [UInt8](der)
        var index = 0

        func readLength() -> Int? {
            guard index < bytes.count else { return nil }
            let first = bytes[index]
            index += 1
            if first < 0x80 { return Int(first) }
            let count = Int(first & 0x7F)
            guard count > 0, count <= 4, index + count <= bytes.count else { return nil }
            var length = 0
            for _ in 0..<count {
                length = (length << 8) | Int(bytes[index])
                index += 1
            }
            return length
        }
        func skipElement() -> Bool {
            guard index < bytes.count else { return false }
            index += 1 // tag
            guard let length = readLength() else { return false }
            index += length
            return index <= bytes.count
        }

        guard index < bytes.count, bytes[index] == 0x30 else { return der }
        index += 1
        guard readLength() != nil else { return der }
        // 第一个元素是 version INTEGER，跳过。
        guard skipElement(), index < bytes.count else { return der }
        if bytes[index] == 0x02 { return der } // PKCS#1：后面直接是 modulus
        // PKCS#8：第二个元素是 algorithm SEQUENCE，跳过后应是 OCTET STRING。
        guard skipElement(), index < bytes.count, bytes[index] == 0x04 else { return der }
        index += 1
        guard let length = readLength(), index + length <= bytes.count else { return der }
        return Data(bytes[index..<(index + length)])
    }
}

// MARK: - 错误（全中文文案）

enum PairingError: LocalizedError {
    case notFound(PairingKind)
    case unreadable(PairingKind)
    case malformed(PairingKind, String)

    var errorDescription: String? {
        switch self {
        case .notFound(let kind):
            return "没找到\(kind.displayName)文件，请把双配对放到应用的 Documents 目录后再试。"
        case .unreadable(let kind):
            return "\(kind.displayName)文件读不了，文件可能已损坏，请重新导出一份再放进来。"
        case .malformed(let kind, let detail):
            return "\(kind.displayName)文件格式不对（\(detail)），请重新导出一份再放进来。"
        }
    }
}
