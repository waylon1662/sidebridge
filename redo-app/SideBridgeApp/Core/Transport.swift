import Foundation
import Network
import Darwin
import Security

// MARK: - 现状与卡点（2027-01-02 并行任务 B）
//
// 直连（62078）：本文件自有代码实现完整最小握手——
//   接口枚举 + 双栈 socket 绑 lo0 连本机 lockdownd（沙盒拦截 127.0.0.1:62078
//   的绕法，手法来自旧工程 DirectLockdownClient 的记录，代码为本文件重写）、
//   plist 帧（4 字节大端长度 + XML plist）、QueryType 探活、
//   StartSession（HostID/SystemBUID）+ TLS 客户端证书升级 + 对端证书钉住校验、
//   GetValue UniqueDeviceID 与配对记录 UDID 核对。任一步失败抛中文错误，
//   不假装连上。前提：iOS 26.4+/27（旧工程记录，未真机验证）、
//   有 Wi-Fi/个人热点 IPv4 接口（纯蜂窝不行）、Documents 里有 lockdown 配对。
//
// 回环（49152）：本文件实现 usbmuxd 协议客户端（ListDevices → Connect 62078
//   → QueryType 核对），连的是「已经在听 49152 的 minimuxer」。
//   minimuxer 本体未内嵌（AGPL+需回环VPN），回环走已在听49152的服务，卡点确切如下，缺一不可：
//   1. 库：旧工程以本地 SPM 包接 Dependencies/minimuxer（子模块，develop 分支），
//      参考副本里该子模块是空目录、没取源码；新工程要接必须改 project.yml
//      加 packages + dependencies（本任务不许改 project.yml），
//      且 minimuxer/SideStore 是 AGPL，与「代码自有」原则冲突，
//      接之前要先定许可取舍，不能直接抄。
//   2. 隧道：minimuxer 靠 WireGuard 回环 VPN 把流量送回本机 lockdownd
//      （旧工程 em_proxy + 用户导入 WireGuard 配置，主 app 无自有
//      packet-tunnel 扩展/entitlement）；新工程缺配置生成/导入流程。
//   3. 配对：启动 minimuxer 要把 rppairing 配对文件喂给它的 start 接口，
//      PairingStore 目前只做存在性扫描、未解析 rppairing。
//   在这三样补齐前，49152 没人听时回环 connect 如实报错，不假成功。
//
// 两条通道都未经真机验证；直连的接口技巧与回环的 usbmux 方言
// （尤其 minimuxer 对 Connect/PortNumber 的具体接受形式）都要真机实测。

// MARK: - 错误（全中文文案）

enum TransportError: LocalizedError {
    case notAvailable(String)
    case notImplemented(String)
    case connectionFailed(String)
    case timeout(String)
    case notConnected(String)
    case protocolError(String)
    case tlsFailed(String)
    case pairingMissing(String)

    var errorDescription: String? {
        switch self {
        case .notAvailable(let detail):
            return "设备连接不可用：\(detail)"
        case .notImplemented(let detail):
            return "这个功能还没接好：\(detail)"
        case .connectionFailed(let detail):
            return "连接设备失败：\(detail)"
        case .timeout(let detail):
            return "连接设备超时：\(detail)"
        case .notConnected(let detail):
            return "还没连上设备：\(detail)"
        case .protocolError(let detail):
            return "设备协议错误：\(detail)"
        case .tlsFailed(let detail):
            return "设备 TLS 握手失败：\(detail)"
        case .pairingMissing(let detail):
            return "配对文件不可用：\(detail)"
        }
    }
}

// MARK: - 协议抽象

/// 一条到设备的传输通道。
/// - probe：真实探活（直连走 QueryType 握手，回环走 TCP）。
/// - connect：建立并验证会话（直连完成 StartSession+TLS+UDID 核对；
///   回环完成 usbmux Connect+QueryType 核对），失败抛中文错误。
/// - send/receive：已建立会话上的原始字节流。直连会话是 TLS 加密的
///   lockdown 流，回环是 usbmux 转发的 lockdown 流；
///   上层发 plist 帧时自己组帧，或用直连的 requestPlist。
protocol DeviceTransport: AnyObject {
    var mode: TransportMode { get }
    var displayName: String { get }
    var host: String { get }
    var port: UInt16 { get }

    func probe(timeout: TimeInterval) async -> Bool
    func connect() async throws
    func send(_ data: Data) async throws
    func receive() async throws -> Data
    func disconnect()
}

extension DeviceTransport {
    /// 用 Network 框架做一次真实 TCP 探活，成功/失败/超时都如实返回。
    func tcpProbe(timeout: TimeInterval) async -> Bool {
        guard let nwPort = NWEndpoint.Port(rawValue: port) else { return false }
        let connection = NWConnection(host: NWEndpoint.Host(host), port: nwPort, using: .tcp)
        return await withCheckedContinuation { continuation in
            let lock = NSLock()
            var finished = false
            let finish: (Bool) -> Void = { result in
                lock.lock()
                guard !finished else { lock.unlock(); return }
                finished = true
                lock.unlock()
                connection.cancel()
                continuation.resume(returning: result)
            }
            connection.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    finish(true)
                case .failed, .cancelled:
                    finish(false)
                default:
                    break
                }
            }
            connection.start(queue: .global(qos: .userInitiated))
            DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + timeout) {
                finish(false)
            }
        }
    }
}

// MARK: - 原始 socket（可选 TLS 升级）

/// SecureTransport 回调拿 fd 的盒子，生命周期由 RawSocket 持有。
private final class SSLIOBox {
    var fd: Int32
    init(fd: Int32) { self.fd = fd }
}

private func sslReadCallback(
    _ connection: SSLConnectionRef,
    _ data: UnsafeMutableRawPointer,
    _ dataLength: UnsafeMutablePointer<Int>
) -> OSStatus {
    let box = Unmanaged<SSLIOBox>.fromOpaque(connection).takeUnretainedValue()
    let requested = dataLength.pointee
    guard requested > 0 else { return errSecSuccess }
    let received = Darwin.recv(box.fd, data, requested, 0)
    if received > 0 {
        dataLength.pointee = received
        return received == requested ? errSecSuccess : errSSLWouldBlock
    }
    dataLength.pointee = 0
    if received == 0 { return errSSLClosedGraceful }
    if errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR {
        return errSSLWouldBlock
    }
    return errSSLClosedAbort
}

private func sslWriteCallback(
    _ connection: SSLConnectionRef,
    _ data: UnsafeRawPointer,
    _ dataLength: UnsafeMutablePointer<Int>
) -> OSStatus {
    let box = Unmanaged<SSLIOBox>.fromOpaque(connection).takeUnretainedValue()
    let requested = dataLength.pointee
    guard requested > 0 else { return errSecSuccess }
    let sent = Darwin.send(box.fd, data, requested, 0)
    if sent > 0 {
        dataLength.pointee = sent
        return sent == requested ? errSecSuccess : errSSLWouldBlock
    }
    dataLength.pointee = 0
    if errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR {
        return errSSLWouldBlock
    }
    return errSSLClosedAbort
}

/// 一条 TCP 连接，阻塞式收发（调用方放串行队列），可选升级 TLS。
/// WouldBlock 一律 poll 等待 + 无进展总截止，超时单独报 .timeout。
final class RawSocket {
    private var fd: Int32
    private var sslContext: SSLContext?
    private var ioBox: SSLIOBox?
    private var timeoutSeconds: TimeInterval = 15
    private let stateLock = NSLock()
    private var closed = false

    init(fd: Int32) {
        self.fd = fd
        var noSigPipe: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe,
                   socklen_t(MemoryLayout<Int32>.size))
    }

    deinit { close() }

    func setTimeout(seconds: TimeInterval) {
        timeoutSeconds = min(max(1, seconds), 3600)
        stateLock.lock()
        let currentFD = fd
        stateLock.unlock()
        guard currentFD >= 0 else { return }
        var tv = timeval(tv_sec: Int(timeoutSeconds), tv_usec: 0)
        setsockopt(currentFD, SOL_SOCKET, SO_RCVTIMEO, &tv,
                   socklen_t(MemoryLayout<timeval>.size))
        setsockopt(currentFD, SOL_SOCKET, SO_SNDTIMEO, &tv,
                   socklen_t(MemoryLayout<timeval>.size))
    }

    /// shutdown 唤醒阻塞中的收发；真正 close 由持有方随后做。
    func cancel() {
        stateLock.lock()
        if !closed, fd >= 0 {
            Darwin.shutdown(fd, SHUT_RDWR)
        }
        stateLock.unlock()
    }

    func close() {
        stateLock.lock()
        if closed {
            stateLock.unlock()
            return
        }
        closed = true
        let context = sslContext
        sslContext = nil
        let currentFD = fd
        fd = -1
        ioBox?.fd = -1
        stateLock.unlock()
        if let context {
            SSLClose(context)
        }
        if currentFD >= 0 {
            Darwin.close(currentFD)
        }
        ioBox = nil
    }

    private var isClosed: Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return closed
    }

    private func waitReady(events: Int16, deadline: Date, label: String) throws {
        while true {
            if isClosed {
                throw TransportError.connectionFailed("连接已关闭（\(label)）")
            }
            let remaining = deadline.timeIntervalSinceNow
            guard remaining > 0 else {
                throw TransportError.timeout("\(label) \(Int(timeoutSeconds)) 秒无进展")
            }
            stateLock.lock()
            let currentFD = fd
            stateLock.unlock()
            guard currentFD >= 0 else {
                throw TransportError.connectionFailed("连接已关闭（\(label)）")
            }
            var descriptor = pollfd(fd: currentFD, events: events, revents: 0)
            let sliceMs = Int32(min(remaining, 0.5) * 1000)
            let polled = poll(&descriptor, 1, max(1, sliceMs))
            if polled > 0 {
                let badEvents = Int16(POLLERR | POLLHUP | POLLNVAL)
                if descriptor.revents & badEvents != 0,
                   descriptor.revents & events == 0 {
                    throw TransportError.connectionFailed("连接被对方关闭（\(label)）")
                }
                return
            }
            if polled < 0, errno != EINTR {
                throw TransportError.connectionFailed("等待连接就绪失败 errno=\(errno)（\(label)）")
            }
        }
    }

    func writeAll(_ data: Data) throws {
        if data.isEmpty { return }
        var deadline = Date().addingTimeInterval(timeoutSeconds)
        var offset = 0
        while offset < data.count {
            if isClosed {
                throw TransportError.connectionFailed("连接已关闭（发送）")
            }
            let chunk = data.subdata(in: offset..<data.count)
            let written: Int
            if let sslContext {
                var processed = 0
                let status = chunk.withUnsafeBytes { raw -> OSStatus in
                    guard let base = raw.baseAddress else { return errSecSuccess }
                    return SSLWrite(sslContext, base, chunk.count, &processed)
                }
                if processed > 0 {
                    offset += processed
                    deadline = Date().addingTimeInterval(timeoutSeconds)
                }
                if status == errSecSuccess, processed > 0 { continue }
                if status == errSSLWouldBlock || (status == errSecSuccess && processed == 0) {
                    try waitReady(events: Int16(POLLIN | POLLOUT),
                                  deadline: deadline, label: "TLS 发送")
                    continue
                }
                throw TransportError.tlsFailed("TLS 写入失败（OSStatus \(status)）")
            } else {
                stateLock.lock()
                let currentFD = fd
                stateLock.unlock()
                guard currentFD >= 0 else {
                    throw TransportError.connectionFailed("连接已关闭（发送）")
                }
                written = chunk.withUnsafeBytes { raw -> Int in
                    guard let base = raw.baseAddress else { return 0 }
                    return Darwin.send(currentFD, base, chunk.count, 0)
                }
                if written > 0 {
                    offset += written
                    deadline = Date().addingTimeInterval(timeoutSeconds)
                    continue
                }
                if errno == EINTR { continue }
                if errno == EAGAIN || errno == EWOULDBLOCK {
                    try waitReady(events: Int16(POLLOUT),
                                  deadline: deadline, label: "发送")
                    continue
                }
                throw TransportError.connectionFailed("发送失败 errno=\(errno)")
            }
        }
    }

    /// 读至多 max 字节；对方正常关闭返回空 Data，超时抛 .timeout。
    func readSome(max: Int) throws -> Data {
        guard max > 0 else {
            throw TransportError.protocolError("读取长度异常")
        }
        var deadline = Date().addingTimeInterval(timeoutSeconds)
        var buffer = Data(count: max)
        while true {
            if isClosed {
                throw TransportError.connectionFailed("连接已关闭（接收）")
            }
            if let sslContext {
                var processed = 0
                let status = buffer.withUnsafeMutableBytes { raw -> OSStatus in
                    guard let base = raw.baseAddress else { return errSecSuccess }
                    return SSLRead(sslContext, base, max, &processed)
                }
                if processed > 0 {
                    return buffer.prefix(processed)
                }
                switch status {
                case errSSLWouldBlock:
                    try waitReady(events: Int16(POLLIN),
                                  deadline: deadline, label: "TLS 接收")
                    continue
                case errSSLClosedGraceful, -9816: // errSSLClosedNoNotify
                    return Data()
                case errSecSuccess:
                    try waitReady(events: Int16(POLLIN),
                                  deadline: deadline, label: "TLS 接收")
                    continue
                default:
                    throw TransportError.tlsFailed("TLS 读取失败（OSStatus \(status)）")
                }
            } else {
                stateLock.lock()
                let currentFD = fd
                stateLock.unlock()
                guard currentFD >= 0 else {
                    throw TransportError.connectionFailed("连接已关闭（接收）")
                }
                let received = buffer.withUnsafeMutableBytes { raw -> Int in
                    guard let base = raw.baseAddress else { return 0 }
                    return Darwin.recv(currentFD, base, max, 0)
                }
                if received > 0 {
                    return buffer.prefix(received)
                }
                if received == 0 {
                    return Data()
                }
                if errno == EINTR { continue }
                if errno == EAGAIN || errno == EWOULDBLOCK {
                    try waitReady(events: Int16(POLLIN),
                                  deadline: deadline, label: "接收")
                    // waitReady 返回说明有数据或对端关闭，重置截止后重试一次读。
                    deadline = Date().addingTimeInterval(timeoutSeconds)
                    continue
                }
                throw TransportError.connectionFailed("接收失败 errno=\(errno)")
            }
        }
    }

    func readExact(_ count: Int) throws -> Data {
        var result = Data()
        result.reserveCapacity(count)
        while result.count < count {
            let chunk = try readSome(max: count - result.count)
            if chunk.isEmpty {
                throw TransportError.connectionFailed(
                    "连接被对方关闭（已读 \(result.count)/\(count) 字节）")
            }
            result.append(chunk)
        }
        return result
    }

    /// 在已建立的 TCP 上升级 TLS（lockdown StartSession 之后）。
    /// 客户端证书用配对身份；对端证书链必须包含配对记录里的
    /// Root/Device 证书之一，否则拒绝（防冒充 lockdownd）。
    func startTLS(identity: SecIdentity, peerCertificatesDER: [Data], chainCertificatesDER: [Data] = []) throws {
        guard sslContext == nil else {
            throw TransportError.tlsFailed("TLS 已经升级过")
        }
        guard !peerCertificatesDER.isEmpty else {
            throw TransportError.tlsFailed("配对记录里没有对端证书，无法校验对端")
        }
        stateLock.lock()
        let currentFD = fd
        stateLock.unlock()
        guard currentFD >= 0 else {
            throw TransportError.connectionFailed("连接已关闭（TLS 升级）")
        }
        guard let context = SSLCreateContext(nil, .clientSide, .streamType) else {
            throw TransportError.tlsFailed("创建 TLS 上下文失败")
        }
        let box = SSLIOBox(fd: currentFD)
        ioBox = box
        SSLSetIOFuncs(context, sslReadCallback, sslWriteCallback)
        SSLSetConnection(context, Unmanaged.passUnretained(box).toOpaque())
        SSLSetProtocolVersionMin(context, .tlsProtocol12)
        // 与 idevice 已知能通的 lockdown TLS 对齐（2027-01-03
        // 真机仍 -9806 后核上游）：SNI 固定 "Device"、TLS 上限
        // 1.2、客户端只给 Host 身份不拼根证书链。此前无 SNI、
        // 默认可谈 1.3、链里多带根证书，握手后读响应被
        // lockdownd 断开（TLS 读取 -9806）。ldprobe 上游只做
        // 未认证 QueryType，不含 StartSession/TLS，不能作据。
        SSLSetProtocolVersionMax(context, .tlsProtocol12)
        let peerName = "Device"
        _ = peerName.withCString {
            SSLSetPeerDomainName(context, $0, peerName.utf8.count)
        }
        _ = chainCertificatesDER
        let certStatus = SSLSetCertificate(context, [identity] as CFArray)
        guard certStatus == errSecSuccess else {
            throw TransportError.tlsFailed("设置客户端证书失败（OSStatus \(certStatus)）")
        }
        // 先停在对端证书校验点，自己钉证书，不走系统信任链。
        SSLSetSessionOption(context, .breakOnServerAuth, true)
        // 先挂到 socket：握手失败时 close() 能释放 context，不泄漏。
        sslContext = context

        // errSSLPeerAuthCompleted 的值；Swift Security 模块未必导出该常量，
        // 用字面值（旧工程实测同值）。
        let peerAuthCompleted: OSStatus = -9841
        // errSSLClientCertRequested：对端要客户端证书，身份已设置，
        // 继续握手即可。
        let clientCertRequested: OSStatus = -9842
        var deadline = Date().addingTimeInterval(timeoutSeconds)
        var peerVerified = false
        while true {
            if isClosed {
                throw TransportError.connectionFailed("连接已关闭（TLS 握手）")
            }
            let status = SSLHandshake(context)
            switch status {
            case errSecSuccess:
                guard peerVerified else {
                    throw TransportError.tlsFailed("TLS 握手完成但对端证书未校验，已拒绝")
                }
                return
            case peerAuthCompleted:
                guard !peerVerified else {
                    throw TransportError.tlsFailed("TLS 对端证书校验重复触发，已拒绝")
                }
                try verifyPeer(context: context, expectedDERs: peerCertificatesDER)
                peerVerified = true
                deadline = Date().addingTimeInterval(timeoutSeconds)
            case clientCertRequested:
                deadline = Date().addingTimeInterval(timeoutSeconds)
                continue
            case errSSLWouldBlock:
                try waitReady(events: Int16(POLLIN | POLLOUT),
                              deadline: deadline, label: "TLS 握手")
            default:
                throw TransportError.tlsFailed("TLS 握手失败（OSStatus \(status)）")
            }
        }
    }

    private func verifyPeer(context: SSLContext, expectedDERs: [Data]) throws {
        var trust: SecTrust?
        let status = SSLCopyPeerTrust(context, &trust)
        guard status == errSecSuccess, let trust,
              let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate],
              !chain.isEmpty else {
            throw TransportError.tlsFailed("取不到对端证书链（OSStatus \(status)）")
        }
        let chainDERs = chain.map { SecCertificateCopyData($0) as Data }
        guard chainDERs.contains(where: { expectedDERs.contains($0) }) else {
            throw TransportError.tlsFailed("对端证书与配对记录不一致，已拒绝连接")
        }
    }
}

// MARK: - socket 建立

enum SocketFactory {
    struct InterfaceCandidate {
        let name: String
        let ipv4: String
    }

    /// 非回环、非点对点、非隧道的 IPv4 接口，en0（Wi-Fi）优先、热点 bridge 次之。
    static func interfaceCandidates() -> [InterfaceCandidate] {
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0, let first = head else { return [] }
        defer { freeifaddrs(head) }
        var result: [InterfaceCandidate] = []
        var cursor: UnsafeMutablePointer<ifaddrs>? = first
        while let current = cursor {
            defer { cursor = current.pointee.ifa_next }
            let flags = Int32(current.pointee.ifa_flags)
            guard flags & IFF_UP != 0,
                  flags & IFF_RUNNING != 0,
                  flags & IFF_LOOPBACK == 0,
                  flags & IFF_POINTOPOINT == 0,
                  let addr = current.pointee.ifa_addr,
                  addr.pointee.sa_family == sa_family_t(AF_INET) else { continue }
            let name = String(cString: current.pointee.ifa_name)
            let excluded = ["utun", "ipsec", "pdp_ip", "awdl", "llw", "nan", "gif", "stf"]
            if excluded.contains(where: { name.hasPrefix($0) }) { continue }
            var sinAddr = addr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) {
                $0.pointee.sin_addr
            }
            var buffer = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
            guard inet_ntop(AF_INET, &sinAddr, &buffer,
                            socklen_t(INET_ADDRSTRLEN)) != nil else { continue }
            let ip = String(cString: buffer)
            if ip.hasPrefix("127.") || ip.hasPrefix("169.254.") { continue }
            result.append(InterfaceCandidate(name: name, ipv4: ip))
        }
        func rank(_ name: String) -> Int {
            if name == "en0" { return 0 }
            if name.hasPrefix("bridge") { return 1 }
            if name.hasPrefix("en") { return 2 }
            return 3
        }
        return result.sorted {
            (rank($0.name), $0.name) < (rank($1.name), $1.name)
        }
    }

    /// 连本机某端口（直连 lockdownd 用）：双栈 socket 绑 lo0，
    /// 目的/源用 IPv4-mapped 形式写接口地址，绕沙盒对本地端口的拦截。
    /// 两种组合依次试：①目的=接口IP ②目的=0.0.0.0 且源绑接口IP。
    /// 绑 lo0 失败直接报错，绝不裸连（防连到局域网冒充设备）。
    static func connectSelf(port: UInt16, timeout: TimeInterval) throws -> RawSocket {
        let candidates = interfaceCandidates()
        guard !candidates.isEmpty else {
            throw TransportError.notAvailable(
                "没有可用的 Wi-Fi/热点 IPv4 接口（纯蜂窝或飞行模式下直连走不通，请连 Wi-Fi 或开个人热点）")
        }
        var lastError = "无候选接口"
        for candidate in candidates.prefix(2) {
            for bindSource in [false, true] {
                do {
                    return try connectMapped(
                        candidate: candidate, port: port,
                        bindSource: bindSource, timeout: timeout)
                } catch {
                    lastError = "\(candidate.name) 接口连接失败：\(error.localizedDescription)"
                }
            }
        }
        throw TransportError.connectionFailed(
            "连不上本机端口 \(port)（\(lastError)）。直连需要 iOS 26.4+/27 且连着 Wi-Fi 或开着个人热点。")
    }

    private static func mappedAddress(ipv4: String, port: UInt16) -> sockaddr_in6? {
        var address = sockaddr_in6()
        address.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
        address.sin6_family = sa_family_t(AF_INET6)
        address.sin6_port = port.bigEndian
        let mapped = "::ffff:\(ipv4)"
        guard mapped.withCString({ inet_pton(AF_INET6, $0, &address.sin6_addr) }) == 1 else {
            return nil
        }
        return address
    }

    private static func connectMapped(
        candidate: InterfaceCandidate, port: UInt16,
        bindSource: Bool, timeout: TimeInterval
    ) throws -> RawSocket {
        let fd = socket(AF_INET6, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw TransportError.connectionFailed("创建 socket 失败 errno=\(errno)")
        }
        var keepOpen = false
        defer { if !keepOpen { Darwin.close(fd) } }

        var v6Only: Int32 = 0
        guard setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6Only,
                         socklen_t(MemoryLayout<Int32>.size)) == 0 else {
            throw TransportError.connectionFailed("双栈 socket 设置失败 errno=\(errno)")
        }
        var loIndex = if_nametoindex("lo0")
        guard loIndex != 0,
              setsockopt(fd, IPPROTO_IPV6, IPV6_BOUND_IF, &loIndex,
                         socklen_t(MemoryLayout<UInt32>.size)) == 0 else {
            throw TransportError.connectionFailed("绑回环接口失败 errno=\(errno)，已拒绝裸连")
        }
        if bindSource {
            guard var source = mappedAddress(ipv4: candidate.ipv4, port: 0) else {
                throw TransportError.connectionFailed("源地址解析失败")
            }
            let rc = withUnsafePointer(to: &source) { pointer in
                pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in6>.size))
                }
            }
            guard rc == 0 else {
                throw TransportError.connectionFailed("绑源地址失败 errno=\(errno)")
            }
        }
        guard var destination = mappedAddress(
            ipv4: bindSource ? "0.0.0.0" : candidate.ipv4, port: port) else {
            throw TransportError.connectionFailed("目的地址解析失败")
        }
        try connectFD(fd, address: &destination, timeout: timeout)
        keepOpen = true
        let socket = RawSocket(fd: fd)
        socket.setTimeout(seconds: 15)
        return socket
    }

    /// 普通主机连接（局域网设备 / 127.0.0.1 回环监听都走这里）。
    static func connectHost(
        host: String, port: UInt16, timeout: TimeInterval
    ) throws -> RawSocket {
        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        hints.ai_socktype = SOCK_STREAM
        var result: UnsafeMutablePointer<addrinfo>?
        let lookup = getaddrinfo(host, String(port), &hints, &result)
        guard lookup == 0, let first = result else {
            throw TransportError.connectionFailed("解析地址 \(host) 失败")
        }
        defer { freeaddrinfo(result) }
        var lastError = "无可用地址"
        var cursor: UnsafeMutablePointer<addrinfo>? = first
        while let current = cursor {
            defer { cursor = current.pointee.ai_next }
            let fd = socket(current.pointee.ai_family,
                            current.pointee.ai_socktype,
                            current.pointee.ai_protocol)
            guard fd >= 0 else { continue }
            do {
                try connectFD(fd, sockaddrPointer: current.pointee.ai_addr,
                              length: current.pointee.ai_addrlen, timeout: timeout)
                let socket = RawSocket(fd: fd)
                socket.setTimeout(seconds: 15)
                return socket
            } catch {
                lastError = error.localizedDescription
                Darwin.close(fd)
            }
        }
        throw TransportError.connectionFailed("连不上 \(host):\(port)（\(lastError)）")
    }

    private static func connectFD(
        _ fd: Int32, address: inout sockaddr_in6, timeout: TimeInterval
    ) throws {
        let rc = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockaddrPointer in
                connectFDNonblocking(
                    fd, sockaddrPointer: sockaddrPointer,
                    length: socklen_t(MemoryLayout<sockaddr_in6>.size),
                    timeout: timeout)
            }
        }
        if let error = rc { throw error }
    }

    private static func connectFD(
        _ fd: Int32, sockaddrPointer: UnsafePointer<sockaddr>?,
        length: socklen_t, timeout: TimeInterval
    ) throws {
        if let error = connectFDNonblocking(
            fd, sockaddrPointer: sockaddrPointer, length: length, timeout: timeout) {
            throw error
        }
    }

    /// 非阻塞 connect + poll 等完成，成功后恢复阻塞模式。失败返回错误不抛，
    /// 方便 withUnsafePointer 闭包里传递。
    private static func connectFDNonblocking(
        _ fd: Int32, sockaddrPointer: UnsafePointer<sockaddr>?,
        length: socklen_t, timeout: TimeInterval
    ) -> TransportError? {
        guard let sockaddrPointer else {
            return .connectionFailed("地址为空")
        }
        let flags = fcntl(fd, F_GETFL, 0)
        _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
        let rc = Darwin.connect(fd, sockaddrPointer, length)
        if rc != 0 {
            guard errno == EINPROGRESS || errno == EWOULDBLOCK else {
                return .connectionFailed("connect 失败 errno=\(errno)")
            }
            var descriptor = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
            let timeoutMs = Int32(max(100, timeout * 1000))
            let polled = poll(&descriptor, 1, timeoutMs)
            guard polled > 0 else {
                return .timeout("connect \(String(format: "%.1f", timeout)) 秒没连上")
            }
            var socketError: Int32 = 0
            var errorLength = socklen_t(MemoryLayout<Int32>.size)
            _ = getsockopt(fd, SOL_SOCKET, SO_ERROR, &socketError, &errorLength)
            guard socketError == 0 else {
                return .connectionFailed("connect 被拒绝（SO_ERROR=\(socketError)）")
            }
        }
        _ = fcntl(fd, F_SETFL, flags)
        return nil
    }
}

// MARK: - lockdown plist 帧

/// lockdown 帧：4 字节大端长度 + XML plist 字典。
enum LockdownFrame {
    static let maxFrameBytes = 16 * 1024 * 1024

    static func send(_ dict: [String: Any], over socket: RawSocket) throws {
        let body: Data
        do {
            body = try PropertyListSerialization.data(
                fromPropertyList: dict, format: .xml, options: 0)
        } catch {
            throw TransportError.protocolError("请求组帧失败")
        }
        var length = UInt32(body.count).bigEndian
        var frame = Data(bytes: &length, count: 4)
        frame.append(body)
        try socket.writeAll(frame)
    }

    static func receive(over socket: RawSocket) throws -> [String: Any] {
        let header = [UInt8](try socket.readExact(4))
        let length = Int(header[0]) << 24 | Int(header[1]) << 16
            | Int(header[2]) << 8 | Int(header[3])
        guard length > 0, length < maxFrameBytes else {
            throw TransportError.protocolError("plist 帧长度异常：\(length)")
        }
        let body = try socket.readExact(length)
        guard let plist = try? PropertyListSerialization.propertyList(
                from: body, options: [], format: nil),
              let dict = plist as? [String: Any] else {
            throw TransportError.protocolError("响应不是 plist 字典")
        }
        return dict
    }

    /// lockdown 请求统一带 Label；StartSession 之后必须带
    /// SessionID，缺了 lockdownd 会直接断开连接（表现为
    /// TLS 读取失败 -9806），这正是此前直连握手失败的原因。
    static func request(
        _ dict: [String: Any], over socket: RawSocket,
        sessionID: String? = nil
    ) throws -> [String: Any] {
        var payload = dict
        if payload["Label"] == nil { payload["Label"] = "SideBridge" }
        if let sessionID { payload["SessionID"] = sessionID }
        try send(payload, over: socket)
        return try receive(over: socket)
    }

    /// QueryType 免认证核对：响应 Type 必须是 lockdownd 才算真连上。
    static func verifyQueryType(over socket: RawSocket) throws {
        let response = try request(["Request": "QueryType"], over: socket)
        if let error = response["Error"] as? String {
            throw TransportError.protocolError("QueryType 被拒：\(error)")
        }
        guard (response["Type"] as? String) == "com.apple.mobile.lockdown" else {
            throw TransportError.protocolError("QueryType 响应异常，对端不像 lockdownd")
        }
    }
}

// MARK: - 配对身份（证书+私钥 → SecIdentity）

enum LockdownIdentity {
    /// 钥匙串操作串行化，避免并发导入互相删。
    private static let queue = DispatchQueue(label: "com.sidebridge.app.lockdown.identity")

    static func make(record: LockdownPairingRecord) throws -> SecIdentity {
        try queue.sync { try makeLocked(record: record) }
    }

    private static func makeLocked(record: LockdownPairingRecord) throws -> SecIdentity {
        let certDER = LockdownPairingRecord.derData(fromPEMOrDER: record.hostCertificate)
        guard !certDER.isEmpty,
              let certificate = SecCertificateCreateWithData(nil, certDER as CFData) else {
            throw TransportError.tlsFailed("配对 HostCertificate 解析失败")
        }
        let keyDER = LockdownPairingRecord.pkcs1Data(
            fromPrivateKeyDER: LockdownPairingRecord.derData(
                fromPEMOrDER: record.hostPrivateKey))
        guard !keyDER.isEmpty else {
            throw TransportError.tlsFailed("配对 HostPrivateKey 解析失败")
        }
        var keyError: Unmanaged<CFError>?
        guard let privateKey = SecKeyCreateWithData(
            keyDER as CFData,
            [
                kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
                kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
            ] as CFDictionary,
            &keyError) else {
            let detail = keyError?.takeRetainedValue().localizedDescription ?? "未知"
            throw TransportError.tlsFailed("配对 HostPrivateKey 解析失败：\(detail)")
        }
        // SecIdentity 只能从钥匙串里按证书+私钥配对取回，先导入再匹配。
        let tag = Data("com.sidebridge.app.lockdown.\(record.hostID)".utf8)
        SecItemDelete([
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: tag,
        ] as CFDictionary)
        SecItemDelete([
            kSecClass as String: kSecClassCertificate,
            kSecValueRef as String: certificate,
        ] as CFDictionary)
        let keyStatus = SecItemAdd([
            kSecClass as String: kSecClassKey,
            kSecValueRef as String: privateKey,
            kSecAttrApplicationTag as String: tag,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ] as CFDictionary, nil)
        guard keyStatus == errSecSuccess || keyStatus == errSecDuplicateItem else {
            throw TransportError.tlsFailed("配对私钥入钥匙串失败（OSStatus \(keyStatus)）")
        }
        let certStatus = SecItemAdd([
            kSecClass as String: kSecClassCertificate,
            kSecValueRef as String: certificate,
            kSecAttrLabel as String: "com.sidebridge.app.lockdown.\(record.hostID)",
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ] as CFDictionary, nil)
        guard certStatus == errSecSuccess || certStatus == errSecDuplicateItem else {
            throw TransportError.tlsFailed("配对证书入钥匙串失败（OSStatus \(certStatus)）")
        }
        var result: CFTypeRef?
        let queryStatus = SecItemCopyMatching([
            kSecClass as String: kSecClassIdentity,
            kSecReturnRef as String: true,
            kSecMatchLimit as String: kSecMatchLimitAll,
        ] as CFDictionary, &result)
        guard queryStatus == errSecSuccess,
              let identities = result as? [SecIdentity] else {
            throw TransportError.tlsFailed("钥匙串里找不到配对身份（OSStatus \(queryStatus)）")
        }
        for identity in identities {
            var identityCert: SecCertificate?
            if SecIdentityCopyCertificate(identity, &identityCert) == errSecSuccess,
               let identityCert,
               SecCertificateCopyData(identityCert) as Data == certDER {
                return identity
            }
        }
        throw TransportError.tlsFailed("配对证书与私钥未能组成身份（可能不配对）")
    }
}

// MARK: - 会话持有（串行队列 + 代次防 disconnect 竞态）

private final class SocketSession {
    private let queue: DispatchQueue
    private let lock = NSLock()
    private var socket: RawSocket?
    private var generation = 0

    init(label: String) {
        queue = DispatchQueue(label: label)
    }

    var isConnected: Bool {
        lock.lock()
        defer { lock.unlock() }
        return socket != nil
    }

    /// 在串行队列上跑阻塞操作。
    func run<T>(_ operation: @escaping () throws -> T) async throws -> T {
        try await withCheckedThrowingContinuation { continuation in
            queue.async {
                do {
                    continuation.resume(returning: try operation())
                } catch {
                    continuation.resume(throwing: error)
                }
            }
        }
    }

    /// connect 开始时取当前代次；disconnect 会推进代次，
    /// adopt 时代次变了说明连接已被取消，关掉新 socket 并报错。
    func currentGeneration() -> Int {
        lock.lock()
        defer { lock.unlock() }
        return generation
    }

    func adopt(_ newSocket: RawSocket, generation expected: Int) throws {
        lock.lock()
        guard generation == expected else {
            lock.unlock()
            newSocket.close()
            throw TransportError.notConnected("连接已被取消")
        }
        let old = socket
        socket = newSocket
        lock.unlock()
        old?.cancel()
        old?.close()
    }

    func currentSocket() throws -> RawSocket {
        lock.lock()
        defer { lock.unlock() }
        guard let socket else {
            throw TransportError.notConnected("请先建立连接")
        }
        return socket
    }

    func disconnect() {
        lock.lock()
        generation += 1
        let old = socket
        socket = nil
        lock.unlock()
        old?.cancel()
        old?.close()
    }
}

/// lockdown 完整会话握手：StartSession → TLS（客户端证书链+
/// 对端钉住）→ 带 SessionID 的 GetValue 核对 UDID。
/// 直连/回环检测与本地安装共用；检测必须走完整握手，
/// 只 QueryType 会假报可用（配对/TLS 坏了也显示通）。
enum LockdownSession {
    @discardableResult
    static func start(
        socket: RawSocket, record: LockdownPairingRecord
    ) throws -> String? {
        try LockdownFrame.verifyQueryType(over: socket)
        let response = try LockdownFrame.request([
            "Request": "StartSession",
            "HostID": record.hostID,
            "SystemBUID": record.systemBUID,
        ], over: socket)
        if let error = response["Error"] as? String {
            throw TransportError.protocolError(
                "StartSession 被拒：\(error)（配对文件可能已失效，请重新接入）")
        }
        guard (response["EnableSessionSSL"] as? Bool) == true else {
            throw TransportError.protocolError(
                "lockdownd 未要求 TLS 会话，已拒绝明文连接")
        }
        let sessionID = response["SessionID"] as? String
        let identity = try LockdownIdentity.make(record: record)
        try socket.startTLS(
            identity: identity,
            peerCertificatesDER: record.peerCertificatesDER,
            chainCertificatesDER: Array(record.peerCertificatesDER.prefix(1)))
        // idevice 的 GetValue 不带 SessionID（SessionID 只用于
        // StopSession）；带上反而可能被 lockdownd 断开。
        let valueResponse: [String: Any]
        do {
            valueResponse = try LockdownFrame.request([
                "Request": "GetValue",
                "Key": "UniqueDeviceID",
            ], over: socket)
        } catch {
            throw TransportError.tlsFailed(
                "TLS 握手后 GetValue 阶段失败：\(error.localizedDescription)")
        }
        if let error = valueResponse["Error"] as? String {
            throw TransportError.protocolError(
                "GetValue UniqueDeviceID 被拒：\(error)")
        }
        guard let udid = valueResponse["Value"] as? String, !udid.isEmpty else {
            throw TransportError.protocolError("GetValue UniqueDeviceID 无结果")
        }
        let normalize = { (value: String) in
            value.uppercased().filter { $0 != "-" && !$0.isWhitespace }
        }
        guard normalize(udid) == normalize(record.udid) else {
            throw TransportError.protocolError(
                "实连设备 UDID 与配对记录不一致，配对不属于这台设备，已拒绝")
        }
        return sessionID
    }
}

// MARK: - 直连 lockdown（62078）优先

/// 直连本机 lockdownd。host 为回环地址时走接口技巧连本机；
/// host 为局域网地址时普通 TCP 连那台设备（配对须是那台设备的）。
final class DirectLockdownTransport: DeviceTransport {
    let mode: TransportMode = .direct
    let displayName = "直连"
    let host: String
    let port: UInt16 = 62078

    private let pairingProvider: () throws -> LockdownPairingRecord
    private let session = SocketSession(label: "com.sidebridge.app.transport.direct")
    private let stateLock = NSLock()
    private var _verifiedUDID: String?
    private var _sessionID: String?

    /// connect 成功并核对 UDID 后才有值；disconnect 后清空。
    var verifiedUDID: String? {
        stateLock.lock()
        defer { stateLock.unlock() }
        return _verifiedUDID
    }

    /// - Parameter pairingProvider: 默认每次 connect 时重新扫描 Documents
    ///   读 lockdown 配对，配对文件后放进来不用重启应用。
    init(
        host: String = "127.0.0.1",
        pairingProvider: (() throws -> LockdownPairingRecord)? = nil
    ) {
        self.host = host
        self.pairingProvider = pairingProvider ?? { try PairingStore().lockdownRecord() }
    }

    private var isSelfHost: Bool {
        ["127.0.0.1", "::1", "localhost"].contains(host.lowercased())
    }

    private func openSocket(timeout: TimeInterval) throws -> RawSocket {
        if isSelfHost {
            return try SocketFactory.connectSelf(port: port, timeout: timeout)
        }
        return try SocketFactory.connectHost(host: host, port: port, timeout: timeout)
    }

    /// 真检测：完整 StartSession+TLS+GetValue 握手全过才算
    /// 可用。只 QueryType 是假检测——配对失效/TLS 断开时
    /// 也会报可用，真正安装才失败（2027-01-02 实测）。
    func probe(timeout: TimeInterval = 2) async -> Bool {
        do {
            try await session.run { [self] in
                let record = try pairingProvider()
                let socket = try openSocket(timeout: max(1, timeout))
                defer { socket.close() }
                socket.setTimeout(seconds: max(3, timeout))
                try LockdownSession.start(socket: socket, record: record)
            }
            return true
        } catch {
            return false
        }
    }

    /// 完整握手：StartSession → TLS（客户端证书+对端钉住）→
    /// GetValue UniqueDeviceID 与配对 UDID 核对。任一步失败抛中文错误。
    func connect() async throws {
        let generation = session.currentGeneration()
        let result = try await session.run { [self] () throws -> (String, String?) in
            let record: LockdownPairingRecord
            do {
                record = try pairingProvider()
            } catch {
                throw TransportError.pairingMissing(error.localizedDescription)
            }
            let socket = try openSocket(timeout: 3)
            do {
                socket.setTimeout(seconds: 15)
                let sessionID = try LockdownSession.start(
                    socket: socket, record: record)
                try session.adopt(socket, generation: generation)
                return (record.udid, sessionID)
            } catch {
                socket.close()
                throw error
            }
        }
        stateLock.lock()
        _verifiedUDID = result.0
        _sessionID = result.1
        stateLock.unlock()
    }

    /// 在已建立的 TLS 会话上发一个 lockdown plist 请求并等响应。
    /// 与 send/receive 共用串行队列，不会交错。
    func requestPlist(_ dict: [String: Any]) async throws -> [String: Any] {
        return try await session.run { [self] in
            let socket = try session.currentSocket()
            return try LockdownFrame.request(dict, over: socket)
        }
    }

    func send(_ data: Data) async throws {
        try await session.run { [self] in
            try session.currentSocket().writeAll(data)
        }
    }

    func receive() async throws -> Data {
        try await session.run { [self] in
            let data = try session.currentSocket().readSome(max: 64 * 1024)
            guard !data.isEmpty else {
                throw TransportError.connectionFailed("对方已关闭连接")
            }
            return data
        }
    }

    func disconnect() {
        session.disconnect()
        stateLock.lock()
        _verifiedUDID = nil
        _sessionID = nil
        stateLock.unlock()
    }
}

// MARK: - minimuxer 回环（49152）兜底

/// usbmuxd 协议帧：16 字节小端头（总长/版本=1/类型=8 plist/tag）+ plist。
enum UsbmuxFrame {
    static let maxFrameBytes = 16 * 1024 * 1024

    static func send(
        _ dict: [String: Any], tag: UInt32, over socket: RawSocket
    ) throws {
        let body: Data
        do {
            body = try PropertyListSerialization.data(
                fromPropertyList: dict, format: .xml, options: 0)
        } catch {
            throw TransportError.protocolError("usbmux 请求组帧失败")
        }
        var frame = Data()
        for value in [UInt32(16 + body.count), 1, 8, tag] {
            var little = value.littleEndian
            frame.append(Data(bytes: &little, count: 4))
        }
        frame.append(body)
        try socket.writeAll(frame)
    }

    static func receive(over socket: RawSocket) throws -> [String: Any] {
        let header = [UInt8](try socket.readExact(16))
        func littleEndianField(_ index: Int) -> UInt32 {
            let base = index * 4
            return UInt32(header[base])
                | UInt32(header[base + 1]) << 8
                | UInt32(header[base + 2]) << 16
                | UInt32(header[base + 3]) << 24
        }
        let totalLength = Int(littleEndianField(0))
        guard totalLength >= 16, totalLength < maxFrameBytes else {
            throw TransportError.protocolError("usbmux 帧长度异常：\(totalLength)")
        }
        let body = try socket.readExact(totalLength - 16)
        guard let plist = try? PropertyListSerialization.propertyList(
                from: body, options: [], format: nil),
              let dict = plist as? [String: Any] else {
            throw TransportError.protocolError("usbmux 响应不是 plist 字典")
        }
        return dict
    }

    static func request(
        _ dict: [String: Any], tag: UInt32, over socket: RawSocket
    ) throws -> [String: Any] {
        try send(dict, tag: tag, over: socket)
        return try receive(over: socket)
    }
}

/// minimuxer 回环客户端。minimuxer 本体未接进新工程（卡点见文件头），
/// 本类只连已在听 49152 的回环服务：usbmux ListDevices 取设备、
/// Connect 到设备 62078、QueryType 核对对端是 lockdownd，
/// 全过了才算连上；没人听或协议对不上如实抛中文错误。
final class LoopbackMuxerTransport: DeviceTransport {
    let mode: TransportMode = .loopback
    let displayName = "回环"
    let host = "127.0.0.1"
    let port: UInt16 = 49152

    private let session = SocketSession(label: "com.sidebridge.app.transport.loopback")
    private let pairingProvider: () throws -> LockdownPairingRecord

    init(pairingProvider: (() throws -> LockdownPairingRecord)? = nil) {
        self.pairingProvider = pairingProvider ?? { try PairingStore().lockdownRecord() }
    }

    /// 真检测：usbmux ListDevices → Connect 设备 62078 →
    /// 完整 StartSession+TLS+GetValue 握手，全过才算可用。
    /// 只到 QueryType 是假检测，安装握手失败也报可用。
    func probe(timeout: TimeInterval = 2) async -> Bool {
        do {
            try await session.run { [self] in
                let record = try pairingProvider()
                let socket = try openLockdownSocket(timeout: timeout)
                defer { socket.close() }
                socket.setTimeout(seconds: max(3, timeout))
                try LockdownSession.start(socket: socket, record: record)
            }
            return true
        } catch {
            return false
        }
    }

    /// 打开一条已通到设备 lockdownd 并验过 QueryType 的流。
    private func openLockdownSocket(timeout: TimeInterval) throws -> RawSocket {
        let listSocket: RawSocket
        do {
            listSocket = try SocketFactory.connectHost(
                host: host, port: port, timeout: timeout)
        } catch {
            throw TransportError.connectionFailed(
                "连不上回环端口 49152，请确认回环服务已启动")
        }
        let deviceID: Int
        do {
            listSocket.setTimeout(seconds: max(1, timeout))
            let response = try UsbmuxFrame.request(
                ["MessageType": "ListDevices"], tag: 1, over: listSocket)
            let devices = response["DeviceList"] as? [[String: Any]] ?? []
            guard let first = devices.first,
                  let id = (first["DeviceID"] as? NSNumber)?.intValue else {
                throw TransportError.notAvailable(
                    "回环服务在听，但没报告任何设备（隧道或配对可能没就绪）")
            }
            deviceID = id
        } catch {
            listSocket.close()
            throw error
        }
        listSocket.close()
        let socket = try SocketFactory.connectHost(
            host: host, port: port, timeout: timeout)
        do {
            socket.setTimeout(seconds: max(1, timeout))
            let response = try UsbmuxFrame.request([
                "MessageType": "Connect",
                "DeviceID": deviceID,
                "PortNumber": Int(UInt16(62078).bigEndian),
            ], tag: 2, over: socket)
            let result = (response["Number"] as? NSNumber)?.intValue
            guard result == 0 else {
                let detail = result.map { "结果码 \($0)" } ?? "响应缺结果码"
                throw TransportError.connectionFailed(
                    "回环 Connect 被拒（\(detail)），隧道或配对可能没就绪")
            }
            try LockdownFrame.verifyQueryType(over: socket)
            return socket
        } catch {
            socket.close()
            throw error
        }
    }

    func connect() async throws {
        let generation = session.currentGeneration()
        try await session.run { [self] in
            let record: LockdownPairingRecord
            do {
                record = try pairingProvider()
            } catch {
                throw TransportError.pairingMissing(error.localizedDescription)
            }
            let socket = try openLockdownSocket(timeout: 10)
            socket.setTimeout(seconds: 15)
            do {
                try LockdownSession.start(socket: socket, record: record)
                try session.adopt(socket, generation: generation)
            } catch {
                socket.close()
                throw error
            }
        }
    }

    func send(_ data: Data) async throws {
        try await session.run { [self] in
            try session.currentSocket().writeAll(data)
        }
    }

    func receive() async throws -> Data {
        try await session.run { [self] in
            let data = try session.currentSocket().readSome(max: 64 * 1024)
            guard !data.isEmpty else {
                throw TransportError.connectionFailed("对方已关闭连接")
            }
            return data
        }
    }

    func disconnect() {
        session.disconnect()
    }
}

// MARK: - 选择策略：直连优先、回环兜底

final class TransportManager {
    let direct: DirectLockdownTransport
    let loopback: LoopbackMuxerTransport

    /// 最近一次探活选中的通道；nil 表示还没探过或两条都不通。
    private(set) var active: DeviceTransport?

    init(
        direct: DirectLockdownTransport = DirectLockdownTransport(),
        loopback: LoopbackMuxerTransport = LoopbackMuxerTransport()
    ) {
        self.direct = direct
        self.loopback = loopback
    }

    /// 按模式选通道并探活：
    /// - direct：只探直连（QueryType 握手）
    /// - loopback：只探回环（usbmux 真检测）
    /// - auto / unknown：先直连（62078），不通再回环（49152）
    /// 两条都不通抛中文错误，不返回假通道。
    /// 注意：探活通不等于 connect 必成（直连还要配对+TLS，
    /// 回环还要 usbmux 转发），上层仍要处理 connect 的错误。
    @discardableResult
    func select(mode: TransportMode, timeout: TimeInterval = 2) async throws -> DeviceTransport {
        let candidates: [DeviceTransport]
        switch mode {
        case .direct:
            candidates = [direct]
        case .loopback:
            candidates = [loopback]
        case .auto, .unknown:
            candidates = [direct, loopback]
        }
        for candidate in candidates {
            if await candidate.probe(timeout: timeout) {
                active = candidate
                return candidate
            }
        }
        active = nil
        switch mode {
        case .direct:
            throw TransportError.notAvailable("直连不通（62078 没响应），可以改用自动或回环模式再试。")
        case .loopback:
            throw TransportError.notAvailable("回环不通（49152 没响应），请确认回环服务已启动。")
        case .auto, .unknown:
            throw TransportError.notAvailable("直连（62078）和回环（49152）都不通，请确认设备已解锁、回环服务已启动。")
        }
    }

    /// 并发探两条通道，如实返回各自可用性，不选路、不抛错：
    /// 两条都走完整 StartSession+TLS+GetValue 握手才算通，
    /// 不只 QueryType 假检测。
    /// 选哪条由上层按用户模式决定（自动时直连优先、回环兜底）。
    func probeBoth(
        timeout: TimeInterval = 3
    ) async -> (direct: Bool, loopback: Bool) {
        async let directAvailable = direct.probe(timeout: timeout)
        async let loopbackAvailable = loopback.probe(timeout: timeout)
        return await (direct: directAvailable, loopback: loopbackAvailable)
    }

    func disconnect() {
        active?.disconnect()
        active = nil
    }
}
