import Foundation

// MARK: - 手机本地安装（直连 / 回环）
//
// 服务器只签名，手机自己把已签包装回本机：
//   直连：双栈绑 lo0 连本机 lockdownd 62078（ldprobe 手法，
//         zhosix 参考），StartSession+TLS 后 StartService
//         com.apple.afc / com.apple.mobile.installation_proxy，
//         AFC 上传到 PublicStaging，installation_proxy Install。
//   回环：连已在听 49152 的 minimuxer/usbmux 服务（SideStore
//         minimuxer 参考），usbmux Connect 到设备各端口，
//         后面同一套 lockdown/AFC/安装代理流程。
// minimuxer 本体未内嵌：它需要回环 VPN 隧道（WireGuard）
// 把流量送回本机，且为 AGPL 代码，与本工程自有代码原则
// 冲突；回环模式要求外部回环服务（如 LocalDevVPN +
// minimuxer）已在听 49152，没人听如实报错不假成功。
// 两条通道均未经真机验证（2027-01-02），失败抛中文错误，
// 上层如实报失败、不回退服务器重试（Nolan 2027-01-02 定：
// 去掉服务器重试，本地失败就是失败）。

enum LocalInstallChannel: String {
    case direct
    case loopback
    var displayName: String { self == .direct ? "直连" : "回环" }
}

struct LocalInstallProgress {
    var stageText: String
    /// 0…1 本地安装段进度（上传 0…0.7，安装 0.7…1）
    var fraction: Double
}

final class LocalInstaller {
    private let pairingStore: PairingStore
    init(pairingStore: PairingStore = PairingStore()) {
        self.pairingStore = pairingStore
    }

    /// 按模式本地安装已签 IPA。auto 直连优先、失败回环兜底，
    /// 两条都失败抛合并中文错误；显式模式只走那条。
    func install(
        ipaURL: URL, mode: TransportMode,
        onProgress: @escaping @Sendable (LocalInstallProgress) -> Void
    ) async throws -> LocalInstallChannel {
        let channels: [LocalInstallChannel]
        switch mode {
        case .direct: channels = [.direct]
        case .loopback: channels = [.loopback]
        case .auto, .unknown: channels = [.direct, .loopback]
        }
        var failures: [String] = []
        for channel in channels {
            do {
                try await install(ipaURL: ipaURL, channel: channel, onProgress: onProgress)
                return channel
            } catch {
                failures.append("\(channel.displayName)：\(error.localizedDescription)")
            }
        }
        throw TransportError.connectionFailed(
            "手机本地安装失败（\(failures.joined(separator: "；"))）")
    }

    private func install(
        ipaURL: URL, channel: LocalInstallChannel,
        onProgress: @escaping @Sendable (LocalInstallProgress) -> Void
    ) async throws {
        let record: LockdownPairingRecord
        do {
            record = try pairingStore.lockdownRecord()
        } catch {
            throw TransportError.pairingMissing(error.localizedDescription)
        }
        let size = (try? FileManager.default.attributesOfItem(
            atPath: ipaURL.path)[.size] as? NSNumber)?.int64Value ?? 0
        guard size > 0 else {
            throw TransportError.protocolError("已签安装包为空或读不到")
        }
        try await Task.detached(priority: .userInitiated) { [self] in
            try installBlocking(
                ipaURL: ipaURL, size: size, channel: channel,
                record: record, onProgress: onProgress)
        }.value
    }

    // MARK: 阻塞流程（后台线程）

    private func installBlocking(
        ipaURL: URL, size: Int64, channel: LocalInstallChannel,
        record: LockdownPairingRecord,
        onProgress: @escaping @Sendable (LocalInstallProgress) -> Void
    ) throws {
        onProgress(.init(stageText: "正在连接本机安装服务（\(channel.displayName)）", fraction: 0.02))
        let muxDeviceID = channel == .loopback ? try muxListDeviceID() : nil
        let lockdown = try openChannelSocket(
            channel: channel, muxDeviceID: muxDeviceID, port: 62078)
        defer { lockdown.close() }
        let sessionID = try startSession(socket: lockdown, record: record)
        // 网络 lockdown（直连/回环都算）必须持 heartbeat：
        // 设备靠 com.apple.mobile.heartbeat 的 Marco/Polo 判断
        // 主机还在，不答会在数秒内掐掉已启动的服务（AFC/安装
        // 代理的 TLS 读取 -9806，且不在握手阶段）。pymobiledevice3
        // 网络客户端从第一个服务起后台答心跳，idevice 文档亦
        // 明说无心跳设备会关服务连接。此前本文件完全没心跳。
        // 心跳须活到 AFC/安装代理都关掉之后：defer 后进先出，
        // 本 defer 注册在 afc/proxy 的 defer 之前，天然最后停。
        let heartbeatService = try startService(
            socket: lockdown, name: "com.apple.mobile.heartbeat",
            sessionID: sessionID)
        let heartbeatSocket = try openServiceSocket(
            channel: channel, muxDeviceID: muxDeviceID,
            service: heartbeatService, record: record)
        let heartbeat = HeartbeatClient(socket: heartbeatSocket)
        heartbeat.start()
        defer { heartbeat.stop() }
        let afcService = try startService(
            socket: lockdown, name: "com.apple.afc", sessionID: sessionID)
        let proxyService = try startService(
            socket: lockdown, name: "com.apple.mobile.installation_proxy",
            sessionID: sessionID)

        let afcSocket = try openServiceSocket(
            channel: channel, muxDeviceID: muxDeviceID,
            service: afcService, record: record)
        defer { afcSocket.close() }
        let afc = AFCClient(socket: afcSocket)
        let stagingName = "sidebridge-\(UUID().uuidString).ipa"
        let stagingPath = "PublicStaging/\(stagingName)"
        do {
            try afc.makeDir("PublicStaging")
        } catch {
            throw TransportError.protocolError(
                "AFC 建目录阶段失败：\(error.localizedDescription)")
        }
        onProgress(.init(stageText: "正在传到手机（\(channel.displayName)）", fraction: 0.05))
        do {
            try afc.upload(fileURL: ipaURL, size: size, to: stagingPath) { sent in
                let fraction = 0.05 + 0.65 * Double(sent) / Double(max(size, 1))
                onProgress(.init(
                    stageText: "正在传到手机（\(channel.displayName)）",
                    fraction: min(fraction, 0.7)))
            }
        } catch {
            throw TransportError.protocolError(
                "AFC 上传阶段失败：\(error.localizedDescription)")
        }

        let proxySocket = try openServiceSocket(
            channel: channel, muxDeviceID: muxDeviceID,
            service: proxyService, record: record)
        defer { proxySocket.close() }
        onProgress(.init(stageText: "正在安装（\(channel.displayName)）", fraction: 0.72))
        do {
            try installViaProxy(socket: proxySocket, packagePath: stagingPath) { percent in
                onProgress(.init(
                    stageText: "正在安装（\(channel.displayName)）",
                    fraction: 0.72 + 0.28 * Double(min(max(percent, 0), 100)) / 100))
            }
        } catch {
            try? afc.remove(path: stagingPath)
            throw TransportError.protocolError(
                "installation_proxy 安装阶段失败：\(error.localizedDescription)")
        }
        try? afc.remove(path: stagingPath)
        onProgress(.init(stageText: "安装完成（\(channel.displayName)）", fraction: 1))
    }

    // MARK: 通道建连

    private func openChannelSocket(
        channel: LocalInstallChannel, muxDeviceID: Int?, port: UInt16
    ) throws -> RawSocket {
        switch channel {
        case .direct:
            return try SocketFactory.connectSelf(port: port, timeout: 3)
        case .loopback:
            guard let muxDeviceID else {
                throw TransportError.notAvailable("回环服务没报告设备")
            }
            let socket: RawSocket
            do {
                socket = try SocketFactory.connectHost(
                    host: "127.0.0.1", port: 49152, timeout: 3)
            } catch {
                throw TransportError.connectionFailed(
                    "连不上回环端口 49152，请确认回环服务（LocalDevVPN/minimuxer）已启动")
            }
            do {
                socket.setTimeout(seconds: 15)
                let response = try UsbmuxFrame.request([
                    "MessageType": "Connect",
                    "DeviceID": muxDeviceID,
                    "PortNumber": Int(port.bigEndian),
                ], tag: 2, over: socket)
                let result = (response["Number"] as? NSNumber)?.intValue
                guard result == 0 else {
                    throw TransportError.connectionFailed(
                        "回环 Connect 端口 \(port) 被拒（结果码 \(result.map(String.init) ?? "无")），隧道或配对可能没就绪")
                }
                return socket
            } catch {
                socket.close()
                throw error
            }
        }
    }

    private func muxListDeviceID() throws -> Int {
        let socket: RawSocket
        do {
            socket = try SocketFactory.connectHost(
                host: "127.0.0.1", port: 49152, timeout: 3)
        } catch {
            throw TransportError.connectionFailed(
                "连不上回环端口 49152，请确认回环服务（LocalDevVPN/minimuxer）已启动")
        }
        defer { socket.close() }
        socket.setTimeout(seconds: 10)
        let response = try UsbmuxFrame.request(
            ["MessageType": "ListDevices"], tag: 1, over: socket)
        let devices = response["DeviceList"] as? [[String: Any]] ?? []
        guard let first = devices.first,
              let id = (first["DeviceID"] as? NSNumber)?.intValue else {
            throw TransportError.notAvailable(
                "回环服务在听，但没报告任何设备（隧道或配对可能没就绪）")
        }
        return id
    }

    /// 完整会话握手与通道检测共用 LockdownSession：
    /// QueryType+StartSession+TLS+GetValue 核对 UDID，
    /// TLS 参数与 idevice 对齐（见 Transport.startTLS）。
    private func startSession(
        socket: RawSocket, record: LockdownPairingRecord
    ) throws -> String? {
        socket.setTimeout(seconds: 30)
        return try LockdownSession.start(socket: socket, record: record)
    }

    private struct ServiceEndpoint { let port: UInt16; let useSSL: Bool }

    private func startService(
        socket: RawSocket, name: String, sessionID: String?
    ) throws -> ServiceEndpoint {
        _ = sessionID
        let response: [String: Any]
        do {
            response = try LockdownFrame.request(
                ["Request": "StartService", "Service": name],
                over: socket)
        } catch {
            // 阶段标注：握手/GetValue 已过、卡在 StartService
            // 与握手阶段失败分开报，下次报错能定位。
            throw TransportError.protocolError(
                "启动服务 \(name) 阶段失败：\(error.localizedDescription)")
        }
        if let error = response["Error"] as? String {
            throw TransportError.protocolError("启动服务 \(name) 被拒：\(error)")
        }
        guard let port = (response["Port"] as? NSNumber)?.uint16Value, port > 0 else {
            throw TransportError.protocolError("启动服务 \(name) 没返回端口")
        }
        return ServiceEndpoint(
            port: port, useSSL: (response["EnableServiceSSL"] as? Bool) == true)
    }

    private func openServiceSocket(
        channel: LocalInstallChannel, muxDeviceID: Int?,
        service: ServiceEndpoint, record: LockdownPairingRecord
    ) throws -> RawSocket {
        let socket = try openChannelSocket(
            channel: channel, muxDeviceID: muxDeviceID, port: service.port)
        socket.setTimeout(seconds: 120)
        if service.useSSL {
            do {
                let identity = try LockdownIdentity.make(record: record)
                try socket.startTLS(
                    identity: identity,
                    peerCertificatesDER: record.peerCertificatesDER,
                    chainCertificatesDER: Array(record.peerCertificatesDER.prefix(1)))
            } catch {
                socket.close()
                throw TransportError.tlsFailed(
                    "服务端口 TLS 阶段失败：\(error.localizedDescription)")
            }
        }
        return socket
    }

    // MARK: installation_proxy

    private func installViaProxy(
        socket: RawSocket, packagePath: String,
        onPercent: @escaping (Int) -> Void
    ) throws {
        try LockdownFrame.send([
            "Command": "Install",
            "ClientOptions": ["PackageType": "Developer"],
            "PackagePath": packagePath,
        ], over: socket)
        while true {
            let response = try LockdownFrame.receive(over: socket)
            if let percent = (response["PercentComplete"] as? NSNumber)?.intValue {
                onPercent(percent)
            }
            if let error = response["Error"] as? String {
                let detail = response["ErrorDescription"] as? String
                throw TransportError.protocolError(
                    "安装失败：\(error)\(detail.map { "（\($0)）" } ?? "")")
            }
            if (response["Status"] as? String) == "Complete" {
                onPercent(100)
                return
            }
        }
    }
}

// MARK: - heartbeat（网络 lockdown 保活）

/// 后台线程答 Marco/Polo：设备发 {"Command":"Marco","Interval":N}，
/// 回 {"Command":"Polo"}（与 idevice send_polo 一致，只有
/// Command 字段、不带 Label）。收到 SleepyTime 说明设备要睡，
/// 停答退出，主流程的服务读写会自己报阶段错误，不在这里假装。
/// stop 先 shutdown 唤醒阻塞读、等线程退出再 close，
/// 避免 SSLClose 与 SSLRead 并发。
private final class HeartbeatClient {
    private let socket: RawSocket
    private let finished = DispatchSemaphore(value: 0)
    private var thread: Thread?

    init(socket: RawSocket) {
        self.socket = socket
        // Interval 一般 10 秒上下，给足余量；超时就退出。
        socket.setTimeout(seconds: 70)
    }

    func start() {
        let thread = Thread { [self] in
            defer { finished.signal() }
            while true {
                do {
                    let message = try LockdownFrame.receive(over: socket)
                    if (message["Command"] as? String) == "SleepyTime" {
                        return
                    }
                    try LockdownFrame.send(
                        ["Command": "Polo"], over: socket)
                } catch {
                    return
                }
            }
        }
        thread.name = "com.sidebridge.app.lockdown.heartbeat"
        self.thread = thread
        thread.start()
    }

    func stop() {
        socket.cancel()
        if thread != nil {
            _ = finished.wait(timeout: .now() + 5)
        }
        socket.close()
    }
}

// MARK: - AFC 客户端（自有实现，协议常量参考 idevice MIT 文档）

private final class AFCClient {
    private let socket: RawSocket
    private var packetNumber: UInt64 = 0
    private static let magic: UInt64 = 0x4141_504c_3641_4643

    init(socket: RawSocket) { self.socket = socket }

    private struct Packet {
        let operation: UInt64
        let headerPayload: Data
        let payload: Data
    }

    private func send(
        operation: UInt64, headerPayload: Data, payload: Data = Data()
    ) throws -> Packet {
        let headerLength = UInt64(40 + headerPayload.count)
        var frame = Data()
        for value in [Self.magic, headerLength + UInt64(payload.count),
                      headerLength, packetNumber, operation] {
            var little = value.littleEndian
            frame.append(Data(bytes: &little, count: 8))
        }
        packetNumber += 1
        frame.append(headerPayload)
        frame.append(payload)
        try socket.writeAll(frame)
        return try receive()
    }

    private func receive() throws -> Packet {
        let header = [UInt8](try socket.readExact(40))
        func field(_ index: Int) -> UInt64 {
            var value: UInt64 = 0
            for offset in 0..<8 {
                value |= UInt64(header[index * 8 + offset]) << (offset * 8)
            }
            return value
        }
        guard field(0) == Self.magic else {
            throw TransportError.protocolError("AFC 响应魔数不对")
        }
        let entire = field(1)
        let headerLength = field(2)
        guard entire >= 40, headerLength >= 40, headerLength <= entire,
              entire < 64 * 1024 * 1024 else {
            throw TransportError.protocolError("AFC 响应长度异常")
        }
        let headerPayload = headerLength > 40
            ? try socket.readExact(Int(headerLength - 40)) : Data()
        let payload = entire > headerLength
            ? try socket.readExact(Int(entire - headerLength)) : Data()
        return Packet(operation: field(4), headerPayload: headerPayload, payload: payload)
    }

    /// Status 包 headerPayload 首个 u64 为错误码，0 成功。
    private func checkStatus(_ packet: Packet, action: String) throws {
        if packet.operation == 14 { return } // FileOpenRes 单独处理
        guard packet.operation == 1 else { return }
        var code: UInt64 = 0
        for (index, byte) in packet.headerPayload.prefix(8).enumerated() {
            code |= UInt64(byte) << (index * 8)
        }
        guard code == 0 else {
            throw TransportError.protocolError("AFC \(action) 失败（错误码 \(code)）")
        }
    }

    func makeDir(_ path: String) throws {
        // 已存在也会回非零，上传 open 会暴露真问题，这里不挡路。
        _ = try send(operation: 9, headerPayload: Data(path.utf8))
    }

    func remove(path: String) throws {
        let packet = try send(operation: 8, headerPayload: Data(path.utf8))
        try checkStatus(packet, action: "删除临时包")
    }

    func upload(
        fileURL: URL, size: Int64, to path: String,
        onSent: @escaping (Int64) -> Void
    ) throws {
        var openPayload = Data()
        var mode: UInt64 = 3 // WrOnly: O_WRONLY|O_CREAT|O_TRUNC
        mode = mode.littleEndian
        openPayload.append(Data(bytes: &mode, count: 8))
        openPayload.append(Data(path.utf8))
        let openResponse = try send(operation: 13, headerPayload: openPayload)
        guard openResponse.operation == 14,
              openResponse.headerPayload.count >= 8 else {
            try checkStatus(openResponse, action: "打开上传文件")
            throw TransportError.protocolError("AFC 打开上传文件响应异常")
        }
        var fd: UInt64 = 0
        for (index, byte) in openResponse.headerPayload.prefix(8).enumerated() {
            fd |= UInt64(byte) << (index * 8)
        }
        defer {
            var fdLittle = fd.littleEndian
            _ = try? send(
                operation: 20,
                headerPayload: Data(bytes: &fdLittle, count: 8))
        }
        let handle = try FileHandle(forReadingFrom: fileURL)
        defer { try? handle.close() }
        var sent: Int64 = 0
        while true {
            let chunk = handle.readData(ofLength: 256 * 1024)
            if chunk.isEmpty { break }
            var fdLittle = fd.littleEndian
            let response = try send(
                operation: 16,
                headerPayload: Data(bytes: &fdLittle, count: 8),
                payload: chunk)
            try checkStatus(response, action: "写入上传文件")
            sent += Int64(chunk.count)
            onSent(sent)
        }
        guard sent == size else {
            throw TransportError.protocolError(
                "上传字节数对不上（\(sent)/\(size)），已中止安装")
        }
    }
}
