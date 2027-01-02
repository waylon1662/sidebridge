import Darwin
import Foundation

/// 本机直连候选 IP：续签前自动上报服务器，不用用户手填。
///
/// 排序按服务器能连到的可能性：
/// 1. Tailscale 等 VPN 的 CGNAT 地址（100.64.0.0/10，utun）；
/// 2. Wi-Fi（en0）局域网地址；
/// 3. 其他 en 接口局域网地址；
/// 4. VPN 里的私有地址；
/// 5. Wi-Fi 全球 IPv6 / 公网 IPv4。
/// 蜂窝（pdp_ip，运营商 NAT 后服务器连不进来）、AWDL、热点
/// 网桥、回环、链路本地和 Loon TUN 常用假地址段 198.18.0.0/15
/// 一律排除，避免把假地址报上去让续签连错地方。
enum LocalIPAddress {
    static func candidates() -> [String] {
        var interfaces: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&interfaces) == 0, let first = interfaces else {
            return []
        }
        defer { freeifaddrs(interfaces) }

        var ranked: [(rank: Int, name: String, address: String)] = []
        var cursor: UnsafeMutablePointer<ifaddrs>? = first
        while let current = cursor {
            defer { cursor = current.pointee.ifa_next }
            let flags = Int32(current.pointee.ifa_flags)
            guard flags & IFF_UP != 0,
                  flags & IFF_RUNNING != 0,
                  flags & IFF_LOOPBACK == 0,
                  let sockaddr = current.pointee.ifa_addr
            else { continue }

            let name = String(cString: current.pointee.ifa_name)
            guard !name.hasPrefix("pdp_ip"),
                  !name.hasPrefix("awdl"),
                  !name.hasPrefix("llw"),
                  !name.hasPrefix("bridge"),
                  name != "lo0"
            else { continue }

            let family = Int32(sockaddr.pointee.sa_family)
            guard family == AF_INET || family == AF_INET6 else { continue }

            var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            let length = family == AF_INET
                ? socklen_t(MemoryLayout<sockaddr_in>.size)
                : socklen_t(MemoryLayout<sockaddr_in6>.size)
            guard getnameinfo(
                sockaddr, length,
                &host, socklen_t(host.count),
                nil, 0,
                NI_NUMERICHOST
            ) == 0 else { continue }

            var address = String(cString: host)
            // IPv6 zone id（fe80::1%en0）服务器校验不认，去掉；
            // 链路本地下面还会再排除。
            if let zone = address.firstIndex(of: "%") {
                address = String(address[..<zone])
            }
            guard let rank = rank(interface: name, address: address) else {
                continue
            }
            ranked.append((rank, name, address))
        }

        var seen = Set<String>()
        return ranked
            .sorted { ($0.rank, $0.name, $0.address) < ($1.rank, $1.name, $1.address) }
            .compactMap { seen.insert($0.address).inserted ? $0.address : nil }
    }

    /// Tailscale 组网地址：utun 接口上的 100.64.0.0/10 地址。
    /// 服务器走 TS 重试时拨这个地址；拿不到返回 nil，不编造。
    static func tailscaleAddress() -> String? {
        candidates().first { address in
            guard let o = ipv4Octets(address) else { return false }
            return o[0] == 100 && (64...127).contains(o[1])
        }
    }

    private static func rank(interface name: String, address: String) -> Int? {
        if let ipv4 = ipv4Octets(address) {
            let (a, b) = (ipv4[0], ipv4[1])
            // 回环、链路本地、未指定、组播、广播、Loon TUN 假段。
            if a == 127 || a == 0 || a >= 224 { return nil }
            if a == 169 && b == 254 { return nil }
            if a == 198 && (b == 18 || b == 19) { return nil }

            let isCGNAT = a == 100 && (64...127).contains(b)
            let isPrivate = a == 10
                || (a == 172 && (16...31).contains(b))
                || (a == 192 && b == 168)
            let isVPN = name.hasPrefix("utun")

            if isVPN && isCGNAT { return 0 }
            if name == "en0" && isPrivate { return 1 }
            if name.hasPrefix("en") && isPrivate { return 2 }
            if isVPN && isPrivate { return 3 }
            if name == "en0" { return 5 }
            return nil
        }

        // IPv6：只收全球单播和 ULA，链路本地服务器连不进来。
        let lower = address.lowercased()
        if lower == "::1" || lower.hasPrefix("fe8") || lower.hasPrefix("fe9")
            || lower.hasPrefix("fea") || lower.hasPrefix("feb")
            || lower.hasPrefix("ff") {
            return nil
        }
        if name == "en0" { return 4 }
        if name.hasPrefix("utun") { return 6 }
        return nil
    }

    private static func ipv4Octets(_ address: String) -> [Int]? {
        let parts = address.split(separator: ".")
        guard parts.count == 4 else { return nil }
        let octets = parts.compactMap { Int($0) }
        guard octets.count == 4, octets.allSatisfy({ (0...255).contains($0) }) else {
            return nil
        }
        return octets
    }
}
