import Darwin
import NetworkExtension

/// 准备好的内核（scepter_prepare）：检查过的配置和名单、建好的内核，和它的网卡设置。设置好网卡后交给 scepter_start，
/// 启动的就是这里检查过的那一份。最后一个引用放掉时释放（启动过的只剩外壳）；scepter_start 期间调用方保证它活着。
final class PreparedKernel {
    let handle: OpaquePointer
    let settings: TunnelSettings

    /// 会阻塞一会儿：整份检查，配置里有远程规则集时先做本地准备（不联网，docs/design/rule-set.md 7.5），在后台队列上调用。
    init(config: String, selections: String, mode: String?, cancel: OpaquePointer?) throws {
        var error: UnsafeMutablePointer<CChar>?
        let resources = try AppGroup.directory().path
        let cache = try AppGroup.cacheDirectory().path
        guard let handle = scepter_prepare(config, resources, cache, selections, mode, cancel, &error) else {
            throw rustFailure("准备内核", error)
        }
        do {
            guard let json = scepter_prepared_settings(handle) else { throw scepterError("读不到网卡设置") }
            defer { scepter_string_free(json) }
            settings = try JSONDecoder().decode(TunnelSettings.self, from: Data(bytes: json, count: strlen(json)))
        } catch {
            scepter_prepared_free(handle)
            throw error
        }
        self.handle = handle
    }

    deinit {
        scepter_prepared_free(handle)
    }
}

// 路由由内核按配置的 auto-route、route-exclude 算好，这里只负责装进系统。
struct TunnelSettings: Decodable {
    struct Network: Decodable {
        let address: String
        let prefix: Int
    }

    struct Family: Decodable {
        let address: String
        let prefix: Int
        let routes: [Network]
        let exclude: [Network]
    }

    let ipv4: Family?
    let ipv6: Family?
    let mtu: Int
    let dns: [String]

    private static func ipv4Mask(_ prefix: Int) throws -> String {
        guard (0...32).contains(prefix) else { throw scepterError("无效的 IPv4 前缀 /\(prefix)") }
        let mask = prefix == 0 ? 0 : UInt32.max << (32 - prefix)
        return [24, 16, 8, 0].map { String((mask >> $0) & 255) }.joined(separator: ".")
    }

    private static func ipv6Prefix(_ prefix: Int) throws -> NSNumber {
        guard (0...128).contains(prefix) else { throw scepterError("无效的 IPv6 前缀 /\(prefix)") }
        return NSNumber(value: prefix)
    }

    func networkSettings() throws -> NEPacketTunnelNetworkSettings {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        if let ipv4 {
            let v4 = NEIPv4Settings(addresses: [ipv4.address], subnetMasks: [try Self.ipv4Mask(ipv4.prefix)])
            v4.includedRoutes = try ipv4.routes.map {
                NEIPv4Route(destinationAddress: $0.address, subnetMask: try Self.ipv4Mask($0.prefix))
            }
            v4.excludedRoutes = try ipv4.exclude.map {
                NEIPv4Route(destinationAddress: $0.address, subnetMask: try Self.ipv4Mask($0.prefix))
            }
            settings.ipv4Settings = v4
        }
        if let ipv6 {
            let v6 = NEIPv6Settings(addresses: [ipv6.address], networkPrefixLengths: [try Self.ipv6Prefix(ipv6.prefix)])
            v6.includedRoutes = try ipv6.routes.map {
                NEIPv6Route(destinationAddress: $0.address, networkPrefixLength: try Self.ipv6Prefix($0.prefix))
            }
            v6.excludedRoutes = try ipv6.exclude.map {
                NEIPv6Route(destinationAddress: $0.address, networkPrefixLength: try Self.ipv6Prefix($0.prefix))
            }
            settings.ipv6Settings = v6
        }
        if !dns.isEmpty {
            let servers = NEDNSSettings(servers: dns)
            servers.matchDomains = [""]
            settings.dnsSettings = servers
        }
        settings.mtu = NSNumber(value: mtu)
        return settings
    }
}
