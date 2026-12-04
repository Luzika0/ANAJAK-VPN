import NetworkExtension
import Foundation

/// Full-device VPN. The utun device feeds the userspace TCP/IP stack (NetStack); every flow is carried through an AJK tunnel
/// (WebSocket, XHTTP, AJKDNS, AJKDNS2 or SOCKS5).
final class PacketTunnelProvider: NEPacketTunnelProvider {
    private var stack: NetStack?
    private var client: AjkClient?
    private var running = false
    private let outLock = NSLock()
    private var outBuf = [[UInt8]]()
    private var flushScheduled = false
    private let outQ = DispatchQueue(label: "ajk.tun.out", qos: .userInitiated)
    private var serverName = ""

    static let lan = [("10.0.0.0", "255.0.0.0"), ("172.16.0.0", "255.240.0.0"), ("192.168.0.0", "255.255.0.0"),
                      ("169.254.0.0", "255.255.0.0"), ("127.0.0.0", "255.0.0.0"), ("224.0.0.0", "224.0.0.0")]

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        guard let proto = protocolConfiguration as? NETunnelProviderProtocol,
              let json = proto.providerConfiguration?["config"] as? String,
              let data = json.data(using: .utf8),
              let cfg = try? JSONDecoder().decode(TunnelConfig.self, from: data) else {
            completionHandler(AjkError("Bad VPN configuration")); return
        }
        Task {
            do { try await begin(cfg); completionHandler(nil) }
            catch {
                self.teardown()
                completionHandler(NSError(domain: "AJKVPN", code: 1, userInfo: [NSLocalizedDescriptionKey: PacketTunnelProvider.hide(cfg.profile, error.localizedDescription)]))
            }
        }
    }

    private static func hide(_ p: Profile, _ msg: String) -> String {
        if !p.lock { return msg }
        var m = msg
        for x in [p.address, p.host, p.sni] where !x.isEmpty { m = m.replacingOccurrences(of: x, with: "server", options: .caseInsensitive) }
        return m
    }

    private func begin(_ cfg: TunnelConfig) async throws {
        let p = cfg.profile
        if p.notice { throw AjkError("Subscription expired - renew it, then update the subscription") }
        if p.exp > 0 && Int64(Date().timeIntervalSince1970) >= p.exp { throw AjkError("This server has expired") }
        serverName = p.name
        AjkChannel.setDevice(id: cfg.deviceId, name: cfg.deviceName)
        let c = AjkClient(p)
        c.setCongestion(cfg.congestion)
        _ = try await c.probe(host: "1.1.1.1", port: 443, timeoutMs: 12000)      // never show "connected" for a dead server
        client = c

        let s = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "10.233.0.1")
        let v4 = NEIPv4Settings(addresses: ["10.233.0.2"], subnetMasks: ["255.255.255.255"])
        v4.includedRoutes = [NEIPv4Route.default()]
        if cfg.bypassLan { v4.excludedRoutes = PacketTunnelProvider.lan.map { NEIPv4Route(destinationAddress: $0.0, subnetMask: $0.1) } }
        s.ipv4Settings = v4
        let v6 = NEIPv6Settings(addresses: ["fd00:233::2"], networkPrefixLengths: [128])
        v6.includedRoutes = [NEIPv6Route.default()]                            // swallow IPv6 so nothing leaks outside the tunnel
        s.ipv6Settings = v6
        if !cfg.dns.isEmpty {
            let d = NEDNSSettings(servers: cfg.dns)
            d.matchDomains = [""]
            s.dnsSettings = d
        }
        s.mtu = 1500
        try await setTunnelNetworkSettings(s)

        let st = NetStack(sink: { [weak self] pkt in self?.emit(pkt) }, upstream: c)
        st.setDnsCache(cfg.dnsCache)
        stack = st
        running = true
        c.enablePool(true)                                                     // 2 ready connections: new flows skip TCP/TLS/WS setup
        st.warmDns(cfg.dns)
        readLoop()
    }

    // ------------------------------------------------------------------ packets
    private func readLoop() {
        packetFlow.readPackets { [weak self] packets, _ in
            guard let self = self, self.running, let st = self.stack else { return }
            for p in packets { st.input([UInt8](p)) }
            self.readLoop()
        }
    }

    /// Packets for the device are batched: one writePackets call per burst.
    private func emit(_ pkt: [UInt8]) {
        outLock.lock()
        outBuf.append(pkt)
        let go = !flushScheduled
        flushScheduled = true
        outLock.unlock()
        if go { outQ.async { [weak self] in self?.flush() } }
    }

    private func flush() {
        outLock.lock(); let b = outBuf; outBuf.removeAll(keepingCapacity: true); flushScheduled = false; outLock.unlock()
        if b.isEmpty || !running { return }
        packetFlow.writePackets(b.map { Data($0) }, withProtocols: b.map { _ in NSNumber(value: AF_INET) })
    }

    // ------------------------------------------------------------------ lifecycle
    private func teardown() {
        running = false
        client?.shutdown(); stack?.stop()
        client = nil; stack = nil
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        teardown()
        completionHandler()
    }

    /// Stats for the app: {"up":..,"down":..,"flows":..}
    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        let st = stack
        let o: [String: Any] = ["up": st?.bytesUp ?? 0, "down": st?.bytesDown ?? 0, "flows": st?.activeFlows ?? 0]
        completionHandler?(try? JSONSerialization.data(withJSONObject: o))
    }
}
