import SwiftUI
import UIKit
import Network
import Darwin
import UniformTypeIdentifiers

struct PairingSummary {
    var fileName: String
    var udid: String
    var hostID: String
    var systemBUID: String
    var hasCerts: Bool
}

struct DocumentPickerView: UIViewControllerRepresentable {
    var onPick: (URL) -> Void

    func makeCoordinator() -> Coordinator { Coordinator(onPick: onPick) }

    func makeUIViewController(context: Context) -> UIDocumentPickerViewController {
        let picker = UIDocumentPickerViewController(forOpeningContentTypes: [.item], asCopy: true)
        picker.allowsMultipleSelection = false
        picker.delegate = context.coordinator
        return picker
    }

    func updateUIViewController(_ uiViewController: UIDocumentPickerViewController, context: Context) {}

    final class Coordinator: NSObject, UIDocumentPickerDelegate {
        let onPick: (URL) -> Void
        init(onPick: @escaping (URL) -> Void) { self.onPick = onPick }
        func documentPicker(_ controller: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) {
            if let first = urls.first { onPick(first) }
        }
    }
}

final class LoopbackJITController: NSObject, ObservableObject {
    @Published var utunInterfaces: [String] = []
    @Published var pairing: PairingSummary?
    @Published var discoveredServices: [String] = []
    @Published var targetHostText: String = "10.7.0.1"
    @Published var probePortText: String = "49152"
    @Published var logs: [String] = []

    private var browser: NWBrowser?

    override init() {
        super.init()
        loadSavedPairing()
        refreshInterfaces()
    }

    var isTunnelReady: Bool {
        !utunInterfaces.isEmpty
    }

    func log(_ msg: String) {
        let df = DateFormatter()
        df.dateFormat = "HH:mm:ss"
        let line = "[\(df.string(from: Date()))] \(msg)"
        DispatchQueue.main.async {
            self.logs.append(line)
            if self.logs.count > 100 { self.logs.removeFirst() }
        }
    }

    func refreshInterfaces() {
        var found: [String] = []
        var ifaddr: UnsafeMutablePointer<ifaddrs>?
        if getifaddrs(&ifaddr) == 0, let first = ifaddr {
            defer { freeifaddrs(ifaddr) }
            var ptr: UnsafeMutablePointer<ifaddrs>? = first
            while let cur = ptr {
                let flags = Int32(cur.pointee.ifa_flags)
                if (flags & IFF_UP) == IFF_UP, let addr = cur.pointee.ifa_addr {
                    let family = addr.pointee.sa_family
                    if family == UInt8(AF_INET) {
                        let name = String(cString: cur.pointee.ifa_name)
                        var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                        if getnameinfo(addr, socklen_t(addr.pointee.sa_len), &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0 {
                            let ip = String(cString: host)
                            if name.hasPrefix("utun") {
                                found.append("\(name) -> \(ip)")
                            }
                        }
                    }
                }
                ptr = cur.pointee.ifa_next
            }
        }

        DispatchQueue.main.async {
            self.utunInterfaces = found
        }

        if found.isEmpty {
            log("Chua thay giao dien utun IPv4. Hay mo LocalDevVPN va bat Connect truoc.")
        } else {
            log("Phat hien giao dien ao: \(found.joined(separator: " | "))")
        }
    }

    private var storedPairingURL: URL {
        let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        return docs.appendingPathComponent("device_pairing.plist")
    }

    func importPairing(from url: URL) {
        do {
            let data = try Data(contentsOf: url)
            try data.write(to: storedPairingURL, options: .atomic)
            parsePairingData(data, fileName: url.lastPathComponent)
            log("Da luu Pairing file: \(url.lastPathComponent)")
        } catch {
            log("Loi doc Pairing file: \(error.localizedDescription)")
        }
    }

    private func loadSavedPairing() {
        guard FileManager.default.fileExists(atPath: storedPairingURL.path),
              let data = try? Data(contentsOf: storedPairingURL) else { return }
        parsePairingData(data, fileName: "device_pairing.plist")
    }

    private func parsePairingData(_ data: Data, fileName: String) {
        guard let plist = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil) as? [String: Any] else {
            log("Canh bao: File khong dung dinh dang Plist/Pairing.")
            return
        }
        let udid = (plist["UDID"] as? String) ?? (plist["UniqueDeviceID"] as? String) ?? "N/A"
        let hostID = (plist["HostID"] as? String) ?? "N/A"
        let buid = (plist["SystemBUID"] as? String) ?? "N/A"
        let hasCerts = (plist["HostCertificate"] != nil && plist["DeviceCertificate"] != nil) || (plist["RemoteUnlockHostKey"] != nil)

        DispatchQueue.main.async {
            self.pairing = PairingSummary(
                fileName: fileName,
                udid: udid,
                hostID: hostID,
                systemBUID: buid,
                hasCerts: hasCerts
            )
        }
    }

    func startBonjourDiscovery() {
        browser?.cancel()
        discoveredServices.removeAll()
        let b = NWBrowser(for: .bonjour(type: "_remotepairing._tcp", domain: nil), using: .tcp)
        b.stateUpdateHandler = { [weak self] state in
            if case .failed(let err) = state {
                self?.log("mDNS loi (bat Wi-Fi + cap quyen Mang cuc bo): \(err.localizedDescription)")
            }
        }
        b.browseResultsChangedHandler = { [weak self] results, _ in
            guard let self = self else { return }
            let items = results.map { res -> String in
                if case let .service(name, type, domain, _) = res.endpoint {
                    return "\(name).\(type)\(domain)"
                }
                return "\(res.endpoint)"
            }
            DispatchQueue.main.async {
                self.discoveredServices = items
            }
            if !items.isEmpty {
                self.log("mDNS _remotepairing._tcp: \(items.joined(separator: ", "))")
            }
        }
        b.start(queue: .global(qos: .userInitiated))
        self.browser = b
        log("Dang quet Bonjour _remotepairing._tcp...")
    }

    func testLoopbackHandshake() {
        let hostStr = targetHostText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !hostStr.isEmpty,
              let portNum = UInt16(probePortText),
              let port = NWEndpoint.Port(rawValue: portNum) else {
            log("Host hoac Port khong hop le.")
            return
        }

        log("Dang thu bat tay TCP toi \(hostStr):\(portNum)...")
        let host = NWEndpoint.Host(hostStr)
        let conn = NWConnection(host: host, port: port, using: .tcp)
        conn.stateUpdateHandler = { [weak self] state in
            switch state {
            case .ready:
                self?.log("[OK] Thong cong \(hostStr):\(portNum) -> San sang RemoteXPC / TLS Pairing!")
                conn.cancel()
            case .failed(let err):
                self?.log("[FAIL] Khong cham duoc \(hostStr):\(portNum): \(err.localizedDescription)")
                conn.cancel()
            default:
                break
            }
        }
        conn.start(queue: .global(qos: .userInitiated))
    }
}

struct ContentView: View {
    @StateObject private var ctrl = LoopbackJITController()
    @State private var showPicker = false

    private let accent = Color(red: 0.0, green: 1.0, blue: 0.63)
    private let cardBg = Color(red: 0.09, green: 0.11, blue: 0.15)

    var body: some View {
        NavigationView {
            ScrollView {
                VStack(spacing: 14) {
                    headerView
                    tunnelCheckCard
                    pairingCard
                    probeCard
                    logCard
                }
                .padding()
            }
            .background(Color(red: 0.04, green: 0.05, blue: 0.08).ignoresSafeArea())
            .navigationBarHidden(true)
        }
        .navigationViewStyle(.stack)
        .sheet(isPresented: $showPicker) {
            DocumentPickerView { url in
                ctrl.importPairing(from: url)
            }
        }
    }

    private var headerView: some View {
        HStack {
            VStack(alignment: .leading, spacing: 4) {
                Text("M1NT // JIT CLIENT")
                    .font(.system(size: 20, weight: .bold, design: .monospaced))
                    .foregroundColor(accent)
                Text("1-Target • LocalDevVPN Mode • No Key")
                    .font(.caption)
                    .foregroundColor(.gray)
            }
            Spacer()
            Text(ctrl.isTunnelReady ? "UTUN READY" : "NO TUNNEL")
                .font(.system(size: 11, weight: .bold, design: .monospaced))
                .padding(.horizontal, 10)
                .padding(.vertical, 5)
                .background((ctrl.isTunnelReady ? accent : Color.orange).opacity(0.18))
                .foregroundColor(ctrl.isTunnelReady ? accent : Color.orange)
                .cornerRadius(8)
        }
        .padding()
        .background(cardBg)
        .cornerRadius(14)
    }

    private var tunnelCheckCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("1. GIAO DIEN LOOPBACK (LocalDevVPN)")
                    .font(.system(size: 12, weight: .bold, design: .monospaced))
                    .foregroundColor(accent)
                Spacer()
                Button("Quet lai") { ctrl.refreshInterfaces() }
                    .font(.caption.bold())
                    .foregroundColor(accent)
            }

            if ctrl.utunInterfaces.isEmpty {
                Text("Chua phat hien card mang ao utun. Hay bat LocalDevVPN truoc, sau do bam Quet lai.")
                    .font(.caption)
                    .foregroundColor(.gray)
            } else {
                ForEach(ctrl.utunInterfaces, id: \.self) { iface in
                    Text(iface)
                        .font(.system(size: 12, weight: .bold, design: .monospaced))
                        .foregroundColor(.white)
                }
            }
        }
        .padding()
        .background(cardBg)
        .cornerRadius(14)
    }

    private var pairingCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("2. PAIRING FILE (.mobiledevicepairing / .plist)")
                    .font(.system(size: 12, weight: .bold, design: .monospaced))
                    .foregroundColor(accent)
                Spacer()
                Button("Chon File") { showPicker = true }
                    .font(.caption.bold())
                    .foregroundColor(accent)
            }

            if let p = ctrl.pairing {
                VStack(alignment: .leading, spacing: 4) {
                    Text("File: \(p.fileName)")
                    Text("UDID: \(p.udid)")
                    Text("HostID: \(p.hostID)")
                    Text("Certificates: \(p.hasCerts ? "Hop le (Co khoa TLS)" : "Thieu khoa")")
                        .foregroundColor(p.hasCerts ? accent : .orange)
                }
                .font(.system(size: 11, design: .monospaced))
                .foregroundColor(.white)
            } else {
                Text("Chua nap file Pairing. Xuat 1 lan tren PC bang idevice_pair / SideStore roi import vao day.")
                    .font(.caption)
                    .foregroundColor(.gray)
            }
        }
        .padding()
        .background(cardBg)
        .cornerRadius(14)
    }

    private var probeCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("3. QUET REMOTED & KIEM TRA CONG")
                    .font(.system(size: 12, weight: .bold, design: .monospaced))
                    .foregroundColor(accent)
                Spacer()
                Button("Quet mDNS") { ctrl.startBonjourDiscovery() }
                    .font(.caption.bold())
                    .foregroundColor(accent)
            }

            HStack(spacing: 8) {
                TextField("Host (10.7.0.1)", text: $ctrl.targetHostText)
                    .padding(10)
                    .background(Color.black.opacity(0.35))
                    .cornerRadius(8)
                    .font(.system(size: 12, design: .monospaced))

                TextField("Port", text: $ctrl.probePortText)
                    .keyboardType(.numberPad)
                    .frame(width: 78)
                    .padding(10)
                    .background(Color.black.opacity(0.35))
                    .cornerRadius(8)
                    .font(.system(size: 12, design: .monospaced))

                Button("Ping") { ctrl.testLoopbackHandshake() }
                    .font(.system(size: 13, weight: .bold))
                    .padding(.horizontal, 14)
                    .padding(.vertical, 10)
                    .background(accent)
                    .foregroundColor(.black)
                    .cornerRadius(8)
            }

            if !ctrl.discoveredServices.isEmpty {
                Text("Tim thay: \(ctrl.discoveredServices.joined(separator: ", "))")
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundColor(accent)
            }
        }
        .padding()
        .background(cardBg)
        .cornerRadius(14)
    }

    private var logCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("CONSOLE LOG")
                    .font(.system(size: 12, weight: .bold, design: .monospaced))
                    .foregroundColor(accent)
                Spacer()
                Button("Xoa") { ctrl.logs.removeAll() }
                    .font(.caption)
                    .foregroundColor(.gray)
            }

            VStack(alignment: .leading, spacing: 4) {
                ForEach(ctrl.logs, id: \.self) { line in
                    Text(line)
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundColor(.white.opacity(0.9))
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .padding()
        .background(cardBg)
        .cornerRadius(14)
    }
}

@main
struct M1ntJITApp: App {
    var body: some Scene {
        WindowGroup {
            ContentView()
                .preferredColorScheme(.dark)
        }
    }
}