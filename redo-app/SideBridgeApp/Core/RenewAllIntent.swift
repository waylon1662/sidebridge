import AppIntents
import Foundation

/// 快捷指令「一键续全部」：在快捷指令 App 里可做自动化定时续签。
/// 直接用本机保存的令牌连服务器入队，不打开界面；入队成功才报成功，
/// 最终装没装好以 SideBridge 队列为准，不假成功。
struct RenewAllAppsIntent: AppIntent {
    static var title: LocalizedStringResource = "一键续全部"
    static var description = IntentDescription(
        "把 SideBridge 里开启自动续签的应用全部加入续签队列。")
    static var openAppWhenRun: Bool = false

    func perform() async throws -> some IntentResult & ProvidesDialog {
        let api = APIClient()
        api.bootstrapCredentials()
        guard api.hasToken else {
            return .result(dialog: "还没完成配对注入，请先连电脑打开签名助手补一次，再用快捷指令续签。")
        }
        let overview: ServerStatus
        do {
            overview = try await api.overview()
        } catch {
            return .result(dialog: "连不上服务器，续签没有入队，请检查网络后重试。")
        }
        // 先上报本机地址（含 TS 组网地址），服务器重试时能拨到手机。
        let candidates = LocalIPAddress.candidates()
        if !candidates.isEmpty {
            let real = overview.devices.filter { !$0.isPairingOnly }
            let own = real.count == 1 ? real.first : nil
            if let own {
                _ = try? await api.reportDeviceIP(
                    deviceId: own.id, ips: candidates,
                    tsAddress: LocalIPAddress.tailscaleAddress())
            }
        }
        let targets = overview.apps.filter { $0.refreshEnabled && $0.isActiveApp }
        guard !targets.isEmpty else {
            return .result(dialog: "没有开启自动续签的应用，先在 SideBridge 里打开开关。")
        }
        var queued = 0
        var failed = 0
        for app in targets {
            do {
                _ = try await api.refreshApp(id: app.id)
                queued += 1
            } catch {
                failed += 1
            }
        }
        if failed == 0 {
            return .result(dialog: "已把 \(queued) 个应用加入续签队列，结果在 SideBridge 队列里看。")
        }
        return .result(dialog: "\(queued) 个应用已入队，\(failed) 个入队失败，请打开 SideBridge 查看。")
    }
}

struct SideBridgeShortcuts: AppShortcutsProvider {
    static var appShortcuts: [AppShortcut] {
        AppShortcut(
            intent: RenewAllAppsIntent(),
            phrases: [
                "用 \(.applicationName) 一键续全部",
                "\(.applicationName) 续签全部应用",
            ],
            shortTitle: "一键续全部",
            systemImageName: "arrow.triangle.2.circlepath"
        )
    }
}
