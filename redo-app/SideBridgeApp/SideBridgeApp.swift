import SwiftUI

@main
struct SideBridgeApp: App {
    @StateObject private var state = AppState()

    var body: some Scene {
        WindowGroup {
            ContentView()
                .environmentObject(state)
                .task {
                    await state.loadOverview()
                    // 打开软件静默查手机新版，有新版才弹提示；
                    // 查不到不打扰，手动检查在设置里。
                    await state.checkUpdate(silent: true)
                }
        }
    }
}
