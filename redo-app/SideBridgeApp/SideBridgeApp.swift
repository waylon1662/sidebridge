import SwiftUI

@main
struct SideBridgeApp: App {
    @StateObject private var state = AppState()

    var body: some Scene {
        WindowGroup {
            ContentView()
                .environmentObject(state)
                .task { await state.loadOverview() }
        }
    }
}
