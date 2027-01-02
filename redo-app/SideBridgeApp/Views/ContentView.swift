import SwiftUI

/// SideBridge 手机端主界面：借 SideStore 的四栏布局，代码为自有实现。
///
/// 契约（与 Core 对齐，服务端字段为准）：
/// - `AppState` 为 `ObservableObject`，由 App 入口以 `.environmentObject(...)` 注入；
/// - 属性：`jobs`、`isLoading`、`errorMessage`、`noticeMessage`；
///   任务进行中看 `JobItem.isActive`。
/// - `noticeMessage` 是操作成功的一句话提示（如“已加入续签队列”），
///   这里以底部浮条展示后清空；与上一条完全相同的提示不重复弹
///   （服务端通知每次刷新总览都会带回来，避免反复打扰）。
struct ContentView: View {
    @EnvironmentObject private var state: AppState

    /// 当前浮条文案；nil 时不显示。
    @State private var toastText: String?
    /// 上一条已展示的提示，用于抑制完全相同的重复提示。
    @State private var lastShownNotice: String?
    /// 备份提醒：设置里不放，打开软件每 7 天提醒一次。
    @State private var showingBackupReminder = false

    /// 队列角标：进行中的任务数（排队中 + 运行中）。
    private var runningJobCount: Int {
        state.jobs.filter { $0.isActive }.count
    }

    var body: some View {
        TabView {
            MyAppsView()
                .tabItem {
                    Label("我的应用", systemImage: "square.grid.2x2")
                }

            SourcesView()
                .tabItem {
                    Label("软件源", systemImage: "tray.full")
                }

            QueueView()
                .tabItem {
                    Label("队列", systemImage: "list.bullet.rectangle")
                }
                .badge(runningJobCount)

            SettingsView()
                .tabItem {
                    Label("设置", systemImage: "gearshape")
                }
        }
        .overlay {
            if state.isLoading {
                ProgressView("处理中…")
                    .padding(20)
                    .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 14))
            }
        }
        .overlay(alignment: .bottom) {
            if let toastText {
                toastView(toastText)
            }
        }
        .animation(.easeInOut(duration: 0.25), value: toastText)
        .onChange(of: state.noticeMessage) { _, newValue in
            handleNotice(newValue)
        }
        .alert("记得备份", isPresented: $showingBackupReminder) {
            Button("知道了", role: .cancel) {}
        } message: {
            Text("建议定期在小助手里导出备份，服务器或手机出问题时能恢复。每 7 天提醒一次。")
        }
        .onAppear { checkBackupReminder() }
        .alert("有新版", isPresented: updatePromptBinding) {
            Button("现在更新") {
                Task { await state.installSelfUpdate() }
            }
            Button("以后再说", role: .cancel) {
                state.dismissUpdatePrompt()
            }
        } message: {
            Text(updatePromptText)
        }
        .alert("提示", isPresented: errorAlertBinding) {
            Button("好", role: .cancel) {}
        } message: {
            Text(state.errorMessage ?? "")
        }
    }

    // MARK: - 成功提示浮条

    private func toastView(_ text: String) -> some View {
        HStack(spacing: 8) {
            Image(systemName: "checkmark.circle.fill")
                .foregroundStyle(.green)
            Text(text)
                .font(.subheadline)
                .multilineTextAlignment(.leading)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 12)
        .background(.regularMaterial, in: Capsule())
        .shadow(radius: 8, y: 2)
        .padding(.horizontal, 24)
        .padding(.bottom, 64)
        .onTapGesture {
            toastText = nil
        }
        .task(id: text) {
            // 4 秒后自动收起；新提示进来时旧的计时作废。
            try? await Task.sleep(for: .seconds(4))
            if !Task.isCancelled {
                toastText = nil
            }
        }
        .accessibilityElement(children: .combine)
    }

    private func handleNotice(_ notice: String?) {
        guard let notice, !notice.isEmpty else { return }
        // 展示后立即清空状态层，避免切栏/重绘时重复触发。
        state.noticeMessage = nil
        guard notice != lastShownNotice else { return }
        lastShownNotice = notice
        toastText = notice
    }

    private func checkBackupReminder() {
        let key = "lastBackupReminderAt"
        let now = Date().timeIntervalSince1970
        let last = UserDefaults.standard.double(forKey: key)
        if last == 0 || now - last >= 7 * 24 * 3600 {
            UserDefaults.standard.set(now, forKey: key)
            showingBackupReminder = true
        }
    }

    /// 静默提示文案：只显示版本号；旧格式发布没版本号就不编。
    private var updatePromptText: String {
        let version = state.updatePrompt?.version.map { " \($0)" } ?? ""
        return "SideBridge 有新版\(version)，"
            + "点「现在更新」就在手机上下载签名覆盖安装，不用电脑。"
            + "需要直连/回环通。"
    }

    /// 静默检查到新版的提示开关；点「以后再说」记下这一版不再弹。
    private var updatePromptBinding: Binding<Bool> {
        Binding(
            get: { state.updatePrompt != nil && !state.isSelfUpdating },
            set: { presented in
                if !presented, state.updatePrompt != nil {
                    state.dismissUpdatePrompt()
                }
            }
        )
    }

    /// 把 `errorMessage` 桥接成弹窗开关；关闭弹窗时清空错误信息。
    private var errorAlertBinding: Binding<Bool> {
        Binding(
            get: { state.errorMessage != nil },
            set: { presented in
                if !presented {
                    state.errorMessage = nil
                }
            }
        )
    }
}
