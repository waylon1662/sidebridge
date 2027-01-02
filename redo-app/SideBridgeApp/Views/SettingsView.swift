import SwiftUI
import UIKit

/// 「设置」：服务器状态、传输模式（自动/直连/回环）、日志、检查更新、
/// 管理功能（输入管理员密码临时解锁）、设备令牌状态（只显示，不手填）。
///
/// 契约（与 Core 对齐，服务端字段为准）：
/// - `AppState.status: ServerStatus?`（尚未取到时为 nil）、`transportMode: TransportMode`、
///   `isAdminUnlocked: Bool`、`hasDeviceToken: Bool`、`isLoading: Bool`、
///   `errorMessage: String?`、`updateMessage: String?`；
/// - 方法：`loadOverview()`、`setTransportMode(_:)`、`checkChannels()`、`checkUpdate()`、
///   `login(adminPassword:) async -> Bool`、`lockAdmin()`；
/// - `ServerStatus` 字段：`version: String?`、`transport: TransportMode?`、
///   `notices: [String]`（服务端没有 isOnline/message/activeTransport，
///   在线与否只按「总览是否取到」如实展示，不凭空报在线）。
struct SettingsView: View {
    @EnvironmentObject private var state: AppState

    @State private var showingAdminUnlock = false
    @State private var alertText: String?

    var body: some View {
        NavigationStack {
            List {
                serverSection
                transportSection
                generalSection
                adminSection
                aboutSection
            }
            .navigationTitle("设置")
            .refreshable {
                await state.loadOverview()
            }
            .sheet(isPresented: $showingAdminUnlock) {
                // 解锁成功提示由状态层 noticeMessage 浮条统一展示，这里不重复弹窗。
                AdminUnlockSheet()
                    .environmentObject(state)
            }
            .alert("提示", isPresented: alertBinding) {
                Button("好", role: .cancel) {}
            } message: {
                Text(alertText ?? "")
            }
        }
    }

    // MARK: - 服务器状态

    private var serverSection: some View {
        Section("服务器") {
            if let status = state.status {
                HStack {
                    Circle()
                        .fill(Color.green)
                        .frame(width: 10, height: 10)
                    Text("已获取服务器状态")
                    Spacer()
                    if let version = status.version, !version.isEmpty {
                        Text("版本 \(version)")
                            .foregroundStyle(.secondary)
                    }
                }

                if let transport = status.transport {
                    LabeledContent("服务器传输模式", value: transport.displayName)
                }

                LabeledContent("设备", value: "\(status.devices.count) 台")
                LabeledContent("应用", value: "\(status.apps.count) 个")

                if !status.notices.isEmpty {
                    Text(status.notices.joined(separator: "\n"))
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
            } else if state.isLoading {
                HStack(spacing: 10) {
                    ProgressView()
                    Text("正在获取服务器状态…")
                        .foregroundStyle(.secondary)
                }
            } else {
                HStack {
                    Circle()
                        .fill(Color.red)
                        .frame(width: 10, height: 10)
                    Text("还没获取到服务器状态")
                    Spacer()
                }
                Text("还没完成配对注入，请连电脑打开签名助手，用快捷安装/添加设备补一次，不用手填令牌。也可能是网络连不上，补好后点下面重新获取。")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }

            Button {
                Task { await state.loadOverview() }
            } label: {
                Label("重新获取服务器状态", systemImage: "arrow.clockwise")
            }
            .disabled(state.isLoading)
        }
    }

    // MARK: - 传输模式

    private var transportSection: some View {
        Section {
            Picker("传输模式", selection: transportModeBinding) {
                Text("自动").tag(TransportMode.auto)
                Text("直连").tag(TransportMode.direct)
                Text("回环").tag(TransportMode.loopback)
            }
            .pickerStyle(.segmented)
            .disabled(state.isLoading)

            Text(transportModeHint)
                .font(.subheadline)
                .foregroundStyle(.secondary)

            LabeledContent("当前通道", value: state.currentChannelText)

            HStack {
                Text("直连")
                Spacer()
                Text(state.directAvailabilityText)
                    .foregroundStyle(availabilityColor(state.directAvailable))
            }

            HStack {
                Text("回环")
                Spacer()
                Text(state.loopbackAvailable == true
                    ? "可用（真检测通过）"
                    : state.loopbackAvailabilityText)
                    .foregroundStyle(availabilityColor(state.loopbackAvailable))
            }

            if let serverMode = state.serverTransportMode,
               serverMode != state.transportMode {
                LabeledContent("服务器当前模式", value: serverMode.displayName)
            }

            if let lastChannelCheck = state.lastChannelCheck {
                LabeledContent(
                    "上次检测",
                    value: lastChannelCheck.formatted(date: .abbreviated, time: .standard)
                )
            }

            Button {
                Task { await state.checkChannels() }
            } label: {
                if state.isCheckingChannels {
                    HStack(spacing: 8) {
                        ProgressView()
                        Text("正在检测通道…")
                    }
                } else {
                    Label("检测通道", systemImage: "antenna.radiowaves.left.and.right")
                }
            }
            .disabled(state.isCheckingChannels)
        } header: {
            Text("传输")
        } footer: {
            Text("这里选的是你的偏好模式，改完同步到服务器。自动模式下单次兜底同步回环不会改掉偏好，下次续签仍先检测直连。回环检测会真连到设备核对，不只看端口监听。")
        }
    }

    private func availabilityColor(_ available: Bool?) -> Color {
        switch available {
        case .some(true): return .green
        case .some(false): return .red
        case .none: return .secondary
        }
    }

    /// 传输模式以状态层 `transportMode` 为准（用户本地偏好，
    /// 没选过时先跟服务器走），拨动时走 `setTransportMode`
    /// 同步服务端，失败由状态层回滚并报错。
    private var transportModeBinding: Binding<TransportMode> {
        Binding(
            get: { state.transportMode },
            set: { mode in
                Task { await state.setTransportMode(mode) }
            }
        )
    }

    private var transportModeHint: String {
        switch state.transportMode {
        case .direct:
            return "直连：直接连设备续签/安装。需要连着无线网络或个人热点，纯蜂窝通常不通；检测不通也不会擅自换回环。"
        case .loopback:
            return "回环：经回环服务转发到设备。直连不通时用这个；检测会真连到设备核对。"
        case .auto:
            return "自动：续签/安装入队前先检测直连，通就走直连；不通但回环可用时同步服务器走回环兜底；都不通保持自动由服务器尝试，不阻断入队。"
        case .unknown(let value):
            return "服务器返回了本版不认识的传输模式（\(value)），请在上面重新选择。"
        }
    }

    // MARK: - 日志与更新

    private var generalSection: some View {
        Section("通用") {
            NavigationLink {
                TeamSummaryView()
            } label: {
                Label("团队汇总", systemImage: "person.2")
            }

            NavigationLink {
                LogView()
            } label: {
                Label("日志", systemImage: "doc.text")
            }

            NavigationLink {
                GuideView()
            } label: {
                Label("使用引导", systemImage: "questionmark.circle")
            }

            NavigationLink {
                AccountManagementView()
            } label: {
                Label("账号管理", systemImage: "person.crop.circle")
            }

            NavigationLink {
                CertificateManagementView()
            } label: {
                Label("证书管理", systemImage: "checkmark.seal")
            }

            Button {
                UIPasteboard.general.string = Diagnostics.text(state: state)
                state.noticeMessage = "诊断信息已复制（已脱敏），可以发给维护者排查。"
            } label: {
                Label("复制诊断信息", systemImage: "doc.on.clipboard")
            }

            Button {
                Task {
                    await state.checkUpdate()
                    // 有新版时下面直接出安装按钮，不再叠弹窗；
                    // 已最新/失败才弹窗说明。失败原因同时走
                    // errorMessage 主弹窗，这里不重复弹。
                    if state.availableUpdate == nil,
                       state.errorMessage == nil,
                       let updateMessage = state.updateMessage {
                        alertText = updateMessage
                    }
                }
            } label: {
                if state.isCheckingUpdate {
                    HStack(spacing: 8) {
                        ProgressView()
                        Text("正在检查更新…")
                    }
                } else {
                    Label("检查更新", systemImage: "arrow.down.circle")
                }
            }
            .disabled(state.isCheckingUpdate || state.isSelfUpdating)

            if let update = state.availableUpdate {
                LabeledContent(
                    "新版",
                    value: (update.version ?? "新版")
                        + (update.sizeText.map { "（\($0)）" } ?? "")
                )
                Button {
                    Task { await state.installSelfUpdate() }
                } label: {
                    Label("下载并安装新版", systemImage: "arrow.down.app")
                }
                .disabled(state.isSelfUpdating || state.isUploadingIPA)
                Text("在手机上下载、签名、覆盖安装，不用电脑。需要直连/回环通（连同一 Wi-Fi 并已开「在 Wi-Fi 上显示此 iPhone」）。")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }

            if state.isSelfUpdating || state.selfUpdateStage != nil {
                VStack(alignment: .leading, spacing: 6) {
                    ProgressView(
                        value: min(max(state.selfUpdateProgress, 0), 1))
                    Text("\(state.selfUpdateStage ?? "正在更新")"
                        + " \(Int(min(max(state.selfUpdateProgress, 0), 1) * 100))%")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
            }
        }
    }

    // MARK: - 管理功能

    private var adminSection: some View {
        Section {
            HStack {
                Label(
                    "管理功能",
                    systemImage: state.isAdminUnlocked ? "lock.open" : "lock"
                )
                Spacer()
                Text(state.isAdminUnlocked ? "已临时解锁" : "已锁定")
                    .foregroundStyle(state.isAdminUnlocked ? .green : .secondary)
            }

            if state.isAdminUnlocked {
                Button(role: .destructive) {
                    // 提示走 noticeMessage 浮条，不再叠一层弹窗。
                    state.lockAdmin()
                } label: {
                    Label("重新锁定", systemImage: "lock")
                }

                Button(role: .destructive) {
                    Task { await state.logout() }
                } label: {
                    Label("退出登录（撤销服务器临时令牌）", systemImage: "rectangle.portrait.and.arrow.right")
                }
                .disabled(state.isLoading)
            } else {
                Button {
                    showingAdminUnlock = true
                } label: {
                    Label("输入管理员密码临时解锁", systemImage: "key")
                }
            }

            // 设备令牌只由签名助手配对注入后自动保存，这里只显示状态、不手填。
            HStack {
                Label("设备令牌", systemImage: "ticket")
                Spacer()
                Text(state.hasDeviceToken ? "已自动保存·30天有效·活跃自动续期" : "未保存")
                    .foregroundStyle(.secondary)
            }

            if !state.hasDeviceToken {
                Text("还没完成配对注入，请连电脑打开签名助手，用快捷安装/添加设备补一次，不用手填令牌")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
        } header: {
            Text("管理")
        } footer: {
            Text("管理员解锁只在本次使用期间临时有效，重新锁定会清除本机保存的临时令牌。设备令牌由签名助手配对注入后自动保存在本机钥匙串里，30天有效、活跃自动续期，不用手填，也不会上传到别处。")
        }
    }

    // MARK: - 关于

    private var aboutSection: some View {
        Section("关于") {
            LabeledContent("应用", value: "SideBridge")
            LabeledContent("版本", value: Self.appVersionText)
        }
    }

    /// 关于页只显示版本号；内部构建标识不展示。
    private static var appVersionText: String {
        Bundle.main.infoDictionary?["CFBundleShortVersionString"]
            as? String ?? "未知"
    }

    private var alertBinding: Binding<Bool> {
        Binding(
            get: { alertText != nil },
            set: { presented in
                if !presented {
                    alertText = nil
                }
            }
        )
    }
}

/// 日志页：用服务端总览里已有的真实记录拼——任务记录 + 服务端通知。
///
/// Core 目前没有专门的日志接口，这里不编造日志行；
/// 任务的说明/失败原因原文展示、可长按复制。下拉可刷新。
private struct LogView: View {
    @EnvironmentObject private var state: AppState

    private var notices: [String] {
        state.status?.notices ?? []
    }

    var body: some View {
        Group {
            if state.jobs.isEmpty && notices.isEmpty {
                emptyState
            } else {
                logList
            }
        }
        .navigationTitle("日志")
        .navigationBarTitleDisplayMode(.inline)
    }

    private var emptyState: some View {
        VStack(spacing: 12) {
            Image(systemName: "doc.text")
                .font(.system(size: 44))
                .foregroundStyle(.secondary)
            Text("暂无日志")
                .font(.headline)
            Text("续签、签名等操作的记录会显示在这里，方便排查问题。")
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
            Button {
                Task { await state.loadOverview() }
            } label: {
                Label("重新加载", systemImage: "arrow.clockwise")
            }
            .disabled(state.isLoading)
        }
        .padding(32)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private var logList: some View {
        List {
            Section {
                Button {
                    UIPasteboard.general.string = Diagnostics.text(state: state)
                    state.noticeMessage = "诊断信息已复制（已脱敏），可以发给维护者排查。"
                } label: {
                    Label("复制诊断信息（自动脱敏）", systemImage: "doc.on.clipboard")
                }
            }
            if !notices.isEmpty {
                Section("服务端通知") {
                    ForEach(Array(notices.enumerated()), id: \.offset) { _, notice in
                        Text(notice)
                            .font(.subheadline)
                            .textSelection(.enabled)
                    }
                }
            }

            if !state.jobs.isEmpty {
                Section("任务记录") {
                    ForEach(state.jobs) { job in
                        VStack(alignment: .leading, spacing: 4) {
                            HStack {
                                Text(job.title)
                                    .font(.body.weight(.medium))
                                    .lineLimit(1)
                                Spacer()
                                Text(job.statusText)
                                    .font(.caption.weight(.medium))
                                    .foregroundStyle(job.isFailed ? .red : .secondary)
                            }
                            if !job.detail.isEmpty {
                                Text(job.isFailed ? "失败原因：\(job.detail)" : job.detail)
                                    .font(.subheadline)
                                    .foregroundStyle(job.isFailed ? .red : .secondary)
                                    .textSelection(.enabled)
                            }
                            if let date = job.updatedAt ?? job.createdAt {
                                Text(date.formatted(date: .abbreviated, time: .shortened))
                                    .font(.caption)
                                    .foregroundStyle(.tertiary)
                            }
                        }
                        .padding(.vertical, 2)
                    }
                }
            }
        }
        .refreshable {
            await state.loadOverview()
        }
    }
}

/// 管理员密码输入页（临时解锁）。
///
/// 接状态层 `login(adminPassword:)`：服务端真返回临时令牌才算解锁成功，
/// 成功关弹窗、提示走 noticeMessage 浮条；失败留在本页显示中文原因，不假成功。
/// 密码只在本次请求里用，尝试后立即清空输入框，不落盘。
private struct AdminUnlockSheet: View {
    @EnvironmentObject private var state: AppState
    @Environment(\.dismiss) private var dismiss
    @State private var password = ""
    @State private var isSubmitting = false
    @State private var errorText: String?

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    SecureField("管理员密码", text: $password)
                        .textContentType(.password)
                        .disabled(isSubmitting)
                } footer: {
                    Text("解锁只在本次使用期间临时有效。")
                }

                if let errorText {
                    Section {
                        Label(errorText, systemImage: "exclamationmark.triangle.fill")
                            .foregroundStyle(.red)
                    }
                }

                Section {
                    Button {
                        Task { await unlock() }
                    } label: {
                        if isSubmitting {
                            HStack(spacing: 8) {
                                ProgressView()
                                Text("正在解锁…")
                            }
                        } else {
                            Text("解锁")
                        }
                    }
                    .disabled(password.isEmpty || isSubmitting)
                }
            }
            .navigationTitle("管理功能")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { dismiss() }
                        .disabled(isSubmitting)
                }
            }
        }
        .presentationDetents([.medium])
    }

    private func unlock() async {
        guard !password.isEmpty, !isSubmitting else { return }
        isSubmitting = true
        errorText = nil
        let succeeded = await state.login(adminPassword: password)
        password = ""
        isSubmitting = false
        if succeeded {
            dismiss()
        } else {
            // 失败原因已由状态层写进 errorMessage，这里在本页展示并清掉，
            // 避免弹窗关掉后主界面再弹一次同样的错误。
            errorText = state.errorMessage ?? "解锁失败，请检查密码后重试。"
            state.errorMessage = nil
        }
    }
}
