import SwiftUI
import UIKit

/// 管理员密码复核弹窗：删除类操作用，密码只在本次请求里用。
struct AdminPasswordConfirmSheet: View {
    @Environment(\.dismiss) private var dismiss
    let title: String
    let message: String
    let confirmTitle: String
    let action: (String) async -> Bool

    @State private var password = ""
    @State private var isSubmitting = false

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    Text(message)
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                    SecureField("管理员密码", text: $password)
                        .textContentType(.password)
                        .disabled(isSubmitting)
                } footer: {
                    Text("这是服务器要求的密码复核，密码不会保存在手机上。")
                }
                Section {
                    Button(role: .destructive) {
                        Task {
                            isSubmitting = true
                            let ok = await action(password)
                            password = ""
                            isSubmitting = false
                            if ok { dismiss() }
                        }
                    } label: {
                        if isSubmitting {
                            HStack(spacing: 8) {
                                ProgressView()
                                Text("处理中…")
                            }
                        } else {
                            Text(confirmTitle)
                        }
                    }
                    .disabled(password.isEmpty || isSubmitting)
                }
            }
            .navigationTitle(title)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { dismiss() }
                        .disabled(isSubmitting)
                }
            }
        }
        .presentationDetents([.medium, .large])
    }
}

/// 首次使用 / 连不上服务器引导：分步检测服务器、令牌、配对，
/// 每步说清下一步，不是一句报错。
struct GuideView: View {
    @EnvironmentObject private var state: AppState

    var body: some View {
        List {
            Section {
                ForEach(Array(state.guideSteps.enumerated()), id: \.offset) { _, step in
                    HStack(alignment: .top, spacing: 12) {
                        Image(systemName: step.ok
                            ? "checkmark.circle.fill" : "exclamationmark.circle.fill")
                            .foregroundStyle(step.ok ? .green : .orange)
                            .font(.title3)
                        VStack(alignment: .leading, spacing: 4) {
                            Text(step.title).font(.headline)
                            Text(step.detail)
                                .font(.subheadline)
                                .foregroundStyle(.secondary)
                        }
                    }
                    .padding(.vertical, 2)
                }
            } header: {
                Text("分步检测")
            } footer: {
                Text("第一次用需要连电脑：打开签名助手，用快捷安装/添加设备完成配对，令牌和配对会自动注入手机，之后续签不用电脑。")
            }

            if let error = state.lastOverviewError, state.status == nil {
                Section("最近一次失败原因") {
                    Text(error)
                        .font(.subheadline)
                        .foregroundStyle(.red)
                        .textSelection(.enabled)
                }
            }

            Section {
                Button {
                    Task {
                        await state.loadOverview()
                        await state.checkChannels()
                    }
                } label: {
                    Label("重新检测", systemImage: "arrow.clockwise")
                }
                .disabled(state.isLoading || state.isCheckingChannels)

                LabeledContent("直连通道", value: state.directAvailabilityText)
                LabeledContent("回环通道", value: state.loopbackAvailabilityText)
                Text("直连需要连同一 Wi-Fi 并已开「在 Wi-Fi 上显示此 iPhone」；纯流量时直连通常不通，可以等连 Wi-Fi 再续签，或用回环。")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
        }
        .navigationTitle("使用引导")
        .navigationBarTitleDisplayMode(.inline)
        .task { await state.checkChannels() }
    }
}

/// 已装应用详情：版本、到期、设备、账号、大小、状态。
struct AppDetailView: View {
    @EnvironmentObject private var state: AppState
    let app: AppItem

    private var accountText: String {
        guard let accountId = app.accountId,
              let account = state.status?.accounts.first(where: { $0.id == accountId })
        else { return "未知" }
        return account.appleId ?? account.teamName ?? "未知"
    }

    var body: some View {
        List {
            Section {
                LabeledContent("名称", value: app.displayName)
                if let bundleId = app.bundleId {
                    LabeledContent("标识", value: bundleId)
                }
                LabeledContent("版本", value: app.version ?? "未知")
                LabeledContent("状态", value: app.isActiveApp ? "启用中" : "已停用（不占名额）")
                if let size = app.sizeBytes, size > 0 {
                    LabeledContent(
                        "大小",
                        value: ByteCountFormatter.string(
                            fromByteCount: size, countStyle: .file))
                }
            }
            Section("签名") {
                LabeledContent("剩余", value: app.remainingText)
                if let expires = app.expiresDate {
                    LabeledContent(
                        "到期时间",
                        value: expires.formatted(date: .abbreviated, time: .shortened))
                }
                if let refreshed = app.lastRefreshedDate {
                    LabeledContent(
                        "上次续签",
                        value: refreshed.formatted(date: .abbreviated, time: .shortened))
                }
                if let installed = app.installedAtDate {
                    LabeledContent(
                        "安装时间",
                        value: installed.formatted(date: .abbreviated, time: .shortened))
                }
                LabeledContent("自动续签", value: app.refreshEnabled ? "开" : "关")
                LabeledContent("签名账号", value: accountText)
                if let deviceName = app.deviceName {
                    LabeledContent("设备", value: deviceName)
                }
            }
            if let job = state.lastJob(for: app) {
                Section("上次任务") {
                    LabeledContent("结果", value: job.statusText)
                    if !job.detail.isEmpty {
                        Text(job.detail)
                            .font(.subheadline)
                            .foregroundStyle(job.isFailed ? .red : .secondary)
                            .textSelection(.enabled)
                    }
                }
            }
        }
        .navigationTitle(app.displayName)
        .navigationBarTitleDisplayMode(.inline)
    }
}

/// 账号管理：列表、切换主 ID、删除、添加 ID（Apple 登录+验证码）。
struct AccountManagementView: View {
    @EnvironmentObject private var state: AppState
    @State private var deletingAccount: AccountItem?
    @State private var showingAdd = false

    private var accounts: [AccountItem] { state.status?.accounts ?? [] }

    var body: some View {
        List {
            if accounts.isEmpty {
                Section {
                    Text("还没有 Apple ID。点下面添加，登录后就能签名续签。")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
            } else {
                Section("Apple ID") {
                    ForEach(accounts) { account in
                        HStack(spacing: 12) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(account.appleId ?? "未命名账号")
                                    .font(.body.weight(.medium))
                                Text("\(account.teamName ?? "") · \(account.appCount ?? 0) 个应用")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            if account.isPrimary == true {
                                Text("主 ID")
                                    .font(.caption.weight(.semibold))
                                    .foregroundStyle(.green)
                            } else {
                                Button("切换") {
                                    Task { await state.setPrimaryAccount(account) }
                                }
                                .buttonStyle(.bordered)
                                .disabled(state.isLoading)
                            }
                        }
                        .swipeActions(edge: .trailing) {
                            Button(role: .destructive) {
                                deletingAccount = account
                            } label: {
                                Label("删除", systemImage: "trash")
                            }
                        }
                    }
                }
            }
            Section {
                Button {
                    showingAdd = true
                } label: {
                    Label("添加 Apple ID", systemImage: "plus.circle")
                }
            } footer: {
                Text("切换主 ID 后，新签名和续签用这个 ID。删除账号后，它签的应用不能再用它续签。")
            }
        }
        .navigationTitle("账号管理")
        .navigationBarTitleDisplayMode(.inline)
        .refreshable { await state.loadOverview() }
        .sheet(item: $deletingAccount) { account in
            AdminPasswordConfirmSheet(
                title: "删除账号",
                message: "确定删除 \(account.appleId ?? "这个账号")？删除后此 Apple ID 的签名存储从服务器移除，关联应用不能再用它续签。",
                confirmTitle: "删除账号"
            ) { password in
                await state.deleteAccount(account, adminPassword: password)
            }
            .environmentObject(state)
        }
        .sheet(isPresented: $showingAdd) {
            AddAccountSheet()
                .environmentObject(state)
        }
    }
}

/// 添加 Apple ID：服务器异步登录，轮询到完成才算成功；
/// 需要验证码时在这里输，服务器自动换身份重试（上限 10 次）。
struct AddAccountSheet: View {
    @EnvironmentObject private var state: AppState
    @Environment(\.dismiss) private var dismiss

    @State private var appleId = ""
    @State private var password = ""
    @State private var code = ""
    @State private var loginKey: String?
    @State private var prompt: AppleLoginStatus.Prompt?
    @State private var statusText: String?
    @State private var errorText: String?
    @State private var isWorking = false

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField("Apple ID", text: $appleId)
                        .keyboardType(.emailAddress)
                        .textContentType(.username)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .disabled(isWorking || loginKey != nil)
                    SecureField("密码", text: $password)
                        .textContentType(.password)
                        .disabled(isWorking || loginKey != nil)
                } footer: {
                    Text("密码只发给你的服务器登录 Apple，不存明文。服务器会自动换身份重试，总共最多 10 次。")
                }

                if loginKey != nil {
                    Section("验证码") {
                        Text(prompt?.sms == true
                            ? "验证码已通过短信发送，请输入 6 位验证码。"
                            : "验证码默认已推送到你的其他 Apple 设备，请输入 6 位验证码；没收到可以改发短信。")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                        TextField("6 位验证码", text: $code)
                            .keyboardType(.numberPad)
                            .textContentType(.oneTimeCode)
                            .disabled(isWorking)
                        Button("提交验证码") {
                            Task { await submitCode() }
                        }
                        .disabled(code.count < 6 || isWorking)
                        if let numbers = prompt?.numbers, !numbers.isEmpty {
                            ForEach(Array(numbers.enumerated()), id: \.offset) { _, number in
                                Button("没收到？短信发送到尾号 \(number.lastTwoDigits ?? "")") {
                                    Task { await resend(action: "sendSms", numberId: number.id) }
                                }
                                .disabled(isWorking)
                            }
                        }
                        Button("重新发送到 Apple 设备") {
                            Task { await resend(action: "sendToDevices", numberId: nil) }
                        }
                        .disabled(isWorking)
                    }
                }

                if let statusText {
                    Section {
                        HStack(spacing: 8) {
                            if isWorking { ProgressView() }
                            Text(statusText).font(.subheadline)
                        }
                    }
                }
                if let errorText {
                    Section {
                        Label(errorText, systemImage: "exclamationmark.triangle.fill")
                            .foregroundStyle(.red)
                    }
                }

                if loginKey == nil {
                    Section {
                        Button {
                            Task { await begin() }
                        } label: {
                            Text(isWorking ? "登录中…" : "登录并添加")
                        }
                        .disabled(appleId.isEmpty || password.isEmpty || isWorking)
                    }
                }
            }
            .navigationTitle("添加 Apple ID")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { dismiss() }
                        .disabled(isWorking)
                }
            }
        }
    }

    private func begin() async {
        isWorking = true
        errorText = nil
        statusText = "正在登录…"
        do {
            let status = try await state.api.appleLoginBegin(
                appleId: appleId.trimmingCharacters(in: .whitespaces),
                password: password)
            password = ""
            await poll(status)
        } catch {
            password = ""
            isWorking = false
            statusText = nil
            errorText = (error as? LocalizedError)?.errorDescription
                ?? "Apple 登录失败，请稍后再试。"
        }
    }

    private func submitCode() async {
        guard let loginKey else { return }
        isWorking = true
        errorText = nil
        do {
            let status = try await state.api.appleLogin2FA(
                loginKey: loginKey, code: code)
            code = ""
            await poll(status)
        } catch {
            isWorking = false
            errorText = (error as? LocalizedError)?.errorDescription
                ?? "验证码提交失败，请重试。"
        }
    }

    private func resend(action: String, numberId: Int?) async {
        guard let loginKey else { return }
        isWorking = true
        errorText = nil
        do {
            let status = try await state.api.appleLoginResend(
                loginKey: loginKey, action: action, numberId: numberId)
            await poll(status)
            if self.loginKey != nil {
                state.noticeMessage = action == "sendSms"
                    ? "短信验证码已发送。" : "验证码已重新发送到 Apple 设备。"
            }
        } catch {
            isWorking = false
            errorText = (error as? LocalizedError)?.errorDescription
                ?? "发送验证码失败，请重试。"
        }
    }

    /// 轮询登录状态：done 才算成功，needs2fa 停下来等验证码，
    /// finished+error 如实报错。最多等约 15 分钟。
    private func poll(_ first: AppleLoginStatus) async {
        var status = first
        for _ in 0..<450 {
            if let key = status.loginKey { loginKey = key }
            if let attempt = status.attempt {
                let maxAttempts = status.maxAttempts ?? 10
                statusText = "第 \(attempt)/\(maxAttempts) 次登录中…"
            }
            if status.done == true {
                isWorking = false
                state.noticeMessage = "Apple ID 已添加。"
                await state.loadOverview()
                dismiss()
                return
            }
            if status.needs2fa == true || status.prompt != nil {
                prompt = status.prompt
                isWorking = false
                statusText = nil
                return
            }
            if status.finished == true || status.error != nil {
                isWorking = false
                statusText = nil
                loginKey = nil
                errorText = status.error ?? status.message
                    ?? "Apple 登录失败，请稍后再试。"
                return
            }
            guard let key = loginKey else {
                isWorking = false
                statusText = nil
                errorText = "服务器没返回登录状态，请重试。"
                return
            }
            try? await Task.sleep(for: .seconds(2))
            do {
                status = try await state.api.appleLoginStatus(loginKey: key)
            } catch {
                isWorking = false
                statusText = nil
                errorText = (error as? LocalizedError)?.errorDescription
                    ?? "查询登录状态失败，请稍后回来看 ID 是否已添加。"
                return
            }
        }
        isWorking = false
        statusText = nil
        errorText = "Apple 登录等待太久仍未完成，服务器可能还在处理，请稍后回来看 ID 是否已添加，不要马上重复登录。"
    }
}

/// 证书管理：列表、数量、删除（密码复核）。
struct CertificateManagementView: View {
    @EnvironmentObject private var state: AppState
    @State private var deletingCert: CertificateItem?

    var body: some View {
        List {
            Section {
                if let count = state.certCountValue {
                    LabeledContent(
                        "证书数量",
                        value: state.certLimitValue.map { "\(count) / \($0)" }
                            ?? "\(count)")
                }
                Text("删掉一张能腾出名额；用它签的应用会打不开，要重新签名。免费账号最多 2 张。")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }

            if let certs = state.certificates {
                if certs.isEmpty {
                    Section {
                        Text("还没有证书。添加 ID 并签名第一个应用后自动生成。")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }
                } else {
                    Section("证书") {
                        ForEach(certs) { cert in
                            VStack(alignment: .leading, spacing: 4) {
                                HStack {
                                    Text(cert.displayName)
                                        .font(.body.weight(.medium))
                                    if cert.isServerOwn {
                                        Text("本服务器在用")
                                            .font(.caption.weight(.semibold))
                                            .foregroundStyle(.green)
                                    } else if let machine = cert.machineName {
                                        Text(machine)
                                            .font(.caption)
                                            .foregroundStyle(.secondary)
                                    }
                                    Spacer()
                                    if cert.serialNumber != nil {
                                        Button(role: .destructive) {
                                            deletingCert = cert
                                        } label: {
                                            Text("删除")
                                        }
                                        .buttonStyle(.bordered)
                                    }
                                }
                                if let serial = cert.serialNumber {
                                    Text("序列号 \(serial)")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                        .textSelection(.enabled)
                                }
                                if let expires = cert.expiresDate {
                                    Text("到期 \(expires.formatted(date: .abbreviated, time: .omitted))")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                                if let status = cert.status, !status.isEmpty {
                                    Text(status == "Issued" ? "有效" : status)
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                            }
                            .padding(.vertical, 2)
                        }
                    }
                }
            } else {
                Section {
                    HStack(spacing: 8) {
                        ProgressView()
                        Text("正在加载证书…").foregroundStyle(.secondary)
                    }
                }
            }
        }
        .navigationTitle("证书管理")
        .navigationBarTitleDisplayMode(.inline)
        .refreshable { await state.loadCertificates() }
        .task { await state.loadCertificates() }
        .sheet(item: $deletingCert) { cert in
            AdminPasswordConfirmSheet(
                title: "删除证书",
                message: "确定删掉序列号 \(cert.serialNumber ?? "") 这张证书？用这张证书签的应用会立即打不开，需要重新签名才能恢复。"
                    + (cert.isServerOwn ? "这张是本服务器正在用的，删掉后下次签名会自动生成新证书。" : ""),
                confirmTitle: "删除证书"
            ) { password in
                await state.deleteCertificate(cert, adminPassword: password)
            }
            .environmentObject(state)
        }
    }
}
