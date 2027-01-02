import SwiftUI

/// 「队列」：签名、续签、安装等任务的状态列表。
///
/// 契约（与 Core 对齐，服务端字段为准）：
/// - `AppState.jobs: [JobItem]`；
/// - `JobItem` 展示字段（由服务端 status/displayName/message/createdAt 推导）：
///   `id`、`title`、`detail`、`statusText`、
///   `progress: Double?`（0…1，服务端没给时为 nil、进行中改展示不定进度条）、
///   `isActive` / `isFinished` / `isFailed` / `isCancelled`、
///   `createdAt: Date?`、`updatedAt: Date?`；
/// - 下拉刷新走 `loadOverview()`。左滑/长按可取消未完成任务、删除已结束记录，失败原因完整展示、可长按复制。
struct QueueView: View {
    @EnvironmentObject private var state: AppState

    private var runningCount: Int {
        state.jobs.filter { $0.isActive }.count
    }

    private var finishedCount: Int {
        state.jobs.filter { $0.isFinished && !$0.isFailed && !$0.isCancelled }.count
    }

    private var failedCount: Int {
        state.jobs.filter { $0.isFailed }.count
    }

    var body: some View {
        NavigationStack {
            Group {
                if state.jobs.isEmpty {
                    emptyState
                } else {
                    jobList
                }
            }
            .navigationTitle("队列")
        }
    }

    private var emptyState: some View {
        VStack(spacing: 12) {
            Image(systemName: "tray")
                .font(.system(size: 44))
                .foregroundStyle(.secondary)
            Text("队列是空的")
                .font(.headline)
            Text("续签、签名和安装任务会出现在这里，可以看进度和结果。")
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

    private var jobList: some View {
        List {
            Section {
                HStack(spacing: 16) {
                    summaryItem(title: "进行中", count: runningCount, color: .blue)
                    summaryItem(title: "已完成", count: finishedCount, color: .green)
                    summaryItem(title: "失败", count: failedCount, color: .red)
                    Spacer()
                }
            }

            Section("任务") {
                ForEach(state.jobs) { job in
                    JobRowView(job: job)
                        .swipeActions(edge: .trailing) {
                            if job.isActive {
                                Button(role: .destructive) {
                                    Task { await state.cancelJob(job) }
                                } label: {
                                    Label("取消", systemImage: "xmark.circle")
                                }
                            } else if job.isFinished {
                                Button(role: .destructive) {
                                    Task { await state.deleteJob(job) }
                                } label: {
                                    Label("删除", systemImage: "trash")
                                }
                            }
                        }
                        .contextMenu {
                            if job.isActive {
                                Button(role: .destructive) {
                                    Task { await state.cancelJob(job) }
                                } label: {
                                    Label("取消任务", systemImage: "xmark.circle")
                                }
                            } else if job.isFinished {
                                Button(role: .destructive) {
                                    Task { await state.deleteJob(job) }
                                } label: {
                                    Label("删除记录", systemImage: "trash")
                                }
                            }
                        }
                }
            }
        }
        .refreshable {
            await state.loadOverview()
        }
    }

    private func summaryItem(title: String, count: Int, color: Color) -> some View {
        VStack(spacing: 2) {
            Text("\(count)")
                .font(.title3.weight(.semibold))
                .foregroundStyle(color)
            Text(title)
                .font(.caption)
                .foregroundStyle(.secondary)
        }
    }
}

/// 单条任务：状态图标、标题、说明、进度和创建时间。
private struct JobRowView: View {
    let job: JobItem

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            statusIcon
                .frame(width: 24, height: 24)

            VStack(alignment: .leading, spacing: 4) {
                HStack {
                    Text(job.title)
                        .font(.body.weight(.medium))
                        .lineLimit(1)
                    Spacer()
                    Text(job.statusText)
                        .font(.caption.weight(.medium))
                        .foregroundStyle(statusColor)
                }

                if !job.detail.isEmpty {
                    // 失败原因完整展示不截断、可长按复制，方便排查和反馈；
                    // 其余状态的说明最多两行，避免列表被刷屏。
                    Text(job.isFailed ? "失败原因：\(job.detail)" : job.detail)
                        .font(.subheadline)
                        .foregroundStyle(job.isFailed ? .red : .secondary)
                        .lineLimit(job.isFailed ? nil : 2)
                        .textSelection(.enabled)
                } else if job.isFailed {
                    Text("失败原因：服务器没给出具体原因。")
                        .font(.subheadline)
                        .foregroundStyle(.red)
                }

                if !job.isFinished {
                    if let progress = job.progress {
                        VStack(alignment: .leading, spacing: 4) {
                            HStack(spacing: 8) {
                                ProgressView(value: min(max(progress, 0), 1))
                                Text("\(Int(min(max(progress, 0), 1) * 100))%")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                    .monospacedDigit()
                            }
                            Text(job.stageText)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    } else if job.isActive {
                        // 服务端没给百分比时用转圈表示还在跑，不编造百分比。
                        HStack(spacing: 8) {
                            ProgressView()
                            Text(job.stageText)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                }

                if let deviceName = job.deviceName, !deviceName.isEmpty {
                    Text("设备：\(deviceName)")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                if let attempts = job.attempts, attempts > 1 {
                    Text("已尝试 \(attempts) 次")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }

                if let createdAt = job.createdAt {
                    Text("创建于 \(createdAt.formatted(date: .abbreviated, time: .shortened))")
                        .font(.caption)
                        .foregroundStyle(.tertiary)
                }
                if let updatedAt = job.updatedAt, updatedAt != job.createdAt {
                    Text("更新于 \(updatedAt.formatted(date: .abbreviated, time: .shortened))")
                        .font(.caption)
                        .foregroundStyle(.tertiary)
                }
            }
        }
        .padding(.vertical, 2)
    }

    @ViewBuilder
    private var statusIcon: some View {
        if job.isFailed {
            Image(systemName: "xmark.circle.fill")
                .foregroundStyle(.red)
        } else if job.isCancelled {
            Image(systemName: "slash.circle")
                .foregroundStyle(.secondary)
        } else if job.isFinished {
            Image(systemName: "checkmark.circle.fill")
                .foregroundStyle(.green)
        } else if job.progress != nil {
            ProgressView()
        } else {
            Image(systemName: "clock")
                .foregroundStyle(.secondary)
        }
    }

    private var statusColor: Color {
        if job.isFailed {
            return .red
        } else if job.isCancelled {
            return .secondary
        } else if job.isFinished {
            return .green
        } else {
            return .blue
        }
    }
}
