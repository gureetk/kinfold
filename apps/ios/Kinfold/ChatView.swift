// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
import KinfoldCore
import SwiftUI

/**
 * The family's chat (plan §4, Phase 3): everyone in the family, end-to-end encrypted. Messages are
 * plain text, never fetched as links (PROTOCOL.md §8.1). While this view shows, with the app in
 * front, new messages count as read and don't notify. A long press on a message answers it.
 */
struct ChatView: View {
    @EnvironmentObject private var model: Model
    @Environment(\.scenePhase) private var phase
    @State private var text = ""
    @State private var replyTo: ChatMessage?
    @FocusState private var typing: Bool

    var body: some View {
        let messages = model.family?.chat ?? []
        VStack(spacing: 0) {
            ScrollViewReader { reader in
                ScrollView {
                    LazyVStack(spacing: 8) {
                        if messages.isEmpty {
                            Text("Messages go to everyone in the family, end-to-end encrypted: your server can't read them. Phones keep the last 90 days.")
                                .foregroundStyle(.secondary)
                                .padding(.vertical, 16)
                        }
                        ForEach(messages, id: \.key) { m in
                            Bubble(message: m, onReply: { replyTo = m; typing = true })
                                .id(m.key)
                        }
                    }
                    .padding(.horizontal, 12)
                }
                .onAppear { if let last = messages.last { reader.scrollTo(last.key, anchor: .bottom) } }
                .onChange(of: messages.count) { _, _ in
                    if let last = messages.last { withAnimation { reader.scrollTo(last.key, anchor: .bottom) } }
                }
            }
            if let r = replyTo {
                HStack {
                    Text("Answering \(r.name): \(model.app.chatPreview(text: r.text))")
                        .font(.footnote)
                        .lineLimit(1)
                    Spacer()
                    Button("Cancel") { replyTo = nil }.buttonStyle(.borderless)
                }
                .padding(.horizontal, 12)
            }
            HStack(alignment: .bottom, spacing: 8) {
                TextField("Message", text: $text, axis: .vertical)
                    .lineLimit(1...5)
                    .textFieldStyle(.roundedBorder)
                    .focused($typing)
                    .onChange(of: text) { _, new in
                        let max = Int(model.app.chatMaxChars())
                        if new.count > max { text = String(new.prefix(max)) }
                    }
                Button("Send") {
                    let sending = text
                    let answering = replyTo?.id
                    text = ""
                    replyTo = nil
                    // The message shows at once, with whether it went.
                    model.app.sendChat(text: sending, replyTo: answering) { _ in }
                }
                .prominentButton()
                .disabled(model.app.chatText(text: text) == nil || model.family?.circleId == nil)
            }
            .padding(12)
        }
        .navigationTitle("Chat")
        .navigationBarTitleDisplayMode(.inline)
        .onAppear { model.app.chatViewing(on: phase == .active) }
        // Locking the phone or going to another app leaves the view where it is.
        .onChange(of: phase) { _, now in model.app.chatViewing(on: now == .active) }
        .onDisappear { model.app.chatViewing(on: false) }
    }
}

private struct Bubble: View {
    let message: ChatMessage
    let onReply: () -> Void
    @EnvironmentObject private var model: Model
    @StateObject private var deleting = Act()

    var body: some View {
        let m = message
        HStack {
            if m.mine { Spacer(minLength: 40) }
            VStack(alignment: .leading, spacing: 2) {
                if !m.mine {
                    Text(m.name).font(.caption.weight(.semibold)).foregroundStyle(Brand.accent)
                }
                if m.replyTo != nil {
                    Text(m.replyText.map { "\(m.replyName ?? "Someone"): \($0)" } ?? "Answering a message this phone doesn't have")
                        .font(.footnote)
                        .padding(6)
                        .background(Color.secondary.opacity(0.12), in: RoundedRectangle(cornerRadius: 8))
                }
                Text(m.text)
                if m.state == ChatState.sending {
                    Text("Sending…").font(.caption2).foregroundStyle(.secondary)
                } else if m.state == ChatState.failed {
                    HStack {
                        Text("Not sent").font(.caption2).foregroundStyle(.red)
                        Button("Try again") { model.app.resendChat(id: m.id) { _ in } }.font(.caption2).buttonStyle(.borderless)
                        Button("Delete", role: .destructive) { deleting.run { model.app.discardChat(id: m.id, done: $0) } }.font(.caption2).buttonStyle(.borderless)
                    }
                    Failed(act: deleting)
                } else {
                    Text(SettingsView.when(m.at)).font(.caption2).foregroundStyle(.secondary)
                }
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 8)
            .background(m.mine ? Brand.card : Color.secondary.opacity(0.12), in: RoundedRectangle(cornerRadius: 16))
            .contextMenu { Button("Answer", action: onReply) }
            .accessibilityElement(children: .combine)
            .accessibilityAction(named: "Answer", onReply)
            if !m.mine { Spacer(minLength: 40) }
        }
    }
}

private extension ChatMessage {
    /** Unique in the list: a message's ID is its sender's, so two people's could match. */
    var key: String { account.hex + id.hex }
}
