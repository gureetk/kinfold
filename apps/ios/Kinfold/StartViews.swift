// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
//
// The ways in: setting up from the server's setup code, and joining with an invite (PROTOCOL.md §9).
// Adding this phone to an account, and recovering one, are in DeviceViews.

import KinfoldCore
import SwiftUI

/**
 * The ways in. Each needs a passcode, which keeps the account's key (PROTOCOL.md §4.1), so without
 * one the view asks for it instead, and looks again when the person comes back from Settings.
 */
struct StartView: View {
    @EnvironmentObject private var model: Model
    @Environment(\.scenePhase) private var phase
    @State private var hasLock = Presence.canStart()

    var body: some View {
        NavigationStack {
            VStack(alignment: .leading, spacing: 16) {
                Text("Your family's locations, on your family's own server, which can't read them.")
                    .foregroundStyle(.secondary)
                if model.waiting != nil || model.joining {
                    JoinWaitingView()
                } else if !hasLock {
                    Text("First, set a passcode").font(.headline)
                    Text("Kinfold keeps your account's key behind this \(thisDeviceWord)'s passcode, so that only you can add a phone, make a recovery kit or agree to join a family. Set one in Settings › Face ID & Passcode, then come back here.")
                } else {
                    NavigationLink {
                        JoinView()
                    } label: {
                        Label("Join your family with an invite", systemImage: "qrcode.viewfinder")
                            .frame(maxWidth: .infinity)
                    }
                    .prominentButton()
                    NavigationLink {
                        SetUpView()
                    } label: {
                        Label("Set up from your server's code", systemImage: "server.rack")
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.bordered)
                    Text("Set up only on the first phone in the family, with the code your server's `kinfold setup` shows. Everyone else joins with an invite from a phone already in.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                    Divider()
                    Text("Already in a family?").font(.headline)
                    NavigationLink {
                        LinkThisPhoneView()
                    } label: {
                        Label("Add this \(thisDeviceWord) to my account", systemImage: "iphone.and.arrow.forward")
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.bordered)
                    Text("You use Kinfold on another phone or tablet: it shows a code to scan.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                    NavigationLink("Use a recovery kit") {
                        RecoverView()
                    }
                    Text("Your phone is lost, and you printed a recovery kit.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
                if let error = model.flowError {
                    Text(error).foregroundStyle(.red)
                }
                Spacer()
            }
            .padding()
            .navigationTitle("Kinfold")
        }
        .onChange(of: phase) { _, now in
            if now == .active { hasLock = Presence.canStart() }
        }
    }
}

/**
 * This phone was set up, and the key that opens what Kinfold keeps is no longer in its Keychain.
 * Nothing else can be shown, and nothing is written, until the person has chosen: to look again, or
 * to erase it all and add the phone anew.
 */
struct KeysGoneView: View {
    @EnvironmentObject private var model: Model
    @State private var asking = false
    @State private var erasing = false

    var body: some View {
        NavigationStack {
            VStack(alignment: .leading, spacing: 16) {
                Text("This \(thisDeviceWord) can't read its keys any more").font(.headline)
                Text("Your family can't see where you are, and you don't hear from them here, SOS included. Add this \(thisDeviceWord) to your family again from another of your phones, or use your recovery kit.")
                Button {
                    asking = true
                } label: {
                    Text(erasing ? "Erasing…" : "Start again on this \(thisDeviceWord)").frame(maxWidth: .infinity)
                }
                .prominentButton()
                Button {
                    model.lookForKeys()
                } label: {
                    Text("Look again").frame(maxWidth: .infinity)
                }
                .buttonStyle(.bordered)
                Text("Restarting the \(thisDeviceWord) sometimes helps: try that first.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                Spacer()
            }
            .disabled(erasing)
            .padding()
            .navigationTitle("Kinfold")
        }
        .confirmationDialog("Start again?", isPresented: $asking, titleVisibility: .visible) {
            Button("Erase", role: .destructive) {
                erasing = true
                model.startAgain()
            }
        } message: {
            Text("Kinfold erases what it keeps here, which it can't read. Then you can add this \(thisDeviceWord), or use your recovery kit.")
        }
    }
}

/** A code typed or pasted, or scanned with the camera. */
struct CodeField: View {
    let title: String
    @Binding var code: String
    @State private var scanning = false

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            TextField(title, text: $code, axis: .vertical)
                .font(.system(.footnote, design: .monospaced))
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .lineLimit(2...5)
                .textFieldStyle(.roundedBorder)
            Button {
                scanning = true
            } label: {
                Label("Scan the code", systemImage: "camera")
            }
        }
        .sheet(isPresented: $scanning) {
            Scanner { found in
                code = found
                scanning = false
            }
            .ignoresSafeArea()
        }
    }
}

struct SetUpView: View {
    @EnvironmentObject private var model: Model
    @State private var code = ""
    @State private var name = ""
    @State private var circle = "Family"

    var body: some View {
        Form {
            Section {
                CodeField(title: "The setup code (KFS0…)", code: $code)
            } footer: {
                Text("This phone checks the server's key against the code before it sends anything.")
            }
            Section("You") {
                TextField("Your name", text: $name)
                TextField("The family's name", text: $circle)
            }
            Section {
                if let flow = model.flow {
                    HStack {
                        ProgressView()
                        Text(flow)
                    }
                } else {
                    Button("Set up and create the family") {
                        model.setUp(code: code.trimmingCharacters(in: .whitespacesAndNewlines), myName: name.trimmed, circleName: circle.trimmed)
                    }
                    .disabled(code.isEmpty || name.trimmed.isEmpty || circle.trimmed.isEmpty)
                }
                if let error = model.flowError {
                    Text(error).foregroundStyle(.red)
                }
            }
        }
        .navigationTitle("Set up")
    }
}

/** For a phone set up but in no circle, as after a setup that stopped half way. */
struct CreateCircleView: View {
    @EnvironmentObject private var model: Model
    @State private var name = ""
    @State private var circle = "Family"

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField("Your name", text: $name)
                    TextField("The family's name", text: $circle)
                } footer: {
                    Text("This phone is set up with your server, but in no family yet.")
                }
                Section {
                    if let flow = model.flow {
                        HStack {
                            ProgressView()
                            Text(flow)
                        }
                    } else {
                        Button("Create the family") {
                            model.createCircle(myName: name.trimmed, circleName: circle.trimmed)
                        }
                        .disabled(name.trimmed.isEmpty || circle.trimmed.isEmpty)
                    }
                    if let error = model.flowError {
                        Text(error).foregroundStyle(.red)
                    }
                }
            }
            .navigationTitle("Your family")
        }
    }
}

/**
 * The join screen (PROTOCOL.md §9.1): the terms on offer, before anything is sent. The circle's
 * and the inviter's names are what the invite says; the safety code, compared on both phones,
 * is what proves who invited.
 */
struct JoinView: View {
    @EnvironmentObject private var model: Model
    @State private var code = ""
    @State private var name = ""

    var body: some View {
        Form {
            if code.isEmpty {
                // Invites are QR codes only (PROTOCOL.md §9.1): "paste this into Kinfold" is no message to trust.
                Section {
                    ScanOnly(prefix: "KFI0") { code = $0 }
                } footer: {
                    Text("On a family member's phone, open Kinfold and choose Invite. Scan the code it shows.")
                }
            }
            if let terms = model.app.inviteTerms(code: code) {
                Section("The invite") {
                    Text("Join **\(terms.circleName)**, invited by **\(terms.inviterName.isEmpty ? "someone" : terms.inviterName)**.")
                    if terms.adult {
                        Text("You join as an adult: you see the family, the family sees you, and no one sets rules for you.")
                            .foregroundStyle(.secondary)
                    } else if terms.teen == nil {
                        Text("This invite can't be used: its terms are damaged or have ended. Ask for a new one.")
                            .foregroundStyle(.red)
                    }
                }
                if let teen = terms.teen {
                    // Everything a teen agrees to, before they agree (PROTOCOL.md §9).
                    TeenTermsSections(teen: teen)
                }
                if terms.adult || terms.teen != nil {
                    Section("You") {
                        TextField("Your name", text: $name)
                        Button(terms.adult ? "Join" : "Agree and join") {
                            model.join(code: terms.code, myName: name.trimmed)
                        }
                        .disabled(name.trimmed.isEmpty || model.flow != nil)
                        if let flow = model.flow {
                            HStack {
                                ProgressView()
                                Text(flow)
                            }
                        }
                    }
                }
            } else if !code.isEmpty {
                Text("That isn't an invite.").foregroundStyle(.red)
            }
            if let error = model.flowError {
                Text(error).foregroundStyle(.red)
            }
        }
        .navigationTitle("Join")
    }
}

/** While the inviter's phone decides: the safety code both phones show. */
struct JoinWaitingView: View {
    @EnvironmentObject private var model: Model

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            if let waiting = model.waiting {
                Text("Check that \(waiting.inviter)'s phone shows this safety code, then they let you in.")
                Text(waiting.code)
                    .font(.system(.title3, design: .monospaced).weight(.medium))
                    .padding()
                    .frame(maxWidth: .infinity)
                    .background(Brand.card, in: RoundedRectangle(cornerRadius: 12))
                Text("If the codes differ, someone else made this invite: cancel, and don't join.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            } else {
                HStack {
                    ProgressView()
                    Text(model.flow ?? "Joining")
                }
            }
            Button("Cancel", role: .cancel) { model.cancelFlow() }
        }
    }
}

extension String {
    var trimmed: String { trimmingCharacters(in: .whitespacesAndNewlines) }
}
