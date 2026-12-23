// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
//
// QR codes: drawn with Core Image, read with the camera through AVFoundation. Nothing leaves the phone.

import AVFoundation
import CoreImage.CIFilterBuiltins
import SwiftUI
import UIKit

enum QR {
    /** [text] as a QR code, sharp at any size. */
    static func image(_ text: String) -> UIImage? {
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(text.utf8)
        filter.correctionLevel = "M"
        guard let output = filter.outputImage?.transformed(by: CGAffineTransform(scaleX: 10, y: 10)),
              let cg = CIContext().createCGImage(output, from: output.extent) else { return nil }
        return UIImage(cgImage: cg)
    }
}

/** The camera, reading the first QR code it sees and handing it to [found]; or why there is no picture. */
struct Scanner: View {
    let found: (String) -> Void
    @Environment(\.scenePhase) private var phase
    @State private var allowed = AVCaptureDevice.authorizationStatus(for: .video)
    @State private var broken = AVCaptureDevice.default(for: .video) == nil

    var body: some View {
        Group {
            if broken {
                message("This \(thisDeviceWord)'s camera can't be used right now.")
            } else {
                switch allowed {
                case .authorized:
                    CameraView(found: found) { broken = true }
                case .notDetermined:
                    ProgressView()
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                        .onAppear {
                            AVCaptureDevice.requestAccess(for: .video) { _ in DispatchQueue.main.async { look() } }
                        }
                default:
                    message("Kinfold may not use the camera, so it can't scan the code. Turn on Camera for Kinfold in Settings.", settings: true)
                }
            }
        }
        .onChange(of: phase) { _, now in
            if now == .active { look() }
        }
    }

    private func look() { allowed = AVCaptureDevice.authorizationStatus(for: .video) }

    private func message(_ text: String, settings: Bool = false) -> some View {
        VStack(spacing: 16) {
            Text(text).multilineTextAlignment(.center)
            if settings { SettingsButton().buttonStyle(.bordered) }
        }
        .padding(24)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}

private struct CameraView: UIViewControllerRepresentable {
    let found: (String) -> Void
    /** The camera didn't open. */
    let failed: () -> Void

    func makeUIViewController(context: Context) -> ScannerController {
        let c = ScannerController()
        c.found = found
        c.failed = failed
        return c
    }

    func updateUIViewController(_ controller: ScannerController, context: Context) {}
}

final class ScannerController: UIViewController, AVCaptureMetadataOutputObjectsDelegate {
    var found: ((String) -> Void)?
    var failed: (() -> Void)?
    private let session = AVCaptureSession()
    private var preview: AVCaptureVideoPreviewLayer?
    private var done = false

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .black
        guard let camera = AVCaptureDevice.default(for: .video),
              let input = try? AVCaptureDeviceInput(device: camera),
              session.canAddInput(input) else { return fail() }
        session.addInput(input)
        let output = AVCaptureMetadataOutput()
        guard session.canAddOutput(output) else { return fail() }
        session.addOutput(output)
        output.setMetadataObjectsDelegate(self, queue: .main)
        output.metadataObjectTypes = [.qr]
        let layer = AVCaptureVideoPreviewLayer(session: session)
        layer.videoGravity = .resizeAspectFill
        view.layer.addSublayer(layer)
        preview = layer
    }

    /** Not while SwiftUI is still making the view. */
    private func fail() { DispatchQueue.main.async { [weak self] in self?.failed?() } }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        preview?.frame = view.bounds
    }

    override func viewWillAppear(_ animated: Bool) {
        super.viewWillAppear(animated)
        let session = session
        DispatchQueue.global(qos: .userInitiated).async { session.startRunning() }
    }

    override func viewWillDisappear(_ animated: Bool) {
        super.viewWillDisappear(animated)
        let session = session
        DispatchQueue.global(qos: .userInitiated).async { session.stopRunning() }
    }

    func metadataOutput(_ output: AVCaptureMetadataOutput, didOutput objects: [AVMetadataObject], from connection: AVCaptureConnection) {
        guard !done, let code = (objects.first as? AVMetadataMachineReadableCodeObject)?.stringValue else { return }
        done = true
        found?(code)
    }
}
