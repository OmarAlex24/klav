import AVFoundation
import CoreImage
import SwiftUI
import UIKit

/// Whether the camera can be used to scan, and asks once.
enum CameraAccess {
    case ready, denied, missing

    static func check() async -> CameraAccess {
        guard AVCaptureDevice.default(for: .video) != nil else { return .missing }
        switch AVCaptureDevice.authorizationStatus(for: .video) {
        case .authorized: return .ready
        case .notDetermined: return await AVCaptureDevice.requestAccess(for: .video) ? .ready : .denied
        default: return .denied
        }
    }
}

/// The camera, reading QR codes as they come into view. Each text is
/// reported once.
struct QRCameraView: UIViewControllerRepresentable {
    let onCode: (String) -> Void

    func makeUIViewController(context: Context) -> QRCameraController {
        let controller = QRCameraController()
        controller.onCode = onCode
        return controller
    }

    func updateUIViewController(_ controller: QRCameraController, context: Context) {
        controller.onCode = onCode
    }
}

final class QRCameraController: UIViewController, AVCaptureMetadataOutputObjectsDelegate {
    var onCode: ((String) -> Void)?
    private let session = AVCaptureSession()
    private let queue = DispatchQueue(label: "dev.klav.camera")
    private var preview: AVCaptureVideoPreviewLayer?
    private var seen: Set<String> = []

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .black
        guard let device = AVCaptureDevice.default(for: .video),
              let input = try? AVCaptureDeviceInput(device: device),
              session.canAddInput(input) else { return }
        session.addInput(input)
        let output = AVCaptureMetadataOutput()
        guard session.canAddOutput(output) else { return }
        session.addOutput(output)
        output.setMetadataObjectsDelegate(self, queue: .main)
        output.metadataObjectTypes = [.qr]
        let layer = AVCaptureVideoPreviewLayer(session: session)
        layer.videoGravity = .resizeAspectFill
        view.layer.addSublayer(layer)
        preview = layer
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        preview?.frame = view.bounds
    }

    override func viewWillAppear(_ animated: Bool) {
        super.viewWillAppear(animated)
        let session = session
        queue.async { if !session.isRunning { session.startRunning() } }
    }

    override func viewWillDisappear(_ animated: Bool) {
        super.viewWillDisappear(animated)
        let session = session
        queue.async { if session.isRunning { session.stopRunning() } }
    }

    func metadataOutput(_ output: AVCaptureMetadataOutput, didOutput objects: [AVMetadataObject],
                        from connection: AVCaptureConnection) {
        for object in objects {
            guard let code = object as? AVMetadataMachineReadableCodeObject,
                  let text = code.stringValue, seen.insert(text).inserted else { continue }
            UINotificationFeedbackGenerator().notificationOccurred(.success)
            onCode?(text)
        }
    }
}

/// The camera with its states: asking for access, denied (with a way to
/// Settings) and missing, each in its own words.
struct QRCameraBox: View {
    /// What to say when Klav may not use the camera.
    let denied: String
    /// What to say when the iPhone has no camera.
    let missing: String
    let onCode: (String) -> Void
    @State private var access: CameraAccess?

    var body: some View {
        Group {
            switch access {
            case .ready:
                QRCameraView(onCode: onCode)
                    .overlay(Rectangle().strokeBorder(Palette.papel.opacity(0.9), lineWidth: 2).padding(40))
                    .accessibilityLabel("Camera")
            case .denied:
                unavailable(denied, settings: true)
            case .missing:
                unavailable(missing, settings: false)
            case nil:
                Palette.niebla
            }
        }
        .task { access = await CameraAccess.check() }
    }

    private func unavailable(_ text: String, settings: Bool) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(text).font(.ui(15)).foregroundStyle(Palette.tinta)
                .fixedSize(horizontal: false, vertical: true)
            if settings {
                Button("Open Settings") {
                    if let url = URL(string: UIApplication.openSettingsURLString) { UIApplication.shared.open(url) }
                }
                .buttonStyle(SecondaryButtonStyle(compact: true))
            }
        }
        .padding(20)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .background(Palette.niebla)
    }
}

/// The camera sheet: the picture, a square to aim, how many QR codes are
/// in and which are missing. Closes by hand: an export can have several.
struct QRScanSheet: View {
    let added: Int
    let missing: [ImportMissingInfo]
    let problem: String?
    let onCode: (String) -> Void
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                Title("Scan the QR codes", size: 22)
                Spacer()
                Button("Done") { dismiss() }.buttonStyle(SecondaryButtonStyle(compact: true))
            }
            .padding(.horizontal, 20)
            .frame(minHeight: 64)
            .overlay(alignment: .bottom) { Rule() }
            VStack(alignment: .leading, spacing: 14) {
                Text("Point the camera at each QR code on the other phone’s Transfer accounts screen. Klav adds every one it reads.")
                    .font(.ui(15)).foregroundStyle(Palette.gris)
                    .fixedSize(horizontal: false, vertical: true)
                QRCameraBox(denied: String(localized: "Klav can’t use the camera. Turn it on in the iPhone’s Settings › Klav, or choose screenshots instead."),
                            missing: String(localized: "This iPhone has no camera available. Choose screenshots of the QR codes, or paste their links."),
                            onCode: onCode)
                    .aspectRatio(1, contentMode: .fit)
                    .crossCorners()
                    .frame(maxWidth: .infinity)
                Text(added == 0 ? String(localized: "No QR code read yet.") : String(localized: "\(added) QR codes added"))
                    .font(.ui(16, .medium)).foregroundStyle(Palette.tinta)
                    .accessibilityIdentifier("scan-count")
                ForEach(missing, id: \.size) { batch in
                    Notice(text: missingText(batch), tone: .info)
                }
                if let problem { Notice(text: problem) }
            }
            .padding(20)
            Spacer(minLength: 0)
        }
        .background(Palette.papel)
    }
}
