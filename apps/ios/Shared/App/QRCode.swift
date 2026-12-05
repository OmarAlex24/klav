import CoreImage
import CoreImage.CIFilterBuiltins
import SwiftUI

/// A QR code drawn by the system (Core Image's `CIQRCodeGenerator`, ADR
/// 0029 §9): one pixel per module, pure black on pure white, with the
/// quiet zone the QR standard asks for. The iPhone and the Mac draw it the
/// same way, light or dark: a scanner wants dark modules on light paper.
struct QRMatrix: Equatable {
    /// White modules around the symbol on each side.
    static let quietZone = 4

    /// Modules per side, quiet zone included.
    let size: Int
    /// Row by row from the top; `true` is a dark module.
    let dark: [Bool]

    /// The code for `text` with error correction M (ADR 0029 §6); nil when
    /// the text doesn't fit in a QR code.
    init?(_ text: String, correction: String = "M") {
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(text.utf8)
        filter.correctionLevel = correction
        guard let output = filter.outputImage,
              let generated = CIContext(options: [.workingColorSpace: NSNull()])
                .createCGImage(output, from: output.extent.integral) else { return nil }
        let width = generated.width, height = generated.height
        guard width > 0, width == height else { return nil }
        // One byte per pixel, at the generator's own size: no scaling, so no
        // pixel is ever a blend of two modules. A bitmap context keeps the
        // top row first in memory.
        var pixels = [UInt8](repeating: 255, count: width * height)
        let drawn = pixels.withUnsafeMutableBytes { buffer -> Bool in
            guard let context = CGContext(data: buffer.baseAddress, width: width, height: height, bitsPerComponent: 8,
                                          bytesPerRow: width, space: CGColorSpaceCreateDeviceGray(),
                                          bitmapInfo: CGImageAlphaInfo.none.rawValue) else { return false }
            context.interpolationQuality = .none
            context.draw(generated, in: CGRect(x: 0, y: 0, width: width, height: height))
            return true
        }
        guard drawn else { return nil }
        // The symbol is the box around its dark modules (the finder
        // patterns sit in three corners): whatever margin Core Image left
        // is replaced by exactly `quietZone` modules.
        var top = height, left = width, bottom = -1, right = -1
        for y in 0..<height {
            for x in 0..<width where pixels[y * width + x] < 128 {
                top = min(top, y); bottom = max(bottom, y)
                left = min(left, x); right = max(right, x)
            }
        }
        guard bottom >= top, right - left == bottom - top else { return nil }
        let symbol = right - left + 1
        let size = symbol + 2 * Self.quietZone
        var dark = [Bool](repeating: false, count: size * size)
        for y in 0..<symbol {
            for x in 0..<symbol {
                dark[(y + Self.quietZone) * size + x + Self.quietZone] = pixels[(top + y) * width + left + x] < 128
            }
        }
        self.size = size
        self.dark = dark
    }

    /// The matrix as a grey image, one pixel per module: 0 dark, 255 light.
    var image: CGImage? {
        let bytes = dark.map { $0 ? UInt8(0) : UInt8(255) }
        guard let provider = CGDataProvider(data: Data(bytes) as CFData) else { return nil }
        return CGImage(width: size, height: size, bitsPerComponent: 8, bitsPerPixel: 8, bytesPerRow: size,
                       space: CGColorSpaceCreateDeviceGray(), bitmapInfo: CGBitmapInfo(rawValue: CGImageAlphaInfo.none.rawValue),
                       provider: provider, decode: nil, shouldInterpolate: false, intent: .defaultIntent)
    }
}

/// A QR code on screen, never blurred: the image is scaled by nearest
/// neighbour to a whole number of device pixels per module, so every
/// module is the same size and its edges stay sharp. `side` is the most
/// it may take; it snaps down to fit whole modules.
struct QRCodeView: View {
    let text: String
    var side: CGFloat = 232
    @Environment(\.displayScale) private var scale

    var body: some View {
        let rendered = QRCodeCache.rendered(text)
        let modules = CGFloat(rendered?.size ?? 1)
        let unit = max(1, (side * scale / modules).rounded(.down)) / scale
        let actual = rendered == nil ? side : unit * modules
        Group {
            if let image = rendered?.image {
                Image(decorative: image, scale: 1)
                    .interpolation(.none)
                    .antialiased(false)
                    .resizable()
            } else {
                Color.white
            }
        }
        .frame(width: actual, height: actual)
        .crossCorners()
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(Text("QR code"))
        .accessibilityIdentifier("device-link-qr")
    }
}

/// The last codes drawn, so a view that redraws every second (a countdown
/// next to it) doesn't run Core Image again for the same text.
@MainActor
enum QRCodeCache {
    struct Rendered {
        let size: Int
        let image: CGImage
    }

    private static var last: [(text: String, rendered: Rendered)] = []

    static func rendered(_ text: String) -> Rendered? {
        if let hit = last.first(where: { $0.text == text }) { return hit.rendered }
        guard let matrix = QRMatrix(text), let image = matrix.image else { return nil }
        let rendered = Rendered(size: matrix.size, image: image)
        last = Array(([(text, rendered)] + last).prefix(4))
        return rendered
    }
}
