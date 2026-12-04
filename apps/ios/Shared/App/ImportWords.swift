import CoreImage
import Foundation

// What the iPhone's and the Mac's imports (ADR 0024, ADR 0055) say and
// read the same way: the QR codes of a picture, a row's changes, the
// summary of a preview and the QR codes still missing.

/// Reads the QR codes in a picture (a screenshot of Google
/// Authenticator's Transfer accounts screen). Core Image, on the device:
/// the picture goes nowhere.
enum QRReader {
    static func messages(in data: Data) -> [String] {
        guard let image = CIImage(data: data, options: [.applyOrientationProperty: true]) else { return [] }
        return messages(in: image)
    }

    static func messages(in image: CIImage) -> [String] {
        let detector = CIDetector(ofType: CIDetectorTypeQRCode, context: nil,
                                  options: [CIDetectorAccuracy: CIDetectorAccuracyHigh])
        return (detector?.features(in: image) ?? []).compactMap { ($0 as? CIQRCodeFeature)?.messageString }
    }
}

/// What an import row's change means, for the person.
func importChange(_ wire: String) -> String {
    switch wire {
    case "password_added": return String(localized: "password added")
    case "password_replaced": return String(localized: "new password, the old one goes to its history")
    case "password_kept": return String(localized: "Klav’s password is newer, the imported one goes to its history")
    case "history_added": return String(localized: "earlier passwords kept in its history")
    case "totp_added": return String(localized: "one-time code added")
    case "totp_second": return String(localized: "a second one-time code added")
    case "urls_added": return String(localized: "sites added")
    case "notes_added": return String(localized: "notes added")
    case "fields_added": return String(localized: "fields added")
    case "tags_added": return String(localized: "tags added")
    case "renamed": return String(localized: "the title was taken")
    case "totp_item": return String(localized: "no matching login, its own one-time code item")
    case "passkey_added": return String(localized: "passkey added")
    case "passkey_kept": return String(localized: "it already has another passkey, which stays")
    case "passkey_other_site": return String(localized: "its passkey is for another site: not imported")
    default: return wire
    }
}

/// "5 new items, 1 merged into an item you have and 2 already in Klav."
func importSummary(_ p: ImportPreviewInfo) -> String {
    var parts: [String] = []
    if p.new > 0 { parts.append(String(localized: "\(Int(p.new)) new items")) }
    if p.merged > 0 { parts.append(String(localized: "\(Int(p.merged)) merged into items you have")) }
    if p.duplicates > 0 { parts.append(String(localized: "\(Int(p.duplicates)) already in Klav")) }
    guard !parts.isEmpty else { return String(localized: "Nothing new to import: it’s all in Klav already.") }
    return parts.formatted(.list(type: .and)) + "."
}

/// "This export has 3 QR codes and 2 aren’t here yet."
func missingText(_ batch: ImportMissingInfo) -> String {
    String(localized: "This export has \(Int(batch.size)) QR codes and \(batch.missing.count) aren’t here yet. Add them too.")
}
