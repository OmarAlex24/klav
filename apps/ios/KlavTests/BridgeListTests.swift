import XCTest
@testable import Klav

/// Private bridges on the iPhone (ADR 0058 §5.1, layer 7): what Agents says
/// of each bridge and of revoking one, in English and in Spanish. Pausing
/// and revoking ask nothing (`AppModel.pauseBridge`, `revokeBridge`);
/// resuming goes through `ResumeButton`, Face ID first, as any agent.
final class BridgeListTests: XCTestCase {
    private func bridge(_ state: BridgeStateInfo, proxy: String? = "klav-proxy",
                        targets: [String] = ["cliproxy", "qwen4"]) -> BridgeInfo {
        BridgeInfo(id: "9c8b7a6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d", name: "home-lan", state: state,
                   pairingWords: "quartz ember lantern harbor willow drift",
                   proxyId: proxy == nil ? nil : "7c1e2f90-4b3d-4a8e-9f21-3d5e6a7b8c9d", proxy: proxy,
                   label: nil, listed: !targets.isEmpty, targets: targets, maxStreams: 64, profiles: [],
                   createdAtMs: 0, approvedAtMs: 0, revokedAtMs: nil)
    }

    func testABridgeInWords() {
        XCTAssertEqual(BridgeListWords.state(.active), "Active")
        XCTAssertEqual(BridgeListWords.state(.pending), "Waiting")
        XCTAssertEqual(BridgeListWords.proxy(bridge(.active)), "Through klav-proxy")
        XCTAssertEqual(BridgeListWords.proxy(bridge(.pending, proxy: nil)), "Not attached to a Sentinel yet")
        XCTAssertEqual(BridgeListWords.targets(bridge(.active)), "cliproxy, qwen4")
        XCTAssertEqual(BridgeListWords.targets(bridge(.revoked, targets: [])), "No service in the proxy’s grant")
    }

    /// Revoking says it stops at once and that a credential behind it keeps
    /// its key; the result says when the proxy's grant couldn't follow.
    func testRevokingSaysWhatItDoes() {
        XCTAssertEqual(BridgeListWords.revokeTitle("home-lan"), "Revoke the bridge “home-lan”?")
        XCTAssertTrue(BridgeListWords.revokeMessage.contains("35 seconds"))
        XCTAssertTrue(BridgeListWords.revokeMessage.contains("keep their keys"))
        let done = BridgeRevokeInfo(bridgeId: "b", revoked: true, removedFromGrant: true, profilesRemoved: ["qwen4"],
                                    grantError: nil, grantNote: nil)
        XCTAssertEqual(BridgeListWords.revoked(done, name: "home-lan"),
                       "Revoked “home-lan”. Sentinel cuts it within 35 seconds.")
        let half = BridgeRevokeInfo(bridgeId: "b", revoked: true, removedFromGrant: false, profilesRemoved: [],
                                    grantError: "the server is unreachable", grantNote: nil)
        XCTAssertTrue(BridgeListWords.revoked(half, name: "home-lan").hasSuffix("the server is unreachable"))
    }

    func testSpanishIsWrittenForItself() throws {
        guard let path = Bundle.main.path(forResource: "es", ofType: "lproj"), let es = Bundle(path: path) else {
            throw XCTSkip("no es.lproj")
        }
        XCTAssertEqual(es.localizedString(forKey: "Private bridges", value: "∅", table: nil), "Puentes privados")
        XCTAssertEqual(es.localizedString(forKey: "Revoke the bridge “%@”?", value: "∅", table: nil),
                       "¿Revocar el puente «%@»?")
        XCTAssertEqual(es.localizedString(forKey: "Through %@", value: "∅", table: nil), "A través de %@")
    }
}
