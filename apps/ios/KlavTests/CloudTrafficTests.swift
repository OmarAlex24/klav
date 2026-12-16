import SwiftUI
import XCTest
@testable import Klav

final class CloudTrafficTests: XCTestCase {
    private let now: Int64 = 1_800_000_000_000

    private func sample() -> HostedProxyInfo {
        HostedProxyInfo(state: .verified, needsAttention: false, entitled: true, replacesOwn: false,
                        reason: nil, message: "attested", agentId: "sample", version: nil, commit: nil,
                        arch: nil, imageStatus: nil, pcr0: nil, pcr1: nil, pcr2: nil, manifestSeq: 1,
                        channel: nil, checkedAtMs: UInt64(now), credentials: 1, traffic: nil)
    }

    func testUsageNeedsAValidReportFromTheCurrentProxy() {
        var info = sample()
        func read(at time: Int64) -> CloudTraffic? {
            CloudTraffic(info, agent: info.agentId, fresh: true, now: time)
        }
        XCTAssertNil(read(at: now))
        info.traffic = HostedTrafficInfo(usedBytes: 80, limitBytes: 100,
                                        resetsAtMs: now + 3_600_000, reportedAtMs: now)
        XCTAssertEqual(read(at: now)?.level, .approaching)
        XCTAssertNil(CloudTraffic(info, agent: info.agentId, fresh: false, now: now))
        XCTAssertNil(read(at: now + 1_200_001))
        info.traffic?.limitBytes = nil
        XCTAssertEqual(read(at: now)?.level, .unlimited)
        info.agentId = nil
        XCTAssertNil(read(at: now))
    }

    @MainActor
    func testReadingFitsANarrowPhoneAtLargeTextSizes() throws {
        var info = sample()
        info.traffic = HostedTrafficInfo(usedBytes: 100, limitBytes: 100,
                                        resetsAtMs: now + 60_000, reportedAtMs: now)
        let reading = try XCTUnwrap(CloudTraffic(info, agent: info.agentId, fresh: true, now: now))
        XCTAssertEqual(reading.level, .exhausted)
        let host = UIHostingController(rootView: VStack(alignment: .leading) {
            CloudTrafficReading(meter: reading)
        }.environment(\.dynamicTypeSize, .accessibility2))
        let size = host.sizeThatFits(in: CGSize(width: 280, height: 2_000))
        XCTAssertLessThanOrEqual(size.width, 281)
        XCTAssertGreaterThan(size.height, 100)
    }
}
