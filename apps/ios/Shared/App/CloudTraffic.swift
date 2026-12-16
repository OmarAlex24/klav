import SwiftUI

/// A report is advisory. An absent report never implies a zero balance
/// or an exemption. Do not carry it over to the next window or proxy.
struct CloudTraffic {
    enum Level { case normal, approaching, exhausted, unlimited }
    let report: HostedTrafficInfo
    let level: Level

    init?(_ info: HostedProxyInfo, agent: String?, fresh: Bool, now: Int64) {
        guard fresh, info.state == .verified, info.entitled == true, !info.needsAttention,
              let agent, !agent.isEmpty, info.agentId == agent, let report = info.traffic,
              report.reportedAtMs > 0, report.reportedAtMs <= now,
              now - report.reportedAtMs <= 1_200_000, report.resetsAtMs > now,
              report.resetsAtMs - report.reportedAtMs <= 86_400_000 else { return nil }
        self.report = report
        if let limit = report.limitBytes {
            guard limit > 0 else { return nil }
            if report.usedBytes >= limit { level = .exhausted }
            else if report.usedBytes >= limit - limit / 5 { level = .approaching }
            else { level = .normal }
        } else {
            level = .unlimited
        }
    }

    var summary: String {
        let used = Self.amount(report.usedBytes)
        guard let limit = report.limitBytes else {
            return String(localized: "\(used) used · No daily limit")
        }
        let total = Self.amount(limit)
        // Rounding to two decimals can make a nearly full account look blocked.
        let shown = report.usedBytes < limit && used == total ? "<\(total)" : used
        return String(localized: "\(shown) of \(total) used")
    }

    private static func amount(_ bytes: UInt64) -> String {
        // Binary units, like the limit enforced by the enclave.
        let units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"]
        var value = Double(bytes)
        var unit = 0
        while value >= 1024, unit + 1 < units.count {
            value /= 1024
            unit += 1
        }
        return value.formatted(.number.precision(.fractionLength(0...2))) + " " + units[unit]
    }
}

/// Both apps present the same advisory reading. Neither uses it for access decisions.
struct CloudTrafficReading: View {
    let meter: CloudTraffic?

    var body: some View {
        if let meter {
            reading(meter)
        } else {
            Text("No recent traffic report.").foregroundStyle(Palette.gris)
        }
    }

    @ViewBuilder
    private func reading(_ meter: CloudTraffic) -> some View {
        let reset = Date(timeIntervalSince1970: Double(meter.report.resetsAtMs) / 1000)
            .formatted(date: .abbreviated, time: .shortened)
        Text(verbatim: meter.summary).monospacedDigit()
        if let limit = meter.report.limitBytes {
            ProgressView(value: min(1, Double(meter.report.usedBytes) / Double(limit)))
                .progressViewStyle(.linear).tint(meter.level == .exhausted ? Palette.rojo : Palette.cobalto)
                .accessibilityHidden(true)
        }
        if meter.level == .exhausted {
            Text("Daily limit reached. Try again after the reset.").foregroundStyle(Palette.rojo)
        } else if meter.level == .approaching {
            Text("At least 80% used. Reuse an existing sandbox to save traffic.")
        }
        Text("Across this account · Resets \(reset)").foregroundStyle(Palette.gris)
    }
}
