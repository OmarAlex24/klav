import SwiftUI

// The map itself (docs/macos.md §13): a dot grid, the nodes in columns,
// the wires between them as Bézier curves with their label, a search
// field, and the legend with zoom and «Fit» at its right, outside the
// canvas so they never cover a node. It draws a `TopologyGraph`; what a
// click does is the pane's.

/// «List» or «Map», in the header of Sandboxes and MCP servers.
enum PaneMode: String {
    case list, map
}

/// Two square segments, the chosen one in ink.
struct PaneModeToggle: View {
    @Binding var mode: PaneMode

    var body: some View {
        HStack(spacing: 0) {
            segment(.list, String(localized: "pane.list", defaultValue: "List"))
            Rectangle().fill(Palette.linea).frame(width: 1)
            segment(.map, String(localized: "Map"))
        }
        .fixedSize()
        .overlay(Rectangle().strokeBorder(Palette.linea, lineWidth: 1))
        .accessibilityElement(children: .contain)
        .accessibilityLabel(Text("View"))
    }

    private func segment(_ value: PaneMode, _ title: String) -> some View {
        let chosen = mode == value
        return Button { mode = value } label: {
            Text(verbatim: title)
                .font(.ui(12, chosen ? .medium : .regular))
                .foregroundStyle(chosen ? Palette.tinta : Palette.gris)
                .padding(.horizontal, 10)
                .frame(height: 24)
                .background(chosen ? Palette.niebla : Color.clear)
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(chosen ? .isSelected : [])
    }
}

extension TopologyStatus {
    var color: Color {
        switch self {
        case .active: return Palette.cobalto
        case .standby: return Palette.gris
        case .offline: return Palette.cruz
        case .attention: return Palette.rojo
        }
    }

    var stroke: StrokeStyle {
        switch self {
        case .active: return StrokeStyle(lineWidth: 1.5, lineCap: .round)
        case .standby: return StrokeStyle(lineWidth: 1, lineCap: .round)
        case .offline: return StrokeStyle(lineWidth: 1, lineCap: .butt, dash: [4, 4])
        case .attention: return StrokeStyle(lineWidth: 1.5, lineCap: .butt, dash: [5, 3])
        }
    }
}

extension TopologyKind {
    var icon: Icon {
        switch self {
        case .vault: return .safe
        case .syncServer: return .server
        case .cloudProxy: return .lock
        case .ownProxy, .localProxy, .gateway: return .server
        case .direct, .client: return .plug
        case .issuer, .agents: return .robot
        case .sandbox, .sandboxes: return .cube
        case .upstream: return .field
        case .mcpServer: return .braces
        case .more: return .list
        }
    }
}

struct TopologyMapView: View {
    let graph: TopologyGraph
    let open: (TopologyNode) -> Void
    var share: (() -> Void)?
    /// The first reads haven't settled: «Reading…» on an empty canvas, so
    /// the map draws once instead of filling in node by node.
    var loading = false
    /// A group of sandboxes' chevron: the pane shows each of them, or folds
    /// them back.
    var toggle: ((TopologyNode) -> Void)? = nil

    @State private var query = ""
    /// The node whose trust boundary the inspector shows.
    @State private var selectedId: String?
    /// The zoom the person chose; until then (and after «Fit»), the one
    /// that fits the whole map.
    @State private var chosenZoom: CGFloat?
    /// The canvas's size, for the zoom controls below it.
    @State private var viewport: CGSize = .zero
    /// The canvas's height with no trust bar open: the automatic zoom fits
    /// it, so selecting a node doesn't rescale the map under the pointer.
    @State private var restingHeight: CGFloat?
    @FocusState private var searching: Bool
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    static let zoomRange: ClosedRange<CGFloat> = TopologyLayout.minimumZoom...1.6

    var body: some View {
        let found = graph.matches(query)
        let selected = selectedId.flatMap { graph.node($0) }
        VStack(spacing: 0) {
            searchBar(found)
            Rule()
            GeometryReader { geo in
                let zoom = zoomLevel(in: geo.size)
                // Laid out at the size it has once scaled, so a map zoomed
                // out to fit its height also spreads across the width.
                let layout = TopologyLayout(graph, width: geo.size.width / zoom, height: geo.size.height / zoom)
                let content = Self.scrollContent(layout.size, zoom: zoom, in: geo.size)
                ScrollView([.horizontal, .vertical]) {
                    canvas(layout, found: found, minimum: CGSize(width: geo.size.width / zoom, height: geo.size.height / zoom))
                        .scaleEffect(zoom, anchor: .topLeading)
                        .frame(width: content.width, height: content.height, alignment: .topLeading)
                }
                // It opens on the vault's corner, and a map that fits has no
                // scroll bars to take room from it and cut its edges.
                .defaultScrollAnchor(.topLeading)
                .scrollIndicators(content == geo.size ? .never : .automatic)
                // Below the nodes, which sit at the top when there are few.
                .overlay(alignment: .bottom) {
                    if !loading, let guide = graph.guide { GuideCard(guide: guide).padding(.horizontal, 24).padding(.bottom, 24) }
                }
                .overlay {
                    if loading { ReadingMark() }
                }
            }
            .frame(minHeight: 260)
            .onGeometryChange(for: CGSize.self) { $0.size } action: { size in
                viewport = size
                if !trustBarOpen { restingHeight = size.height }
            }
            if let selected, let summary = selected.trustSummary {
                Rule()
                TrustBar(node: selected, summary: summary,
                         open: selected.opens == nil ? nil : { open(selected) },
                         toggle: toggleAction(selected),
                         close: { selectedId = nil })
                    .transition(.opacity)
            }
            Rule()
            footer(zoom: zoomLevel(in: viewport))
        }
        .onChange(of: graph.nodes) { _, nodes in
            if let selectedId, !nodes.contains(where: { $0.id == selectedId }) { self.selectedId = nil }
        }
        .background(Palette.papel)
        .overlay(Rectangle().strokeBorder(Palette.linea, lineWidth: 1))
        .crossCorners()
    }

    // MARK: Search

    private func searchBar(_ found: Set<String>?) -> some View {
        HStack(spacing: 10) {
            HStack(spacing: 8) {
                IconView(icon: .search, size: 13).foregroundStyle(Palette.gris)
                TextField("", text: $query, prompt: Text("Find a node…").foregroundColor(Palette.gris))
                    .textFieldStyle(.plain)
                    .font(.ui(12.5))
                    .focused($searching)
                    .accessibilityLabel(Text("Find a node"))
                    .onExitCommand { query = "" }
                if !query.isEmpty {
                    Button { query = "" } label: { IconView(icon: .close, size: 11).foregroundStyle(Palette.gris) }
                        .buttonStyle(.plain)
                        .accessibilityLabel(Text("Clear the search"))
                }
            }
            .padding(.horizontal, 9)
            .frame(width: 240, height: 28)
            .overlay(Rectangle().strokeBorder(searching ? Palette.tinta : Palette.linea, lineWidth: 1))
            if let found {
                Text(found.isEmpty ? String(localized: "No node matches")
                                   : String(localized: "\(Int64(found.count)) nodes match"))
                    .font(.ui(12)).foregroundStyle(found.isEmpty ? Palette.rojo : Palette.gris)
            }
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 12)
        .frame(height: 46)
    }

    // MARK: The canvas

    private func canvas(_ layout: TopologyLayout, found: Set<String>?, minimum: CGSize) -> some View {
        let size = CGSize(width: max(layout.size.width, minimum.width), height: max(layout.size.height, minimum.height))
        let lit: (String) -> Bool = { found?.contains($0) ?? true }
        // While loading, only the dot grid: nothing is drawn until it can
        // be drawn whole.
        let graph = loading ? TopologyGraph(scope: self.graph.scope, columns: [], nodes: [], edges: [], guide: nil, summary: "")
                            : self.graph
        return ZStack(alignment: .topLeading) {
            Canvas { context, _ in
                // The dot grid.
                let dot = Path(ellipseIn: CGRect(x: -0.75, y: -0.75, width: 1.5, height: 1.5))
                var y: CGFloat = 12
                while y < size.height {
                    var x: CGFloat = 12
                    while x < size.width {
                        context.fill(dot.offsetBy(dx: x, dy: y), with: .color(Palette.cruz.opacity(0.55)))
                        x += 20
                    }
                    y += 20
                }
                // The wires.
                for edge in graph.edges {
                    guard let w = layout.wire(edge) else { continue }
                    var path = Path()
                    path.move(to: w.start)
                    path.addCurve(to: w.end, control1: w.c1, control2: w.c2)
                    let dim = !(lit(edge.from) || lit(edge.to))
                    context.stroke(path, with: .color(edge.status.color.opacity(dim ? 0.2 : 1)), style: edge.status.stroke)
                    // A small square where it arrives.
                    let end = CGRect(x: w.end.x - 3, y: w.end.y - 3, width: 6, height: 6)
                    context.fill(Path(end), with: .color(edge.status.color.opacity(dim ? 0.2 : 1)))
                }
            }
            .frame(width: size.width, height: size.height)
            .accessibilityHidden(true)

            ForEach(Array(graph.columns.enumerated()), id: \.offset) { index, title in
                if index < layout.columns.count {
                    Text(verbatim: title)
                        .font(.ui(11.5, .medium)).foregroundStyle(Palette.gris)
                        .lineLimit(1)
                        .frame(width: layout.nodeWidth, alignment: .leading)
                        .offset(x: layout.columns[index], y: 16)
                        .accessibilityAddTraits(.isHeader)
                }
            }

            ForEach(labelled(layout, graph)) { edge in
                if let label = edge.label, let middle = layout.middle(edge) {
                    WireLabel(text: label, status: edge.status)
                        .opacity(lit(edge.from) || lit(edge.to) ? 1 : 0.25)
                        .position(middle)
                }
            }

            ForEach(graph.nodes) { node in
                if let frame = layout.frames[node.id] {
                    NodeView(node: node, links: graph.links(of: node.id), selected: selectedId == node.id,
                             select: { select(node) }, open: { open(node) })
                        .frame(width: frame.width, height: frame.height)
                        .opacity(lit(node.id) ? 1 : 0.3)
                        .position(x: frame.midX, y: frame.midY)
                    if node.shares, let share {
                        ShareButton(node: node, action: share)
                            .position(x: frame.maxX, y: frame.midY)
                    }
                    if node.expandable, let toggle {
                        ExpandButton(node: node) { toggle(node) }
                            .position(x: frame.maxX, y: frame.midY)
                    }
                }
            }
        }
        .frame(width: size.width, height: size.height, alignment: .topLeading)
    }

    /// «Show each» or «Group them» in the trust bar, for a group only.
    private func toggleAction(_ node: TopologyNode) -> (() -> Void)? {
        guard node.expandable, let toggle else { return nil }
        return { toggle(node) }
    }

    private func select(_ node: TopologyNode) {
        if reduceMotion { selectedId = node.id } else { withAnimation(.easeOut(duration: 0.14)) { selectedId = node.id } }
    }

    /// One label per source and word: a fan of «MCP» wires says it once.
    private func labelled(_ layout: TopologyLayout, _ graph: TopologyGraph) -> [TopologyEdge] {
        var seen: Set<String> = []
        return graph.edges.filter { edge in
            guard let label = edge.label else { return false }
            return seen.insert(edge.from + "|" + label).inserted
        }
    }

    // MARK: Zoom

    /// The trust bar takes height from the canvas while a node is selected.
    private var trustBarOpen: Bool {
        selectedId.flatMap { graph.node($0) }?.trustSummary != nil
    }

    /// The zoom for a canvas of `size`: the person's, or the one that fits
    /// the whole map in it (`TopologyLayout.autoZoom`).
    private func zoomLevel(in size: CGSize) -> CGFloat {
        if let chosenZoom { return chosenZoom }
        guard size.width > 0, size.height > 0 else { return 1 }
        let height = trustBarOpen ? restingHeight ?? size.height : size.height
        return TopologyLayout(graph, width: size.width).autoZoom(width: size.width, height: height)
    }

    private func setZoom(_ value: CGFloat?) {
        let clamped = value.map { min(max($0, Self.zoomRange.lowerBound), Self.zoomRange.upperBound) }
        if reduceMotion { chosenZoom = clamped } else { withAnimation(.easeOut(duration: 0.18)) { chosenZoom = clamped } }
    }

    /// What the scroll view scrolls: the scaled map, or the canvas itself
    /// where the map fits in it. Half a point of slack, so the rounding of
    /// a zoom that fits exactly never shows a scroll bar.
    nonisolated static func scrollContent(_ map: CGSize, zoom: CGFloat, in viewport: CGSize) -> CGSize {
        func side(_ map: CGFloat, _ view: CGFloat) -> CGFloat { map * zoom <= view + 0.5 ? view : map * zoom }
        return CGSize(width: side(map.width, viewport.width), height: side(map.height, viewport.height))
    }

    /// «Fit»: back to the zoom that shows the whole map.
    private func fit() { setZoom(nil) }

    private func zoomControls(_ zoom: CGFloat) -> some View {
        HStack(spacing: 0) {
            zoomButton(label: "Zoom out", disabled: zoom <= Self.zoomRange.lowerBound) {
                Rectangle().frame(width: 10, height: 1.5)
            } action: { setZoom(zoom - 0.15) }
                .keyboardShortcut("-", modifiers: [.command])
            Rectangle().fill(Palette.linea).frame(width: 1, height: 26)
            zoomButton(label: "Zoom in", disabled: zoom >= Self.zoomRange.upperBound) {
                IconView(icon: .plus, size: 12)
            } action: { setZoom(zoom + 0.15) }
                .keyboardShortcut("=", modifiers: [.command])
            Rectangle().fill(Palette.linea).frame(width: 1, height: 26)
            zoomButton(label: "Fit the map", disabled: false) {
                FitMark().frame(width: 12, height: 12)
            } action: { fit() }
                .keyboardShortcut("0", modifiers: [.command])
        }
        .background(Palette.papel)
        .overlay(Rectangle().strokeBorder(Palette.linea, lineWidth: 1))
        .fixedSize()
    }

    private func zoomButton<Label: View>(label: LocalizedStringKey, disabled: Bool, @ViewBuilder _ content: () -> Label,
                                         action: @escaping () -> Void) -> some View {
        Button(action: action) {
            content()
                .foregroundStyle(disabled ? Palette.cruz : Palette.tinta)
                .frame(width: 28, height: 26)
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .disabled(disabled)
        .accessibilityLabel(Text(label))
        .help(Text(label))
    }

    // MARK: Legend and summary

    /// The legend with the zoom controls at its right, then what the map
    /// holds and what needs attention.
    private func footer(zoom: CGFloat) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 16) {
                ForEach(TopologyStatus.allCases, id: \.self) { status in
                    HStack(spacing: 6) {
                        LegendLine(status: status).frame(width: 18, height: 6)
                        Text(verbatim: status.word).font(.ui(11.5)).foregroundStyle(Palette.gris)
                            .lineLimit(1)
                    }
                    .accessibilityElement(children: .combine)
                }
                Spacer(minLength: 12)
                zoomControls(zoom).layoutPriority(1)
            }
            .frame(height: 38)
            Rule()
            HStack(alignment: .firstTextBaseline, spacing: 10) {
                Text(verbatim: loading ? String(localized: "Reading…") : graph.summary)
                    .font(.ui(14, .medium)).foregroundStyle(Palette.tinta)
                    .lineLimit(1).truncationMode(.tail)
                if !loading, let line = graph.attentionLine {
                    Text(verbatim: line).font(.ui(12.5)).foregroundStyle(Palette.rojo).lineLimit(1)
                }
                Spacer(minLength: 0)
            }
            .frame(height: 40)
        }
        .padding(.horizontal, 14)
    }
}

// MARK: - Parts

/// A node: its icon in a lined square with the status mark, the title and
/// two short lines. The whole node is one button.
private struct NodeView: View {
    let node: TopologyNode
    let links: [String]
    let selected: Bool
    let select: () -> Void
    let open: () -> Void
    @State private var hovering = false

    var body: some View {
        Button(action: node.trustSummary == nil ? open : select) {
            HStack(spacing: 9) {
                ZStack(alignment: .bottomTrailing) {
                    Group {
                        if node.kind == .syncServer {
                            Image(systemName: "lock.icloud")
                                .font(.system(size: 13, weight: .regular))
                        } else {
                            IconView(icon: node.provider?.icon ?? node.kind.icon, size: 14)
                        }
                    }
                    .foregroundStyle(Palette.tinta)
                    .frame(width: 26, height: 26)
                    .background(Palette.niebla)
                    .overlay(Rectangle().strokeBorder(Palette.linea, lineWidth: 1))
                    StatusMark(status: node.status).offset(x: 3, y: 3)
                }
                VStack(alignment: .leading, spacing: 2) {
                    Text(verbatim: node.title)
                        .font(.ui(13, .medium)).foregroundStyle(node.status == .attention ? Palette.rojo : Palette.tinta)
                        .lineLimit(1).truncationMode(.middle)
                    if let detail = node.detail {
                        Text(verbatim: detail).font(.ui(11.5)).foregroundStyle(Palette.gris)
                            .lineLimit(1).truncationMode(.tail)
                    }
                    if let note = node.note {
                        Text(verbatim: note).font(.ui(11)).foregroundStyle(node.status == .active ? Palette.cobalto : Palette.gris)
                            .lineLimit(1).truncationMode(.tail)
                    }
                }
                Spacer(minLength: 0)
            }
            .padding(.leading, 9)
            .padding(.trailing, node.shares || node.expandable ? 14 : 7)
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .leading)
            .background(hovering ? Palette.niebla : Palette.papel)
            .overlay(Rectangle().strokeBorder(border, lineWidth: 1))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .highPriorityGesture(TapGesture(count: 2).onEnded { open() })
        .onHover { hovering = $0 }
        // The whole title and, for a provider, that it is the issuer's
        // word (T136): what the card's short lines leave out.
        .help(Text(verbatim: node.described.joined(separator: " · ")))
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(Text(verbatim: (node.described + [node.status.word]).joined(separator: ", ")))
        .accessibilityValue(links.isEmpty ? Text(verbatim: "")
                            : Text(verbatim: String(localized: "Linked to \(ListFormatter.localizedString(byJoining: links))")))
        .accessibilityAddTraits(.isButton)
        .accessibilityAction {
            if node.trustSummary == nil { open() } else { select() }
        }
    }

    private var border: Color {
        switch node.status {
        case .attention: return Palette.rojo
        default:
            if selected { return Palette.cobalto }
            if node.status == .active, node.kind == .vault { return Palette.tinta }
            return hovering ? Palette.cruz : Palette.linea
        }
    }
}

/// The selected node's trust boundary: concise, fixed text, with the way
/// to open its section kept explicit instead of hidden behind a second click.
private struct TrustBar: View {
    let node: TopologyNode
    let summary: String
    let open: (() -> Void)?
    /// A group of sandboxes: «Show each» or «Group them».
    var toggle: (() -> Void)?
    let close: () -> Void

    var body: some View {
        HStack(alignment: .center, spacing: 10) {
            Group {
                if node.kind == .syncServer {
                    Image(systemName: "lock.icloud").font(.system(size: 13, weight: .regular))
                } else {
                    IconView(icon: node.provider?.icon ?? node.kind.icon, size: 14)
                }
            }
            .foregroundStyle(node.status == .attention ? Palette.rojo : Palette.cobalto)
            .frame(width: 24, height: 24)
            .background(Palette.papel)
            .overlay(Rectangle().strokeBorder(Palette.linea, lineWidth: 1))

            VStack(alignment: .leading, spacing: 2) {
                HStack(alignment: .firstTextBaseline, spacing: 7) {
                    Text(verbatim: node.title).font(.ui(12.5, .medium)).foregroundStyle(Palette.tinta).lineLimit(1)
                    Text(verbatim: node.status.word).font(.ui(10.5, .medium)).foregroundStyle(node.status.color).lineLimit(1)
                }
                Text(verbatim: summary)
                    .font(.ui(11.5)).foregroundStyle(Palette.gris)
                    .lineLimit(2).fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 8)
            if let toggle {
                SmallAction(title: node.expanded ? "Group them" : "Show each", action: toggle).fixedSize()
            }
            if let open {
                SmallAction(title: "Open", label: String(localized: "Open \(node.title)"), action: open).fixedSize()
            }
            Button(action: close) {
                IconView(icon: .close, size: 10).foregroundStyle(Palette.gris)
                    .frame(width: 24, height: 24).contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityLabel(Text("Close the node details"))
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
        .background(Palette.niebla)
        .accessibilityElement(children: .contain)
    }
}

/// The square at the icon's corner: filled when it works, a hollow one
/// when it's off.
private struct StatusMark: View {
    let status: TopologyStatus

    var body: some View {
        ZStack {
            Rectangle().fill(Palette.papel).frame(width: 9, height: 9)
            if status == .offline {
                Rectangle().strokeBorder(status.color, lineWidth: 1.5).frame(width: 7, height: 7)
            } else {
                Rectangle().fill(status.color).frame(width: 7, height: 7)
            }
        }
        .accessibilityHidden(true)
    }
}

/// «+» on the account's proxy: «Allow credential…».
private struct ShareButton: View {
    let node: TopologyNode
    let action: () -> Void
    @State private var hovering = false

    var body: some View {
        Button(action: action) {
            IconView(icon: .plus, size: 12)
                .foregroundStyle(Palette.botonTexto)
                .frame(width: 22, height: 22)
                .background(hovering ? Palette.cobalto : Palette.boton)
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .onHover { hovering = $0 }
        .help(Text("Allow credential…"))
        .accessibilityLabel(Text(verbatim: String(localized: "Allow a credential in \(node.title)")))
    }
}

/// The chevron on a group of sandboxes: right while folded, down while
/// each of them shows.
private struct ExpandButton: View {
    let node: TopologyNode
    let action: () -> Void
    @State private var hovering = false

    var body: some View {
        Button(action: action) {
            IconView(icon: .back, size: 11)
                .rotationEffect(.degrees(node.expanded ? -90 : 180))
                .foregroundStyle(Palette.tinta)
                .frame(width: 22, height: 22)
                .background(hovering ? Palette.niebla : Palette.papel)
                .overlay(Rectangle().strokeBorder(Palette.linea, lineWidth: 1))
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .onHover { hovering = $0 }
        .help(Text(node.expanded ? "Group them" : "Show each"))
        .accessibilityLabel(Text(node.expanded ? "Group them" : "Show each"))
        .accessibilityValue(Text(verbatim: node.fullTitle ?? node.title))
    }
}

/// The word on a wire, in its color, on paper so the dots don't cross it.
private struct WireLabel: View {
    let text: String
    let status: TopologyStatus

    var body: some View {
        Text(verbatim: text)
            .font(.ui(10.5, .medium))
            .foregroundStyle(status == .offline ? Palette.gris : status.color)
            .padding(.horizontal, 6)
            .frame(height: 18)
            .background(Palette.papel)
            .overlay(Rectangle().strokeBorder(status.color.opacity(0.6), lineWidth: 1))
            .fixedSize()
            .accessibilityHidden(true)
    }
}

private struct LegendLine: View {
    let status: TopologyStatus

    var body: some View {
        Canvas { context, size in
            var path = Path()
            path.move(to: CGPoint(x: 0, y: size.height / 2))
            path.addLine(to: CGPoint(x: size.width, y: size.height / 2))
            context.stroke(path, with: .color(status.color), style: status.stroke)
        }
        .accessibilityHidden(true)
    }
}

/// «Reading…», centered on the empty canvas while the first reads settle.
private struct ReadingMark: View {
    var body: some View {
        HStack(spacing: 8) {
            ProgressView().controlSize(.small)
            Text("Reading…").font(.ui(12.5)).foregroundStyle(Palette.gris)
        }
        .accessibilityElement(children: .combine)
    }
}

/// Four corners: «Fit».
private struct FitMark: View {
    var body: some View {
        Canvas { context, size in
            let w = size.width, h = size.height, l: CGFloat = 4
            var path = Path()
            path.addLines([CGPoint(x: 0, y: l), CGPoint(x: 0, y: 0), CGPoint(x: l, y: 0)])
            path.addLines([CGPoint(x: w - l, y: 0), CGPoint(x: w, y: 0), CGPoint(x: w, y: l)])
            path.addLines([CGPoint(x: w, y: h - l), CGPoint(x: w, y: h), CGPoint(x: w - l, y: h)])
            path.addLines([CGPoint(x: l, y: h), CGPoint(x: 0, y: h), CGPoint(x: 0, y: h - l)])
            context.stroke(path, with: .foreground, lineWidth: 1.5)
        }
        .accessibilityHidden(true)
    }
}

/// What the map says when it has nothing, or nothing yet, to draw.
private struct GuideCard: View {
    let guide: TopologyGuide

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(verbatim: guide.title).font(.ui(15, .semibold)).foregroundStyle(Palette.tinta)
            Text(verbatim: guide.text).font(.ui(12.5)).foregroundStyle(Palette.gris)
                .fixedSize(horizontal: false, vertical: true)
            if let command = guide.command {
                HStack(spacing: 10) {
                    Text(verbatim: command).font(.mono(11.5)).foregroundStyle(Palette.tinta)
                        .textSelection(.enabled)
                        .lineLimit(2)
                    Spacer(minLength: 8)
                    SmallAction(title: "Copy") { Clipboard.copy(command) }.fixedSize()
                }
                .padding(10)
                .background(Palette.niebla)
            }
        }
        .padding(18)
        .frame(maxWidth: 420, alignment: .leading)
        .background(Palette.papel)
        .overlay(Rectangle().strokeBorder(Palette.linea, lineWidth: 1))
        .crossCorners()
    }
}
