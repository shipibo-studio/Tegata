import Foundation

/// A minimal terminal picker: arrow keys move, space toggles, enter confirms, q/Esc/Ctrl-C cancels. The
/// selection logic needs no real terminal — `readKey` and `render` are injected, so tests feed a canned key
/// sequence and a no-op renderer. `review`'s real run wires raw termios and ANSI escapes (`TegataCommand+Terminal.swift`,
/// macOS only; there is no dependency to vendor for this, in keeping with `tegata`'s own no-dependency CLI).
enum Picker {
    enum Key: Equatable { case up, down, space, enter, cancel, ignored }
    struct Row { var text: String; var selectable: Bool }

    /// nil: the person cancelled. Otherwise, the indices left checked when they pressed enter (empty is valid:
    /// they looked and chose nothing).
    static func run(_ rows: [Row], height: Int = 20, readKey: () -> Key?,
                    render: (_ rows: [Row], _ checked: Set<Int>, _ cursor: Int, _ windowStart: Int) -> Void) -> Set<Int>? {
        guard !rows.isEmpty, rows.contains(where: \.selectable) else { return [] }
        var cursor = rows.firstIndex(where: \.selectable)!
        var checked: Set<Int> = []
        var windowStart = 0
        func move(_ step: Int) {
            var i = cursor
            repeat { i = (i + step + rows.count) % rows.count } while !rows[i].selectable
            cursor = i
        }
        while true {
            if cursor < windowStart { windowStart = cursor }
            if cursor >= windowStart + height { windowStart = cursor - height + 1 }
            windowStart = max(0, min(windowStart, max(0, rows.count - height)))
            render(rows, checked, cursor, windowStart)
            guard let key = readKey() else { return nil }
            switch key {
            case .up: move(-1)
            case .down: move(1)
            case .space: if checked.contains(cursor) { checked.remove(cursor) } else { checked.insert(cursor) }
            case .enter: return checked
            case .cancel: return nil
            case .ignored: continue
            }
        }
    }
}
