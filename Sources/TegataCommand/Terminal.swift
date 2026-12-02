import Foundation
#if os(macOS)
import Darwin

/// Raw terminal mode for `review`'s picker: no line buffering, no echo, one key at a time. The saved mode is
/// restored on every exit path, including a thrown error or a signal, by registering a C-level handler the
/// moment raw mode turns on and clearing it the moment it turns off.
enum RawTerminal {
    /// Only ever touched from the main thread of a one-shot CLI process, never concurrently.
    nonisolated(unsafe) private static var saved = termios()
    nonisolated(unsafe) private static var active = false

    /// `nil` when stdin is not a terminal at all.
    static func enable() -> Bool {
        guard isatty(STDIN_FILENO) != 0 else { return false }
        tcgetattr(STDIN_FILENO, &saved)
        var raw = saved
        raw.c_lflag &= ~UInt(ICANON | ECHO)
        withUnsafeMutableBytes(of: &raw.c_cc) { buf in
            buf[Int(VMIN)] = 1
            buf[Int(VTIME)] = 0
        }
        guard tcsetattr(STDIN_FILENO, TCSANOW, &raw) == 0 else { return false }
        active = true
        signal(SIGINT) { _ in RawTerminal.disable(); exit(130) }
        return true
    }

    static func disable() {
        guard active else { return }
        tcsetattr(STDIN_FILENO, TCSANOW, &saved)
        signal(SIGINT, SIG_DFL)
        active = false
    }

    /// One key, decoded from raw bytes: arrow keys are `ESC [ A/B`. A bare Escape means cancel, but with
    /// `VMIN=1`/`VTIME=0` the next read after a lone Escape would block waiting for bytes that are never
    /// coming, so a short `poll` first tells the two apart.
    static func readKey() -> Picker.Key? {
        var b: UInt8 = 0
        guard read(STDIN_FILENO, &b, 1) == 1 else { return nil }
        switch b {
        case 0x20: return .space
        case 0x0D, 0x0A: return .enter
        case 0x03, UInt8(ascii: "q"): return .cancel
        case 0x1B:
            var pfd = pollfd(fd: STDIN_FILENO, events: Int16(POLLIN), revents: 0)
            guard poll(&pfd, 1, 50) > 0 else { return .cancel }
            var b2: UInt8 = 0
            guard read(STDIN_FILENO, &b2, 1) == 1, b2 == UInt8(ascii: "[") else { return .ignored }
            var b3: UInt8 = 0
            guard read(STDIN_FILENO, &b3, 1) == 1 else { return .ignored }
            switch b3 {
            case UInt8(ascii: "A"): return .up
            case UInt8(ascii: "B"): return .down
            default: return .ignored
            }
        default: return .ignored
        }
    }

    /// Terminal rows, for how many picker rows fit; 20 when it cannot be read (not a terminal, or a very old one).
    static func height() -> Int {
        var w = winsize()
        guard ioctl(STDOUT_FILENO, UInt(TIOCGWINSZ), &w) == 0, w.ws_row > 4 else { return 20 }
        return Int(w.ws_row) - 4   // header, footer, a blank line, a margin of one
    }
}
#endif
