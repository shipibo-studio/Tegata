import Testing
import Foundation
@testable import TegataCommand
#if os(macOS)

/// `RawTerminal.readKey()`'s real byte decoding, fed through a pipe instead of a real terminal: termios only
/// changes how a real tty's line discipline behaves, not what `read()` on a plain file descriptor returns, so
/// swapping stdin for a pipe exercises the same code with no risk to the process's real terminal.
/// `.serialized`: every test here swaps the process-wide stdin file descriptor.
@Suite(.serialized) struct RawTerminalTests {
    @Test func decodesArrowsSpaceEnterQAndABareEscape() throws {
        let pipe = Pipe()
        let savedStdin = dup(STDIN_FILENO)
        defer { dup2(savedStdin, STDIN_FILENO); close(savedStdin) }
        dup2(pipe.fileHandleForReading.fileDescriptor, STDIN_FILENO)
        let w = pipe.fileHandleForWriting

        w.write(Data([0x20]))
        #expect(RawTerminal.readKey() == .space)
        w.write(Data([0x0D]))
        #expect(RawTerminal.readKey() == .enter)
        w.write(Data([0x0A]))
        #expect(RawTerminal.readKey() == .enter)
        w.write(Data([0x1B, UInt8(ascii: "["), UInt8(ascii: "A")]))
        #expect(RawTerminal.readKey() == .up)
        w.write(Data([0x1B, UInt8(ascii: "["), UInt8(ascii: "B")]))
        #expect(RawTerminal.readKey() == .down)
        w.write(Data([UInt8(ascii: "q")]))
        #expect(RawTerminal.readKey() == .cancel)
        w.write(Data([0x03]))
        #expect(RawTerminal.readKey() == .cancel)
        // A bare Escape, nothing after it: the 50 ms poll times out rather than blocking for a `[` that never comes.
        w.write(Data([0x1B]))
        #expect(RawTerminal.readKey() == .cancel)
        // An unrecognised escape sequence (`ESC [ Z`) is ignored, not mistaken for a cancel or a move.
        w.write(Data([0x1B, UInt8(ascii: "["), UInt8(ascii: "Z")]))
        #expect(RawTerminal.readKey() == .ignored)

        w.closeFile()
        #expect(RawTerminal.readKey() == nil)
    }
}
#endif
