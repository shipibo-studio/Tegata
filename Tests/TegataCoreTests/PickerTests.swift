import Testing
@testable import TegataCommand

@Suite struct PickerTests {
    func rows(_ selectable: [Bool]) -> [Picker.Row] { selectable.enumerated().map { .init(text: "row \($0.offset)", selectable: $0.element) } }

    @Test func arrowsSkipUnselectableRowsAndWrapAround() {
        var cursors: [Int] = []
        var keys: [Picker.Key?] = [.down, .down, .down, .space, .enter]
        let picked = Picker.run(rows([true, false, true, true]), readKey: { keys.removeFirst() }) { _, _, cursor, _ in cursors.append(cursor) }
        // 0 -(down, skips 1)-> 2 -(down)-> 3 -(down, wraps)-> 0; the space then checks row 0.
        #expect(cursors == [0, 2, 3, 0, 0])
        #expect(picked == [0])
    }

    @Test func spaceTogglesOnAndOffIndependently() {
        var keys: [Picker.Key?] = [.space, .down, .space, .up, .space, .enter]   // check 0, check 1, uncheck 0
        let picked = Picker.run(rows([true, true, true]), readKey: { keys.removeFirst() }) { _, _, _, _ in }
        #expect(picked == [1])
    }

    @Test func cancelReturnsNilEvenAfterChecking() {
        var keys: [Picker.Key?] = [.space, .cancel]
        let picked = Picker.run(rows([true, true]), readKey: { keys.removeFirst() }) { _, _, _, _ in }
        #expect(picked == nil)
    }

    @Test func aReaderThatRunsOutOfInputCancels() {
        #expect(Picker.run(rows([true]), readKey: { nil }) { _, _, _, _ in } == nil)
    }

    @Test func emptyOrAllUnselectableRowsReturnEmptySelectionWithoutReadingAKey() {
        #expect(Picker.run([], readKey: { Issue.record("should not read"); return nil }) { _, _, _, _ in } == [])
        #expect(Picker.run(rows([false, false]), readKey: { Issue.record("should not read"); return nil }) { _, _, _, _ in } == [])
    }
}
