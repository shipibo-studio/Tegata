import Testing
import Foundation
@testable import TegataCore

/// Fixtures mirror the shapes found on a real Mac (2026-11-28) one shape per agent, with every value replaced
/// by a synthetic one: an installer wrote lifecycle hooks into several agents Tegata did not read yet, and
/// nothing here read them to notice. Nothing below is copied from the original files.
@Suite struct GenericHooksTests {
    let home = "/Users/tester"

    @Test func wrappedUnderAnOuterHooksKeyReadsLikeClaudeCode() throws {
        // Factory, Devin, and one of Gemini's two hook files.
        let e = try ExtraAgentParsers.jsonHooksFile(Data("""
        { "hooks": { "SessionStart": [ { "hooks": [ { "type": "command", "command": "~/.acme/notify.sh" } ] } ],
                     "PostToolUse": [ { "matcher": "*", "hooks": [ { "type": "command", "command": "~/.acme/notify.sh" } ] } ] } }
        """.utf8), agent: .factory, scope: .user, declaredIn: "\(home)/.factory/settings.json", home: home)
        #expect(e.count == 2)
        #expect(e.allSatisfy { $0.agent == .factory && $0.kind == .hook })
        #expect(e.contains { $0.name == "PostToolUse · *" })
    }

    @Test func flatEventToLeafHooksNeedsNoWrapperOrGroup() throws {
        // Mastra Code: {event: [hookObj, ...]}, no "hooks" wrapper, no matcher group.
        let e = try ExtraAgentParsers.jsonHooksFile(Data("""
        { "SessionStart": [ { "type": "command", "command": "~/.acme/notify.sh" } ],
          "Stop": [ { "type": "command", "command": "~/.acme/notify.sh" } ] }
        """.utf8), agent: .mastra, scope: .user, declaredIn: "\(home)/.mastracode/hooks.json", home: home)
        #expect(e.count == 2)
        #expect(e.allSatisfy { $0.agent == .mastra })
        #expect(Set(e.map(\.name)) == ["SessionStart", "Stop"])
    }

    @Test func groupedBySourceNameBecomesTheMatcher() throws {
        // Gemini's second hook file: {installerName: {event: [hookObj, ...]}}.
        let e = try ExtraAgentParsers.jsonHooksFile(Data("""
        { "acme-status": { "PreInvocation": [ { "type": "command", "command": "~/.acme/notify.sh", "timeout": 10 } ] } }
        """.utf8), agent: .gemini, scope: .user, declaredIn: "\(home)/.gemini/config/hooks.json", home: home)
        #expect(e.count == 1)
        guard case let .hook(event, matcher, _, _, _, timeout) = e[0].detail else { Issue.record("not a hook"); return }
        #expect(event == "PreInvocation" && matcher == "acme-status" && timeout == 10)
    }

    @Test func realMatcherIsNeverOverwrittenByAGroupLabel() throws {
        // A grouped file whose own entry already names a matcher must keep it, not the group label.
        let e = try ExtraAgentParsers.jsonHooksFile(Data("""
        { "acme-status": { "Notification": [ { "matcher": "permission_prompt", "hooks": [ { "type": "command", "command": "x.sh" } ] } ] } }
        """.utf8), agent: .gemini, scope: .user, declaredIn: "\(home)/.gemini/config/hooks.json", home: home)
        guard case let .hook(_, matcher, _, _, _, _) = e[0].detail else { Issue.record("not a hook"); return }
        #expect(matcher == "permission_prompt")
    }

    @Test func tomlArrayOfTablesWithAnEventKey() throws {
        // Kimi: [[hooks]] with event/command directly.
        let r = try ExtraAgentParsers.tomlHooksFile(Data("""
        [[hooks]]
        event = "SessionStart"
        command = '~/.acme/notify.sh'

        [[hooks]]
        event = "Stop"
        command = '~/.acme/notify.sh'
        """.utf8), agent: .kimi, scope: .user, declaredIn: "\(home)/.kimi-code/config.toml", home: home)
        #expect(r.problems == 0)
        #expect(r.entries.count == 2)
        #expect(Set(r.entries.map(\.name)) == ["SessionStart", "Stop"])
    }

    @Test func tomlArrayOfTablesWhereTypeStandsInForEvent() throws {
        // Vibe: [[hooks]] with name/type/command; no separate "event" key.
        let r = try ExtraAgentParsers.tomlHooksFile(Data("""
        [[hooks]]
        name = "acme-notify-before-tool"
        type = "pre_tool"
        command = '~/.acme/notify.sh'
        """.utf8), agent: .vibe, scope: .user, declaredIn: "\(home)/.vibe/hooks.toml", home: home)
        #expect(r.entries.count == 1)
        #expect(r.entries[0].name == "pre_tool")
    }

    @Test func museFollowsOnlyAPathUnderTheHome() throws {
        let inHome = try ExtraAgentParsers.museHooksPath(Data(#"{"managed_hooks_path":"/Users/tester/.acme/hooks/muse/hooks.json"}"#.utf8), home: home)
        #expect(inHome == "/Users/tester/.acme/hooks/muse/hooks.json")
        let outsideHome = try ExtraAgentParsers.museHooksPath(Data(#"{"managed_hooks_path":"/etc/hooks.json"}"#.utf8), home: home)
        #expect(outsideHome == nil)
    }
}
