import Testing
import Foundation
@testable import TegataCore

/// Fixtures mirror the shapes found in a real `~/.config/opencode/opencode.json` (OpenCode 1.19.0, which still
/// uses the deprecated flat `mcp.<name>` and singular `plugin` instead of their current replacements) and the
/// schema published at https://opencode.ai/config.json for the sections that file did not use. Every value here
/// is invented.
@Suite struct OpenCodeParserTests {
    let home = "/Users/tester"

    func config(_ json: String, scope: ConfigScope = .user, digester: ContentDigester? = nil) throws -> [AgentExtension] {
        try OpenCodeParser.config(Data(json.utf8), scope: scope, declaredIn: "\(home)/.config/opencode/opencode.json", home: home, digest: digester)
    }

    @Test func deprecatedFlatMcpShapeReadsCommandArrayAndEnvironment() throws {
        let e = try config(#"""
        { "mcp": { "timeout": { "startup": 5000 },
          "acme-remote": { "type": "remote", "url": "https://acme.example.com/mcp", "enabled": true },
          "acme-local": { "type": "local", "command": ["uvx", "acme-mcp@latest", "--flag"], "environment": {"ACME_TOKEN": "x"} } } }
        """#)
        let servers = e.filter { $0.kind == .mcpServer }
        #expect(servers.count == 2)
        let local = try #require(servers.first { $0.name == "acme-local" })
        guard case let .mcpServer(transport, command, args, url, envKeys, pinned) = local.detail else { Issue.record("not mcp"); return }
        #expect(transport == "local" && command == "uvx" && args == ["acme-mcp@latest", "--flag"] && url == nil)
        #expect(envKeys == ["ACME_TOKEN"] && !pinned)   // `uvx pkg@latest` is not a pinned launch
        let remote = try #require(servers.first { $0.name == "acme-remote" })
        guard case let .mcpServer(_, _, _, remoteURL, _, _) = remote.detail else { Issue.record("not mcp"); return }
        #expect(remoteURL == "https://acme.example.com/mcp")
    }

    @Test func currentNestedMcpServersShapeReadsTheSameWay() throws {
        let e = try config(#"{"mcp":{"servers":{"acme":{"type":"local","command":["node","server.js"]}}}}"#)
        #expect(e.filter { $0.kind == .mcpServer }.map(\.name) == ["acme"])
    }

    @Test func pluginsInEveryShapeBecomeOneEntryEach() throws {
        let sb = try ContentSandbox()
        let configPath = try sb.write("", ".config/opencode/opencode.json")
        try sb.write("// a plugin", ".config/opencode/plugins/local-one.js")
        let digester = ContentDigester(policy: .forHome(sb.path))
        let e = try OpenCodeParser.config(Data(#"""
        { "plugins": ["./plugins/local-one.js", {"package": "@acme/plugin-two"}],
          "plugin": ["acme-plugin-three", ["acme-plugin-four", {"some": "option"}]] }
        """#.utf8), scope: .user, declaredIn: configPath, home: sb.path, digest: digester)
        let plugins = e.filter { $0.kind == .plugin }
        #expect(plugins.map(\.name).sorted() == ["./plugins/local-one.js", "@acme/plugin-two", "acme-plugin-four", "acme-plugin-three"].sorted())
        let local = try #require(plugins.first { $0.name == "./plugins/local-one.js" })
        #expect(local.contentDigest != nil && local.contentDigest != "-")   // the file on disk was hashed
        let pkg = try #require(plugins.first { $0.name == "@acme/plugin-two" })
        #expect(pkg.contentDigest == nil)   // a package name, nothing on disk to hash
    }

    @Test func inlineAgentsAndCommandsAreDeclaredNotFileBased() throws {
        let e = try config(#"""
        { "agent": { "reviewer": { "mode": "subagent", "model": "acme/big" } },
          "commands": { "ship": { "template": "do the ship thing", "subagent": true } } }
        """#)
        #expect(e.first { $0.kind == .subagent }?.name == "reviewer")
        #expect(e.first { $0.kind == .command }?.name == "ship")
        guard case let .fileBased(count, exec, _) = try #require(e.first { $0.kind == .subagent }).detail else { Issue.record("x"); return }
        #expect(count == 0 && exec.isEmpty)
    }

    @Test func permissionsRulesetAndPoliciesBothFlattenToAPolicyEntry() throws {
        let e = try config(#"""
        { "permissions": [ {"action": "bash", "resource": "rm -rf *", "effect": "deny"} ],
          "policies": [ {"action": "plugin.use", "resource": "*", "effect": "allow"} ] }
        """#)
        let perms = e.filter { $0.kind == .permissions }
        #expect(Set(perms.map(\.name)) == ["permissions", "policies"])
        guard case let .policy(values) = try #require(perms.first { $0.name == "permissions" }).detail else { Issue.record("x"); return }
        #expect(values["0"]?.contains("deny") == true)
    }

    @Test func deprecatedPermissionObjectShapeIsFlattenedToo() throws {
        let e = try config(#"{"permission":{"bash":"ask","edit":"allow"}}"#)
        guard case let .policy(values) = try #require(e.first { $0.kind == .permissions }).detail else { Issue.record("x"); return }
        #expect(values["bash"] == "ask" && values["edit"] == "allow")
    }
}
