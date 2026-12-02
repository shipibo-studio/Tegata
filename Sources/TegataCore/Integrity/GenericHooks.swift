import Foundation

/// Agents beyond Claude Code and Codex write their lifecycle hooks in shapes that are close to, but not
/// quite, Claude Code's own `{event: [{matcher?, hooks:[...]}]}`. Found on a real Mac (2026-11-28, an app
/// that installs itself into many agents' configs at once): some wrap the whole map in an outer `hooks` key
/// (Factory, Devin, one of Gemini's two hook files), some skip the matcher group and list hook objects
/// directly under the event (Mastra Code, Gemini's other hook file), and Gemini's second file also groups
/// hooks by the name of whatever installed them before the event name. `normalize` turns all of these into
/// the canonical shape so `ClaudeCodeParser.hooks` is the only place that builds an entry.
enum GenericHooks {
    /// `label`, when present, becomes the group's `matcher` when the file carries none of its own, so a
    /// hook grouped by its installer's name (not by what it matches) still says whose it was.
    static func normalize(_ root: [String: Any]) -> [String: Any] {
        let base = (root["hooks"] as? [String: Any]) ?? root
        var out: [String: Any] = [:]
        for (key, value) in base {
            if let arr = value as? [Any] {
                out[key] = ((out[key] as? [Any]) ?? []) + canonicalGroups(arr, label: nil)
            } else if let sub = value as? [String: Any] {
                for (event, value2) in sub {
                    guard let arr2 = value2 as? [Any] else { continue }
                    out[event] = ((out[event] as? [Any]) ?? []) + canonicalGroups(arr2, label: key)
                }
            }
        }
        return out
    }

    /// Each item is already a matcher group (`{matcher?, hooks:[...]}`, Claude Code's own shape) or a leaf
    /// hook object (`{type, command, ...}`, no group at all): either way the result is a group.
    private static func canonicalGroups(_ items: [Any], label: String?) -> [Any] {
        items.map { item -> Any in
            guard let obj = item as? [String: Any] else { return item }
            if obj["hooks"] is [Any] {
                guard let label, obj["matcher"] == nil else { return obj }
                var g = obj; g["matcher"] = label; return g
            }
            var group: [String: Any] = ["hooks": [obj]]
            if let label { group["matcher"] = label }
            return group
        }
    }
}

/// `[[hooks]]` TOML array-of-tables, one flat table per hook (Kimi: `event`/`command`; Vibe: `name`/`type`/
/// `command`, where `type` doubles as the event/phase name since there is no separate `event` key).
enum TOMLHooks {
    static func normalize(_ root: [String: Any]) -> [String: Any] {
        guard let items = root["hooks"] as? [Any] else { return [:] }
        var out: [String: Any] = [:]
        for case let item as [String: Any] in items {
            guard let command = item["command"] as? String else { continue }
            let event = (item["event"] as? String) ?? (item["type"] as? String) ?? "unknown"
            let leaf: [String: Any] = ["type": "command", "command": command]
            out[event] = ((out[event] as? [Any]) ?? []) + [["hooks": [leaf]] as [String: Any]]
        }
        return out
    }
}

/// Entry points for the agents whose hooks need `GenericHooks` or `TOMLHooks` before `ClaudeCodeParser.hooks`
/// can build entries from them. Pure, like the other parsers: bytes in, entries out.
enum ExtraAgentParsers {
    static func jsonHooksFile(_ data: Data, agent: AgentKind, scope: ConfigScope, declaredIn: String, home: String,
                              raw: RawCollector? = nil, digest: ContentDigester? = nil) throws -> [AgentExtension] {
        let root = try ClaudeCodeParser.object(data)
        let hooks = GenericHooks.normalize(root)
        guard !hooks.isEmpty else { return [] }
        var ctx = ClaudeCodeParser.Context(agent: agent, scope: scope, declaredIn: ClaudeCodeParser.shown(declaredIn, home: home), home: home)
        ctx.file = declaredIn; ctx.raw = raw; ctx.digester = digest
        return ClaudeCodeParser.hooks(hooks, ctx)
    }

    static func tomlHooksFile(_ data: Data, agent: AgentKind, scope: ConfigScope, declaredIn: String, home: String,
                              raw: RawCollector? = nil, digest: ContentDigester? = nil) throws -> CodexParser.Parsed {
        let parsed = TOMLLite.parse(data)
        guard !parsed.tooLarge else { throw CodexParser.ParseError.unreadable }
        let hooks = TOMLHooks.normalize(parsed.root)
        guard !hooks.isEmpty else { return CodexParser.Parsed(entries: [], problems: parsed.problems) }
        var ctx = ClaudeCodeParser.Context(agent: agent, scope: scope, declaredIn: ClaudeCodeParser.shown(declaredIn, home: home), home: home)
        ctx.file = declaredIn; ctx.raw = raw; ctx.digester = digest; ctx.format = "toml"
        return CodexParser.Parsed(entries: ClaudeCodeParser.hooks(hooks, ctx), problems: parsed.problems)
    }

    /// Muse keeps no hooks of its own in `settings.json`; it only names the file another program manages for
    /// it. Followed only when the path sits under the user's home, same restraint as every other path Tegata
    /// reads on a claim from untrusted config.
    static func museHooksPath(_ data: Data, home: String) throws -> String? {
        let root = try ClaudeCodeParser.object(data)
        guard let path = root["managed_hooks_path"] as? String, path.hasPrefix(home + "/") else { return nil }
        return path
    }
}
