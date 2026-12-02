import Foundation

/// OpenCode's `opencode.json` (global at `~/.config/opencode/`, or one per project): MCP servers, plugins,
/// inline agent and command definitions, and permission/policy rules. Its schema (published at
/// `https://opencode.ai/config.json`, the `$schema` every real file points at) carries a newer and an older
/// name for several sections at once — both still read, since nothing forces a file to be rewritten to the
/// newer one. Read-only here: no JSONC comment support yet, so a file that uses them is reported as unreadable
/// rather than silently losing them.
public enum OpenCodeParser {
    public static func config(_ data: Data, scope: ConfigScope, declaredIn: String, home: String,
                              raw: RawCollector? = nil, digest: ContentDigester? = nil) throws -> [AgentExtension] {
        let root = try ClaudeCodeParser.object(data)
        var ctx = ClaudeCodeParser.Context(agent: .opencode, scope: scope, declaredIn: ClaudeCodeParser.shown(declaredIn, home: home), home: home)
        ctx.file = declaredIn; ctx.raw = raw; ctx.digester = digest
        var out: [AgentExtension] = []

        // `mcp.servers.<name>` (current) or `mcp.<name>` directly, besides `timeout` (the deprecated flat shape
        // every file on a real Mac still used as of OpenCode 1.19.0). Both share McpLocalConfig/McpRemoteConfig:
        // `command` is one array (argv), not Claude Code's separate command/args, and env vars are `environment`.
        if let mcp = root["mcp"] as? [String: Any] {
            let servers = (mcp["servers"] as? [String: Any]) ?? mcp.filter { $0.key != "timeout" }
            let remapped = servers.compactMapValues { value -> [String: Any]? in
                guard let s = value as? [String: Any] else { return nil }
                var m = s
                if let argv = (s["command"] as? [Any])?.compactMap({ $0 as? String }), !argv.isEmpty {
                    m["command"] = argv[0]; m["args"] = Array(argv.dropFirst())
                }
                if let env = s["environment"] as? [String: Any] { m["env"] = env }
                return m
            }
            if !remapped.isEmpty { out += ClaudeCodeParser.mcpServers(remapped, ctx) }
        }

        // `plugins` (current: string | {package, options}) and `plugin` (deprecated: string | [name, options]).
        let pluginItems = (root["plugins"] as? [Any] ?? []) + (root["plugin"] as? [Any] ?? [])
        for (i, item) in pluginItems.enumerated() {
            let name: String?
            switch item {
            case let s as String: name = s
            case let tuple as [Any]: name = tuple.first as? String
            case let obj as [String: Any]: name = obj["package"] as? String
            default: name = nil
            }
            guard let name, !name.isEmpty else { continue }
            out.append(plugin(name, index: i, ctx))
        }

        // `agents`/`agent` and `commands`/`command`: declared inline, so there is no file to hash — the full
        // declared value becomes the fingerprint instead, same as Codex's policy and folder-trust entries.
        for key in ["agents", "agent"] where root[key] is [String: Any] {
            out += declared(root[key] as! [String: Any], kind: .subagent, pointerKey: key, ctx)
        }
        for key in ["commands", "command"] where root[key] is [String: Any] {
            out += declared(root[key] as! [String: Any], kind: .command, pointerKey: key, ctx)
        }

        // `permissions`/`permission` (an ordered ruleset or the older per-tool allow/ask/deny object) and the
        // separate `policies` list (provider/tool/integration access, a different shape with the same fields).
        // Flattened rather than modeled field by field: OpenCode's permission schema has grown large and keeps
        // changing, and every value still lands in the fingerprint even where it is not broken out here.
        if let perms = root["permissions"] ?? root["permission"] {
            out.append(policy("permissions", perms, ctx))
        }
        if let policies = root["policies"] as? [Any], !policies.isEmpty {
            out.append(policy("policies", policies, ctx))
        }
        return out
    }

    private static func plugin(_ name: String, index: Int, _ ctx: ClaudeCodeParser.Context) -> AgentExtension {
        var contentDigest: String?
        if name.hasPrefix(".") || name.hasPrefix("/"), let digester = ctx.digester {
            let base = URL(fileURLWithPath: ctx.file).deletingLastPathComponent()
            contentDigest = digester.file(base.appendingPathComponent(name).standardizedFileURL.path)
        }
        let fp = Fingerprint.ofJSON(["name": name, "content": contentDigest ?? "-"])
        return ctx.add(AgentExtension(agent: ctx.agent, scope: ctx.scope, kind: .plugin, key: ctx.key("plugin", String(index), name),
                                      name: name, declaredIn: ctx.declaredIn, detail: .plugin(id: name, enabled: true),
                                      owner: nil, fingerprint: fp, contentDigest: contentDigest),
                        pointer: ["plugins", String(index)], json: ["package": name])
    }

    /// `agents`/`commands`: no file behind a declared entry, so `.fileBased` carries zero files — the same
    /// detail Claude Code's own subagents and commands use, and the risk rules treat it no differently.
    private static func declared(_ table: [String: Any], kind: ExtensionKind, pointerKey: String, _ ctx: ClaudeCodeParser.Context) -> [AgentExtension] {
        table.keys.sorted().map { name in
            let value = table[name] as Any
            return ctx.add(AgentExtension(agent: ctx.agent, scope: ctx.scope, kind: kind, key: ctx.key(pointerKey, name), name: name,
                                          declaredIn: ctx.declaredIn, detail: .fileBased(fileCount: 0, executables: [], modified: nil),
                                          owner: nil, fingerprint: Fingerprint.ofJSON(["entry": value])),
                            pointer: [pointerKey, name], json: value)
        }
    }

    private static func policy(_ name: String, _ value: Any, _ ctx: ClaudeCodeParser.Context) -> AgentExtension {
        var values: [String: String] = [:]
        if let rules = value as? [Any] {
            for (i, item) in rules.enumerated() {
                guard let rule = item as? [String: Any] else { continue }
                let action = (rule["action"] as? String) ?? "?", resource = (rule["resource"] as? String) ?? "*"
                let effect = (rule["effect"] as? String) ?? "?"
                values[String(i)] = IntegrityRedaction.truncate("\(action) \(resource) \u{2192} \(effect)", to: 80)
            }
        } else if let obj = value as? [String: Any] {
            for (k, v) in obj {
                switch v {
                case let s as String: values[k] = IntegrityRedaction.truncate(s, to: 80)
                case let b as Bool: values[k] = String(b)
                default: continue   // nested per-tool rules: still covered by the fingerprint below
                }
            }
        }
        return ctx.add(AgentExtension(agent: ctx.agent, scope: ctx.scope, kind: .permissions, key: name, name: name,
                                      declaredIn: ctx.declaredIn, detail: .policy(values: values), owner: nil,
                                      fingerprint: Fingerprint.ofJSON(["entry": value])),
                        pointer: [name], json: value)
    }
}
