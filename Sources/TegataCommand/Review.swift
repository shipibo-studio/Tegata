import Foundation
import TegataCore
#if os(macOS)
import TegataDarwin

/// `tegata review`: a scan the person can act on without leaving the terminal, the way `mole`'s menus do. It
/// never does anything `fix` and `clean` could not already do on their own — the picker only decides *which*
/// ids go into the same calls those commands make, with the same one authorization per batch.
extension TegataCommand {
    enum ReviewAction { case fix(id: String, option: IntegrityRemedy.Option), cleanSecrets }

    static func review(_ o: Options, home: URL, out: (String) -> Void, err: (String) -> Void, ask: (String) -> Bool,
                       presence: Presence, style: Style, isTerminal: () -> Bool,
                       readKey: () -> Picker.Key? = RawTerminal.readKey, pickerHeight: () -> Int = RawTerminal.height,
                       enableRaw: () -> Bool = RawTerminal.enable, disableRaw: () -> Void = RawTerminal.disable) -> Int32 {
        guard isTerminal() else {
            err("tegata: review needs a terminal to pick things in; try tegata scan or tegata scan --json"); return Exit.usage.rawValue
        }
        if appIsWatching {
            err("tegata: Tegata.app is watching this Mac; review from its Extensions tab so its record stays in step"); return Exit.usage.rawValue
        }
        style.header("review", "pick what to act on, then confirm once").forEach(out)
        let spinner = Spinner("Reading your agents' configuration", style: style)
        spinner.start()
        let (monitor, _) = makeMonitor(home: home) { _ in }
        let dto: IntegrityInventoryDTO
        do { dto = try blocking { await monitor.inventory() } } catch { spinner.stop(); err("tegata: \(error)"); return 1 }
        spinner.relabel("Looking for secrets your agents copied")
        let exposure = ExposureScanner().scan(ExposureSource.defaults(home: home)) { n in spinner.update(n) }
        spinner.stop()
        let (copies, files) = SecretRedactor.plan(exposure.findings)

        let worst = Render.worst(dto.findings)
        let actionable = dto.extensions
            .filter { (worst[$0.id] ?? .info) >= .medium && !IntegrityRemedy.options(forEntry: $0).isEmpty }
            .sorted { let a = worst[$0.id] ?? .info, b = worst[$1.id] ?? .info; return a != b ? a > b : $0.id < $1.id }
        func topTitle(_ id: String) -> String { dto.findings.filter { $0.extensionId == id }.max { $0.severity < $1.severity }?.title ?? "" }

        var rows: [Picker.Row] = []
        var actions: [Int: ReviewAction] = [:]
        for e in actionable {
            let option = IntegrityRemedy.options(forEntry: e)[0]
            let agentLabel = Render.agentLabels[e.agent] ?? e.agent.rawValue
            let verb = option == .remove ? "remove" : "quarantine"
            actions[rows.count] = .fix(id: e.id, option: option)
            rows.append(Picker.Row(text: "\(style.severity(worst[e.id])) \(agentLabel) \u{b7} \(e.name)  " + style.dim("\u{2014} \(topTitle(e.id)) (\(verb))"), selectable: true))
        }
        if copies > 0 {
            actions[rows.count] = .cleanSecrets
            rows.append(Picker.Row(text: "\(style.severity(.medium)) Secrets your agents copied  "
                + style.dim("\u{2014} \(Render.plural(copies, "copy", "copies")) in \(Render.plural(files, "file")) (clean)"), selectable: true))
        }
        guard !rows.isEmpty else { out("  " + style.ok("Nothing rated medium or above right now.")); return Exit.ok.rawValue }

        guard enableRaw() else { err("tegata: could not read the terminal a key at a time"); return 1 }
        let picked = Picker.run(rows, height: pickerHeight(), readKey: readKey) { rows, checked, cursor, windowStart in
            renderFrame(rows, checked: checked, cursor: cursor, windowStart: windowStart, height: pickerHeight(), style: style, out: out)
        }
        disableRaw()
        out("\u{1B}[2J\u{1B}[H")
        guard let picked, !picked.isEmpty else { out("  Nothing changed."); return Exit.ok.rawValue }

        var removeIds: [String] = [], quarantineIds: [String] = [], cleanSelected = false
        for i in picked {
            switch actions[i] {
            case .fix(let id, .remove): removeIds.append(id)
            case .fix(let id, .quarantine): quarantineIds.append(id)
            case .fix(_, .revert), nil: break
            case .cleanSecrets: cleanSelected = true
            }
        }

        var results: [String] = []
        if !removeIds.isEmpty || !quarantineIds.isEmpty {
            let what = Render.plural(removeIds.count + quarantineIds.count, "entry", "entries")
            do {
                let hasRecord = try blocking { await monitor.status(rescan: false).baseline == .present }
                let auth: any UnlockAuthorization
                if hasRecord {
                    auth = try blocking { try await TouchID.authorize(reason: "Tegata will act on \(what) you picked in review.") }
                } else {
                    guard personConfirms(question: "Act on \(what)? A backup of each file is kept next to it.",
                                         reason: "Tegata will remove or move aside \(what) of your agents' configuration (a backup is kept).",
                                         yes: o.flags.contains("--yes"), ask: ask, presence: presence, err: err) else {
                        out("  Nothing changed."); return Exit.ok.rawValue
                    }
                    auth = ConfirmedAtPrompt()
                }
                let toRemove = removeIds, toQuarantine = quarantineIds
                if !toRemove.isEmpty { results.append(try blocking { try await monitor.fix(toRemove, option: .remove, authorization: auth) }) }
                if !toQuarantine.isEmpty { results.append(try blocking { try await monitor.fix(toQuarantine, option: .quarantine, authorization: auth) }) }
            } catch {
                err("tegata: \(error)"); return 1
            }
        }
        if cleanSelected {
            let question = "Clean \(Render.plural(copies, "copy", "copies")) in \(Render.plural(files, "file")) now? Your chats stay; only the values change. There is no backup."
            if personConfirms(question: question, reason: "Tegata will remove \(Render.plural(copies, "copy", "copies")) of secrets from your agents' chats and shell history.",
                              yes: o.flags.contains("--yes"), ask: ask, presence: presence, err: err) {
                let r = SecretRedactor.redact(exposure.findings, dryRun: false)
                results.append("Cleaned \(Render.plural(r.cleanedCopies, "copy", "copies")) in \(Render.plural(r.cleanedFiles, "file")).")
            } else {
                out("  Nothing changed there.")
            }
        }
        out("")
        if results.isEmpty { out("  Nothing changed.") } else { results.forEach { out("  " + style.ok($0)) } }
        return Exit.ok.rawValue
    }

    static func renderFrame(_ rows: [Picker.Row], checked: Set<Int>, cursor: Int, windowStart: Int, height: Int, style: Style, out: (String) -> Void) {
        out("\u{1B}[2J\u{1B}[H")
        style.header("review", "space selects \u{b7} enter acts on what's checked \u{b7} q cancels").forEach(out)
        let end = min(rows.count, windowStart + height)
        for i in windowStart..<end {
            let pointer = i == cursor ? style.shu("\u{203a}") : " "
            let box = checked.contains(i) ? "[" + style.bold("x") + "]" : "[ ]"
            out("  \(pointer) \(box) \(rows[i].text)")
        }
        if rows.count > height { out("  " + style.dim("(\(windowStart + 1)-\(end) of \(rows.count))")) }
    }
}
#endif
