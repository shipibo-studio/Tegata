# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.4.0] - 2026-12-01

### Added
- `scan` and `watch` now read Grok, Factory, Devin, Mastra Code, Kimi CLI, Vibe, Amp, pi, omp and Muse besides Claude Code, Codex, Cursor, Claude Desktop and Gemini: their lifecycle hooks (Gemini, Grok, Factory, Devin, Mastra Code, Kimi CLI, Vibe, Muse, three JSON shapes and one TOML shape, all normalized to one builder) and, for Amp, pi and omp, the TypeScript files they load as extensions. Found on a real Mac: an app had wired notification hooks into all of these without Tegata noticing, because nothing read their config files yet.
- OpenCode: global and project `opencode.json` (MCP servers, plugins, inline agents and commands, permission rules — both the current and the still-common older names for each), and `~/.local/share/opencode/auth.json`/`mcp-auth.json` in Exposure.
- `tegata review`: an interactive picker over a scan's findings — arrows move, space selects, enter acts on everything checked with one Touch ID (remove, quarantine, or clean secret copies, whichever applies to each). Needs a real terminal; refuses outright otherwise, so nothing changes for scripts, CI or agents using `scan`, `fix` or `clean` as before.

### Fixed
- `fix quarantine` no longer offers itself for a skill, subagent or command an agent declares inline in its config file (OpenCode's `agent`/`command`) rather than as its own file under a folder — there was nothing on disk for it to move aside.

## [0.3.0] - 2026-11-28

### Added
- `tegata scan` offers to open a readable report in your browser: the same report as a page, with each level (critical, high, medium, low) tagged in colour. The answer defaults to no. It is saved to `~/Documents/Tegata/` (folder and file readable only by you; the current folder if that cannot be used), never overwrites a file and never follows a link at its name, and the path is printed. The page holds no scripts, loads nothing from the network (a Content-Security-Policy says so) and embeds its fonts. Only a person at a terminal is asked: never with `--json`, `--fail-on` or `--export`. `--open` skips the question; `--no-open` or `TEGATA_NO_OPEN=1` turns it off.
- `tegata scan --export file.html` (or `.htm`) saves that page instead of Markdown or JSON.

## [0.2.2] - 2026-11-15

### Fixed
- A Homebrew upgrade no longer leaves the background watcher off: Homebrew runs the old version's uninstall, which removes the watcher; the next `tegata` command puts it back (only for the same program at the same path, never for another build) and says so on stderr. `watch install` records the choice and `watch uninstall` clears it; watchers installed before this version record it when they start.
- `tegata watch status` says plainly when a record exists but nothing is watching.

## [0.2.1] - 2026-11-15

### Added
- Release files are attested with GitHub artifact attestations: `gh attestation verify` on the zip and on `SHA256SUMS` (see docs/VERIFYING.md). 0.2.0 is attested too.

### Fixed
- A build from source on a Mac where the signed build took the record no longer reports the record as altered: it says another build of Tegata took it, and refuses to replace or forget it. The build that took the record still treats any change to it as an alarm. Records taken before 0.2.1 learn which build took them on the signed build's next check.

## [0.2.0] - 2026-11-15

### Added
- `tegata scan --json` and `tegata status --json`: one JSON document on stdout, with versioned schemas (`tegata.scan/1`, `tegata.status/1`) and an `untrusted` field naming what comes from files anyone can write.
- `tegata help agents` and [docs/AGENTS.md](docs/AGENTS.md): what an agent may run alone and what needs the person. A Claude Code skill in `skills/tegata`.

### Changed
- `tegata fix` without a record and `tegata clean` ask for Touch ID, also with `--yes`. Without Touch ID, only an answer typed at a terminal counts. Before, `fix --yes` on a Mac without a record let an agent remove hooks.

## [0.1.1] - 2026-11-14

### Fixed

- System Settings > Login Items listed the background watcher under the signing certificate's name with a blank icon; its LaunchAgent now names its app (`AssociatedBundleIdentifiers`), so it shows as Tegata CLI. Run `tegata watch install` once after updating.

## [0.1.0] - 2026-11-13

First public release.

### Added

- `tegata scan`: what your agents load (Claude Code, Codex, Cursor, Claude Desktop, Gemini, other Claude Code config roots) with risk in plain words and what to do; the secrets they copied, grouped by key, with where and how to rotate each; `--export` to Markdown or JSON.
- `tegata inventory`, `tegata fix` (remove or quarantine any entry, by id or by tool), `tegata clean` (remove copies of secrets from chats and shell history; chats are kept).
- `tegata watch`: a background watcher with an encrypted, authenticated record, Touch ID for every change to it, and notifications.
- `tegata status` and `tegata update`: version, an optional anonymous update check, and the record.
- Signed and notarized `Tegata CLI.app` bundle; SHA256SUMS; verification guide.
