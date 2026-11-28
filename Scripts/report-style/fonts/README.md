# Report style: rules and fonts

The HTML scan report (`tegata scan --open`, `--export report.html`) carries its styles and fonts inline, so the
page works offline and loads nothing from the network. Its source lives here:

- `../report.css`: the page's rules. Paper `#e5e3dc`, sumi `#2a2926`, 1.5 px sumi lines, no shadows, no gradients,
  shu only on the seal. Level tags carry color, glyph and word together.
- `*.woff2`: the fonts, subset by Google Fonts.

`Scripts/make-report-style.sh` reads both and writes `Sources/TegataCommand/ReportStyle.swift` (the fonts as base64
`data:` URLs). Edit `report.css`, then run the script; never edit the generated Swift by hand.

```
Scripts/make-report-style.sh           # regenerate from the files here
Scripts/make-report-style.sh --fetch   # download the fonts again first (needs network)
```

The CSS must not contain `<`, `url(`, `@import` or `http://`: the script refuses it, so the page stays one file
that cannot reach out or break out of its `<style>` element.

## Fonts

| File | Font | Weights | Subset |
|---|---|---|---|
| `shippori-mincho-700-report.woff2` | Shippori Mincho | 700 | ASCII and the report's kanji |
| `zen-kaku-gothic-new-400.woff2`, `-500` | Zen Kaku Gothic New | 400, 500 | Latin |
| `ibm-plex-mono-400.woff2`, `-500` | IBM Plex Mono | 400, 500 | Latin |
| `asimovian-400.woff2` | Asimovian | 400 | ASCII (the wordmark) |

All four families (six files) are under the SIL Open Font License 1.1 (`OFL.txt`):

- Shippori Mincho, Copyright 2021 The Shippori Mincho Project Authors (github.com/fontdasu/ShipporiMincho)
- Zen Kaku Gothic New, Copyright 2021 The Zen Project Authors (github.com/googlefonts/zen-kakugothic)
- IBM Plex Mono, Copyright 2017 IBM Corp. (github.com/IBM/plex)
- Asimovian, Copyright 2024 The Asimovian Project Authors (github.com/carolinashort/asimovian)

The same notice travels inside the generated CSS as a comment.
