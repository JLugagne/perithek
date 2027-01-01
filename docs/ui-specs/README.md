# Perithek — TUI Interface Specifications (`docs/ui-specs/`)

This directory holds the visual design, layout, and interaction specifications for **perithek**.
It is separate from `docs/specs/` (the normative `tropis` referential) so visual styling stays distinct from normative domain rules.

## Documents
- [layout-and-tokens.md](layout-and-tokens.md): alternate screen geometry (`W x (H - 1)`), status bar, narrow truncation, truecolor tokens, `OSC 2` title, `BEL`, and focus state machine.
- [dialogs-and-flows.md](dialogs-and-flows.md): startup template picker, `Alt+H` host action menu, modal dialogs (`a`, `n`, `s`, `f`, `e`, `k`), secret command mode, folder `read only (:ro)` checkbox, destructive confirmation, and hot recreation.
- [sbxenv-editor.md](sbxenv-editor.md): side-by-side WYSIWYG `sbxenv.yaml` + `.perithek.yaml` editor (left structured form across 4 sections, right live YAML file preview), declarative `.perithek.yaml` network policies, and `[k]` Skills store modal dialog.
