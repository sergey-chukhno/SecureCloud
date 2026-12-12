# Walkthrough: `CLIENT-015-T07` — Desktop UI/UX Polish, High-DPI, Keyboard Shortcuts & WCAG QA

**Branch:** `feature/client-015-ui-polish-hidpi-wcag`
**Scope:** High-DPI fractional scaling (`PassThrough`), WCAG 2.1 AA/AAA automated contrast verification, desktop keyboard shortcuts & accessible cheat-sheet modal, focus/ARIA polish, Tier 1/2 visual verification, and live manual QA.

---

## 1. High-DPI & Cross-Platform Scaling
- Enabled `QGuiApplication::setHighDpiScaleFactorRoundingPolicy(Qt::HighDpiScaleFactorRoundingPolicy::PassThrough)` in `src/client/main.cpp` prior to `QGuiApplication` construction so Windows `125%`/`150%` and Linux Wayland/X11 fractional displays render crisp vectors and fonts without rounding distortion.
- Added live `UiTheme` zoom actions (`zoomInFont()`, `zoomOutFont()`, `resetFontScale()`, `toggleHighContrast()`) clamped cleanly to `[0.85, 1.40]` with strictly monotonic scaled typography (`fontMicro <= fontCaption <= fontBody <= fontSubtitle <= fontTitle <= fontHeadline <= fontDisplay`).

---

## 2. Automated WCAG 2.1 AA / AAA Contrast Audit (`UiAccessibilityAndWcagTest`)

Verified mathematically via W3C WCAG 2.1 relative-luminance contrast formulas in `tests/unit/client/ui_accessibility_and_wcag_test.cpp`:

| Palette | Standard | `textPrimary / bg` | `textSecondary / bg` | `textMuted / bg` | `bubbleSelf` | `bubblePeer` | `focusRing / bg` | Result |
|---|---|---|---|---|---|---|---|---|
| **Dark** | WCAG 2.1 AA (`≥ 4.5:1`) | `18.33:1` | `12.92:1` | `7.48:1` | `5.17:1` | `14.44:1` | `7.54:1` | **PASS** |
| **Light** | WCAG 2.1 AA (`≥ 4.5:1`) | `16.30:1` | `9.45:1` | `6.92:1` | `5.17:1` | `16.30:1` | `4.72:1` | **PASS** |
| **High-Contrast Dark** | WCAG 2.1 AAA (`≥ 7.0:1`) | `21.00:1` | `19.17:1` | `17.03:1` | `11.96:1` | `18.73:1` | `12.60:1` | **PASS** |
| **High-Contrast Light** | WCAG 2.1 AAA (`≥ 7.0:1`) | `21.00:1` | `17.85:1` | `14.63:1` | `11.96:1` | `20.07:1` | `11.96:1` | **PASS** |

---

## 3. Keyboard Shortcuts & Accessibility Controls

| Shortcut | Action | Scope |
|---|---|---|
| `Ctrl+1` / `Ctrl+2` / `Ctrl+3` | Switch to Messages, Contacts, or Files | Authenticated |
| `Ctrl+4` / `Ctrl+,` | Open Workstation Settings & Profile | Authenticated |
| `Ctrl+K` | Focus Conversation / Contact / File Search (`masterSearchField`) | Workspace |
| `Ctrl+Shift+D` | Open Crypto Self-Test & Diagnostics | Authenticated |
| `Ctrl+Shift+H` | Toggle WCAG 2.1 AAA High-Contrast Mode | Global |
| `Ctrl+=` / `Ctrl+-` / `Ctrl+0` | Zoom Text Size In / Out / Reset (`85%`–`140%`) | Global |
| `Alt+Left` | Navigate Back | Global |
| `Ctrl+Shift+E` | Open Emergency Panic Wipe Dialog | Authenticated |
| `F1` / `Ctrl+/` | Open Accessible Keyboard Shortcuts Cheat-Sheet (`Esc` to close) | Global |

- `SCDialog.qml` carries `Accessible.role: Accessible.Dialog`, `Accessible.name`, responsive width (`Math.min(480, Math.max(320, dialogRoot.width - 48))`), and `Esc` dismissal.
- Footer displays live `High Contrast AAA` badge and `Zoom: XXX%` readout when active, plus a clickable `?` shortcuts help button (`shortcutsHelpButton`).

---

## 4. Automated QA Verification
- `UiAccessibilityAndWcagTest.*`: **4/4 PASS** (0 QML warnings across Dark, Light, High-Contrast Dark/Light, and `1.40x` font scale).
- `securecloud-client --smoke-test`: **PASS** (`0` QML warnings).
- `securecloud-client --capture-screenshots`: Curated `1200x800` Dark, Light, High-Contrast, and Diagnostics PNGs verified under `docs/final-reports/assets/client-015/`.
- `check-format`: **PASS** (`All 1152 C++ files adhere to .clang-format`).
