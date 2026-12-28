---
name: Neti admin
description: The operator's console for an MSP's MCP gateway.
colors:
  console-teal: "#1D6A63"
  rust: "#B5523B"
  slate-blue: "#3E6D8E"
  moss: "#3F7A4A"
  burnt-ochre: "#A8641C"
  brick: "#9E3A32"
  graphite: "#1F2528"
  fog: "#F3F4F1"
  mist: "#E9EBE6"
  drawer-mist: "#ECEEEA"
  panel-white: "#FFFFFF"
  slate-gray: "#5B6469"
  rule-line: "#D5D9D4"
  table-rule: "#E3E6E1"
  phosphor-teal: "#4DB6A9"
  ember: "#E2804F"
  mustard: "#E3B341"
  steel-sky: "#6FA8D6"
  lichen: "#8DBF5A"
  amber: "#E3A33B"
  coral: "#E2675C"
  charcoal: "#191714"
  char-panel: "#221F1B"
  char-drawer: "#1D1A17"
  night-bar: "#100F0D"
  parchment: "#E9E2D3"
  dust: "#A79C8A"
  char-rule: "#3A352E"
typography:
  headline:
    fontFamily: "FiraCode Nerd Font, Fira Code, ui-monospace, SFMono-Regular, Menlo, monospace"
    fontSize: "1.75rem"
    fontWeight: 600
    letterSpacing: "-0.01em"
  title:
    fontFamily: "FiraCode Nerd Font, Fira Code, ui-monospace, SFMono-Regular, Menlo, monospace"
    fontSize: "1.05rem"
    fontWeight: 600
  body:
    fontFamily: "FiraCode Nerd Font, Fira Code, ui-monospace, SFMono-Regular, Menlo, monospace"
    fontSize: "0.9rem"
    fontWeight: 400
    lineHeight: 1.5
  body-small:
    fontFamily: "FiraCode Nerd Font, Fira Code, ui-monospace, SFMono-Regular, Menlo, monospace"
    fontSize: "0.82rem"
    fontWeight: 400
  label:
    fontFamily: "FiraCode Nerd Font, Fira Code, ui-monospace, SFMono-Regular, Menlo, monospace"
    fontSize: "0.8rem"
    fontWeight: 500
    letterSpacing: "0.04em"
  column-head:
    fontFamily: "FiraCode Nerd Font, Fira Code, ui-monospace, SFMono-Regular, Menlo, monospace"
    fontSize: "0.72rem"
    fontWeight: 600
    letterSpacing: "0.06em"
  button:
    fontFamily: "FiraCode Nerd Font, Fira Code, ui-monospace, SFMono-Regular, Menlo, monospace"
    fontSize: "0.8rem"
    fontWeight: 500
    letterSpacing: "0.04em"
  caption:
    fontFamily: "FiraCode Nerd Font, Fira Code, ui-monospace, SFMono-Regular, Menlo, monospace"
    fontSize: "0.72rem"
    fontWeight: 400
rounded:
  sharp: "2px"
spacing:
  xs: "4px"
  sm: "8px"
  md: "12px"
  lg: "16px"
  xl: "24px"
components:
  button-primary:
    backgroundColor: "{colors.console-teal}"
    textColor: "{colors.panel-white}"
    typography: "{typography.button}"
    rounded: "{rounded.sharp}"
    padding: "6px 16px"
  button-primary-dark:
    backgroundColor: "{colors.phosphor-teal}"
    textColor: "{colors.night-bar}"
  panel:
    backgroundColor: "{colors.panel-white}"
    rounded: "{rounded.sharp}"
    padding: "{spacing.lg}"
  panel-dark:
    backgroundColor: "{colors.char-panel}"
  app-bar:
    backgroundColor: "{colors.graphite}"
    textColor: "{colors.fog}"
    height: "64px"
  app-bar-dark:
    backgroundColor: "{colors.night-bar}"
    textColor: "{colors.parchment}"
  chip:
    typography: "{typography.caption}"
    rounded: "{rounded.sharp}"
    height: "24px"
    padding: "0 8px"
  status-ribbon:
    height: "4px"
---

# Design System: Neti admin

<!-- impeccable:design-map -->
Name: Neti admin
Colors: primary: console-teal #1D6A63; secondary: rust #B5523B; tertiary: slate-blue #3E6D8E; neutral: graphite #1F2528; state: moss #3F7A4A; primary: phosphor-teal #4DB6A9; secondary: ember #E2804F (+21 more in the sidecar)
Fonts: FiraCode Nerd Font (headline, title, body, body-small, label, column-head, button, caption)
Type sizes: headline 1.75rem, title 1.05rem, body 0.9rem, body-small 0.82rem, label 0.8rem, column-head 0.72rem, button 0.8rem, caption 0.72rem
Spacing: xs 4px, sm 8px, md 12px, lg 16px, xl 24px
Radius: sharp 2px
North Star: "The Operator's Console"
Rules:
- The State Means Something Rule. A colour that marks a state means only that state across every page.
- The No Mustard In Daylight Rule. Light mode carries no yellow.
- The Uppercase Is Machinery Rule. Uppercase is only for machine-like labels: buttons, column heads and tabs.
- The Ruled, Not Raised Rule. If a surface sits in the page, it is outlined, not shadowed.
Don't:
- Don't let a screen fall into enterprise grey: dense grey forms with no hierarchy and every element at the same weight.
- Don't add playful or consumer touches: illustrations, emoji, bouncy animation or pastel colours.
- Don't add drop shadows, gradients or glows to content surfaces.
- Don't use yellow or mustard in light mode.
- Don't round chips into pills or soften corners beyond 2px.
- Don't use uppercase for headlines, body text or messages.
- Don't load fonts, icons or scripts from a CDN.
Do:
- Do set every piece of text in FiraCode Nerd Font, using only the roles in the Hierarchy.
- Do outline panels and tables with a 1px Rule Line instead of a shadow.
- Do keep corners at 2px, including chips and toggles.
- Do use state colours only for their state: Moss for success, Burnt Ochre for warning or redact, Brick for failure or block.
- Do show severity with icon and weight; only Critical is filled.
- Do render identifiers (tool names, actions, server names, client IDs) as `code` in the primary colour.
- Do give every new screen both light and dark mode from the start.
- Do make the page title an `h1` and section titles `h2`, whatever their visual size.
- Do use the shared confirmation, dialog options and read-only note instead of one-off versions.
- Do serve every asset from Neti itself.
Components (7): Primary Button, Outlined Button, State Chips, Severity Chips, Summary Strip, Navigation Item, Matched Excerpt
Full: .impeccable/design-full.md (read a section when you need its detail)
