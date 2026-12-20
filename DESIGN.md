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

## Overview

**Creative North Star: "The Operator's Console"**

Neti's admin UI is a dependable, terminal-era control console for the people who run an MSP's tooling. Everything is set in one monospace face, laid out on flat panels divided by thin rules, and lit with colour only where something has a state: a call that succeeded, a server that changed, an exporter that is failing. The console is calm until something needs the operator, and then the colour tells them where to look.

The retro feel comes from the materials, not from nostalgia props. It shows in the monospace type, the square 2px corners, the uppercase column labels and button text, and the Status Ribbon under the top bar. It stays professional: no glow, no scanlines, no playful flourishes. Two moods share one structure. Light mode is cool and clinical (slate and rust on fog). Dark mode is a warm charcoal console with phosphor teal, ember and mustard.

The console rejects two failure modes outright. It must never feel **enterprise grey**: dense grey forms with no hierarchy, where everything has the same weight. And it must never feel **playful or consumer**: illustrations, emoji, bouncy motion or pastel colours.

**Key Characteristics:**
- One monospace family (FiraCode Nerd Font) for every role, from headline to caption.
- Flat panels with 1px rules instead of shadows; square 2px corners everywhere.
- Colour reserved for state and action; neutrals carry the structure.
- A four-colour Status Ribbon under the top bar as the single signature detail.
- Light and dark modes are equal citizens, following the system unless the operator picks one.

## Colors

A restrained neutral structure (cool fog in light, warm charcoal in dark) with a small set of state colours that each mean one thing.

### Primary
- **Console Teal** (#1D6A63, light) / **Phosphor Teal** (#4DB6A9, dark): the operator's action colour. Used for primary buttons, links, tool and server names in `code`, the selected tab, switches and focus. It is never used for status.

### Secondary
- **Rust** (#B5523B, light) / **Ember** (#E2804F, dark): the location and attention accent. Used for the active navigation bar, the excerpt rule in detection details and count badges.

### Tertiary
- **Slate Blue** (#3E6D8E, light) / **Mustard** (#E3B341, dark): the console prompt colour. Used for the `>_` in the brand and the second band of the Status Ribbon. In light mode Slate Blue doubles as the info colour; mustard is never used in light mode.

### State
- **Moss** (#3F7A4A) / **Lichen** (#8DBF5A): success, healthy and enabled.
- **Burnt Ochre** (#A8641C) / **Amber** (#E3A33B): warning, flagged and redacted.
- **Brick** (#9E3A32) / **Coral** (#E2675C): error, failure, blocked and destructive actions.
- **Slate Blue** (#3E6D8E) / **Steel Sky** (#6FA8D6): info and neutral events.
- In dark mode, filled state chips use dark text (for example #14200A on Lichen) so the chips are readable.

### Neutral
- **Fog** (#F3F4F1) / **Charcoal** (#191714): page background.
- **Panel White** (#FFFFFF) / **Char Panel** (#221F1B): panels, tables and dialogs.
- **Drawer Mist** (#ECEEEA) / **Char Drawer** (#1D1A17): the navigation drawer.
- **Mist** (#E9EBE6) / #1F1C19: inset areas such as quoted excerpts.
- **Graphite** (#1F2528) / **Night Bar** (#100F0D): the top bar; Graphite is also light mode's primary text.
- **Slate Gray** (#5B6469) / **Dust** (#A79C8A): secondary text, captions and column heads.
- **Rule Line** (#D5D9D4) / **Char Rule** (#3A352E): panel borders and dividers; **Table Rule** (#E3E6E1) / #2E2A25 between rows.
- **Parchment** (#E9E2D3): dark mode's primary text.

### Named Rules
**The State Means Something Rule.** A colour that marks a state means only that state across every page. Moss is success, Brick is failure or block, Burnt Ochre is warning or redact. Never reuse a state colour as decoration.

**The No Mustard In Daylight Rule.** Light mode carries no yellow. Its third accent is Slate Blue; mustard belongs to dark mode only.

## Typography

**Display, Body and Label Font:** FiraCode Nerd Font (fallbacks: Fira Code, ui-monospace, SFMono-Regular, Menlo, monospace), self-hosted in Regular, Medium and SemiBold. A monospace face for everything gives the console its character, and keeps IDs, URLs, timestamps and tool names aligned and easy to scan.

### Hierarchy
- **Headline** (600, 1.75rem, -0.01em): one per page, the page title.
- **Title** (600, 1.05rem): section and dialog titles.
- **Body** (400, 0.9rem, line-height 1.5): default text.
- **Body Small** (400, 0.82rem): explanatory paragraphs and dense table text.
- **Label** (500, 0.8rem, 0.04em): stat tile labels and field labels.
- **Column Head** (600, 0.72rem, 0.06em, uppercase, Slate Gray or Dust): table headers.
- **Button** (500, 0.8rem, 0.04em, uppercase): every button.
- **Caption** (400, 0.72rem): secondary lines such as a subject under a name, or who made a change.

**The Uppercase Is Machinery Rule.** Uppercase is only for machine-like labels: buttons, column heads and tabs. Headlines, body text and messages stay in sentence case.

## Layout

- A fixed top bar (64px) with the Status Ribbon below it, a clipped navigation drawer on the left, and content in an extra-large container with 24px vertical padding.
- The spacing rhythm is MudBlazor's 4px scale: 4, 8, 12, 16 and 24px. Panels use 16px padding, gaps between page sections are 16px, and table toolbars use 12px.
- Stat tiles sit in a responsive grid (three or four across on desktop) and stretch to equal height in a row.
- Desktop-first: tables may scroll sideways at narrower widths rather than wrapping into cards.

## Elevation & Depth

The console is flat. Depth comes from tonal layers (page, then panel, then inset) and 1px rules, never from shadows on content.

**Shadow Vocabulary:**
- None on panels, tables or cards. Elevation-1 surfaces have their shadow removed and get a 1px Rule Line border instead.
- MudBlazor's default shadow stays only on floating layers that must lift off the page: dialogs, menus, popovers and snackbars.

**The Ruled, Not Raised Rule.** If a surface sits in the page, it is outlined, not shadowed. Only things that float above the page may cast a shadow.

## Shapes

- Corners are square: 2px radius on panels, buttons, inputs, chips and toggles. Chips do not become pills.
- Borders are 1px Rule Line (light) or Char Rule (dark).
- Accent bars are 3px and solid: the active navigation item and the excerpt quote both use a 3px Rust or Ember bar on the left.

## Components

**Buttons.** Square and uppercase. The primary button is a filled Console Teal (Phosphor Teal in dark) with white (or Night Bar) text, padding 6px 16px. Secondary actions use the outlined or text variant in the current text colour. Destructive actions use Brick. Hover darkens the fill slightly, the focus ring follows the primary colour, and disabled buttons drop to the disabled text colour.

**Chips.** Small labels of state, 24px tall with 2px corners and caption type. Filled chips show a state (Success, Failure, Healthy). Outlined chips show the action that was taken (Log, Redact, Block); a dashed outline marks what a rule would have done outside Enforce ("Would block").

**Severity.** Severity is carried by icon and weight, never by a state colour, so it can't be mistaken for an outcome. Critical is the only filled severity chip (Brick, SemiBold); High, Medium and Low are outlined in Rule Line with the text colour and their own icon. Filter chips are always outlined: selected ones take a check mark and the primary colour, unselected ones stay in secondary text.

**Panels and summary strips.** Panel White or Char Panel, a 1px rule and 16px padding. Counts sit in one ruled summary strip rather than separate tiles: each item is a Title-sized number (coloured only when it carries a state and is above zero) and a label, and each links to the view that explains it.

**Tables.** Dense rows with hover tint (Console Teal at about 6%), uppercase Column Heads, and row rules in Table Rule. Identifiers such as tool names and actions render as `code` in Console Teal. Clicking a row opens its detail in a dialog.

**Row actions.** An inline pencil, then trash, at the end of the row; the trash is secondary text and turns Brick on hover or focus. A row with more than two actions keeps its most used one inline and the rest in a ⋮ menu, and on wide tables the actions column is pinned to the right edge.

**Dialogs.** Every dialog closes with Esc and a close button, and focuses itself rather than a field. A nested dialog never saves on its own: it changes the parent's pending state, which the parent's Save commits. Required fields show their error on the field and take focus.

**Confirmations.** Anything hard to undo asks in one confirmation dialog: the question as the title, then a list of exactly what will happen and to whom, and a filled Brick button named for the action ("Delete stub"). Reversible single toggles don't ask; they act at once and offer Undo in the snackbar.

**Read-only.** When a person's roles allow reading but not changing, the editing controls are hidden, not disabled, and one caption line with a lock says which permission they lack. A page they can't read at all shows the same message as an info panel.

**Navigation.** The drawer uses Drawer Mist (Char Drawer in dark). The active item gets a 3px Rust or Ember bar on the left and Console Teal text.

**Top bar.** Graphite (Night Bar in dark) with the brand `>_ neti admin` set in SemiBold, with the prompt in the tertiary colour. On the right are the light/dark switch, the signed-in user and an outlined Sign out button.

**Signature: The Status Ribbon.** A 4px stripe directly under the top bar in four equal bands: primary, tertiary, secondary and error. In light mode that's Console Teal, Slate Blue, Rust and Brick; in dark mode Phosphor Teal, Mustard, Ember and Coral. It is the only decorative element, and it always uses the live state palette.

**Excerpts.** Quoted content (for example a matched prompt-injection string) sits in a Mist inset with a 3px secondary bar on the left. The match itself is marked with a 22% error tint and a 1px error outline.

## Do's and Don'ts

### Do:
- **Do** set every piece of text in FiraCode Nerd Font, using only the roles in the Hierarchy.
- **Do** outline panels and tables with a 1px Rule Line instead of a shadow.
- **Do** keep corners at 2px, including chips and toggles.
- **Do** use state colours only for their state: Moss for success, Burnt Ochre for warning or redact, Brick for failure or block.
- **Do** show severity with icon and weight; only Critical is filled.
- **Do** render identifiers (tool names, actions, server names, client IDs) as `code` in the primary colour.
- **Do** give every new screen both light and dark mode from the start.
- **Do** make the page title an `h1` and section titles `h2`, whatever their visual size.
- **Do** use the shared confirmation, dialog options and read-only note instead of one-off versions.
- **Do** serve every asset from Neti itself.

### Don't:
- **Don't** let a screen fall into enterprise grey: dense grey forms with no hierarchy and every element at the same weight.
- **Don't** add playful or consumer touches: illustrations, emoji, bouncy animation or pastel colours.
- **Don't** add drop shadows, gradients or glows to content surfaces. The Status Ribbon is the only multi-colour element.
- **Don't** use yellow or mustard in light mode.
- **Don't** round chips into pills or soften corners beyond 2px.
- **Don't** use uppercase for headlines, body text or messages.
- **Don't** load fonts, icons or scripts from a CDN.
