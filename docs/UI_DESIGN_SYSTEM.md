# Hookanvil UI Design System & Craft Specification

> **Role:** Principal UI Design & Engineering Specification  
> **Scope:** `packages/web/src/**` (Flight Recorder, Campaign Composer, 6-Pillar Scorecard, Causality Waterfall, Wire & HMAC Inspector, Run Diff, Capture Inbox)  
> **Constraints:** Zero external CDN assets/fonts, strict CSP compliance (zero inline `<script>`), `SEC-08` XSS safety (`0` `dangerouslySetInnerHTML`/`innerHTML`/`eval`), full WCAG AA contrast & keyboard/screen-reader accessibility.

---

## 1. Researched UI Engineering Fundamentals

### 1.1 Concentric Border-Radius Geometry & Optical Corner Smoothing
When a rounded child container is nested inside a rounded parent, assigning identical `border-radius` values causes the inner corner to pinch awkwardly toward the outer border, breaking visual parallelism.

Hookanvil enforces the **concentric radius invariant**:

$$R_{\text{outer}} = R_{\text{inner}} + \text{padding} \quad (\text{or } R_{\text{inner}} = \max(R_{\text{min}},\; R_{\text{outer}} - \text{padding}))$$

Where visible `1px` hairline borders exist, inner radii account for the nesting gap cleanly across a 4-tier geometric ladder:

| Tier | Token | Value | Nesting Context & Math |
| :--- | :--- | :--- | :--- |
| **Shell** | `--ha-radius-shell` | `20px` | Hero empty-state shells, featured diff hero cards (`16px` padding around `4px` inner gap or `8px` pad around `12px` card) |
| **Panel** | `--ha-radius-panel` | `16px` | Primary structural cards (`CampaignComposer`, `ScorecardPanel`, `WaterfallTimeline`, `DeliveryInspector`, `RunDiffView`, `CaptureInboxView`) |
| **Card** | `--ha-radius-card` | `12px` | Nested cards inside `16px` panels with `4px–16px` spacing (6-Pillar cards, Run Ledger items, KPI groups, HMAC tiles, segmented tracks) |
| **Control** | `--ha-radius-control` | `8px` | Recessed inputs, selects, buttons, nested inner code wells, segmented active tabs (`12px` track − `4px` padding = `8px`) |
| **Micro / Pill** | `--ha-radius-pill` | `9999px` | Status badges, live pulse indicators, progress tracks, filter chips |

**Progressive Optical Corner Smoothing (`corner-shape`):**  
Standard circular arcs exhibit a curvature discontinuity where straight edges meet the arc. Hookanvil applies progressive enhancement via `@supports (corner-shape: squircle)` on shell/panel/card/control tiers so browsers supporting CSS Borders & Box Decorations Level 4 render continuous-curvature superellipses (`superellipse(2)`), while Chromium/WebKit/Gecko without `corner-shape` render razor-sharp concentric circular arcs.

---

### 1.2 Physically Motivated Dark-Mode Lighting & Tactile Elevation
On deep obsidian canvases, heavy drop shadows disappear into dark mud. Instead, Hookanvil models **zenith overhead lighting**: surfaces closer to the viewer catch more ambient light (stepped luminance) and reflect a crisp `1px` top-edge specular rim, while telemetry tracks, inputs, and wire code panes recess *into* the chassis via inner shadows.

#### Stepped Obsidian Luminance Scale (No `#000000` Halation)
Avoiding pure `#000000` prevents bright text halation and eye fatigue during high-density incident triage.

| Surface Layer | Token | Hex | Role |
| :--- | :--- | :--- | :--- |
| **Well / Recessed** | `--ha-well` | `#06090F` | Sunken flight-recorder tracks, inputs, raw wire & HMAC `<pre>` panes |
| **Canvas / Floor** | `--ha-canvas` | `#090C12` | Application backdrop + subtle `24px` precision instrument grid |
| **Rail / Chrome** | `--ha-chrome` | `#0B0F17` | Translucent glass `TopBar` (`rgba(11,15,23,0.82)` + `backdrop-blur-xl`), `RunLedgerRail` |
| **Panel (Elevation 1)** | `--ha-surface` | `#0F141E` | Primary machined panels (`+4%` luminance lift over canvas) |
| **Card (Elevation 2)** | `--ha-elevated` | `#151C2A` | Interactive pillar cards, active ledger cards, secondary controls |
| **Hover / Active (Elevation 3)** | `--ha-elevated-hover` | `#1B2436` | Interactive hover surfaces & active segmented pills |

#### Specular Rim & Shadow Recipes
- **Panel Elevation (`.ha-surface-panel`)**:
  ```css
  box-shadow:
    inset 0 1px 0 rgba(255, 255, 255, 0.07),
    0 1px 2px rgba(0, 0, 0, 0.45),
    0 10px 28px -12px rgba(0, 0, 0, 0.65);
  ```
- **Interactive Card Elevation (`.ha-surface-card`)**:
  ```css
  box-shadow:
    inset 0 1px 0 rgba(255, 255, 255, 0.065),
    0 1px 2px rgba(0, 0, 0, 0.4),
    0 6px 16px -8px rgba(0, 0, 0, 0.55);
  ```
- **Recessed Instrument Well (`.ha-well`)**:
  ```css
  background-color: var(--ha-well);
  box-shadow:
    inset 0 2px 6px rgba(0, 0, 0, 0.55),
    inset 0 1px 0 rgba(0, 0, 0, 0.65),
    0 1px 0 rgba(255, 255, 255, 0.035);
  ```
- **Semantic Radial Status Glows**:
  - `.ha-glow-emerald` — `0 0 24px -6px rgba(16, 185, 129, 0.32)`
  - `.ha-glow-rose` — `0 0 24px -6px rgba(244, 63, 94, 0.34)`
  - `.ha-glow-amber` — `0 0 24px -6px rgba(245, 158, 11, 0.34)`
  - `.ha-glow-cyan` — `0 0 24px -6px rgba(34, 211, 238, 0.30)`

---

### 1.3 Physics-Tuned Micro-Interactions & Motion Craft
- **Primary Deceleration Curve:** `--ha-ease-out: cubic-bezier(0.22, 1, 0.36, 1)` — instant initial response followed by a smooth, weighted glide into rest.
- **Tactile Feedback:**
  - **Hover Lift:** Interactive cards elevate `-1px` with brightened top-edge rim and crisp border contrast over `180ms`.
  - **Active Press Compression:** Primary buttons and cards compress gently (`scale(0.985)`) on `:active` for immediate mechanical feedback.
  - **Forged-Amber CTA (`.ha-btn-forge`):** Multi-stop metallic amber gradient (`#FBBF24 → #F59E0B → #D97706`), `inset 0 1px 0 rgba(255,255,255,0.42)` top specular bevel, warm ambient shadow, and a subtle GPU-composited diagonal specular sheen sweep on hover.
  - **Live Status Pulse Ring (`.ha-pulse-ring`):** Concentric expanding halo around live SSE / active engine status dots.
- **Strict Motion Accessibility:** All keyframes, sheen sweeps, hover translations, and scale presses are cleanly disabled under `@media (prefers-reduced-motion: reduce)` while preserving instant color/border state feedback.

---

### 1.4 Developer Observability Ergonomics & Contrast
- **Tabular Numerals Everywhere:** `.tabular-nums` (`font-variant-numeric: tabular-nums`) on scores, latencies, microsecond launch skews, seed IDs, timestamps, invariant counters, and delivery sequence numbers so columns never jitter horizontally during live SSE updates.
- **WCAG AA Contrast Compliance:**
  - Primary body ink (`#F1F5F9`) on `#0F141E` → **16.5:1**
  - Secondary label ink (`#94A3B8`) on `#0F141E` → **6.5:1** (exceeds 4.5:1 AA floor)
  - Subtle metadata labels bumped from `#64748B` to `#94A3B8` / `#8595AD` where readability matters so timestamps and key hints remain crisp in low-light rooms.
- **80/20 Signal-to-Noise Discipline:** Neutral obsidian surfaces dominate 80%+ of the viewport; high-saturation amber, emerald, cyan, and rose hues are reserved for actionable verdicts, barrier bursts, causal inversions, and failing invariants.

---

## 2. CSS Custom Properties Reference (`packages/web/src/index.css`)

```css
:root {
  /* Concentric Corner Geometry */
  --ha-radius-shell: 20px;
  --ha-radius-panel: 16px;
  --ha-radius-card: 12px;
  --ha-radius-control: 8px;
  --ha-radius-pill: 9999px;

  /* Luminance Elevation Ladder */
  --ha-well: #06090f;
  --ha-canvas: #090c12;
  --ha-chrome: #0b0f17;
  --ha-surface: #0f141e;
  --ha-elevated: #151c2a;
  --ha-elevated-hover: #1b2436;

  /* Hairlines & Speculars */
  --ha-border: #1f293b;
  --ha-border-strong: #303f58;
  --ha-specular: rgba(255, 255, 255, 0.075);

  /* Motion Curves */
  --ha-ease-out: cubic-bezier(0.22, 1, 0.36, 1);
  --ha-duration-fast: 150ms;
  --ha-duration-base: 220ms;
  --ha-duration-slow: 420ms;
}
```

---

## 3. Concrete Hookanvil Component Upgrades

1. **Unified Design Tokens & Effects (`index.css`, `App.tsx`)**: Full concentric token ladder, `.ha-surface-panel`, `.ha-surface-card`, `.ha-well`, `.ha-btn-forge`, `.ha-specular-top`, `.ha-canvas-grid`, `.ha-fade-up`, `.ha-pulse-ring`, `.ha-glow-*`, and reduced-motion safeguards. Subtle ambient radial spotlight behind the workspace canvas.
2. **Top Command Bar (`TopBar.tsx`) & Run Ledger Rail (`RunLedgerRail.tsx`)**: Translucent frosted glass header (`backdrop-blur-xl`), concentric recessed segmented tab track (`12px` outer / `4px` pad / `8px` active pill with specular top edge), glowing anvil mark, pulsing live engine ring, and machined Run Ledger cards with hover elevation, subtle left-edge active indicator, and distinct `BASE` / `HEAD` comparison accents.
3. **Campaign Composer (`CampaignComposer.tsx`)**: Concentric machined panel with recessed input wells + amber focus halos, concentric segmented target-preset track, upgraded forged-amber **Run Chaos Campaign** CTA (`.ha-btn-forge`) with hover sheen & tactile press compression, and tactile pillar toggle chips.
4. **Scorecard & Multi-Ring Radial Gauge (`ScorecardPanel.tsx`)**: Multi-ring SVG radial gauge with status-tinted ambient backlight glow, dashed precision calibration ring, smooth arc transition, concentric recessed KPI tiles, and 6-Pillar interactive cards featuring state-tinted top accent hairlines, hover lift, active filter halo, and glossy progress tracks.
5. **Causality & Delivery Swimlane Waterfall (`WaterfallTimeline.tsx`) — Key Feature Upgrade**:
   - Recessed flight-recorder timeline tracks with precision vertical oscilloscope guides, glowing dashed crimson **ACK Timeout Budget** marker, luminous cyan **Barrier Burst** cluster bracket, crisp rose **Causal Inversion** pills, and glowing delivery bars with hover illumination and forged-amber selected-frame highlight.
   - **New Feature — Inline Outcome Filter Bar:** Fast 1-click segmented filter pills (`All`, `Alerts / Issues`, `2xx`, `401/403`, `5xx / Slow`) with live tabular counts right inside the Waterfall header, compositing seamlessly with the active Pillar filter so engineers can isolate failing deliveries, slow ACK breaches, causal inversions, or auth guards instantaneously in 50–100 request bursts.
6. **Wire & Cryptographic Drill-Down Inspector (`DeliveryInspector.tsx`)**: Smooth `.ha-fade-up` reveal, concentric hardware-console wire panels, recessed HMAC computation tiles with status-tinted rim highlights, segmented sub-tabs, and tactile reproducer copy button.
7. **Run Diff (`RunDiffView.tsx`) & Capture Inbox (`CaptureInboxView.tsx`)**: Concentric machined delta hero card with directional emerald/rose ambient backlight, elevated flipped-invariant cards, and upgraded Capture Inbox preserving the non-overlapping `xl:col-span-2 / 5 / 5` header grid and strictly escaped plain-text wire viewer.
