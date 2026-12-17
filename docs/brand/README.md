# SuperDex Brand Identity & Graphics Standards

<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="logo-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="logo-light.svg" />
  <img src="logo-light.svg" width="389" alt="SuperDex" />
</picture>

</div>

---

## 1. Brand Essence & Architecture

**SuperDex** is the liquidity and atomic clearinghouse layer of the Evernode multichain trilogy, completing a unified Swiss-Modernist identity system alongside [Everlink](https://github.com/XRPLNick/everlink) and [Sovereign Mesh](https://github.com/XRPLNick/evernode-sovereign-mesh).

| Protocol | Role | Geometric Signature | Primary Accent |
|---|---|---|---|
| **Everlink** | Autonomous ILP/STREAM payment routing | Horizontal interlocking `45°` stadium chain-links (`C2`) | Signal Crimson (`#E11D48` / `#F43F5E`) |
| **Sovereign Mesh** | Programmable 12-chain BFT validator runtime | Five interlocking pentagonal vault blades (`C5`) | Ice Cobalt (`#0284C7` / `#38BDF8`) |
| **SuperDex** | Autonomous 9-chain native BFT DEX | Vertical interlocking `45°` **Atomic `S`-Nexus** (`C2`) | **Sovereign Emerald** (`#059669` / `#10B981`) |

Together, the three identities form an intentional **Crimson · Cobalt · Emerald** Swiss primary triad anchored on shared Obsidian (`#0B0F19`) and Porcelain (`#F8FAFC`) neutrals and a `112px` lockup grid.

---

## 2. The Atomic `S`-Nexus Trademark (`mark.svg`)

The symbol is constructed on a `45°`-rotated orthogonal grid `(u, v)` centered at `(64, 64)` within a `128 × 128` master canvas using **two** congruent, `180°`-rotationally symmetric (`C2`) planar paths:

- **Macro Gestalt (`S`)**: Registers instantaneously as a bold, architectural **`S`** monograph from `16 px` favicon scale up to display banners.
- **Dual-Flow Negative Space**: Two interlocking vault hooks drive opposing liquidity beams (`↘` and `↖`) past each other across a constant-width clearing channel — expressing atomic cross-chain settlement (`A ⇄ B`) and interleaved CLOB/AMM order flow with no intermediary.
- **Exact Construction Parameters**:
  - Uniform stroke weight: `W = 13.6`
  - Uniform parallel channel gap: `G = 6.0` (maintaining ~`2.27 : 1` solid-to-channel clarity)
  - Tangential outer corner arcs: `R_out = 14.20` (`100%` `G1` tangent continuity)
  - Crisp inner corner fillets: `R_in = 2.80`
  - Active bounds: `x ∈ [31.56, 96.44]` (`64.89 px`), `y ∈ [17.70, 110.30]` (`92.61 px`)
- **Clearspace & Minimum Size**:
  - Maintain clearspace equal to at least **`0.5 ×` the cap height** (`≥ 24 px` at `112 px` lockup height) around the mark and horizontal signature.
  - Minimum recommended reproduction size: `16 × 16 px` (standalone mark) and `140 px` width (horizontal lockup).
  - For 1-color monochrome reproduction (engraving, stamps, single-ink print), render both paths in solid `#0B0F19` (on light) or `#F8FAFC` (on dark).

---

## 3. Color System

All text and surface tokens meet WCAG AA contrast requirements on GitHub Light (`#FFFFFF`) and GitHub Dark (`#0D1117`).

| Role | Light Mode | Dark Mode | Usage |
|---|---|---|---|
| **Primary Ink** | `#0B0F19` (Obsidian) | `#F8FAFC` (Porcelain) | Upper vault blade, wordmark, diagram headings |
| **Brand Accent** | `#059669` (Sovereign Emerald) | `#10B981` (Signal Emerald) | Lower clearing blade, active engine borders & arrows |
| **Accent Text** | `#047857` (Deep Emerald) | `#10B981` (Signal Emerald) | Small monospace labels & header rules (`≥ 5.4:1` on `#FFFFFF`) |
| **Accent Surface** | `#ECFDF5` | `#0D1F1B` | Highlighted execution-engine card fill |
| **Secondary Ink** | `#475569` | `#8B949E` | Subtitles, secondary descriptions |
| **Muted Metadata** | `#64748B` | `#6E7681` | Monospace kickers, rules, annotations |
| **Hairline Border** | `#CBD5E1` / `#E2E8F0` | `#30363D` / `#21262D` | Diagram cards, editorial dividers |

---

## 4. Typography & Assets

- **Display Logotype**: `SuperDex` is set in **Geist Bold (`700`)** with custom optical display kerning (`S-u`, `u-p`, `p-e`, `e-r`, `r-D`, `D-e`, `e-x`) and converted directly to pure vector SVG `<path>` outlines (`nonzero` winding rule) so rendering is pixel-identical across every platform and browser without external font loading.
- **Technical Diagrams**: Use `ui-sans-serif` for card headings/body and `ui-monospace` (`letter-spacing: 0.8–1.4`) for uppercase Swiss editorial kickers, protocol tags, and chain pills.

| File | Dimensions | Purpose |
|---|---|---|
| [`mark.svg`](mark.svg) | `128 × 128` | Standalone icon, avatar, and favicon |
| [`logo-light.svg`](logo-light.svg) | `389 × 112` | Horizontal signature for light backgrounds |
| [`logo-dark.svg`](logo-dark.svg) | `389 × 112` | Horizontal signature for dark backgrounds |
| [`architecture-light.svg`](architecture-light.svg) | `920 × 282` | Swiss-editorial topology diagram (light mode) |
| [`architecture-dark.svg`](architecture-dark.svg) | `920 × 282` | Swiss-editorial topology diagram (dark mode) |

### Usage Guardrails

- Do not stretch, skew, rotate, add drop shadows, apply gradients, or recolor the mark outside the approved Obsidian/Porcelain/Emerald palette or 1-color monochrome.
- Do not substitute live `<text>` nodes inside `logo-light.svg` or `logo-dark.svg`; always use the outlined master SVGs above.
