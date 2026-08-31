---
name: Smart Secure QR Code
description: Cryptographically signed QR code verification system with emerald-themed task interface
colors:
  primary: "#059669"
  primary-light: "#10b981"
  primary-deep: "#047857"
  primary-darkest: "#064e3b"
  surface: "#f8faf9"
  surface-card: "#ffffff"
  surface-muted: "#f3f4f6"
  text-primary: "#111827"
  text-secondary: "#4b5563"
  text-tertiary: "#6b7280"
  text-muted: "#9ca3af"
  border: "#e5e7eb"
  border-light: "#f3f4f6"
  error: "#dc2626"
  error-bg: "#fef2f2"
  error-border: "#fecaca"
  warning: "#d97706"
  warning-bg: "#fffbeb"
  warning-border: "#fde68a"
  clone: "#ea580c"
  clone-bg: "#fff7ed"
  clone-border: "#fdba74"
  success: "#059669"
  success-bg: "#ecfdf5"
  success-border: "#a7f3d0"
typography:
  body:
    fontFamily: "Inter, system-ui, -apple-system, sans-serif"
    fontSize: "14px"
    fontWeight: 400
    lineHeight: 1.5
  display:
    fontFamily: "Inter, system-ui, -apple-system, sans-serif"
    fontSize: "24px"
    fontWeight: 700
    lineHeight: 1.25
    letterSpacing: "-0.025em"
  label:
    fontFamily: "Inter, system-ui, -apple-system, sans-serif"
    fontSize: "12px"
    fontWeight: 500
    lineHeight: 1.5
  mono:
    fontFamily: "ui-monospace, SFMono-Regular, monospace"
    fontSize: "12px"
    fontWeight: 400
rounded:
  sm: "8px"
  md: "12px"
  lg: "16px"
  full: "9999px"
spacing:
  xs: "4px"
  sm: "8px"
  md: "12px"
  lg: "16px"
  xl: "24px"
  "2xl": "32px"
components:
  button-primary:
    backgroundColor: "{colors.primary}"
    textColor: "#ffffff"
    rounded: "{rounded.md}"
    padding: "10px 16px"
  button-secondary:
    backgroundColor: "transparent"
    textColor: "{colors.text-secondary}"
    rounded: "{rounded.md}"
    padding: "10px 16px"
  card:
    backgroundColor: "{colors.surface-card}"
    rounded: "{rounded.lg}"
    padding: "20px"
  input:
    backgroundColor: "{colors.surface-card}"
    textColor: "{colors.text-primary}"
    rounded: "{rounded.md}"
    padding: "10px 14px"
  badge:
    backgroundColor: "{colors.success-bg}"
    textColor: "{colors.primary}"
    rounded: "{rounded.full}"
    padding: "2px 8px"
---

# Design System: Smart Secure QR Code

## Overview

**Creative North Star: "The Precision Instrument"**

This is a task-focused interface built for a security-critical workflow. Every visual decision serves clarity and trust: the emerald palette communicates verification and authenticity, card-based layouts separate distinct steps in the signing process, and generous whitespace lets users focus on one action at a time. The system is deliberately restrained — no decorative flourishes, no gradient text, no glass effects. Confidence comes from consistency and precision, not visual noise.

**Key Characteristics:**
- Emerald green as the single accent color, used consistently for primary actions, active states, and success indicators
- Card-based step wizard layout for the issuer workflow (numbered 1→2→3→4→5)
- Rounded-2xl cards with subtle borders and minimal shadows at rest
- Two-tone keyboard focus ring (white gap + emerald) that works on both light cards and dark sidebar
- Mobile-first responsive: bottom tab bar on mobile, fixed sidebar on desktop

## Colors

The palette is built on Tailwind's emerald scale with a near-white surface background, creating a clean, professional feel appropriate for a document verification tool.

### Primary
- **Emerald 600** (#059669): Primary action buttons, active navigation, focus rings, status badges, links
- **Emerald 500** (#10b981): Lighter accent for icons, hover states on primary buttons
- **Emerald 700** (#047857): Hover state for primary buttons, sidebar gradient start
- **Emerald 900** (#064e3b): Sidebar background (gradient to emerald-800)

### Neutral
- **Surface** (#f8faf9): Page background, near-white with slight green tint
- **Card** (#ffffff): Card backgrounds, dialogs, modals
- **Gray 900** (#111827): Primary text (headings, names)
- **Gray 700** (#4b5563): Secondary text (values, descriptions)
- **Gray 500** (#6b7280): Tertiary text (labels, placeholders)
- **Gray 400** (#9ca3af): Muted text (disabled states, timestamps)
- **Gray 200** (#e5e7eb): Borders, dividers
- **Gray 100** (#f3f4f6): Hover backgrounds, muted surfaces

### Semantic
- **Red 600** (#dc2626): Error text, destructive actions
- **Red 50** (#fef2f2): Error backgrounds
- **Amber 600** (#d97706): Warning text, default badges
- **Amber 50** (#fffbeb): Warning backgrounds
- **Orange 500** (#f97316): Clone detection alerts
- **Orange 50** (#fff7ed): Clone detection backgrounds

### Named Rules

**The Emerald Rule.** The primary accent (emerald-600) is the only color used for interactive emphasis. Every button, link, active state, and success indicator uses this same hue. Secondary actions use gray borders; destructive actions use red. There is no secondary accent color.

**The Semantic Sentinel Rule.** Error (red), warning (amber), and clone detection (orange) have fixed color assignments that never change. The system never uses color alone to convey meaning — each status also has an icon and text label.

## Typography

**Display Font:** Inter (with system-ui fallback)
**Body Font:** Inter (with system-ui fallback)
**Label/Mono Font:** ui-monospace, SFMono-Regular (for fingerprints, hashes, secure IDs)

**Character:** Inter is a neutral, highly legible sans-serif designed for screens. The system uses weight (medium/semibold/bold) and size to create hierarchy rather than different typefaces. Monospace is reserved exclusively for cryptographic data (fingerprints, hashes, secure IDs) where character alignment matters.

### Hierarchy
- **Display** (bold, 24px, tracking-tight): Page titles ("Create Document QR Code", "Manage Keys")
- **Headline** (bold, 18px): Dialog titles, section headings in verification results
- **Title** (semibold, 14px): Step labels in issuer wizard ("Select Document", "Time Window")
- **Body** (regular, 14px): Form labels, descriptions, card content
- **Label** (medium, 12px): Badge text, timestamps, meta information, error messages
- **Mono** (regular, 12px): Secure IDs, fingerprints, document hashes

### Named Rules

**The Mono-For-Data Rule.** Monospace font is used only for cryptographic values and identifiers: secure IDs, fingerprints, document hashes, and key fingerprints. Regular text never uses monospace. This creates an immediate visual signal: "this is machine-readable data."

## Layout

**Container:** All pages use `max-w-3xl mx-auto px-2 md:px-6` — a single-column layout centered at 768px max width. This keeps content scannable and avoids wide text lines.

**Sidebar:** Fixed 280px sidebar on desktop (`w-70`), hidden on mobile. Bottom tab bar (64px height) replaces it on mobile. Content area has `md:ml-70` to offset the sidebar.

**Page rhythm:** `py-8 px-6` internal padding on main content area. `mb-8` below page headers. `space-y-5` between form cards. `space-y-4` between result cards.

**Responsive breakpoints:** Single breakpoint at `md` (768px). Below = mobile layout (bottom nav, stacked cards). Above = desktop layout (sidebar, side-by-side form fields).

**Grid:** Form fields use `grid grid-cols-1 sm:grid-cols-2 gap-3` for the signer profile section. All other content is single-column.

## Elevation & Depth

The system uses a layered approach: flat cards at rest with subtle shadows on hover, and a dark semi-transparent overlay for modals.

### Shadow Vocabulary
- **Card rest** (`shadow-sm`): Default state for all cards, inputs, and containers. A 1px equivalent subtle shadow.
- **Card hover** (`shadow-md` via CSS transition): Cards with `.card-hover` class lift 1px and gain a soft 20px blur shadow on hover.
- **Dialog** (`shadow-2xl`): Modal dialogs use a strong shadow to float above the backdrop.
- **Primary button hover** (`shadow-md shadow-emerald-200`): Primary buttons gain an emerald-tinted glow on hover.
- **Sidebar** (`shadow-xl`): The sidebar has a right-facing shadow to separate it from content.

### Named Rules

**The Flat-By-Default Rule.** All surfaces are flat at rest. Shadows appear only as a response to state change (hover, elevation, focus). The system never uses decorative shadows.

## Shapes

**Corner radius strategy:** Three tiers create visual hierarchy through roundness:
- **Small (8px / rounded-lg):** Nav items, small buttons, preset chips, tags
- **Medium (12px / rounded-xl):** Cards, inputs, dialogs, badges, form containers
- **Large (16px / rounded-2xl):** Page-level cards, main containers, upload zones
- **Full (rounded-full):** Status badges, avatar circles, loading spinners

**Borders:** Cards and inputs use `border border-gray-200/80` — a near-transparent 1px border that defines edges without visual weight. Error states use `border-red-200`. Active states use `border-emerald-600`.

**Upload zone:** The file uploader uses `border-2 border-dashed` to create a distinct, inviting drop target that differentiates from static containers.

## Components

### Buttons

**Shape:** Rounded-xl (12px radius), medium size (10px 16px padding).

**Primary:** Emerald-600 background, white text, semibold. Shadow with emerald tint. Hover: emerald-700 background, slightly darker shadow. Active: scale 0.98. Disabled: 50% opacity, not-allowed cursor.

**Secondary:** Transparent background, gray-700 text, gray-200 border. Hover: gray-50 background. Same active/disabled treatment.

**Ghost (icon buttons):** 40px touch target (p-2.5), transparent background. Hover: colored background tint matching action semantic (emerald for export, amber for default, red for revoke/remove).

**Loading state:** Spinner icon replaces action icon, text changes to "-ing..." form ("Creating...", "Importing...", "Processing..."). Button is disabled during async operation.

### Cards

**Corner Style:** rounded-2xl (16px)
**Background:** White (#ffffff)
**Border:** 1px border-gray-200/80
**Shadow:** shadow-sm at rest, transitions to shadow-md on hover (for `.card-hover` cards)
**Internal Padding:** p-5 (20px) for form cards, p-4 (16px) for list items, p-6 (24px) for result containers

**Issuer step cards:** Each step in the issuer wizard is a card with a numbered circle badge (w-6 h-6, emerald-100 background, emerald-700 text) and a bold step label.

### Inputs

**Style:** border border-gray-200, rounded-xl, px-3.5 py-2.5, text-sm. White background.
**Focus:** ring-2 ring-emerald-500/20, border-emerald-500. The global focus CSS also applies a subtle emerald glow.
**Error:** Error message appears below input in red-600 text (text-xs).
**Placeholder:** Gray-400 text, e.g. "e.g. Jane Doe", "name@example.com"
**Textarea:** Same styling, resize-y allowed, 3 rows default.

### Navigation

**Desktop sidebar:** Fixed left, 280px wide, emerald-900 to emerald-800 gradient background. White text. Nav items: rounded-lg, px-3 py-2.5, text-sm. Active state: bg-white/20, font-medium, left border accent. Hover: bg-white/8.

**Mobile bottom bar:** Fixed bottom, 64px height, same emerald gradient. Items: flex-column layout with icon + label (text-xs). Same active/hover treatment.

### Status Badges

**Shape:** rounded-full, px-2 py-0.5, text-xs, font-medium.
**Variants:**
- Default: bg-amber-100, text-amber-700
- Revoked: bg-red-100, text-red-700
- Full Key: bg-emerald-50, text-emerald-600
- Public Key: bg-gray-100, text-gray-600

### Verification Result Card

**Shape:** rounded-2xl, p-8, text-center. Color-coded by status:
- Authentic: emerald-50 bg, emerald-200 border, emerald-700 text
- Cloned: orange-50 bg, orange-300 border, orange-700 text
- Tampered: red-50 bg, red-200 border, red-700 text
- Not yet valid: amber-50 bg, amber-200 border, amber-700 text
- Expired: gray-50 bg, gray-200 border, gray-700 text

### Modal Dialogs

**Shape:** Fixed overlay (bg-black/40, backdrop-blur-sm), centered white card (rounded-2xl, p-6, max-w-96, shadow-2xl).
**Animation:** Scale from 0.95 + fade in on enter, reverse on leave.
**Dismiss:** Click backdrop or press Escape key.
**Content:** Title (text-lg font-bold), form fields, action buttons (Cancel + Confirm) aligned right.

## Do's and Don'ts

### Do:
- **Do** use emerald-600 for every primary action. Consistency is the system's strength.
- **Do** use rounded-2xl for page-level cards and rounded-xl for inline containers. The radius tier creates visual hierarchy.
- **Do** use `role="alert"` on all error banners. Screen readers must announce errors immediately.
- **Do** use monospace font for all cryptographic values (fingerprints, hashes, secure IDs).
- **Do** show loading states for every async operation. Never leave the user wondering if their action worked.
- **Do** disable buttons during async operations to prevent double-submission.
- **Do** use the numbered step wizard pattern for sequential multi-step forms.

### Don't:
- **Don't** use colors other than emerald for primary actions. Gray for secondary, red for destructive, amber for warnings.
- **Don't** add shadows to cards at rest. Shadows are a hover-only signal in this system.
- **Don't** use text-gray-400 on white backgrounds. It fails WCAG AA contrast (4.5:1). Use text-gray-500 minimum.
- **Don't** create modal dialogs for tasks that don't need interruption or protected focus.
- **Don't** use gradient text, glass effects, or decorative blur. The system is deliberately restrained.
- **Don't** hard-code locale-specific date formats in components. Use the shared `formatDateLong`/`formatDateShort` utilities.
