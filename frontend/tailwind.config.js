/**
 * FirmScope design tokens. This is the only place colours are defined.
 *
 * Colour values live as space-separated RGB channels in `src/index.css`
 * (`:root` for light mode, `:root.dark` for dark mode) so every semantic token
 * adapts cleanly with Tailwind opacity modifiers.
 *
 * `colors` replaces the Tailwind palette on purpose, so a stock colour class
 * (bg-indigo-600, text-slate-500 ...) produces nothing.
 *
 * Rules:
 *  - petrol is the only accent: links, primary actions, focus, "resolved".
 *  - crit / high / medium / amber are reserved for finding severity and release
 *    decisions. Errors, warnings and form states use ink instead.
 *  - the `hatch` pattern (index.css) always means "not known": incomplete
 *    coverage, unconfirmed findings, no decision.
 *
 * All text colours reach WCAG AA (4.5:1) on paper, sheet and well in both themes.
 */

const token = (name) => `rgb(var(--color-${name}) / <alpha-value>)`;

/** @type {import('tailwindcss').Config} */
export default {
  darkMode: "class",
  content: ["./index.html", "./src/**/*.{js,jsx}"],
  theme: {
    colors: {
      transparent: "transparent",
      current: "currentColor",

      // Surfaces
      paper: token("paper"),
      sheet: token("sheet"),
      well: token("well"),

      // Lines
      rule: token("rule"),
      edge: token("edge"),

      // Text
      ink: { DEFAULT: token("ink"), 2: token("ink-2"), 3: token("ink-3") },

      // Accent
      petrol: {
        DEFAULT: token("petrol"),
        deep: token("petrol-deep"),
        soft: token("petrol-soft"),
        pale: token("petrol-pale"),
      },

      // Top navigation bar and the opening band (dark petrol in both themes)
      bar: {
        DEFAULT: token("bar"),
        ink: token("bar-ink"),
        muted: token("bar-muted"),
        raise: token("bar-raise"),
        line: token("bar-line"),
      },

      // Severity on the dark band
      lit: { crit: token("lit-crit"), high: token("lit-high"), medium: token("lit-medium") },

      // Severity and release decisions only
      crit: token("crit"),
      high: token("high"),
      medium: token("medium"),
      amber: token("amber"),
    },
    borderRadius: { none: "0", DEFAULT: "4px", full: "9999px" },
    boxShadow: {
      none: "none",
      overlay: "var(--shadow-overlay)",
    },
    fontFamily: {
      sans: ['"IBM Plex Sans"', "system-ui", "sans-serif"],
      mono: ['"IBM Plex Mono"', "ui-monospace", "monospace"],
    },
    fontSize: {
      xs: ["0.75rem", "1.125rem"],
      sm: ["0.875rem", "1.3125rem"],
      base: ["0.9375rem", "1.5rem"],
      lg: ["1.0625rem", "1.5rem"],
      xl: ["1.25rem", "1.625rem"],
      "2xl": ["1.875rem", "2.25rem"],
      "3xl": ["2.375rem", "2.625rem"],
    },
    extend: {},
  },
  plugins: [],
};
