/**
 * FirmScope design tokens. This is the only place colours are defined.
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
 * All text colours reach WCAG AA (4.5:1) on paper, sheet and well.
 */

/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,jsx}"],
  theme: {
    colors: {
      transparent: "transparent",
      current: "currentColor",

      // Surfaces
      paper: "#F3F0E7",
      sheet: "#FBFAF5",
      well: "#E9E5D9",

      // Lines
      rule: "#D3CDBD",
      edge: "#87826F",

      // Text
      ink: { DEFAULT: "#1A1E1F", 2: "#454B4C", 3: "#5C6160" },

      // Accent
      petrol: { DEFAULT: "#0E4B54", deep: "#0A3339", soft: "#D9E4E1", pale: "#B9D0CE" },

      // Severity and release decisions only
      crit: "#A01919",
      high: "#934300",
      medium: "#735700",
      amber: "#D9962B",
    },
    borderRadius: { none: "0", DEFAULT: "2px", full: "9999px" },
    boxShadow: {
      none: "none",
      overlay: "0 1px 2px rgb(26 30 31 / 0.12), 0 12px 32px rgb(26 30 31 / 0.18)",
    },
    fontFamily: {
      sans: ['"IBM Plex Sans"', "system-ui", "sans-serif"],
      mono: ['"IBM Plex Mono"', "ui-monospace", "monospace"],
    },
    fontSize: {
      xs: ["0.75rem", "1.125rem"],
      sm: ["0.8125rem", "1.25rem"],
      base: ["0.875rem", "1.375rem"],
      lg: ["1rem", "1.5rem"],
      xl: ["1.25rem", "1.625rem"],
      "2xl": ["1.625rem", "2rem"],
      "3xl": ["2.125rem", "2.375rem"],
    },
    extend: {},
  },
  plugins: [],
};
