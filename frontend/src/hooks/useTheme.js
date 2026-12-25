import { useCallback, useEffect, useState } from "react";

const STORAGE_KEY = "firmscope-theme";
const THEME_COLORS = {
  light: "#0A3339",
  dark: "#0B2226",
};

function readStoredTheme() {
  try {
    const value = localStorage.getItem(STORAGE_KEY);
    return value === "light" || value === "dark" ? value : null;
  } catch {
    return null;
  }
}

function getSystemTheme() {
  if (typeof window === "undefined" || !window.matchMedia) return "light";
  return window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

function applyTheme(theme) {
  const isDark = theme === "dark";
  document.documentElement.classList.toggle("dark", isDark);
  const meta = document.querySelector('meta[name="theme-color"]');
  if (meta) meta.setAttribute("content", THEME_COLORS[theme] || THEME_COLORS.light);
}

/**
 * Light/dark theme state persisted in localStorage with OS preference fallback
 * and cross-tab synchronization.
 */
export function useTheme() {
  const [theme, setThemeState] = useState(() => readStoredTheme() || getSystemTheme());

  useEffect(() => {
    applyTheme(theme);
  }, [theme]);

  useEffect(() => {
    if (typeof window === "undefined" || !window.matchMedia) return undefined;
    const media = window.matchMedia("(prefers-color-scheme: dark)");
    const onSystemChange = (event) => {
      if (!readStoredTheme()) {
        setThemeState(event.matches ? "dark" : "light");
      }
    };
    const onStorage = (event) => {
      if (event.key !== STORAGE_KEY) return;
      const next = event.newValue === "light" || event.newValue === "dark" ? event.newValue : getSystemTheme();
      setThemeState(next);
    };
    media.addEventListener("change", onSystemChange);
    window.addEventListener("storage", onStorage);
    return () => {
      media.removeEventListener("change", onSystemChange);
      window.removeEventListener("storage", onStorage);
    };
  }, []);

  const setTheme = useCallback((next) => {
    const resolved = next === "dark" ? "dark" : "light";
    setThemeState(resolved);
    try {
      localStorage.setItem(STORAGE_KEY, resolved);
    } catch {
      // Ignore storage access errors in restricted browsing contexts.
    }
  }, []);

  const toggleTheme = useCallback(() => {
    setThemeState((current) => {
      const next = current === "dark" ? "light" : "dark";
      try {
        localStorage.setItem(STORAGE_KEY, next);
      } catch {
        // Ignore storage access errors in restricted browsing contexts.
      }
      return next;
    });
  }, []);

  return { theme, setTheme, toggleTheme };
}
