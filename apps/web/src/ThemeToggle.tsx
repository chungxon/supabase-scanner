import { useEffect, useState } from "react";

type Theme = "light" | "dark";

const KEY = "theme";
const DARK_QUERY = "(prefers-color-scheme: dark)";

function osTheme(): Theme {
  return window.matchMedia?.(DARK_QUERY).matches ? "dark" : "light";
}

// theme-init.js sets data-theme only when the user picked one; otherwise the OS decides.
function currentTheme(): Theme {
  const picked = document.documentElement.dataset.theme;
  return picked === "light" || picked === "dark" ? picked : osTheme();
}

/** Switches between light and dark. The first visit follows the OS; a pick is remembered. */
export function ThemeToggle() {
  const [theme, setTheme] = useState<Theme>(currentTheme);

  // Until the user picks, keep the icon in step with an OS theme change.
  useEffect(() => {
    const media = window.matchMedia?.(DARK_QUERY);
    if (!media) return;
    const onChange = () => {
      if (!document.documentElement.dataset.theme) setTheme(osTheme());
    };
    // Optional call: Safari 13 and older lack addEventListener on MediaQueryList.
    media.addEventListener?.("change", onChange);
    return () => media.removeEventListener?.("change", onChange);
  }, []);

  const next: Theme = theme === "dark" ? "light" : "dark";

  function toggle() {
    document.documentElement.dataset.theme = next;
    try {
      localStorage.setItem(KEY, next);
    } catch {
      // Storage blocked: the pick lasts for this page only.
    }
    setTheme(next);
  }

  return (
    <button
      type="button"
      className="theme-toggle"
      onClick={toggle}
      aria-label={`Switch to ${next} theme`}
      title={`Switch to ${next} theme`}
    >
      {/* U+FE0E keeps the glyphs as monochrome text, not color emoji on mobile. */}
      {theme === "dark" ? "☀︎" : "☾︎"}
    </button>
  );
}
