/** @type {import('tailwindcss').Config} */
export default {
  darkMode: ["class"],
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        background: "var(--bg-primary)",
        foreground: "var(--text-primary)",
        surface: {
          primary: "var(--bg-primary)",
          secondary: "var(--bg-secondary)",
          elevated: "var(--bg-elevated)",
          glass: "var(--glass-bg)",
          subtle: "var(--glass-bg-subtle)",
        },
        ink: {
          primary: "var(--text-primary)",
          secondary: "var(--text-secondary)",
          muted: "var(--text-muted)",
        },
        brand: {
          DEFAULT: "var(--accent)",
          hover: "var(--accent-hover)",
          soft: "var(--accent-soft)",
        },
        semantic: {
          success: "var(--success)",
          warning: "var(--warning)",
          critical: "var(--critical)",
          high: "var(--high)",
        },
        card: {
          DEFAULT: "var(--bg-elevated)",
          foreground: "var(--text-primary)",
        },
        muted: {
          DEFAULT: "var(--bg-secondary)",
          foreground: "var(--text-secondary)",
        },
        accent: {
          DEFAULT: "var(--accent-soft)",
          foreground: "var(--text-primary)",
        },
        primary: {
          DEFAULT: "var(--accent)",
          foreground: "#090B10",
        },
        destructive: {
          DEFAULT: "var(--critical)",
          foreground: "#F1F3F7",
        },
        border: "var(--border-subtle)",
        input: "var(--border-subtle)",
        ring: "var(--accent)",
      },
      fontFamily: {
        sans: ["Inter", "system-ui", "-apple-system", "BlinkMacSystemFont", "Segoe UI", "sans-serif"],
        mono: ["JetBrains Mono", "ui-monospace", "SFMono-Regular", "Consolas", "monospace"],
      },
      boxShadow: {
        glass:
          "0 1px 0 0 rgba(255, 255, 255, 0.05) inset, 0 12px 32px -12px rgba(0, 0, 0, 0.55), 0 2px 6px -1px rgba(0, 0, 0, 0.35)",
        "glass-hover":
          "0 1px 0 0 rgba(255, 255, 255, 0.08) inset, 0 20px 40px -14px rgba(0, 0, 0, 0.68), 0 0 0 1px rgba(108, 140, 255, 0.14)",
        "glass-modal":
          "0 1px 0 0 rgba(255, 255, 255, 0.08) inset, 0 32px 64px -16px rgba(0, 0, 0, 0.8), 0 0 40px -12px rgba(108, 140, 255, 0.12)",
        "table-shell":
          "0 1px 0 0 rgba(255, 255, 255, 0.045) inset, 0 16px 36px -14px rgba(0, 0, 0, 0.6)",
      },
      borderRadius: {
        xl: "0.875rem",
        "2xl": "1rem",
      },
    },
  },
  plugins: [],
};
