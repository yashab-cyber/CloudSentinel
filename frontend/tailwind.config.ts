import type { Config } from "tailwindcss";

const config: Config = {
  darkMode: ["class"],
  content: ["./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        soc: {
          bg: "#060B14",
          surface: "#0B1220",
          panel: "#111C2E",
          border: "#1E293B",
          cyan: "#06B6D4",
          blue: "#3B82F6",
          healthy: "#10B981",
          warning: "#F59E0B",
          critical: "#EF4444",
        },
      },
    },
  },
  plugins: [],
};

export default config;
