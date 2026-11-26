/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        ink: { 950: "#09090A", 900: "#0E0E10", 850: "#131316", 800: "#18181C", 700: "#222227", 600: "#2E2E35" },
        line: "rgba(255,255,255,0.08)",
        brand: {
          50: "#FFF3EE", 100: "#FFE1D4", 200: "#FFC2A8", 300: "#FF9D78", 400: "#FF7A4D",
          500: "#FF6A3D", 600: "#E8501F", 700: "#BF3D12", 800: "#8F2E0E", 900: "#5E1E09",
        },
      },
      fontFamily: {
        sans: ["Geist", "Inter", "ui-sans-serif", "system-ui", "sans-serif"],
        mono: ["Geist Mono", "JetBrains Mono", "ui-monospace", "SFMono-Regular", "Menlo", "monospace"],
      },
      boxShadow: {
        glow: "0 0 0 1px rgba(255,106,61,.35), 0 8px 40px -8px rgba(255,106,61,.45)",
        card: "0 1px 0 0 rgba(255,255,255,0.04) inset, 0 12px 40px -12px rgba(0,0,0,.6)",
      },
      keyframes: {
        rowin: { from: { opacity: "0", transform: "translateY(-4px)" }, to: { opacity: "1", transform: "none" } },
        pulsering: {
          "0%": { boxShadow: "0 0 0 0 rgba(255,106,61,.55)" },
          "100%": { boxShadow: "0 0 0 7px rgba(255,106,61,0)" },
        },
        shimmer: { from: { backgroundPosition: "200% 0" }, to: { backgroundPosition: "-200% 0" } },
        marquee: { from: { transform: "translateX(0)" }, to: { transform: "translateX(-50%)" } },
        blink: { "0%,100%": { opacity: "1" }, "50%": { opacity: "0" } },
      },
      animation: {
        rowin: "rowin .22s ease-out",
        pulsering: "pulsering 1.6s ease-out infinite",
        shimmer: "shimmer 2.4s linear infinite",
        marquee: "marquee 40s linear infinite",
        blink: "blink 1s step-end infinite",
      },
    },
  },
  plugins: [],
};
