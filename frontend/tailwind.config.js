/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        ink: "#07111f",
        panel: "#0d1b2a",
        line: "#20344b",
        cyan: "#45d4e8",
      },
      boxShadow: { panel: "0 12px 36px rgba(0, 0, 0, .22)" },
    },
  },
  plugins: [],
};
