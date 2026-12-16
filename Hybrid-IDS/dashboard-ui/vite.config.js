import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

const repository = process.env.GITHUB_REPOSITORY?.split("/")[1] || "Hybrid-Network-Intrusion-Detection-System";

export default defineConfig({
  plugins: [react()],
  base: process.env.VITE_DEMO_MODE === "true" ? `/${repository}/` : "/",
});
