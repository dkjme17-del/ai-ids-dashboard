import { fileURLToPath, URL } from "node:url";
import process from "node:process";
import { defineConfig, loadEnv } from "vite";
import react from "@vitejs/plugin-react";

// https://vite.dev/config/
export default defineConfig(({ mode }) => {
  const backendDir = fileURLToPath(new URL("./backend", import.meta.url));
  // API_TOKEN is read server-side only (Vite proxy), never exposed to the client.
  const env = {
    ...loadEnv(mode, process.cwd(), ""),
    ...loadEnv(mode, backendDir, ""),
    ...process.env,
  };
  const token = env.API_TOKEN || "";
  const proxy = {
    "/api": {
      target: env.VITE_API_PROXY || "http://127.0.0.1:8000",
      changeOrigin: true,
      headers: token ? { "X-API-Token": token } : {},
    },
  };

  return {
    plugins: [react()],
    server: { proxy },
    preview: { proxy },
  };
});
