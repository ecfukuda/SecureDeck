import { defineConfig, type Plugin } from "vite";
import path from "path";
import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";

// Content-Security-Policy aplicada só no build final (o modo dev do Vite precisa de scripts inline).
// A interface só pode falar com o SecureDeck Service local.
const CSP =
  "default-src 'self'; script-src 'self'; " +
  "connect-src 'self' http://127.0.0.1:8000 ws://127.0.0.1:8000; " +
  "img-src 'self' data:; style-src 'self' 'unsafe-inline'; font-src 'self' data:";

function cspPlugin(): Plugin {
  return {
    name: "securedeck-csp",
    apply: "build",
    transformIndexHtml(html) {
      return html.replace(
        "<head>",
        `<head>\n    <meta http-equiv="Content-Security-Policy" content="${CSP}" />`,
      );
    },
  };
}

export default defineConfig({
  // Caminhos relativos: o Electron carrega o build via file://
  base: "./",
  plugins: [react(), tailwindcss(), cspPlugin()],
  resolve: {
    alias: {
      "@": path.resolve(__dirname, "./src"),
    },
  },
  server: {
    port: 5173,
    strictPort: true,
  },
  build: {
    outDir: "dist",
    emptyOutDir: true,
  },
});
