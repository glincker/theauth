import { resolve } from "node:path";
import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// https://vitejs.dev/config/
export default defineConfig(({ mode }) => {
	// The library JavaScript and types come from tsc; "css" mode only compiles the embedder stylesheet.
	const isCss = mode === "css";

	return {
		plugins: [react(), tailwindcss()],
		define: {
			"process.env.NODE_ENV": JSON.stringify(mode === "production" ? "production" : "development"),
		},
		build: isCss
			? {
					outDir: "dist",
					emptyOutDir: false,
					copyPublicDir: false,
					rollupOptions: {
						input: resolve(import.meta.dirname, "src/lib.css"),
						output: { assetFileNames: "styles.css" },
					},
				}
			: {
					// App mode: standalone SPA build, served by the CLI dashboard command
					outDir: "dist/app",
					rollupOptions: {
						input: resolve(import.meta.dirname, "index.html"),
					},
				},
	};
});
