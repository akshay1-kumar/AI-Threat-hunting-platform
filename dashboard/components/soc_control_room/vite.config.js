import { defineConfig } from "vite";

export default defineConfig({
  base: "./",
  define: {
    "process.env.NODE_ENV": JSON.stringify("production"),
  },
  build: {
    emptyOutDir: true,
    codeSplitting: false,
    lib: {
      entry: "src/index.jsx",
      formats: ["es"],
      fileName: () => "soc-control-room.js",
    },
  },
});
