import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import { devEndpointsPlugin } from "./vite-plugins/dev-endpoints.js";

export default defineConfig({
  plugins: [react(), devEndpointsPlugin()],

  server: {
    // Distinct from the wallet frontend (3000), the bundler (4337) and Anvil (8545),
    // and outside the ephemeral port ranges of Windows (49152+, or 1024-15000 on
    // some machines) and Linux (32768+), where Hyper-V and WSL reserve blocks of
    // ports that cannot then be bound ("listen EACCES").
    port: 31000,
    strictPort: true,
  },
});
