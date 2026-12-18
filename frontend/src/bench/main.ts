// First, as in main.tsx: the page proves under the wallet's WebAssembly memory rules.
import "../wasmMemory.js";

import { start } from "./runner.js";

void start();
