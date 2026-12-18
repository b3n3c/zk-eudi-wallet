/**
 * Caps the memory barretenberg reserves on Android. A shared wasm memory reserves
 * its whole maximum (4 GB by default) up front; bb.js caps it on iOS only, and on
 * Android the reservation fails and Chrome kills the renderer silently.
 */

/** 2^14 pages. The cap bb.js already applies on iOS. */
const MOBILE_MAX_PAGES = 2 ** 14;

function isMobile(): boolean {
  const data = (
    navigator as { userAgentData?: { mobile?: boolean } }
  ).userAgentData;

  // userAgentData is the accurate signal on Chrome; the string survives
  // device emulation and other browsers.
  return (
    data?.mobile === true || /Android|iPhone|iPad|iPod/.test(navigator.userAgent)
  );
}

declare global {
  // eslint-disable-next-line no-var
  var __wasmMemoryCapped: boolean | undefined;
}

if (isMobile() && !globalThis.__wasmMemoryCapped) {
  const Native = WebAssembly.Memory;

  const Capped = function (descriptor: WebAssembly.MemoryDescriptor) {
    const { maximum } = descriptor;
    return maximum !== undefined && maximum > MOBILE_MAX_PAGES
      ? new Native({
          ...descriptor,
          maximum: Math.max(MOBILE_MAX_PAGES, descriptor.initial),
        })
      : new Native(descriptor);
  } as unknown as typeof WebAssembly.Memory;

  // Keep `instanceof WebAssembly.Memory` true for anything holding one.
  Capped.prototype = Native.prototype;
  WebAssembly.Memory = Capped;
  globalThis.__wasmMemoryCapped = true;
}

export {};
