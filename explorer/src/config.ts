/**
 * Where to reach the chain. Tries the dev-only endpoint first, which resolves
 * a working address itself (including a WSL2 fallback when 127.0.0.1 stops
 * forwarding); `VITE_RPC_URL` and the default are for when that endpoint is
 * not running at all.
 */
export async function rpcUrl(): Promise<string> {
  const env = import.meta.env as unknown as Record<string, string | undefined>;
  const candidate = env.VITE_RPC_URL || "http://127.0.0.1:8545";

  try {
    const response = await fetch(
      `/__dev/rpc-url?candidate=${encodeURIComponent(candidate)}`,
    );
    if (response.ok) {
      const body = (await response.json()) as { url: string };
      if (body.url) return body.url;
    }
  } catch {
    // Dev endpoint unreachable: not running under `vite dev`.
  }

  return candidate;
}
