import { createPublicClient, defineChain, http, type PublicClient } from "viem";

/** No viem-bundled chain fits an arbitrary local devnet, so describe it directly. */
export function clientFor(rpcUrl: string, chainId: number): PublicClient {
  const chain = defineChain({
    id: chainId,
    name: chainId === 31337 ? "local (Anvil/Hardhat)" : `chain ${chainId}`,
    nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
    rpcUrls: { default: { http: [rpcUrl] } },
  });
  return createPublicClient({ chain, transport: http(rpcUrl) });
}

/** `eth_chainId` alone, used once at startup to find out what to build {@link clientFor} with. */
export async function probeChainId(rpcUrl: string): Promise<number> {
  const bootstrap = createPublicClient({ transport: http(rpcUrl) });
  return bootstrap.getChainId();
}
