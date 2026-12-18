import { formatEther, formatGwei } from "viem";

/** "0x1234…abcd": short enough for a card, long enough to eyeball-compare rows. */
export function short(hex: string, head = 6, tail = 4): string {
  if (hex.length <= head + tail + 2) return hex;
  return `${hex.slice(0, head + 2)}…${hex.slice(-tail)}`;
}

/** Trimmed to six decimals so a card's layout survives an odd amount. */
export function ethAmount(wei: bigint): string {
  const [whole, frac = ""] = formatEther(wei).split(".");
  if (!frac) return `${whole} ETH`;
  return `${whole}.${frac.slice(0, 6).replace(/0+$/, "") || "0"} ETH`;
}

export function gas(value: bigint): string {
  return value.toLocaleString("en-US");
}

export function gwei(wei: bigint): string {
  const value = Number(formatGwei(wei));
  return `${value.toLocaleString("en-US", { maximumFractionDigits: 4 })} gwei`;
}

export function timeOf(unixSeconds: number | undefined): string {
  if (unixSeconds === undefined) return "…";
  return new Date(unixSeconds * 1000).toLocaleTimeString([], {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}
