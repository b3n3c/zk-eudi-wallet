import { keccak256, toBytes, type Hex } from "viem";
import type { DeploymentRecord } from "./types.js";

/**
 * Reverses `keccak256(bytes(certId))` for every certId this deployment knows
 * about. The registry events index `certId` as a `string`, so the log only
 * carries its hash; hashing each known id forward recovers the name. The same
 * lookup resolves an issuer record's `caIdHash`.
 */
export function buildCertIdLookup(
  record: DeploymentRecord | undefined,
): Map<Hex, string> {
  const lookup = new Map<Hex, string>();
  for (const anchor of record?.trustAnchors ?? []) {
    lookup.set(keccak256(toBytes(anchor.certId)), anchor.certId);
  }
  return lookup;
}
