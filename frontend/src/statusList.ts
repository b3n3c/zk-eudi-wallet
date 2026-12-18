import { base64UrlDecode, bytesToUtf8, hexToBytes } from "@zk-eudi/proof-inputs";

import { issuerKeyFromX5c } from "./pidCredential.js";

/**
 * Token Status List, as the reference verifier checks it: read the
 * credential's `status.status_list` reference, fetch the token, verify its
 * signature, expand the compressed bitstring, and read one entry.
 *
 * Implements draft-ietf-oauth-status-list, the version the reference issuer
 * emits: `typ: statuslist+jwt`, ES256 over an `x5c` chain, `lst` as base64url
 * of a zlib-compressed bitstring, `bits` entries wide.
 */

/** Status values the specification assigns. Anything else is issuer-defined. */
export const STATUS = {
  VALID: 0,
  INVALID: 1,
  SUSPENDED: 2,
} as const;

export interface StatusReference {
  uri: string;
  idx: number;
}

export interface StatusResult {
  /** Absent when the credential carries no `status` claim at all. */
  reference?: StatusReference;
  /** The raw status value, when one was resolved. */
  status?: number;
  /** VALID, or nothing to check. */
  usable: boolean;
  /** One line, fit for the activity log. */
  detail: string;
}

/** The `status.status_list` reference out of a credential's signed payload. */
export function statusReferenceOf(
  presentation: string,
): StatusReference | undefined {
  const [jws] = presentation.split("~");
  const segments = (jws ?? "").split(".");
  if (segments.length < 2) return undefined;

  try {
    const payload = JSON.parse(bytesToUtf8(base64UrlDecode(segments[1]!)));
    const reference = payload?.status?.status_list;
    if (
      typeof reference?.uri !== "string" ||
      typeof reference?.idx !== "number"
    ) {
      return undefined;
    }
    return { uri: reference.uri, idx: reference.idx };
  } catch {
    return undefined;
  }
}

/**
 * One entry out of an expanded status list. Entries are packed little-endian
 * within a byte: with `bits = 1`, index 0 is the low bit of byte 0.
 */
export function statusAt(
  list: Uint8Array,
  idx: number,
  bits: number,
): number {
  const perByte = 8 / bits;
  const byte = list[Math.floor(idx / perByte)];
  if (byte === undefined) {
    throw new Error(`index ${idx} is past the end of the list`);
  }
  return (byte >> ((idx % perByte) * bits)) & ((1 << bits) - 1);
}

/** Inflates the zlib-compressed bitstring. */
async function inflate(compressed: Uint8Array): Promise<Uint8Array> {
  const stream = new Response(
    new Blob([compressed as BlobPart]).stream().pipeThrough(
      // The specification says zlib, which is "deflate" here, not "deflate-raw".
      new DecompressionStream("deflate"),
    ),
  );
  return new Uint8Array(await stream.arrayBuffer());
}

/** Verifies ES256 over the status list token, against its own `x5c` leaf. */
async function verifyToken(
  header: Record<string, unknown>,
  signingInput: string,
  signature: Uint8Array,
): Promise<boolean> {
  const x5c = header.x5c;
  if (!Array.isArray(x5c) || typeof x5c[0] !== "string") return false;

  const { qx, qy } = issuerKeyFromX5c(x5c[0]);
  const key = await crypto.subtle.importKey(
    "raw",
    new Uint8Array([0x04, ...hexToBytes(qx), ...hexToBytes(qy)]) as BufferSource,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["verify"],
  );

  return crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    key,
    signature as unknown as BufferSource,
    new TextEncoder().encode(signingInput) as unknown as BufferSource,
  );
}

function statusName(status: number): string {
  switch (status) {
    case STATUS.VALID:
      return "valid";
    case STATUS.INVALID:
      return "revoked";
    case STATUS.SUSPENDED:
      return "suspended";
    default:
      return `issuer-defined (${status})`;
  }
}

/**
 * Resolves a credential's status the way the reference verifier does. This runs
 * in the holder's browser, so it only stops an honest holder: a failed fetch is
 * reported, while a definitive non-valid answer is refused.
 */
export async function checkStatus(
  presentation: string,
  options: { signal?: AbortSignal } = {},
): Promise<StatusResult> {
  const reference = statusReferenceOf(presentation);
  if (!reference) {
    return { usable: true, detail: "credential carries no status list" };
  }

  try {
    // The issuer blocks cross-origin reads of the status list, so in
    // development the Vite server fetches it instead. Nothing below trusts it.
    const source = import.meta.env.DEV
      ? `/__dev/status-list?uri=${encodeURIComponent(reference.uri)}`
      : reference.uri;

    const response = await fetch(source, {
      headers: { Accept: "application/statuslist+jwt" },
      signal: options.signal,
    });
    if (!response.ok) {
      throw new Error(`${response.status} ${response.statusText}`);
    }

    const token = (await response.text()).trim();
    const [headerB64, payloadB64, signatureB64] = token.split(".");
    if (!headerB64 || !payloadB64 || !signatureB64) {
      throw new Error("status list token is not a compact JWS");
    }

    const header = JSON.parse(bytesToUtf8(base64UrlDecode(headerB64)));
    const payload = JSON.parse(bytesToUtf8(base64UrlDecode(payloadB64)));

    if (header.typ !== "statuslist+jwt") {
      throw new Error(`unexpected typ "${header.typ}"`);
    }
    // Binds the token to the URI the credential named.
    if (payload.sub !== reference.uri) {
      throw new Error("status list token's sub does not match the reference");
    }
    if (typeof payload.exp === "number" && payload.exp * 1000 < Date.now()) {
      throw new Error("status list token has expired");
    }

    const verified = await verifyToken(
      header,
      `${headerB64}.${payloadB64}`,
      base64UrlDecode(signatureB64),
    );
    if (!verified) throw new Error("status list token signature does not verify");

    const bits: number = payload.status_list?.bits ?? 1;
    if (![1, 2, 4, 8].includes(bits)) {
      throw new Error(`unsupported entry width ${bits}`);
    }

    const list = await inflate(base64UrlDecode(payload.status_list.lst));
    const status = statusAt(list, reference.idx, bits);

    return {
      reference,
      status,
      usable: status === STATUS.VALID,
      detail: `status list index ${reference.idx}: ${statusName(status)}`,
    };
  } catch (error) {
    // Unreachable, unparseable, or unsigned. Reported, not enforced.
    return {
      reference,
      usable: true,
      detail:
        `could not check the status list (` +
        `${error instanceof Error ? error.message : String(error)})`,
    };
  }
}
