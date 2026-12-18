export const P256_N = BigInt(
  "0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
);

function readS(signature: Buffer): bigint {
  return BigInt("0x" + signature.subarray(32, 64).toString("hex"));
}

function withS(signature: Buffer, s: bigint): Buffer {
  return Buffer.concat([
    signature.subarray(0, 32),
    Buffer.from(s.toString(16).padStart(64, "0"), "hex"),
  ]);
}

/** Forces `s` into the lower half of the curve order. Both forms verify. */
export function normaliseLowS(signature: Buffer): Buffer {
  const s = readS(signature);
  return s <= P256_N / 2n ? signature : withS(signature, P256_N - s);
}

/** Forces `s` into the upper half, which real issuers do about half the time. */
export function raiseS(signature: Buffer): Buffer {
  return withS(signature, P256_N - readS(signature));
}
