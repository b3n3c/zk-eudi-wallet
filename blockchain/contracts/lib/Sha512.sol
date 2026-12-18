// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/**
 * @title Sha512
 * @notice SHA-384 and SHA-512, per FIPS 180-4.
 * @dev The EUDI PID CAs sign with `ecdsa-with-SHA384` and the EVM has no
 *      precompile for it. Only used when registering an issuer certificate.
 */
library Sha512 {
    /// @dev 80 round constants, big-endian, eight bytes each.
    bytes private constant K =
        hex"428a2f98d728ae227137449123ef65cdb5c0fbcfec4d3b2fe9b5dba58189dbbc"
        hex"3956c25bf348b53859f111f1b605d019923f82a4af194f9bab1c5ed5da6d8118"
        hex"d807aa98a303024212835b0145706fbe243185be4ee4b28c550c7dc3d5ffb4e2"
        hex"72be5d74f27b896f80deb1fe3b1696b19bdc06a725c71235c19bf174cf692694"
        hex"e49b69c19ef14ad2efbe4786384f25e30fc19dc68b8cd5b5240ca1cc77ac9c65"
        hex"2de92c6f592b02754a7484aa6ea6e4835cb0a9dcbd41fbd476f988da831153b5"
        hex"983e5152ee66dfaba831c66d2db43210b00327c898fb213fbf597fc7beef0ee4"
        hex"c6e00bf33da88fc2d5a79147930aa72506ca6351e003826f142929670a0e6e70"
        hex"27b70a8546d22ffc2e1b21385c26c9264d2c6dfc5ac42aed53380d139d95b3df"
        hex"650a73548baf63de766a0abb3c77b2a881c2c92e47edaee692722c851482353b"
        hex"a2bfe8a14cf10364a81a664bbc423001c24b8b70d0f89791c76c51a30654be30"
        hex"d192e819d6ef5218d69906245565a910f40e35855771202a106aa07032bbd1b8"
        hex"19a4c116b8d2d0c81e376c085141ab532748774cdf8eeb9934b0bcb5e19b48a8"
        hex"391c0cb3c5c95a634ed8aa4ae3418acb5b9cca4f7763e373682e6ff3d6b2b8a3"
        hex"748f82ee5defb2fc78a5636f43172f6084c87814a1f0ab728cc702081a6439ec"
        hex"90befffa23631e28a4506cebde82bde9bef9a3f7b2c67915c67178f2e372532b"
        hex"ca273eceea26619cd186b8c721c0c207eada7dd6cde0eb1ef57d4f7fee6ed178"
        hex"06f067aa72176fba0a637dc5a2c898a6113f9804bef90dae1b710b35131c471b"
        hex"28db77f523047d8432caab7b40c724933c9ebe0a15c9bebc431d67c49c100d4c"
        hex"4cc5d4becb3e42b6597f299cfc657e2a5fcb6fab3ad6faec6c44198c4a475817";

    /// @notice SHA-384 of `data`, as 48 bytes.
    function sha384(bytes memory data) internal pure returns (bytes memory) {
        uint64[8] memory h = [
            uint64(0xcbbb9d5dc1059ed8),
            0x629a292a367cd507,
            0x9159015a3070dd17,
            0x152fecd8f70e5939,
            0x67332667ffc00b31,
            0x8eb44a8768581511,
            0xdb0c2e0d64f98fa7,
            0x47b5481dbefa4fa4
        ];
        _hash(h, data);
        return _encode(h, 48);
    }

    /// @notice SHA-512 of `data`, as 64 bytes.
    function sha512(bytes memory data) internal pure returns (bytes memory) {
        uint64[8] memory h = [
            uint64(0x6a09e667f3bcc908),
            0xbb67ae8584caa73b,
            0x3c6ef372fe94f82b,
            0xa54ff53a5f1d36f1,
            0x510e527fade682d1,
            0x9b05688c2b3e6c1f,
            0x1f83d9abfb41bd6b,
            0x5be0cd19137e2179
        ];
        _hash(h, data);
        return _encode(h, 64);
    }

    /**
     * @notice The leftmost 256 bits of the SHA-384 digest.
     * @dev FIPS 186-4 section 6.4 takes the leftmost min(N, outlen) bits of the
     *      digest as the ECDSA message representative, which is 256 for P-256.
     */
    function sha384Truncated(bytes memory data) internal pure returns (bytes32 out) {
        bytes memory digest = sha384(data);
        assembly {
            out := mload(add(digest, 32))
        }
    }

    /// @dev Pads per section 5.1.2 and runs the block function over the result.
    function _hash(uint64[8] memory h, bytes memory data) private pure {
        // A 0x80 byte and a 16-byte length, rounded up to a multiple of 128.
        uint256 length = data.length;
        uint256 padded = ((length + 17 + 127) / 128) * 128;

        uint64[80] memory w;

        for (uint256 offset = 0; offset < padded; offset += 128) {
            for (uint256 i = 0; i < 16; i++) {
                uint64 word = 0;
                for (uint256 b = 0; b < 8; b++) {
                    word =
                        (word << 8) |
                        _paddedByte(data, offset + i * 8 + b, length, padded);
                }
                w[i] = word;
            }
            _block(h, w);
        }
    }

    /// @dev Byte `i` of the padded message: message, then 0x80, zeros, bit length.
    function _paddedByte(
        bytes memory data,
        uint256 i,
        uint256 length,
        uint256 padded
    ) private pure returns (uint64) {
        if (i < length) return uint64(uint8(data[i]));
        if (i == length) return 0x80;
        // The last 16 bytes hold the length in bits, big-endian. The top eight
        // are always zero for any message the EVM can hold in memory.
        if (i >= padded - 8) {
            uint256 shift = (padded - 1 - i) * 8;
            return uint64(((length * 8) >> shift) & 0xff);
        }
        return 0;
    }

    /// @dev One 1024-bit block: expand the schedule, then 80 rounds. Section 6.4.2.
    function _block(uint64[8] memory h, uint64[80] memory w) private pure {
        unchecked {
            for (uint256 t = 16; t < 80; t++) {
                uint64 x = w[t - 15];
                uint64 y = w[t - 2];
                uint64 s0 = _rotr(x, 1) ^ _rotr(x, 8) ^ (x >> 7);
                uint64 s1 = _rotr(y, 19) ^ _rotr(y, 61) ^ (y >> 6);
                w[t] = w[t - 16] + s0 + w[t - 7] + s1;
            }

            // The working variables live in memory rather than on the stack:
            // solc runs out of stack slots otherwise.
            uint64[8] memory v;
            for (uint256 i = 0; i < 8; i++) v[i] = h[i];

            for (uint256 t = 0; t < 80; t++) {
                uint64 temp1;
                uint64 temp2;
                {
                    uint64 e = v[4];
                    uint64 sigma1 = _rotr(e, 14) ^ _rotr(e, 18) ^ _rotr(e, 41);
                    uint64 ch = (e & v[5]) ^ (~e & v[6]);
                    temp1 = v[7] + sigma1 + ch + _k(t) + w[t];
                }
                {
                    uint64 a = v[0];
                    uint64 sigma0 = _rotr(a, 28) ^ _rotr(a, 34) ^ _rotr(a, 39);
                    uint64 maj = (a & v[1]) ^ (a & v[2]) ^ (v[1] & v[2]);
                    temp2 = sigma0 + maj;
                }

                v[7] = v[6];
                v[6] = v[5];
                v[5] = v[4];
                v[4] = v[3] + temp1;
                v[3] = v[2];
                v[2] = v[1];
                v[1] = v[0];
                v[0] = temp1 + temp2;
            }

            for (uint256 i = 0; i < 8; i++) h[i] += v[i];
        }
    }

    /// @dev Round constant `t`, read straight out of the code-resident table.
    function _k(uint256 t) private pure returns (uint64 value) {
        bytes memory table = K;
        assembly {
            // mload returns 32 bytes; the constant is the leading eight.
            value := shr(192, mload(add(add(table, 32), mul(t, 8))))
        }
    }

    function _rotr(uint64 x, uint8 n) private pure returns (uint64) {
        unchecked {
            return (x >> n) | (x << (64 - n));
        }
    }

    /// @dev Big-endian serialisation of the state, truncated to `outputLength`.
    function _encode(
        uint64[8] memory h,
        uint256 outputLength
    ) private pure returns (bytes memory out) {
        out = new bytes(outputLength);
        for (uint256 i = 0; i < outputLength; i++) {
            out[i] = bytes1(uint8(h[i / 8] >> (56 - (i % 8) * 8)));
        }
    }
}
