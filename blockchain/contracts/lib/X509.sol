// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {P256} from "@openzeppelin/contracts/utils/cryptography/P256.sol";

import {Sha512} from "./Sha512.sol";

/**
 * @title X509
 * @notice Enough of RFC 5280 to check that one certificate signed another.
 * @dev Only `prime256v1` subject keys and `ecdsa-with-SHA256/384` signatures;
 *      anything else reverts. Fields are located by their ASN.1 position, so a
 *      public key smuggled into an extension cannot be read as the subject key.
 */
library X509 {
    struct Certificate {
        bytes32 subjectQx;
        bytes32 subjectQy;
        /// Validity window, as unix seconds.
        uint64 notBefore;
        uint64 notAfter;
        /// Digest the issuer signed with: SHA-384 if true, SHA-256 if false.
        bool sha384;
    }

    /// @dev One tag-length-value element.
    struct Tlv {
        uint256 tag;
        uint256 start;
        uint256 contentStart;
        uint256 length;
        uint256 end;
    }

    error MalformedCertificate(string reason);
    error UnsupportedAlgorithm();
    error BadSignature();

    /// @dev DER content bytes of the two signature OIDs we accept.
    bytes8 private constant OID_ECDSA_SHA256 = 0x2a8648ce3d040302;
    bytes8 private constant OID_ECDSA_SHA384 = 0x2a8648ce3d040303;

    /// @dev id-ecPublicKey (1.2.840.10045.2.1), then prime256v1 (3.1.7).
    bytes7 private constant OID_EC_PUBLIC_KEY = 0x2a8648ce3d0201;
    bytes8 private constant OID_PRIME256V1 = 0x2a8648ce3d030107;

    /// @dev Order of the P-256 group, and the midpoint of it.
    uint256 private constant N =
        0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551;
    uint256 private constant N_HALF = N / 2;

    /**
     * @notice Verifies that `der` was signed by the CA holding (caQx, caQy).
     * @return cert the leaf's own key and validity window.
     */
    function verifySignedBy(
        bytes memory der,
        bytes32 caQx,
        bytes32 caQy
    ) internal view returns (Certificate memory cert) {
        Tlv memory certificate = _readTlv(der, 0);
        if (certificate.tag != 0x30) {
            revert MalformedCertificate("certificate is not a SEQUENCE");
        }

        // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
        Tlv memory tbs = _readTlv(der, certificate.contentStart);
        if (tbs.tag != 0x30) {
            revert MalformedCertificate("tbsCertificate is not a SEQUENCE");
        }

        Tlv memory algorithm = _readTlv(der, tbs.end);
        bool sha384 = _digestOf(der, algorithm);

        (bytes32 r, bytes32 s) = _readSignature(der, _readTlv(der, algorithm.end));

        cert = _parseTbs(der, tbs, sha384);
        cert.sha384 = sha384;

        // The whole tbsCertificate element, header included, is what is signed.
        bytes memory signed = _slice(der, tbs.start, tbs.end - tbs.start);
        bytes32 digest = sha384
            ? Sha512.sha384Truncated(signed)
            : sha256(signed);

        if (!verifyP256(digest, r, s, caQx, caQy)) revert BadSignature();
    }

    /**
     * @notice P-256 verification that accepts either half of the `s` range.
     * @dev X.509 has no low-s rule, so `s` is folded before OpenZeppelin's check.
     *      Uses the RIP-7212 precompile where available, else Solidity (~1.1M gas).
     */
    function verifyP256(
        bytes32 digest,
        bytes32 r,
        bytes32 s,
        bytes32 qx,
        bytes32 qy
    ) internal view returns (bool) {
        if (uint256(s) > N_HALF) s = bytes32(N - uint256(s));
        return P256.verify(digest, r, s, qx, qy);
    }

    /// @notice Parses a certificate without checking who signed it.
    function parse(bytes memory der) internal pure returns (Certificate memory cert) {
        Tlv memory certificate = _readTlv(der, 0);
        Tlv memory tbs = _readTlv(der, certificate.contentStart);
        bool sha384 = _digestOf(der, _readTlv(der, tbs.end));
        cert = _parseTbs(der, tbs, sha384);
        cert.sha384 = sha384;
    }

    /**
     * @dev Walks the TBSCertificate to the validity window and the subject key.
     *
     *      TBSCertificate ::= SEQUENCE {
     *        version         [0] EXPLICIT Version DEFAULT v1,
     *        serialNumber    CertificateSerialNumber,
     *        signature       AlgorithmIdentifier,
     *        issuer          Name,
     *        validity        Validity,
     *        subject         Name,
     *        subjectPublicKeyInfo SubjectPublicKeyInfo,
     *        ... }
     */
    function _parseTbs(
        bytes memory der,
        Tlv memory tbs,
        bool outerSha384
    ) private pure returns (Certificate memory cert) {
        uint256 pos = tbs.contentStart;

        Tlv memory field = _readTlv(der, pos);
        if (field.tag == 0xA0) {
            // version, present on every v3 certificate
            pos = field.end;
            field = _readTlv(der, pos);
        }
        if (field.tag != 0x02) revert MalformedCertificate("no serialNumber");
        pos = field.end;

        // RFC 5280 4.1.1.2: the inner signature algorithm must equal the outer
        // one. Only this copy is covered by the signature.
        field = _readTlv(der, pos);
        if (_digestOf(der, field) != outerSha384) revert UnsupportedAlgorithm();
        pos = field.end;

        field = _readTlv(der, pos); // issuer
        if (field.tag != 0x30) revert MalformedCertificate("no issuer");
        pos = field.end;

        Tlv memory validity = _readTlv(der, pos);
        if (validity.tag != 0x30) revert MalformedCertificate("no validity");
        Tlv memory notBefore = _readTlv(der, validity.contentStart);
        Tlv memory notAfter = _readTlv(der, notBefore.end);
        cert.notBefore = _readTime(der, notBefore);
        cert.notAfter = _readTime(der, notAfter);
        pos = validity.end;

        field = _readTlv(der, pos); // subject
        if (field.tag != 0x30) revert MalformedCertificate("no subject");
        pos = field.end;

        (cert.subjectQx, cert.subjectQy) = _readSubjectKey(der, _readTlv(der, pos));
    }

    /**
     * @dev SubjectPublicKeyInfo ::= SEQUENCE {
     *        algorithm AlgorithmIdentifier, subjectPublicKey BIT STRING }
     *
     *      Both OIDs are checked, so an RSA or secp256k1 key cannot be read as
     *      if it were a P-256 point.
     */
    function _readSubjectKey(
        bytes memory der,
        Tlv memory spki
    ) private pure returns (bytes32 qx, bytes32 qy) {
        if (spki.tag != 0x30) revert MalformedCertificate("no subjectPublicKeyInfo");

        Tlv memory algorithm = _readTlv(der, spki.contentStart);
        Tlv memory keyType = _readTlv(der, algorithm.contentStart);
        Tlv memory curve = _readTlv(der, keyType.end);
        if (
            keyType.length != 7 ||
            bytes7(_word(der, keyType.contentStart)) != OID_EC_PUBLIC_KEY ||
            curve.length != 8 ||
            bytes8(_word(der, curve.contentStart)) != OID_PRIME256V1
        ) {
            revert UnsupportedAlgorithm();
        }

        Tlv memory bits = _readTlv(der, algorithm.end);
        // BIT STRING: unused-bits byte, then 0x04 for an uncompressed point,
        // then 32 bytes each of x and y.
        if (
            bits.tag != 0x03 ||
            bits.length != 66 ||
            der[bits.contentStart] != 0x00 ||
            der[bits.contentStart + 1] != 0x04
        ) {
            revert MalformedCertificate("subject key is not an uncompressed P-256 point");
        }

        qx = _word(der, bits.contentStart + 2);
        qy = _word(der, bits.contentStart + 34);
    }

    /// @dev Reads an AlgorithmIdentifier and says which digest it names.
    function _digestOf(
        bytes memory der,
        Tlv memory algorithm
    ) private pure returns (bool sha384) {
        if (algorithm.tag != 0x30) revert MalformedCertificate("no algorithm");
        Tlv memory oid = _readTlv(der, algorithm.contentStart);
        if (oid.tag != 0x06 || oid.length != 8) revert UnsupportedAlgorithm();

        bytes8 value = bytes8(_word(der, oid.contentStart));
        if (value == OID_ECDSA_SHA384) return true;
        if (value == OID_ECDSA_SHA256) return false;
        revert UnsupportedAlgorithm();
    }

    /// @dev BIT STRING wrapping `SEQUENCE { INTEGER r, INTEGER s }`.
    function _readSignature(
        bytes memory der,
        Tlv memory bits
    ) private pure returns (bytes32 r, bytes32 s) {
        if (bits.tag != 0x03) revert MalformedCertificate("signature is not a BIT STRING");
        if (der[bits.contentStart] != 0x00) {
            revert MalformedCertificate("signature has unused bits");
        }

        Tlv memory sequence = _readTlv(der, bits.contentStart + 1);
        if (sequence.tag != 0x30) revert MalformedCertificate("signature is not a SEQUENCE");

        Tlv memory rTlv = _readTlv(der, sequence.contentStart);
        Tlv memory sTlv = _readTlv(der, rTlv.end);
        r = _readInteger(der, rTlv);
        s = _readInteger(der, sTlv);
    }

    /// @dev A DER INTEGER as a right-aligned 32-byte value, sign padding removed.
    function _readInteger(
        bytes memory der,
        Tlv memory tlv
    ) private pure returns (bytes32) {
        if (tlv.tag != 0x02) revert MalformedCertificate("not an INTEGER");

        uint256 start = tlv.contentStart;
        uint256 length = tlv.length;
        // DER prepends a zero byte when the high bit would read as a sign.
        if (length > 0 && der[start] == 0x00) {
            start += 1;
            length -= 1;
        }
        if (length == 0 || length > 32) revert MalformedCertificate("INTEGER out of range");

        uint256 value;
        for (uint256 i = 0; i < length; i++) {
            value = (value << 8) | uint8(der[start + i]);
        }
        return bytes32(value);
    }

    /**
     * @dev UTCTime (`YYMMDDHHMMSSZ`) or GeneralizedTime (`YYYYMMDDHHMMSSZ`).
     *      RFC 5280 §4.1.2.5.1 reads a two-digit year below 50 as 20YY.
     */
    function _readTime(
        bytes memory der,
        Tlv memory tlv
    ) private pure returns (uint64) {
        uint256 pos = tlv.contentStart;
        uint256 year;

        if (tlv.tag == 0x17 && tlv.length == 13) {
            uint256 shortYear = _digits(der, pos, 2);
            year = shortYear < 50 ? 2000 + shortYear : 1900 + shortYear;
            pos += 2;
        } else if (tlv.tag == 0x18 && tlv.length == 15) {
            year = _digits(der, pos, 4);
            pos += 4;
        } else {
            revert MalformedCertificate("unsupported time format");
        }

        uint256 month = _digits(der, pos, 2);
        uint256 day = _digits(der, pos + 2, 2);
        uint256 hour = _digits(der, pos + 4, 2);
        uint256 minute = _digits(der, pos + 6, 2);
        uint256 second = _digits(der, pos + 8, 2);
        if (der[pos + 10] != "Z") revert MalformedCertificate("time is not UTC");
        if (month == 0 || month > 12 || day == 0 || day > 31) {
            revert MalformedCertificate("time out of range");
        }

        return
            uint64(
                _daysFromCivil(year, month, day) *
                    86400 +
                    hour *
                    3600 +
                    minute *
                    60 +
                    second
            );
    }

    /// @dev Howard Hinnant's days_from_civil, for years at or after 1970.
    function _daysFromCivil(
        uint256 y,
        uint256 m,
        uint256 d
    ) private pure returns (uint256) {
        unchecked {
            y -= m <= 2 ? 1 : 0;
            uint256 era = y / 400;
            uint256 yoe = y - era * 400;
            uint256 doy = (153 * (m > 2 ? m - 3 : m + 9) + 2) / 5 + d - 1;
            uint256 doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
            uint256 days_ = era * 146097 + doe;
            if (days_ < 719468) revert MalformedCertificate("date before 1970");
            return days_ - 719468;
        }
    }

    /// @dev `count` ASCII digits as a number.
    function _digits(
        bytes memory der,
        uint256 pos,
        uint256 count
    ) private pure returns (uint256 value) {
        for (uint256 i = 0; i < count; i++) {
            uint8 c = uint8(der[pos + i]);
            if (c < 0x30 || c > 0x39) revert MalformedCertificate("time is not numeric");
            value = value * 10 + (c - 0x30);
        }
    }

    /// @dev Reads one tag-length-value at `pos`.
    function _readTlv(
        bytes memory der,
        uint256 pos
    ) private pure returns (Tlv memory tlv) {
        if (pos + 2 > der.length) revert MalformedCertificate("truncated");

        tlv.tag = uint8(der[pos]);
        tlv.start = pos;

        uint256 length = uint8(der[pos + 1]);
        uint256 headerLength = 2;

        if (length & 0x80 != 0) {
            uint256 lengthBytes = length & 0x7f;
            // 0x80 is BER's indefinite length, which DER forbids; anything over
            // four bytes is longer than any certificate.
            if (lengthBytes == 0 || lengthBytes > 4) {
                revert MalformedCertificate("bad length encoding");
            }
            if (pos + 2 + lengthBytes > der.length) revert MalformedCertificate("truncated");

            length = 0;
            for (uint256 i = 0; i < lengthBytes; i++) {
                length = (length << 8) | uint8(der[pos + 2 + i]);
            }
            headerLength = 2 + lengthBytes;
        }

        tlv.contentStart = pos + headerLength;
        tlv.length = length;
        tlv.end = tlv.contentStart + length;
        if (tlv.end > der.length) revert MalformedCertificate("element overruns the buffer");
    }

    /// @dev The 32 bytes at `pos`, left-aligned, for fixed-width comparisons.
    function _word(bytes memory der, uint256 pos) private pure returns (bytes32 value) {
        if (pos + 32 > der.length) revert MalformedCertificate("truncated");
        assembly {
            value := mload(add(add(der, 32), pos))
        }
    }

    function _slice(
        bytes memory data,
        uint256 start,
        uint256 length
    ) private pure returns (bytes memory out) {
        out = new bytes(length);
        assembly {
            mcopy(add(out, 32), add(add(data, 32), start), length)
        }
    }
}
