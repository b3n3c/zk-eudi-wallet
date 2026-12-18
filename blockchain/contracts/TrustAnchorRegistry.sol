// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {X509} from "./lib/X509.sol";

/**
 * @title TrustAnchorRegistry
 * @notice On-chain analogue of the EU trust list.
 * @dev Certification authorities are owner-curated; issuers register
 *      permissionlessly and the contract verifies that a trusted CA signed them.
 */
contract TrustAnchorRegistry {
    struct TrustAnchor {
        bytes32 qx;
        bytes32 qy;
        bool isActive;
        string certId;
        /// @dev Kept for off-chain auditing only.
        string pemData;
    }

    /// @notice A credential-signing key that some trusted CA vouched for.
    struct Issuer {
        bytes32 caIdHash;
        uint64 notBefore;
        uint64 notAfter;
        bool isKnown;
    }

    address public owner;

    /// @dev keccak256(bytes(certId)) => certification authority.
    mapping(bytes32 => TrustAnchor) private anchors;
    string[] private certificateIds;

    /// @dev keccak256(qx, qy) => the issuer holding that key.
    mapping(bytes32 => Issuer) private issuers;

    event TrustAnchorStored(string indexed certId, bytes32 qx, bytes32 qy);
    event TrustAnchorRevoked(string indexed certId);
    event IssuerRegistered(
        bytes32 indexed issuerKeyHash,
        bytes32 indexed caIdHash,
        bytes32 qx,
        bytes32 qy,
        uint64 notAfter
    );

    error UnknownAuthority(string certId);
    error CertificateNotYetValid(uint64 notBefore);
    error CertificateExpired(uint64 notAfter);

    modifier onlyOwner() {
        require(msg.sender == owner, "Only owner can modify trust anchors");
        _;
    }

    constructor() {
        owner = msg.sender;
    }

    /// @notice Adds or replaces a certification authority.
    function setTrustAnchor(
        string calldata certId,
        bytes32 qx,
        bytes32 qy,
        string calldata pemData
    ) external onlyOwner {
        bytes32 certIdHash = keccak256(bytes(certId));
        if (bytes(anchors[certIdHash].certId).length == 0) {
            certificateIds.push(certId);
        }
        anchors[certIdHash] = TrustAnchor({
            qx: qx,
            qy: qy,
            isActive: true,
            certId: certId,
            pemData: pemData
        });
        emit TrustAnchorStored(certId, qx, qy);
    }

    /// @notice Revokes trust in a CA, and with it every issuer beneath it.
    function revokeTrustAnchor(string calldata certId) external onlyOwner {
        anchors[keccak256(bytes(certId))].isActive = false;
        emit TrustAnchorRevoked(certId);
    }

    /**
     * @notice Admits the subject of `certificateDer` as an issuer if `caCertId` signed it.
     * @param certificateDer the issuer's DER-encoded X.509 certificate (the `x5c` leaf).
     * @param caCertId the certification authority to check it against.
     * @dev Permissionless and idempotent. About 1.5M gas, paid once per certificate.
     */
    function registerIssuer(
        bytes calldata certificateDer,
        string calldata caCertId
    ) external returns (bytes32 issuerKeyHash) {
        (X509.Certificate memory cert, bytes32 caIdHash) = _verifyCertificate(
            certificateDer,
            caCertId
        );

        issuerKeyHash = issuerKey(cert.subjectQx, cert.subjectQy);
        issuers[issuerKeyHash] = Issuer({
            caIdHash: caIdHash,
            notBefore: cert.notBefore,
            notAfter: cert.notAfter,
            isKnown: true
        });

        emit IssuerRegistered(
            issuerKeyHash,
            caIdHash,
            cert.subjectQx,
            cert.subjectQy,
            cert.notAfter
        );
    }

    /**
     * @dev Verifies that the active authority `caCertId` signed `certificateDer`
     *      and that the certificate is currently valid.
     */
    function _verifyCertificate(
        bytes calldata certificateDer,
        string calldata caCertId
    ) private view returns (X509.Certificate memory cert, bytes32 caIdHash) {
        caIdHash = keccak256(bytes(caCertId));
        TrustAnchor memory ca = anchors[caIdHash];
        if (!ca.isActive) revert UnknownAuthority(caCertId);

        cert = X509.verifySignedBy(certificateDer, ca.qx, ca.qy);

        if (block.timestamp < cert.notBefore) {
            revert CertificateNotYetValid(cert.notBefore);
        }
        if (block.timestamp > cert.notAfter) {
            revert CertificateExpired(cert.notAfter);
        }
    }

    /// @notice The registry's identifier for a P-256 public key.
    function issuerKey(bytes32 qx, bytes32 qy) public pure returns (bytes32) {
        return keccak256(abi.encodePacked(qx, qy));
    }

    function getIssuer(
        bytes32 qx,
        bytes32 qy
    )
        external
        view
        returns (bytes32 caIdHash, uint64 notBefore, uint64 notAfter, bool isKnown)
    {
        Issuer memory issuer = issuers[issuerKey(qx, qy)];
        return (
            issuer.caIdHash,
            issuer.notBefore,
            issuer.notAfter,
            issuer.isKnown
        );
    }

    function getPublicKey(
        string calldata certId
    ) external view returns (bytes32 qx, bytes32 qy, bool isActive) {
        return getAuthority(keccak256(bytes(certId)));
    }

    /// @notice The same, addressed by hash, which is how an issuer record names its CA.
    function getAuthority(
        bytes32 certIdHash
    ) public view returns (bytes32 qx, bytes32 qy, bool isActive) {
        TrustAnchor memory anchor = anchors[certIdHash];
        return (anchor.qx, anchor.qy, anchor.isActive);
    }

    /// @notice Every certification authority the owner has ever added.
    function trustedAuthorities() external view returns (string[] memory) {
        return certificateIds;
    }
}
