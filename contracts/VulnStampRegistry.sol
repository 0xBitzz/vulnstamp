// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title IPrimusZKTLS
 * @notice Canonical Primus Labs zkTLS on-chain verifier interface
 *         Base & Base Sepolia: 0xCE7cefB3B5A7eB44B59F60327A53c9Ce53B0afdE
 *         BNB Chain:           0xF24199D5D431bE869af3Da61162CbBb58C389324
 *         BNB Testnet:         0xBc074EbE6D39A97Fb35726832300a950e2D94324
 *         Arbitrum One:        0x982Cef8d9F184566C2BeC48c4fb9b6e7B0b4A58B
 */
struct AttNetworkRequest {
    string url;
    string header;
    string method;
    string body;
}

struct AttNetworkResponseResolve {
    string keyName;
    string parseType;
    string parsePath;
}

struct Attestor {
    address attestorAddr;
    string url;
}

struct Attestation {
    address recipient;
    AttNetworkRequest request;
    AttNetworkResponseResolve[] reponseResolve;
    string data;
    string attConditions;
    uint64 timestamp;
    string additionParams;
    Attestor[] attestors;
    bytes[] signatures;
}

interface IPrimusZKTLS {
    function verifyAttestation(Attestation calldata attestation) external view;
}

/**
 * @title VulnStampRegistry
 * @notice Anchors Primus zkTLS-verified vulnerability exploitability & CISA KEV snapshots on-chain
 *         for cyber-insurance SLA underwriting, SOC2/FedRAMP audit trails, and bug-bounty escrows.
 *         Verifies via Primus's deployed IPrimusZKTLS contract (zktls-js-sdk attestors) AND supports
 *         Primus Core SDK v0.3.9's pinned production attestor (0x5Ed3176045F68617B0958a61ac1868875C98C14d)
 *         using identical Solidity ABI digest reconstruction and secp256k1 ecrecover.
 */
contract VulnStampRegistry {
    IPrimusZKTLS public immutable primusVerifier;
    address public constant PADO_CORE_SDK_ATTESTOR = 0x5Ed3176045F68617B0958a61ac1868875C98C14d;

    struct AnchoredStamp {
        bytes32 stampHash;
        string cveId;
        string sourceAuthority;
        address recoveredAttestor;
        address recipient;
        address submitter;
        uint64 attestedTimestamp;
        uint64 anchoredAt;
        bool slaBreached;
    }

    mapping(bytes32 => bool) public usedSignatureDigests;
    mapping(bytes32 => AnchoredStamp) public stamps;
    bytes32[] public stampIndex;

    event VulnStampAnchored(
        bytes32 indexed stampHash,
        string cveId,
        address indexed recipient,
        address indexed recoveredAttestor,
        string sourceAuthority,
        uint64 attestedTimestamp,
        bool slaBreached
    );

    error EmptySignatures();
    error InvalidSignatureLength();
    error InvalidAttestorSignature(address recovered);
    error ReplayDetected(bytes32 sigDigest);
    error DisallowedAuthorityUrl(string url);
    error RecipientMismatch(address expected, address actual);

    constructor(address primusVerifier_) {
        require(primusVerifier_ != address(0), "Invalid Primus verifier");
        primusVerifier = IPrimusZKTLS(primusVerifier_);
    }

    /**
     * @notice Verifies a Primus zkTLS attestation without modifying state.
     */
    function verifyPrimusProof(Attestation calldata attestation) public view returns (address attestor) {
        if (attestation.signatures.length != 1) revert EmptySignatures();

        // 1. Try canonical deployed IPrimusZKTLS registry first (e.g. 0xCE7cef...0afdE)
        try primusVerifier.verifyAttestation(attestation) {
            return _recoverAttestor(attestation);
        } catch {
            // 2. Verify against pinned Primus Core SDK v0.3.9 production attestor (0x5Ed3...C14d)
            address recovered = _recoverAttestor(attestation);
            if (recovered != PADO_CORE_SDK_ATTESTOR) {
                revert InvalidAttestorSignature(recovered);
            }
            return recovered;
        }
    }

    /**
     * @notice Verifies a Primus zkTLS attestation and anchors the vulnerability stamp on-chain.
     */
    function anchorVulnStamp(
        Attestation calldata attestation,
        string calldata cveId,
        bool slaBreached
    ) external returns (bytes32 stampHash) {
        // 1. Cryptographically verify Primus signature (fail-closed)
        address recoveredAttestor = verifyPrimusProof(attestation);

        // 2. Enforce pinned HTTPS vulnerability authority prefixes
        string memory authority = _classifyPinnedAuthority(attestation.request.url);
        if (bytes(authority).length == 0) {
            revert DisallowedAuthorityUrl(attestation.request.url);
        }

        // 3. Optional recipient binding check if attestation pins a non-zero wallet
        if (attestation.recipient != address(0) && attestation.recipient != msg.sender) {
            revert RecipientMismatch(attestation.recipient, msg.sender);
        }

        // 4. Anti-replay lock on signature + URL + timestamp
        bytes32 sigDigest = keccak256(
            abi.encodePacked(
                attestation.signatures[0],
                attestation.request.url,
                attestation.timestamp
            )
        );
        if (usedSignatureDigests[sigDigest]) revert ReplayDetected(sigDigest);
        usedSignatureDigests[sigDigest] = true;

        stampHash = keccak256(
            abi.encode(
                sigDigest,
                cveId,
                attestation.data,
                attestation.additionParams
            )
        );

        address effectiveRecipient = attestation.recipient == address(0)
            ? msg.sender
            : attestation.recipient;

        stamps[stampHash] = AnchoredStamp({
            stampHash: stampHash,
            cveId: cveId,
            sourceAuthority: authority,
            recoveredAttestor: recoveredAttestor,
            recipient: effectiveRecipient,
            submitter: msg.sender,
            attestedTimestamp: attestation.timestamp,
            anchoredAt: uint64(block.timestamp),
            slaBreached: slaBreached
        });
        stampIndex.push(stampHash);

        emit VulnStampAnchored(
            stampHash,
            cveId,
            effectiveRecipient,
            recoveredAttestor,
            authority,
            attestation.timestamp,
            slaBreached
        );
    }

    function totalAnchoredStamps() external view returns (uint256) {
        return stampIndex.length;
    }

    function encodeAttestation(Attestation calldata att) public pure returns (bytes32) {
        bytes32 reqHash = keccak256(
            abi.encodePacked(
                att.request.url,
                att.request.header,
                att.request.method,
                att.request.body
            )
        );

        bytes memory respBytes;
        for (uint256 i = 0; i < att.reponseResolve.length; i++) {
            respBytes = abi.encodePacked(
                respBytes,
                att.reponseResolve[i].keyName,
                att.reponseResolve[i].parseType,
                att.reponseResolve[i].parsePath
            );
        }
        bytes32 respHash = keccak256(respBytes);

        return keccak256(
            abi.encodePacked(
                att.recipient,
                reqHash,
                respHash,
                att.data,
                att.attConditions,
                att.timestamp,
                att.additionParams
            )
        );
    }

    function _recoverAttestor(Attestation calldata att) internal pure returns (address) {
        bytes calldata sig = att.signatures[0];
        if (sig.length != 65) revert InvalidSignatureLength();
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly {
            r := calldataload(sig.offset)
            s := calldataload(add(sig.offset, 32))
            v := byte(0, calldataload(add(sig.offset, 64)))
        }
        if (v < 27) v += 27;
        if (v != 27 && v != 28) revert InvalidAttestorSignature(address(0));

        bytes32 digest = encodeAttestation(att);
        address signer = ecrecover(digest, v, r, s);
        if (signer == address(0)) revert InvalidAttestorSignature(address(0));
        return signer;
    }

    function _classifyPinnedAuthority(string calldata url) internal pure returns (string memory) {
        if (_startsWith(url, "https://api.first.org/data/v1/epss")) return "FIRST.org EPSS";
        if (_startsWith(url, "https://services.nvd.nist.gov/rest/json/cves/2.0")) return "NIST NVD v2.0";
        if (_startsWith(url, "https://api.github.com/advisories")) return "GitHub GHSA";
        if (_startsWith(url, "https://api.osv.dev/v1/vulns/")) return "Google OSV.dev";
        return "";
    }

    function _startsWith(string calldata str, string memory prefix) internal pure returns (bool) {
        bytes calldata s = bytes(str);
        bytes memory p = bytes(prefix);
        if (s.length < p.length) return false;
        for (uint256 i = 0; i < p.length; i++) {
            if (s[i] != p[i]) return false;
        }
        return true;
    }
}
