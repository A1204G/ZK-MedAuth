// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "@openzeppelin/contracts/access/AccessControl.sol";

/**
 * @title MedAuthRegistry
 * @notice Permissioned on-chain Merkle root and policy registry for ZK-MedAuth.
 *         Authentication happens off-chain via Groth16 proofs; this contract
 *         provides auditable root updates (R_auth, R_active, R_fw) and security policies
 *         with strict role separation across Manufacturers/Issuers, Revocation Authorities,
 *         Firmware Authorities, and Policy Administrators.
 */
contract MedAuthRegistry is AccessControl {
    bytes32 public constant ISSUER_ROLE = keccak256("ISSUER_ROLE");
    bytes32 public constant REVOCATION_ROLE = keccak256("REVOCATION_ROLE");
    bytes32 public constant FIRMWARE_ROLE = keccak256("FIRMWARE_ROLE");
    bytes32 public constant POLICY_ADMIN_ROLE = keccak256("POLICY_ADMIN_ROLE");

    struct RootEntry {
        bytes32 root;
        uint256 timestamp;
        address actor;
    }

    struct SecurityPolicy {
        bool allowed;
        uint256 maxRatePerEpoch;
        bool requireFirmware;
        uint256 updatedAt;
    }

    // Current Merkle roots (BN254 field elements encoded as bytes32)
    bytes32 public authRoot;      // R_auth
    bytes32 public activeRoot;    // R_active
    bytes32 public firmwareRoot;  // R_fw

    uint256 public authRootVersion;
    uint256 public activeRootVersion;
    uint256 public firmwareRootVersion;

    RootEntry[] public authRootHistory;
    RootEntry[] public activeRootHistory;
    RootEntry[] public firmwareRootHistory;

    mapping(uint256 => SecurityPolicy) public actionPolicies;

    uint256 public epochDurationSeconds = 60;
    uint256 public epochTolerance = 1;

    event AuthRootUpdated(
        uint256 indexed version,
        bytes32 indexed oldRoot,
        bytes32 indexed newRoot,
        string metadataURI,
        address actor,
        uint256 timestamp
    );
    event ActiveRootUpdated(
        uint256 indexed version,
        bytes32 indexed oldRoot,
        bytes32 indexed newRoot,
        bytes32 reasonHash,
        address actor,
        uint256 timestamp
    );
    event FirmwareRootUpdated(
        uint256 indexed version,
        bytes32 indexed oldRoot,
        bytes32 indexed newRoot,
        string releaseTag,
        address actor,
        uint256 timestamp
    );
    event PolicyUpdated(
        uint256 indexed actionMask,
        bool allowed,
        uint256 maxRatePerEpoch,
        bool requireFirmware,
        address actor,
        uint256 timestamp
    );
    event EpochConfigUpdated(
        uint256 epochDurationSeconds,
        uint256 epochTolerance,
        address actor,
        uint256 timestamp
    );

    constructor(
        address admin,
        address issuer,
        address revoker,
        address firmwareAuthority,
        address policyAdmin
    ) {
        require(admin != address(0), "zero admin");
        require(issuer != address(0), "zero issuer");
        require(revoker != address(0), "zero revoker");
        require(firmwareAuthority != address(0), "zero firmwareAuthority");
        require(policyAdmin != address(0), "zero policyAdmin");

        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(ISSUER_ROLE, issuer);
        _grantRole(REVOCATION_ROLE, revoker);
        _grantRole(FIRMWARE_ROLE, firmwareAuthority);
        _grantRole(POLICY_ADMIN_ROLE, policyAdmin);
    }

    function updateAuthRoot(bytes32 newAuthRoot, string calldata metadataURI)
        external
        onlyRole(ISSUER_ROLE)
    {
        require(newAuthRoot != bytes32(0), "zero root");
        bytes32 oldRoot = authRoot;
        authRoot = newAuthRoot;
        authRootVersion += 1;
        authRootHistory.push(RootEntry(newAuthRoot, block.timestamp, msg.sender));
        emit AuthRootUpdated(
            authRootVersion,
            oldRoot,
            newAuthRoot,
            metadataURI,
            msg.sender,
            block.timestamp
        );
    }

    function updateActiveRoot(bytes32 newActiveRoot, bytes32 reasonHash)
        external
        onlyRole(REVOCATION_ROLE)
    {
        require(newActiveRoot != bytes32(0), "zero root");
        bytes32 oldRoot = activeRoot;
        activeRoot = newActiveRoot;
        activeRootVersion += 1;
        activeRootHistory.push(RootEntry(newActiveRoot, block.timestamp, msg.sender));
        emit ActiveRootUpdated(
            activeRootVersion,
            oldRoot,
            newActiveRoot,
            reasonHash,
            msg.sender,
            block.timestamp
        );
    }

    function updateFirmwareRoot(bytes32 newFirmwareRoot, string calldata releaseTag)
        external
        onlyRole(FIRMWARE_ROLE)
    {
        require(newFirmwareRoot != bytes32(0), "zero root");
        bytes32 oldRoot = firmwareRoot;
        firmwareRoot = newFirmwareRoot;
        firmwareRootVersion += 1;
        firmwareRootHistory.push(RootEntry(newFirmwareRoot, block.timestamp, msg.sender));
        emit FirmwareRootUpdated(
            firmwareRootVersion,
            oldRoot,
            newFirmwareRoot,
            releaseTag,
            msg.sender,
            block.timestamp
        );
    }

    function setActionPolicy(
        uint256 actionMask,
        bool allowed,
        uint256 maxRatePerEpoch,
        bool requireFirmware
    ) external onlyRole(POLICY_ADMIN_ROLE) {
        require(actionMask > 0 && actionMask <= 0xffff, "invalid actionMask");
        actionPolicies[actionMask] = SecurityPolicy({
            allowed: allowed,
            maxRatePerEpoch: maxRatePerEpoch,
            requireFirmware: requireFirmware,
            updatedAt: block.timestamp
        });
        emit PolicyUpdated(
            actionMask,
            allowed,
            maxRatePerEpoch,
            requireFirmware,
            msg.sender,
            block.timestamp
        );
    }

    function setEpochConfig(uint256 _epochDurationSeconds, uint256 _epochTolerance)
        external
        onlyRole(POLICY_ADMIN_ROLE)
    {
        require(_epochDurationSeconds >= 10, "epoch too short");
        require(_epochTolerance <= 10, "tolerance too large");
        epochDurationSeconds = _epochDurationSeconds;
        epochTolerance = _epochTolerance;
        emit EpochConfigUpdated(_epochDurationSeconds, _epochTolerance, msg.sender, block.timestamp);
    }

    function getLatestRoots()
        external
        view
        returns (
            bytes32 rAuth,
            bytes32 rActive,
            bytes32 rFw,
            uint256 vAuth,
            uint256 vActive,
            uint256 vFw
        )
    {
        return (
            authRoot,
            activeRoot,
            firmwareRoot,
            authRootVersion,
            activeRootVersion,
            firmwareRootVersion
        );
    }

    function getHistoryCounts()
        external
        view
        returns (uint256 authCount, uint256 activeCount, uint256 fwCount)
    {
        return (authRootHistory.length, activeRootHistory.length, firmwareRootHistory.length);
    }
}
