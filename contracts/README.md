# MedAuthRegistry Smart Contract (Hardhat 3 + Hyperledger Besu)

`contracts/contracts/MedAuthRegistry.sol` implements the permissioned on-chain Merkle-root and policy registry for ZK-MedAuth using OpenZeppelin `AccessControl`.

## Roles (Strict Separation of Duties)
- `ISSUER_ROLE` -> `updateAuthRoot(bytes32, string)` (`R_auth`)
- `REVOCATION_ROLE` -> `updateActiveRoot(bytes32, bytes32)` (`R_active`)
- `FIRMWARE_ROLE` -> `updateFirmwareRoot(bytes32, string)` (`R_fw`)
- `POLICY_ADMIN_ROLE` -> `setActionPolicy(...)`, `setEpochConfig(...)`

## Commands
```powershell
cd contracts
npm install
npm run compile
npm test
```

To deploy to Hyperledger Besu (configured in `hardhat.config.js` under `networks.besu`):
```powershell
npm run deploy:besu
```
