# Hyperledger Besu Permissioned Network

Zero-gas QBFT permissioned network configuration for `MedAuthRegistry.sol`.

## Start Besu node
```powershell
cd besu
docker compose up -d
```

## Deploy contract to Besu
```powershell
cd contracts
$env:BESU_RPC_URL="http://127.0.0.1:8545"
$env:BESU_PRIVATE_KEY="0x8f2a55949038a9610f50fb23b5883af3b4ecb3c3bb792cbcefbd1542c692be63"
npm run deploy:besu
```
