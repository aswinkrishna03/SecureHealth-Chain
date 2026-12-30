# Blockchain Architecture

## Active Smart Contract: `blockchain/contracts/SecureHealthRegistry.sol`
- **Target:** Ethereum EVM `shanghai` (compiled cleanly via `solcjs --standard-json`).
- **Development network:** Ganache (`http://127.0.0.1:7545`, deterministic HD wallet).
- **Never stored on-chain:** Patient names, diagnoses, vitals, PDFs, or model weights.

## Identity Model (9 Distinct Ganache Addresses)
- Account `0`: Central deployer / contract `owner`.
- Accounts `1..4`: Unique hospital `nodeAddress` per hospital (`HOSP-METRO-01..CITY-04`).
- Accounts `5..8`: Unique CMO ECDSA `signerAddress` per hospital.

## Key Security Properties
- `onlyOwner` on `registerHospitalWithNode` and `registerDoctorWithSigner`.
- Uniqueness guards prevent reusing deployer, hospital node, or CMO signer addresses.
- `submitVerifiedModelUpdateSigned` enforces `msg.sender == hospitals[_hospitalId].nodeAddress`, hospital membership, EIP-191 `ecrecover` with EIP-2 low-`s` check, and O(1) duplicate/replay protection (`committedModelHashes`).
- `verifyHospitalAndDoctorModel` performs O(1) binding check (no round cap) verifying `(hospitalId, doctorId, headDoctorId, modelHash)` together.
- `submitVerifiedModelUpdate` rejects hash-only calls when a CMO ECDSA signer is registered.

## Production Migration Path
Replace local Ganache with a permissioned consortium network (e.g., Hyperledger Besu IBFT 2.0 or Polygon CDK private chain) where each hospital runs its own validator/RPC node and stores its signing key in an HSM.
