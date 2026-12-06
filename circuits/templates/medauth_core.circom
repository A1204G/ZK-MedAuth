pragma circom 2.1.6;

include "../../node_modules/circomlib/circuits/poseidon.circom";
include "../../node_modules/circomlib/circuits/bitify.circom";
include "../../node_modules/circomlib/circuits/comparators.circom";

/**
 * Binary Poseidon Merkle tree inclusion proof.
 * Verifies knowledge of a path from `leaf` to `root` of exact `depth`.
 */
template MerkleTreeInclusionProof(depth) {
    signal input leaf;
    signal input pathElements[depth];
    signal input pathIndices[depth];
    signal output root;

    signal cur[depth + 1];
    signal left[depth];
    signal right[depth];
    component hashers[depth];

    cur[0] <== leaf;

    for (var i = 0; i < depth; i++) {
        // Strictly constrain path index to {0, 1}
        pathIndices[i] * (pathIndices[i] - 1) === 0;

        left[i] <== cur[i] + pathIndices[i] * (pathElements[i] - cur[i]);
        right[i] <== pathElements[i] + pathIndices[i] * (cur[i] - pathElements[i]);

        hashers[i] = Poseidon(2);
        hashers[i].inputs[0] <== left[i];
        hashers[i].inputs[1] <== right[i];
        cur[i + 1] <== hashers[i].out;
    }

    root <== cur[depth];
}

/**
 * ZK-MedAuth Main Circuit
 *
 * Cryptographic Spec:
 * - Leaf:        L   = Poseidon(s, device_type, capability, issuer)
 * - Pseudonym:   P_e = Poseidon(s, e, d)
 * - Session tag: T   = Poseidon(s, n, d, a)
 *
 * `capability` packs:
 *   bits [0..15]  : 16-bit capability bitmask
 *   bits [16..47] : 32-bit credential validUntilEpoch
 */
template MedAuth(depth, fwDepth) {
    // Private device witness
    signal input s;
    signal input device_type;
    signal input capability;
    signal input issuer;
    signal input pathElements[depth];
    signal input pathIndices[depth];

    // Private firmware compliance witness
    signal input fwHash;
    signal input fwPathElements[fwDepth];
    signal input fwPathIndices[fwDepth];

    // Public inputs
    signal input activeRoot;
    signal input fwRoot;
    signal input e;
    signal input d;
    signal input n;
    signal input a;
    signal input fwCheckEnabled;

    // Public outputs
    signal output P_e;
    signal output T;

    // 1. Leaf commitment L = H(s, device_type, capability, issuer)
    component leafHasher = Poseidon(4);
    leafHasher.inputs[0] <== s;
    leafHasher.inputs[1] <== device_type;
    leafHasher.inputs[2] <== capability;
    leafHasher.inputs[3] <== issuer;
    signal leaf <== leafHasher.out;

    // 2. Active-device Merkle membership proof (non-revocation)
    component activeMerkle = MerkleTreeInclusionProof(depth);
    activeMerkle.leaf <== leaf;
    for (var i = 0; i < depth; i++) {
        activeMerkle.pathElements[i] <== pathElements[i];
        activeMerkle.pathIndices[i] <== pathIndices[i];
    }
    activeMerkle.root === activeRoot;

    // 3. Capability bitmask check & credential expiry (e <= validUntilEpoch)
    component capBits = Num2Bits(48);
    capBits.in <== capability;

    component actBits = Num2Bits(16);
    actBits.in <== a;

    // Requested action bitmask must be non-zero
    component actIsZero = IsZero();
    actIsZero.in <== a;
    actIsZero.out === 0;

    // Every requested action bit must be permitted in device capability mask
    for (var k = 0; k < 16; k++) {
        actBits.out[k] * (1 - capBits.out[k]) === 0;
    }

    // Extract 32-bit validUntilEpoch from capability[16..47]
    component validEpochNum = Bits2Num(32);
    for (var k = 0; k < 32; k++) {
        validEpochNum.in[k] <== capBits.out[16 + k];
    }

    // Range-constrain current epoch `e` to 32 bits and enforce e <= validUntilEpoch
    component eBits = Num2Bits(32);
    eBits.in <== e;

    component expiryCheck = LessEqThan(32);
    expiryCheck.in[0] <== e;
    expiryCheck.in[1] <== validEpochNum.out;
    expiryCheck.out === 1;

    // 4. Epoch-scoped pseudonym P_e = H(s, e, d)
    component pseudoHasher = Poseidon(3);
    pseudoHasher.inputs[0] <== s;
    pseudoHasher.inputs[1] <== e;
    pseudoHasher.inputs[2] <== d;
    P_e <== pseudoHasher.out;

    // 5. Session freshness & binding tag T = H(s, n, d, a)
    component tagHasher = Poseidon(4);
    tagHasher.inputs[0] <== s;
    tagHasher.inputs[1] <== n;
    tagHasher.inputs[2] <== d;
    tagHasher.inputs[3] <== a;
    T <== tagHasher.out;

    // 6. Optional firmware-compliance Merkle proof
    fwCheckEnabled * (fwCheckEnabled - 1) === 0;

    component fwMerkle = MerkleTreeInclusionProof(fwDepth);
    fwMerkle.leaf <== fwHash;
    for (var j = 0; j < fwDepth; j++) {
        fwMerkle.pathElements[j] <== fwPathElements[j];
        fwMerkle.pathIndices[j] <== fwPathIndices[j];
    }
    fwCheckEnabled * (fwMerkle.root - fwRoot) === 0;
}
