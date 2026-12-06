const { buildPoseidon } = require("circomlibjs");

let poseidonInstance = null;

async function getPoseidon() {
  if (!poseidonInstance) {
    const poseidon = await buildPoseidon();
    const F = poseidon.F;
    const hash = (inputs) => F.toObject(poseidon(inputs.map((x) => BigInt(x))));
    poseidonInstance = { poseidon, F, hash };
  }
  return poseidonInstance;
}

function packCapability(capMask, validUntilEpoch) {
  const mask = BigInt(capMask) & 0xffffn;
  const expiry = BigInt(validUntilEpoch) & 0xffffffffn;
  return mask + (expiry << 16n);
}

async function computeLeaf(s, deviceType, capabilityPacked, issuer) {
  const { hash } = await getPoseidon();
  return hash([s, deviceType, capabilityPacked, issuer]);
}

async function computePseudonym(s, e, d) {
  const { hash } = await getPoseidon();
  return hash([s, e, d]);
}

async function computeSessionTag(s, n, d, a) {
  const { hash } = await getPoseidon();
  return hash([s, n, d, a]);
}

class PoseidonMerkleTree {
  constructor(depth, hashFn) {
    this.depth = depth;
    this.hash = hashFn;
    this.zeros = new Array(depth + 1);
    this.zeros[0] = 0n;
    for (let i = 0; i < depth; i++) {
      this.zeros[i + 1] = this.hash([this.zeros[i], this.zeros[i]]);
    }
    this.layers = Array.from({ length: depth + 1 }, () => new Map());
    this.nextIndex = 0;
  }

  static async create(depth) {
    const { hash } = await getPoseidon();
    return new PoseidonMerkleTree(depth, hash);
  }

  get root() {
    return this.layers[this.depth].get(0) ?? this.zeros[this.depth];
  }

  get rootHex() {
    return "0x" + this.root.toString(16).padStart(64, "0");
  }

  _getNode(level, index) {
    return this.layers[level].get(index) ?? this.zeros[level];
  }

  _update(index, leafValue) {
    let curVal = BigInt(leafValue);
    let curIdx = index;
    this.layers[0].set(curIdx, curVal);

    for (let level = 0; level < this.depth; level++) {
      const isRight = curIdx % 2 === 1;
      const sibIdx = isRight ? curIdx - 1 : curIdx + 1;
      const sibVal = this._getNode(level, sibIdx);
      const left = isRight ? sibVal : curVal;
      const right = isRight ? curVal : sibVal;
      curVal = this.hash([left, right]);
      curIdx = Math.floor(curIdx / 2);
      this.layers[level + 1].set(curIdx, curVal);
    }
  }

  insert(leafValue) {
    const maxLeaves = 2 ** this.depth;
    if (this.nextIndex >= maxLeaves) {
      throw new Error(`Merkle tree full (depth=${this.depth})`);
    }
    const idx = this.nextIndex++;
    this._update(idx, leafValue);
    return idx;
  }

  revoke(index) {
    if (index < 0 || index >= this.nextIndex) {
      throw new Error(`Invalid leaf index: ${index}`);
    }
    this._update(index, this.zeros[0]);
  }

  getProof(index) {
    const pathElements = [];
    const pathIndices = [];
    let curIdx = index;
    for (let level = 0; level < this.depth; level++) {
      const isRight = curIdx % 2 === 1;
      const sibIdx = isRight ? curIdx - 1 : curIdx + 1;
      pathIndices.push(isRight ? "1" : "0");
      pathElements.push(this._getNode(level, sibIdx).toString());
      curIdx = Math.floor(curIdx / 2);
    }
    return {
      root: this.root.toString(),
      rootHex: this.rootHex,
      pathElements,
      pathIndices
    };
  }
}

module.exports = {
  getPoseidon,
  packCapability,
  computeLeaf,
  computePseudonym,
  computeSessionTag,
  PoseidonMerkleTree
};
