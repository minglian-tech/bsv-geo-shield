/**
 * BSV-GEO Shield - Data Attestation Module
 * Data content attestation: SHA-256 hash -> Merkle aggregation -> BSV OP_RETURN anchoring
 * 
 * OP_RETURN data format:
 * ┌────────────────────────────────────────────────────────────┐
 * │ PROTOCOL_PREFIX  │ 4 bytes   │ "BSVG" (0x42535647)        │
 * │ PROTOCOL_VERSION │ 1 byte    │ 0x01                       │
 * │ OPERATION        │ 1 byte    │ 0x01=attest, 0x02=update   │
 * │ CONTENT_HASH     │ 32 bytes  │ SHA-256 content hash       │
 * │ METADATA_HASH    │ 32 bytes  │ SHA-256 metadata hash     │
 * │ TIMESTAMP        │ 8 bytes   │ Unix timestamp (big-endian)│
 * │ FLAGS            │ 1 byte    │ flags                      │
 * └────────────────────────────────────────────────────────────┘
 */

import { sha256, buildMerkleTree } from './merkle.js';
import { buildOpReturnData, buildBSVOpReturnTx, buildBatchAnchorTx } from './bsv-anchor.js';

/**
 * AttestationRecord - Single data attestation record
 */
export class AttestationRecord {
  /**
   * @param {Object} params
   * @param {string} params.content - Raw content (string or buffer)
   * @param {Object} params.metadata - Content metadata
   * @param {string} [params.contentHash] - Pre-computed content hash
   */
  constructor({ content, metadata = {}, contentHash = null }) {
    this.content = content;
    this.metadata = metadata;
    this.contentHash = contentHash || this._computeContentHash(content);
    this.metadataHash = sha256(JSON.stringify(metadata));
    this.attestationId = this._generateAttestationId();
    this.timestamp = Date.now();
    this.bsvTxId = null;
    this.bsvTxHex = null;
    this.status = 'pending'; // pending | anchored | verified
  }

  _computeContentHash(content) {
    if (typeof content === 'string') {
      return sha256(content);
    }
    const { createHash } = require('crypto');
    return createHash('sha256').update(content).digest('hex');
  }

  _generateAttestationId() {
    return sha256({
      contentHash: this.contentHash,
      metadataHash: this.metadataHash,
      timestamp: this.timestamp
    }).substring(0, 16);
  }

  toJSON() {
    return {
      attestationId: this.attestationId,
      contentHash: this.contentHash,
      metadataHash: this.metadataHash,
      metadata: this.metadata,
      timestamp: this.timestamp,
      bsvTxId: this.bsvTxId,
      status: this.status
    };
  }
}

/**
 * DataAttestation - Core attestation service
 * Handles data content attestation with Merkle tree batching and BSV anchoring
 */
export class DataAttestation {
  /**
   * @param {Object} [options]
   * @param {string} [options.bsvWallet] - BSV wallet address
   * @param {number} [options.batchSize=50] - Batch size for Merkle aggregation
   * @param {boolean} [options.autoAnchor=false] - Auto-create BSV anchor transactions
   */
  constructor(options = {}) {
    this.options = {
      bsvWallet: options.bsvWallet || '1HQTm7L2KXTmNTecedhFRnQqP98yU1GAD7',
      batchSize: options.batchSize || 50,
      autoAnchor: options.autoAnchor || false,
      ...options
    };

    this._pendingRecords = [];
    this._attestationIndex = new Map(); // attestationId -> record
    this._contentHashIndex = new Map(); // contentHash -> attestationId
    this._batchCounter = 0;
  }

  /**
   * Create a single attestation record
   * @param {Object} params
   * @param {string|Buffer} params.content - Content to attest
   * @param {Object} [params.metadata] - Metadata (title, content_type, tags, source_url, etc.)
   * @returns {AttestationRecord}
   */
  attest({ content, metadata = {} }) {
    const record = new AttestationRecord({ content, metadata });
    
    this._pendingRecords.push(record);
    this._attestationIndex.set(record.attestationId, record);
    this._contentHashIndex.set(record.contentHash, record.attestationId);

    // Auto-batch flush if batch size reached
    if (this._pendingRecords.length >= this.options.batchSize) {
      return this.flush();
    }

    return record;
  }

  /**
   * Batch attest multiple items
   * @param {Array<{content: string|Buffer, metadata: Object}>} items
   * @returns {AttestationRecord[]}
   */
  attestBatch(items) {
    const records = items.map(item => {
      const record = new AttestationRecord({
        content: item.content,
        metadata: item.metadata || {}
      });
      this._attestationIndex.set(record.attestationId, record);
      this._contentHashIndex.set(record.contentHash, record.attestationId);
      return record;
    });

    this._pendingRecords.push(...records);

    if (this._pendingRecords.length >= this.options.batchSize) {
      return this.flush();
    }

    return records;
  }

  /**
   * Flush pending records: build Merkle tree, optionally create BSV anchor
   * @returns {{ records: AttestationRecord[], batchId: string, merkleRoot: string|null, anchorTx: Object|null }}
   */
  flush() {
    if (this._pendingRecords.length === 0) {
      return { records: [], batchId: null, merkleRoot: null, anchorTx: null };
    }

    const records = [...this._pendingRecords];
    this._pendingRecords = [];
    this._batchCounter++;

    // Build Merkle tree from content hashes
    const leaves = records.map(r => r.contentHash);
    const { root: merkleRoot, proofs } = buildMerkleTree(leaves);

    // Attach proofs to records
    records.forEach((record, i) => {
      record.merkleProof = proofs[leaves[i]] || [];
      record.batchId = `batch_${this._batchCounter}`;
      record.merkleRoot = merkleRoot;
    });

    // Create BSV anchor transaction (unsigned hex, ready for signing)
    let anchorTx = null;
    if (this.options.autoAnchor && merkleRoot) {
      anchorTx = buildBatchAnchorTx(merkleRoot, {
        count: records.length,
        batchId: `batch_${this._batchCounter}`
      }, this.options.bsvWallet);
    }

    const batchId = `batch_${this._batchCounter}`;

    return { records, batchId, merkleRoot, anchorTx };
  }

  /**
   * Get attestation record by ID
   * @param {string} attestationId
   * @returns {AttestationRecord|null}
   */
  getById(attestationId) {
    return this._attestationIndex.get(attestationId) || null;
  }

  /**
   * Get attestation ID by content hash
   * @param {string} contentHash
   * @returns {string|null}
   */
  getByContentHash(contentHash) {
    return this._contentHashIndex.get(contentHash) || null;
  }

  /**
   * Verify content matches attestation
   * @param {string} content - Content to verify
   * @param {string} attestationId - Attestation ID
   * @returns {{ verified: boolean, attestationId: string, contentHash: string, matches: boolean }}
   */
  verify(content, attestationId) {
    const record = this.getById(attestationId);
    if (!record) {
      return { verified: false, error: 'Attestation not found', attestationId, contentHash: null, matches: false };
    }

    const computedHash = sha256(content);
    const matches = computedHash === record.contentHash;

    return {
      verified: true,
      attestationId: record.attestationId,
      contentHash: record.contentHash,
      computedHash,
      matches,
      merkleProof: record.merkleProof || [],
      merkleRoot: record.merkleRoot || null,
      status: record.status,
      timestamp: record.timestamp
    };
  }

  /**
   * Get current status
   * @returns {Object}
   */
  status() {
    return {
      pendingCount: this._pendingRecords.length,
      totalAttestations: this._attestationIndex.size,
      batchCount: this._batchCounter,
      bsvWallet: this.options.bsvWallet,
      autoAnchor: this.options.autoAnchor
    };
  }

  /**
   * Create BSV anchor transaction for pending or all records
   * @param {string[]} [attestationIds] - Specific IDs, or all pending if omitted
   * @returns {Object|null}
   */
  createAnchorTx(attestationIds = null) {
    let records;
    if (attestationIds) {
      records = attestationIds
        .map(id => this.getById(id))
        .filter(Boolean);
    } else {
      records = this._pendingRecords.length > 0 ? [...this._pendingRecords] : [];
    }

    if (records.length === 0) return null;

    const leaves = records.map(r => r.contentHash);
    const { root: merkleRoot } = buildMerkleTree(leaves);

    return buildBatchAnchorTx(merkleRoot, {
      count: records.length,
      attestationIds: records.map(r => r.attestationId)
    }, this.options.bsvWallet);
  }
}
