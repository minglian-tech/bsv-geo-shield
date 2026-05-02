/**
 * BSV-GEO Shield - Main Entry
 * BSV-powered GEO poisoning defense for AI — data attestation, RAG verification, trust network
 * 
 * Architecture:
 * ┌──────────────┐    ┌───────────────┐    ┌─────────────────┐    ┌──────────────┐
 * │ Data Source  │───▶│ DataAttestation│───▶│ Merkle Aggregation│───▶│ BSV Anchor  │
 * │ (content)    │    │ (hash & index) │    │ (batch root)    │    │ (OP_RETURN) │
 * └──────────────┘    └───────────────┘    └─────────────────┘    └──────────────┘
 *                                                                                  
 * ┌──────────────┐    ┌───────────────┐    ┌─────────────────┐    ┌──────────────┐
 * │ RAG Retrieval│───▶│RAGShieldVerify│───▶│ TrustNetwork    │───▶│ LLM Generation│
 * │ (documents)  │    │ (attest+hash+ │    │ (reputation     │    │ (filtered    │
 * │              │    │  timestamp+   │    │  scoring)       │    │  context)    │
 * │              │    │  reputation)  │    │                 │    │              │
 * └──────────────┘    └───────────────┘    └─────────────────┘    └──────────────┘
 */

export { sha256, buildMerkleTree, verifyMerkleProof, verifyMerkleItem } from './merkle.js';
export { buildOpReturnData, buildBSVOpReturnTx, buildBatchAnchorTx, BSV_ANCHOR_PROTOCOL, BSV_ANCHOR_VERSION, BSV_OP_ATTEST, BSV_OP_UPDATE } from './bsv-anchor.js';
export { AttestationRecord, DataAttestation } from './attester.js';
export {
  VerificationStatus,
  TrustLevel,
  VerificationResult,
  RAGDocument,
  VerificationPolicy,
  AttestationChecker,
  HashVerifier,
  TimestampAnalyzer,
  ReputationQuerier,
  RAGShieldVerifier
} from './verifier.js';
export {
  ReviewStatus,
  TrustTier,
  ReviewScore,
  ReviewTask,
  ReputationRecord,
  ReviewerProfile,
  MultiSignatureAggregator,
  TrustNetwork
} from './reputation.js';

import { DataAttestation } from './attester.js';
import { RAGShieldVerifier, VerificationPolicy, RAGDocument } from './verifier.js';
import { TrustNetwork } from './reputation.js';

/**
 * GEOShield - Main unified class for GEO poisoning defense
 * Combines attestation, verification, and reputation in one interface
 */
export class GEOShield {
  /**
   * @param {Object} [options]
   * @param {string} [options.bsvWallet]
   * @param {VerificationPolicy} [options.policy]
   * @param {Object} [options.attestationOptions]
   * @param {Object} [options.trustNetworkOptions]
   */
  constructor(options = {}) {
    this.options = {
      bsvWallet: options.bsvWallet || '1HQTm7L2KXTmNTecedhFRnQqP98yU1GAD7',
      ...options
    };

    // Initialize core modules
    this.attestation = new DataAttestation({
      bsvWallet: this.options.bsvWallet,
      ...options.attestationOptions
    });

    this.verifier = new RAGShieldVerifier({
      policy: options.policy || VerificationPolicy.DEFAULT
    });

    this.trustNetwork = new TrustNetwork({
      bsvWallet: this.options.bsvWallet,
      ...options.trustNetworkOptions
    });

    // Connect verifier to attestation records
    this.verifier.setAttestations(this.attestation);
  }

  /**
   * Attest content data for GEO poisoning defense
   * @param {Object} params
   * @param {string|Buffer} params.content
   * @param {Object} [params.metadata]
   * @returns {Object} Attestation record with BSV anchor transaction
   */
  attest({ content, metadata = {} }) {
    const record = this.attestation.attest({ content, metadata });
    return {
      ...record.toJSON(),
      bsvAnchorTx: record.bsvTxHex ? {
        unsignedHex: record.bsvTxHex,
        status: 'pending_signature'
      } : null
    };
  }

  /**
   * Batch attest multiple content items
   * @param {Array<{content: string|Buffer, metadata: Object}>} items
   * @returns {Object} Batch result with Merkle root and anchor transaction
   */
  attestBatch(items) {
    const records = this.attestation.attestBatch(items);
    const flushResult = this.attestation.flush();

    return {
      batchId: flushResult.batchId,
      merkleRoot: flushResult.merkleRoot,
      recordCount: records.length,
      records: records.map(r => ({
        attestationId: r.attestationId,
        contentHash: r.contentHash,
        timestamp: r.timestamp
      })),
      bsvAnchorTx: flushResult.anchorTx ? {
        unsignedHex: flushResult.anchorTx.unsignedHex,
        payload: flushResult.anchorTx.payload,
        status: 'pending_signature'
      } : null
    };
  }

  /**
   * Verify RAG-retrieved documents for GEO poisoning
   * @param {Array<Object>} documents - Array of { id, content, metadata }
   * @returns {{ results: Array, allowed: Array, rejected: Array, stats: Object }}
   */
  verify(documents) {
    const ragDocs = documents.map(d => new RAGDocument(d));
    const results = this.verifier.verifyDocuments(ragDocs);
    const { allowed, rejected } = this.verifier.applyFallback(ragDocs, results);

    return {
      results: results.map(r => r.toJSON()),
      allowed: allowed.map(a => ({ doc: a.doc, result: a.result.toJSON() })),
      rejected: rejected.map(r => ({ doc: r.doc.id, reason: r.result.status })),
      stats: this.verifier.getStats()
    };
  }

  /**
   * Get reputation for a content source
   * @param {string} subjectId - Creator ID or domain
   * @param {string} [subjectType]
   * @returns {Object|null}
   */
  getReputation(subjectId, subjectType = 'creator') {
    return this.trustNetwork.getReputation(subjectId, subjectType);
  }

  /**
   * Register a reputation score
   * @param {Object} params
   * @returns {Object}
   */
  registerReputation(params) {
    return this.trustNetwork.registerReputation(params).toJSON();
  }

  /**
   * Get system status
   * @returns {Object}
   */
  status() {
    return {
      attestation: this.attestation.status(),
      verifier: this.verifier.getStats(),
      trustNetwork: this.trustNetwork.getStats(),
      bsvWallet: this.options.bsvWallet
    };
  }

  /**
   * Get current verification policy
   * @returns {VerificationPolicy}
   */
  getPolicy() {
    return this.verifier.policy;
  }

  /**
   * Update verification policy
   * @param {VerificationPolicy|Object} policy
   */
  setPolicy(policy) {
    if (policy instanceof VerificationPolicy) {
      this.verifier.policy = policy;
    } else {
      this.verifier.policy = new VerificationPolicy(policy);
    }
  }
}

/**
 * Create a GEOShield instance with default settings
 * @param {Object} [options]
 * @returns {GEOShield}
 */
export function createGEOShield(options) {
  return new GEOShield(options);
}
