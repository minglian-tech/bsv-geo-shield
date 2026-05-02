/**
 * BSV-GEO Shield - RAGShield Verification Engine
 * RAG retrieval verification: attestation check, hash verification, 
 * timestamp anomaly detection, reputation scoring, risk level assessment
 */

import { sha256, verifyMerkleProof } from './merkle.js';

/**
 * Verification status enum
 */
export const VerificationStatus = {
  PASS: 'pass',
  WARN: 'warn',
  FAIL: 'fail',
  SKIP: 'skip',
  PENDING: 'pending'
};

/**
 * Trust level enum
 */
export const TrustLevel = {
  HIGH: 'high',
  MEDIUM: 'medium',
  LOW: 'low',
  UNTRUSTED: 'untrusted',
  UNKNOWN: 'unknown'
};

/**
 * VerificationResult - Result of a single document verification
 */
export class VerificationResult {
  /**
   * @param {Object} params
   * @param {string} params.documentId
   * @param {string} params.status - VerificationStatus value
   * @param {string} params.trustLevel - TrustLevel value
   */
  constructor({ documentId, status = VerificationStatus.PENDING, trustLevel = TrustLevel.UNKNOWN }) {
    this.documentId = documentId;
    this.status = status;
    this.trustLevel = trustLevel;
    this.confidenceScore = 0.0;
    this.errors = [];
    this.warnings = [];
    this.attestationCheck = {};
    this.hashVerification = {};
    this.timestampAnalysis = {};
    this.reputationScore = {};
    this.processingTimeMs = 0;
    this.verifiedAt = null;
  }

  toJSON() {
    return {
      documentId: this.documentId,
      status: this.status,
      trustLevel: this.trustLevel,
      confidenceScore: this.confidenceScore,
      errors: this.errors,
      warnings: this.warnings,
      attestationCheck: this.attestationCheck,
      hashVerification: this.hashVerification,
      timestampAnalysis: this.timestampAnalysis,
      reputationScore: this.reputationScore,
      processingTimeMs: this.processingTimeMs,
      verifiedAt: this.verifiedAt
    };
  }
}

/**
 * RAGDocument - Document retrieved from RAG system for verification
 */
export class RAGDocument {
  /**
   * @param {Object} params
   * @param {string} params.id - Document ID
   * @param {string} params.content - Document text content
   * @param {Object} [params.metadata] - Document metadata
   * @param {string} [params.attestationId] - BSV attestation ID
   * @param {string} [params.contentHash] - Pre-stored content hash
   * @param {number} [params.attestationTimestamp] - Attestation timestamp
   * @param {string} [params.sourceUrl] - Source URL
   * @param {string} [params.sourceDomain] - Source domain
   * @param {string} [params.merkleProof] - Merkle proof for this document
   * @param {string} [params.merkleRoot] - Merkle root (from BSV anchor)
   */
  constructor({
    id,
    content,
    metadata = {},
    attestationId = null,
    contentHash = null,
    attestationTimestamp = null,
    sourceUrl = null,
    sourceDomain = null,
    merkleProof = null,
    merkleRoot = null
  }) {
    this.id = id;
    this.content = content;
    this.metadata = metadata;
    this.attestationId = attestationId;
    this.contentHash = contentHash;
    this.attestationTimestamp = attestationTimestamp;
    this.sourceUrl = sourceUrl;
    this.sourceDomain = sourceDomain || this._extractDomain(sourceUrl);
    this.merkleProof = merkleProof;
    this.merkleRoot = merkleRoot;
    this._verificationResult = null;
  }

  _extractDomain(url) {
    if (!url) return null;
    try {
      const u = new URL(url);
      return u.hostname;
    } catch {
      return null;
    }
  }
}

/**
 * VerificationPolicy - Configuration for verification rules
 */
export class VerificationPolicy {
  /**
   * @param {Object} [config]
   */
  constructor(config = {}) {
    // Attestation check config
    this.requireAttestation = config.requireAttestation ?? true;
    this.minConfirmations = config.minConfirmations ?? 1;
    this.maxAgeDays = config.maxAgeDays ?? 365;

    // Hash verification config
    this.verifyContentHash = config.verifyContentHash ?? true;
    this.hashAlgorithm = config.hashAlgorithm ?? 'sha256';

    // Timestamp check config
    this.checkTimestampAnomaly = config.checkTimestampAnomaly ?? true;
    this.maxFutureOffsetSeconds = config.maxFutureOffsetSeconds ?? 3600;

    // Reputation check config
    this.checkReputation = config.checkReputation ?? true;
    this.minReputationScore = config.minReputationScore ?? 0.5;

    // Confidence weights
    this.weights = config.weights || {
      attestation: 0.4,
      hash: 0.2,
      timestamp: 0.1,
      reputation: 0.3
    };

    // Fallback strategy
    this.fallbackMode = config.fallbackMode || 'filter'; // filter | reduce_weight | flag
    this.lowScoreThreshold = config.lowScoreThreshold ?? 0.3;
    this.rejectThreshold = config.rejectThreshold ?? 0.1;
  }

  static get DEFAULT() {
    return new VerificationPolicy();
  }

  static get STRICT() {
    return new VerificationPolicy({
      requireAttestation: true,
      minConfirmations: 3,
      verifyContentHash: true,
      checkReputation: true,
      minReputationScore: 0.7,
      lowScoreThreshold: 0.5,
      weights: { attestation: 0.5, hash: 0.2, timestamp: 0.1, reputation: 0.2 }
    });
  }

  static get RELAXED() {
    return new VerificationPolicy({
      requireAttestation: false,
      minConfirmations: 0,
      verifyContentHash: false,
      checkReputation: false,
      lowScoreThreshold: 0.1
    });
  }
}

/**
 * AttestationChecker - Check if document has valid BSV attestation
 */
export class AttestationChecker {
  /**
   * @param {Object} [apiClient] - Optional API client for attestation lookup
   */
  constructor(apiClient = null) {
    this.apiClient = apiClient;
    // Local cache: contentHash -> { attestationId, timestamp, confirmations }
    this._cache = new Map();
  }

  /**
   * Check attestation existence for a document
   * @param {RAGDocument} doc
   * @param {AttestationRecord[]|Map} [localRecords] - Local attestation records
   * @returns {Object}
   */
  check(doc, localRecords = null) {
    const startTime = Date.now();
    const result = {
      hasAttestation: false,
      attestationId: doc.attestationId,
      confirmations: 0,
      isValid: false,
      timestamp: null,
      message: '',
      checkTimeMs: 0
    };

    // Try to find attestation by ID or content hash
    let found = null;

    if (doc.attestationId && localRecords) {
      if (localRecords instanceof Map) {
        found = localRecords.get(doc.attestationId);
      } else if (Array.isArray(localRecords)) {
        found = localRecords.find(r => r.attestationId === doc.attestationId);
      }
    }

    // Try by content hash
    if (!found && doc.contentHash && localRecords) {
      if (localRecords instanceof Map) {
        for (const record of localRecords.values()) {
          if (record.contentHash === doc.contentHash) {
            found = record;
            break;
          }
        }
      } else if (Array.isArray(localRecords)) {
        found = localRecords.find(r => r.contentHash === doc.contentHash);
      }
    }

    // Try API client
    if (!found && this.apiClient) {
      found = this._lookupViaApi(doc);
    }

    // Try cache
    if (!found && doc.contentHash) {
      found = this._cache.get(doc.contentHash) || null;
    }

    if (found) {
      result.hasAttestation = true;
      result.attestationId = found.attestationId || found.attestationId;
      result.confirmations = found.confirmations || 1;
      result.timestamp = found.timestamp || found.attestationTimestamp;
      result.isValid = this._validateAttestation(found);
      result.message = result.isValid ? 'Attestation found and valid' : 'Attestation found but invalid';

      // Cache it
      if (doc.contentHash) {
        this._cache.set(doc.contentHash, result);
      }
    } else {
      result.message = 'No attestation found';
    }

    result.checkTimeMs = Date.now() - startTime;
    return result;
  }

  _lookupViaApi(doc) {
    // Placeholder for API lookup
    // In production, this would call the attestation API
    return null;
  }

  _validateAttestation(attestation) {
    if (!attestation) return false;
    const required = ['attestationId', 'timestamp'];
    return required.every(f => attestation[f] || attestation[f === 'attestationId' ? 'attestationId' : 'timestamp']);
  }
}

/**
 * HashVerifier - Verify content hash matches stored hash
 */
export class HashVerifier {
  /**
   * @param {string} [algorithm='sha256']
   */
  constructor(algorithm = 'sha256') {
    this.algorithm = algorithm;
  }

  /**
   * Verify content hash
   * @param {RAGDocument} doc
   * @returns {Object}
   */
  verify(doc) {
    const result = {
      hashMatch: false,
      storedHash: doc.contentHash,
      computedHash: null,
      algorithm: this.algorithm,
      isValid: false,
      message: ''
    };

    // Compute current content hash
    result.computedHash = sha256(doc.content);

    // Compare if stored hash exists
    if (doc.contentHash) {
      result.hashMatch = result.computedHash === doc.contentHash;
      result.isValid = result.hashMatch;
      result.message = result.hashMatch
        ? 'Hash verification passed'
        : 'Hash mismatch - content may have been modified';
    } else {
      result.message = 'No stored hash for comparison';
      // Record current hash for future reference
      doc.contentHash = result.computedHash;
    }

    return result;
  }

  /**
   * Verify Merkle proof
   * @param {RAGDocument} doc
   * @param {string} merkleRoot
   * @returns {Object}
   */
  verifyMerkleProof(doc, merkleRoot) {
    if (!doc.merkleProof || !doc.contentHash) {
      return { verified: false, message: 'Missing proof or content hash' };
    }

    const valid = verifyMerkleProof(doc.contentHash, doc.merkleProof, merkleRoot);
    return {
      verified: valid,
      contentHash: doc.contentHash,
      merkleRoot,
      proofLength: doc.merkleProof.length,
      message: valid ? 'Merkle proof verified' : 'Merkle proof invalid'
    };
  }
}

/**
 * TimestampAnalyzer - Detect timestamp anomalies
 */
export class TimestampAnalyzer {
  /**
   * @param {Object} [config]
   */
  constructor(config = {}) {
    this.maxFutureOffset = config.maxFutureOffsetSeconds || 3600;
    this.maxAgeDays = config.maxAgeDays || 365;
  }

  /**
   * Analyze timestamp for anomalies
   * @param {RAGDocument} doc
   * @param {number} [currentTime] - Current timestamp in ms, defaults to now
   * @returns {Object}
   */
  analyze(doc, currentTime = null) {
    const now = currentTime || Date.now();
    const result = {
      hasTimestamp: false,
      timestamp: doc.attestationTimestamp,
      isAnomaly: false,
      anomalyType: null,
      ageDays: null,
      isValid: true,
      message: ''
    };

    if (!doc.attestationTimestamp) {
      result.message = 'No timestamp available';
      return result;
    }

    result.hasTimestamp = true;

    // Convert to ms if in seconds
    const ts = doc.attestationTimestamp > 1e12
      ? doc.attestationTimestamp
      : doc.attestationTimestamp * 1000;

    const diffMs = now - ts;
    result.ageDays = diffMs / (24 * 3600 * 1000);

    // Detect future timestamp
    const futureOffset = ts - now;
    if (ts > now + this.maxFutureOffset * 1000) {
      result.isAnomaly = true;
      result.anomalyType = 'future';
      result.message = `Timestamp is in the future by ${Math.round(futureOffset / 1000)} seconds`;
      result.isValid = false;
    }
    // Detect too old
    else if (result.ageDays > this.maxAgeDays) {
      result.isAnomaly = true;
      result.anomalyType = 'old';
      result.message = `Data is older than ${this.maxAgeDays} days (${result.ageDays.toFixed(0)} days)`;
      result.isValid = false;
    }
    // Normal
    else {
      result.message = `Timestamp is valid, age: ${result.ageDays.toFixed(1)} days`;
    }

    return result;
  }
}

/**
 * ReputationQuerier - Query reputation scores for data sources
 */
export class ReputationQuerier {
  /**
   * @param {Object} [trustNetworkClient] - Trust network API client
   */
  constructor(trustNetworkClient = null) {
    this.client = trustNetworkClient;
    // Local cache: sourceDomain -> reputation score
    this._cache = new Map();
    // Default scores for known domains
    this._defaultScores = {
      'wikipedia.org': 0.8,
      'github.com': 0.75,
      'arxiv.org': 0.85,
      'nature.com': 0.9,
      'nih.gov': 0.85
    };
  }

  /**
   * Query reputation for a document
   * @param {RAGDocument} doc
   * @returns {Object}
   */
  query(doc) {
    const result = {
      hasReputation: false,
      sourceDomain: doc.sourceDomain,
      creatorId: null,
      reputationScore: 0.0,
      tier: TrustLevel.UNKNOWN,
      totalReviews: 0,
      avgRating: 0.0,
      isTrusted: false,
      message: ''
    };

    const queryId = doc.sourceDomain || doc.metadata?.author || doc.metadata?.creator;
    if (!queryId) {
      result.message = 'No source identifier available';
      return result;
    }

    result.creatorId = queryId;

    // Check local cache
    if (this._cache.has(queryId)) {
      const cached = this._cache.get(queryId);
      result.hasReputation = true;
      result.reputationScore = cached.score;
      result.tier = this._calculateTier(cached.score);
      result.isTrusted = cached.score >= 0.5;
      result.totalReviews = cached.totalReviews || 0;
      result.avgRating = cached.avgRating || 0;
      result.message = `Reputation score: ${cached.score.toFixed(2)} (cached)`;
      return result;
    }

    // Check default scores
    if (this._defaultScores[queryId]) {
      const score = this._defaultScores[queryId];
      result.hasReputation = true;
      result.reputationScore = score;
      result.tier = this._calculateTier(score);
      result.isTrusted = score >= 0.5;
      result.totalReviews = 100; // assumed
      result.avgRating = score;
      result.message = `Reputation score: ${score.toFixed(2)} (known domain)`;
      return result;
    }

    // Try API client
    if (this.client) {
      const apiResult = this._queryApi(queryId);
      if (apiResult) {
        result.hasReputation = true;
        result.reputationScore = apiResult.score;
        result.tier = this._calculateTier(apiResult.score);
        result.isTrusted = apiResult.score >= 0.5;
        result.totalReviews = apiResult.totalReviews || 0;
        result.avgRating = apiResult.avgRating || 0;
        result.message = `Reputation score: ${apiResult.score.toFixed(2)}`;

        // Cache it
        this._cache.set(queryId, result);
        return result;
      }
    }

    // Unknown source
    result.message = 'No reputation data found';
    return result;
  }

  _queryApi(queryId) {
    // Placeholder for API lookup
    return null;
  }

  _calculateTier(score) {
    if (score >= 0.8) return TrustLevel.HIGH;
    if (score >= 0.6) return TrustLevel.MEDIUM;
    if (score >= 0.4) return TrustLevel.LOW;
    return TrustLevel.UNTRUSTED;
  }

  /**
   * Register a reputation score locally
   * @param {string} sourceId
   * @param {number} score
   * @param {Object} [extra]
   */
  registerScore(sourceId, score, extra = {}) {
    this._cache.set(sourceId, { score, ...extra });
  }
}

/**
 * RAGShieldVerifier - Core RAG verification engine
 * Coordinates all verification components
 */
export class RAGShieldVerifier {
  /**
   * @param {Object} [options]
   * @param {VerificationPolicy} [options.policy]
   * @param {AttestationChecker} [options.attestationChecker]
   * @param {HashVerifier} [options.hashVerifier]
   * @param {TimestampAnalyzer} [options.timestampAnalyzer]
   * @param {ReputationQuerier} [options.reputationQuerier]
   * @param {Object} [options.localAttestations] - Local attestation records
   */
  constructor(options = {}) {
    this.policy = options.policy || VerificationPolicy.DEFAULT;
    this.attestationChecker = options.attestationChecker || new AttestationChecker();
    this.hashVerifier = options.hashVerifier || new HashVerifier();
    this.timestampAnalyzer = options.timestampAnalyzer || new TimestampAnalyzer();
    this.reputationQuerier = options.reputationQuerier || new ReputationQuerier();

    // Local attestation records (from DataAttestation)
    this._localAttestations = options.localAttestations || null;

    // Stats
    this._stats = {
      totalVerified: 0,
      passedCount: 0,
      warnedCount: 0,
      failedCount: 0
    };
  }

  /**
   * Set local attestation records
   * @param {DataAttestation|Array|AttestationRecord[]} records
   */
  setAttestations(records) {
    if (!records) return;
    // Support DataAttestation instance, Map, or Array
    if (typeof records.getById === 'function') {
      // DataAttestation instance - wrap its index
      const index = new Map();
      for (const [id, record] of records._attestationIndex) {
        index.set(id, record);
      }
      this._localAttestations = index;
    } else if (records instanceof Map) {
      this._localAttestations = records;
    } else if (Array.isArray(records)) {
      const index = new Map();
      records.forEach(r => index.set(r.attestationId, r));
      this._localAttestations = index;
    }
  }

  /**
   * Verify a single document
   * @param {RAGDocument} doc
   * @returns {VerificationResult}
   */
  verify(doc) {
    const startTime = Date.now();
    const result = new VerificationResult({ documentId: doc.id });

    // 1. Attestation existence check
    if (this.policy.requireAttestation) {
      result.attestationCheck = this.attestationChecker.check(doc, this._localAttestations);
    } else {
      result.attestationCheck = { skipped: true };
    }

    // 2. Hash verification
    if (this.policy.verifyContentHash) {
      result.hashVerification = this.hashVerifier.verify(doc);

      // Also verify Merkle proof if available
      if (doc.merkleProof && doc.merkleRoot) {
        result.hashVerification.merkleProofVerified = this.hashVerifier.verifyMerkleProof(doc, doc.merkleRoot);
      }
    } else {
      result.hashVerification = { skipped: true };
    }

    // 3. Timestamp anomaly detection
    if (this.policy.checkTimestampAnomaly) {
      result.timestampAnalysis = this.timestampAnalyzer.analyze(doc);
    } else {
      result.timestampAnalysis = { skipped: true };
    }

    // 4. Reputation score query
    if (this.policy.checkReputation) {
      result.reputationScore = this.reputationQuerier.query(doc);
    } else {
      result.reputationScore = { skipped: true };
    }

    // 5. Calculate confidence score
    result.confidenceScore = this._calculateConfidence(result);

    // 6. Determine status and trust level
    const { status, trustLevel } = this._determineStatus(result);
    result.status = status;
    result.trustLevel = trustLevel;

    // 7. Collect errors and warnings
    this._collectMessages(result);

    result.processingTimeMs = Date.now() - startTime;
    result.verifiedAt = new Date().toISOString();

    // Update stats
    this._updateStats(result.status);

    doc._verificationResult = result;
    return result;
  }

  /**
   * Verify multiple documents
   * @param {RAGDocument[]} documents
   * @param {boolean} [parallel=true] - Whether to verify in parallel (sync for now)
   * @returns {VerificationResult[]}
   */
  verifyDocuments(documents, parallel = true) {
    return documents.map(doc => this.verify(doc));
  }

  /**
   * Apply fallback strategy based on verification results
   * @param {RAGDocument[]} documents
   * @param {VerificationResult[]} results
   * @returns {{ allowed: Array<{doc: RAGDocument, result: VerificationResult}>, rejected: Array }}
   */
  applyFallback(documents, results) {
    const allowed = [];
    const rejected = [];

    for (let i = 0; i < documents.length; i++) {
      const doc = documents[i];
      const res = results[i];

      if (res.status === VerificationStatus.FAIL) {
        if (this.policy.fallbackMode === 'filter') {
          rejected.push({ doc, result: res });
          continue;
        } else if (this.policy.fallbackMode === 'reduce_weight') {
          doc.metadata = { ...doc.metadata, _weight: res.confidenceScore * 0.1 };
        }
      }

      if (res.confidenceScore < this.policy.rejectThreshold) {
        if (this.policy.fallbackMode === 'filter') {
          rejected.push({ doc, result: res });
          continue;
        }
      }

      if (res.confidenceScore < this.policy.lowScoreThreshold) {
        if (this.policy.fallbackMode === 'reduce_weight') {
          doc.metadata = { ...doc.metadata, _weight: res.confidenceScore };
        } else if (this.policy.fallbackMode === 'flag') {
          doc.metadata = { ...doc.metadata, _lowConfidence: true };
        }
      }

      allowed.push({ doc, result: res });
    }

    return { allowed, rejected };
  }

  _calculateConfidence(result) {
    const w = this.policy.weights;
    let totalScore = 0.0;
    let totalWeight = 0.0;

    // Attestation check
    if (!result.attestationCheck.skipped) {
      const attestScore = result.attestationCheck.isValid ? 1.0 : 0.0;
      totalScore += attestScore * w.attestation;
      totalWeight += w.attestation;
    }

    // Hash verification
    if (!result.hashVerification.skipped) {
      const hashScore = result.hashVerification.hashMatch ? 1.0 : 0.0;
      totalScore += hashScore * w.hash;
      totalWeight += w.hash;
    }

    // Timestamp analysis
    if (!result.timestampAnalysis.skipped) {
      let tsScore = result.timestampAnalysis.hasTimestamp ? 0.5 : 0.0;
      if (result.timestampAnalysis.isAnomaly) tsScore = 0.0;
      totalScore += tsScore * w.timestamp;
      totalWeight += w.timestamp;
    }

    // Reputation score
    if (!result.reputationScore.skipped) {
      totalScore += result.reputationScore.reputationScore * w.reputation;
      totalWeight += w.reputation;
    }

    if (totalWeight > 0) {
      return Math.round((totalScore / totalWeight) * 1000) / 1000;
    }
    return 0.5;
  }

  _determineStatus(result) {
    const score = result.confidenceScore;
    let status, trustLevel;

    if (score >= this.policy.lowScoreThreshold) {
      if (score >= 0.7) {
        status = VerificationStatus.PASS;
        trustLevel = TrustLevel.HIGH;
      } else if (score >= 0.5) {
        status = VerificationStatus.WARN;
        trustLevel = TrustLevel.MEDIUM;
      } else {
        status = VerificationStatus.WARN;
        trustLevel = TrustLevel.LOW;
      }
    } else {
      status = VerificationStatus.FAIL;
      trustLevel = TrustLevel.UNTRUSTED;
    }

    return { status, trustLevel };
  }

  _collectMessages(result) {
    // Attestation check
    const ac = result.attestationCheck;
    if (ac.message && !ac.isValid) {
      result.errors.push(ac.message);
    }
    if (ac.confirmations !== undefined && ac.confirmations < this.policy.minConfirmations) {
      result.warnings.push(`Low confirmations: ${ac.confirmations}`);
    }

    // Hash verification
    if (result.hashVerification.message && !result.hashVerification.hashMatch) {
      result.errors.push(result.hashVerification.message);
    }

    // Timestamp
    if (result.timestampAnalysis.isAnomaly) {
      result.errors.push(result.timestampAnalysis.message);
    }

    // Reputation
    const rep = result.reputationScore;
    if (rep.reputationScore < this.policy.minReputationScore) {
      result.warnings.push(`Low reputation score: ${rep.reputationScore.toFixed(2)}`);
    }
  }

  _updateStats(status) {
    this._stats.totalVerified++;
    if (status === VerificationStatus.PASS) this._stats.passedCount++;
    else if (status === VerificationStatus.WARN) this._stats.warnedCount++;
    else if (status === VerificationStatus.FAIL) this._stats.failedCount++;
  }

  /**
   * Get verification stats
   * @returns {Object}
   */
  getStats() {
    return {
      ...this._stats,
      passRate: this._stats.totalVerified > 0
        ? (this._stats.passedCount / this._stats.totalVerified).toFixed(3)
        : 0
    };
  }
}
