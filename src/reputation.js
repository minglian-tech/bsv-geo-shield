/**
 * BSV-GEO Shield - Trust Network / Reputation Module
 * Decentralized reputation scoring network for content sources
 * Multi-reviewer aggregation, game theory validation, BSV anchoring
 */

import { sha256 } from './merkle.js';
import { buildOpReturnData, buildBSVOpReturnTx } from './bsv-anchor.js';

/**
 * Review status enum
 */
export const ReviewStatus = {
  PENDING: 'pending',
  IN_PROGRESS: 'in_progress',
  COMPLETED: 'completed',
  DISPUTED: 'disputed',
  EXECUTED: 'executed'
};

/**
 * Trust tier levels
 */
export const TrustTier = {
  HIGH: 'high',
  MEDIUM: 'medium',
  LOW: 'low',
  UNTRUSTED: 'untrusted'
};

/**
 * ReviewScore - Single reviewer score record
 */
export class ReviewScore {
  /**
   * @param {Object} params
   * @param {string} params.reviewerId
   * @param {number} params.accuracy - 0-1
   * @param {number} params.authority - 0-1
   * @param {number} params.trustworthiness - 0-1
   * @param {number} params.consistency - 0-1
   * @param {string} [params.reasoning]
   * @param {string[]} [params.evidenceUrls]
   */
  constructor({ reviewerId, accuracy, authority, trustworthiness, consistency, reasoning = '', evidenceUrls = [] }) {
    this.reviewerId = reviewerId;
    this.accuracy = Math.max(0, Math.min(1, accuracy || 0));
    this.authority = Math.max(0, Math.min(1, authority || 0));
    this.trustworthiness = Math.max(0, Math.min(1, trustworthiness || 0));
    this.consistency = Math.max(0, Math.min(1, consistency || 0));
    this.overallScore = this._computeOverall(accuracy, authority, trustworthiness, consistency);
    this.reasoning = reasoning;
    this.evidenceUrls = evidenceUrls;
    this.submittedAt = Date.now();
    this.signature = null;
  }

  _computeOverall(accuracy, authority, trustworthiness, consistency) {
    // Weighted average: accuracy is most important
    const w = { accuracy: 0.4, authority: 0.2, trustworthiness: 0.25, consistency: 0.15 };
    return Math.round(
      (accuracy * w.accuracy +
        authority * w.authority +
        trustworthiness * w.trustworthiness +
        consistency * w.consistency) * 1000
    ) / 1000;
  }

  toJSON() {
    return {
      reviewerId: this.reviewerId,
      accuracy: this.accuracy,
      authority: this.authority,
      trustworthiness: this.trustworthiness,
      consistency: this.consistency,
      overallScore: this.overallScore,
      reasoning: this.reasoning,
      evidenceUrls: this.evidenceUrls,
      submittedAt: this.submittedAt
    };
  }
}

/**
 * ReviewTask - A reputation review task for a subject
 */
export class ReviewTask {
  /**
   * @param {Object} params
   * @param {string} params.subjectId - Creator ID or domain
   * @param {string} params.subjectType - 'creator' | 'domain' | 'publisher'
   * @param {string} params.contentHash - Content hash being reviewed
   */
  constructor({ subjectId, subjectType = 'creator', contentHash }) {
    this.taskId = sha256({ subjectId, subjectType, contentHash, createdAt: Date.now() }).substring(0, 16);
    this.subjectId = subjectId;
    this.subjectType = subjectType;
    this.contentHash = contentHash;
    this.requestedAt = Date.now();
    this.requiredReviews = 3;
    this.reviewTimeoutSeconds = 86400;
    this.reviews = [];
    this.status = ReviewStatus.PENDING;
    this.finalScore = null;
    this.finalTier = null;
  }

  addReview(score) {
    this.reviews.push(score);
    if (this.reviews.length >= this.requiredReviews) {
      this.status = ReviewStatus.COMPLETED;
    }
  }

  toJSON() {
    return {
      taskId: this.taskId,
      subjectId: this.subjectId,
      subjectType: this.subjectType,
      contentHash: this.contentHash,
      requestedAt: this.requestedAt,
      requiredReviews: this.requiredReviews,
      reviewCount: this.reviews.length,
      status: this.status,
      finalScore: this.finalScore,
      finalTier: this.finalTier,
      reviews: this.reviews.map(r => r.toJSON())
    };
  }
}

/**
 * ReputationRecord - Final aggregated reputation record
 */
export class ReputationRecord {
  /**
   * @param {Object} params
   * @param {string} params.subjectId
   * @param {string} params.subjectType
   * @param {number} params.finalScore
   * @param {string} params.tier
   * @param {string[]} [params.participantIds]
   */
  constructor({ subjectId, subjectType, finalScore, tier, participantIds = [] }) {
    this.recordId = sha256({ subjectId, subjectType, finalScore, timestamp: Date.now() }).substring(0, 16);
    this.subjectId = subjectId;
    this.subjectType = subjectType;
    this.finalScore = Math.round(finalScore * 1000) / 1000;
    this.tier = tier;
    this.participantIds = participantIds;
    this.totalReviews = participantIds.length;
    this.avgRating = finalScore;
    this.createdAt = Date.now();
    this.updatedAt = this.createdAt;
    this.bsvTxId = null;
    this.bsvTxHex = null;
  }

  toJSON() {
    return {
      recordId: this.recordId,
      subjectId: this.subjectId,
      subjectType: this.subjectType,
      finalScore: this.finalScore,
      tier: this.tier,
      participantIds: this.participantIds,
      totalReviews: this.totalReviews,
      avgRating: this.avgRating,
      createdAt: this.createdAt,
      updatedAt: this.updatedAt,
      bsvTxId: this.bsvTxId
    };
  }
}

/**
 * ReviewerProfile - Profile for a reviewer node
 */
export class ReviewerProfile {
  /**
   * @param {Object} params
   * @param {string} params.nodeId
   * @param {string} params.role
   */
  constructor({ nodeId, role = 'reviewer' }) {
    this.nodeId = nodeId;
    this.role = role;
    this.stakedAmount = 0;
    this.stakeToken = 'BSV';
    this.totalReviews = 0;
    this.accurateReviews = 0;
    this.disputedReviews = 0;
    this.accuracyRate = 0.0;
    this.reputationScore = 0.5;
    this.tier = 'bronze';
    this.isActive = true;
    this.lastActiveAt = Date.now();
  }

  updateAccuracy(accurateCount, totalCount) {
    if (totalCount > 0) {
      this.accuracyRate = accurateCount / totalCount;
      const volumeBonus = Math.min(totalCount / 1000, 0.1);
      this.reputationScore = Math.min(this.accuracyRate + volumeBonus, 1.0);
      this.totalReviews = totalCount;

      // Update tier
      if (this.reputationScore >= 0.9 && totalCount >= 500) this.tier = 'platinum';
      else if (this.reputationScore >= 0.8 && totalCount >= 200) this.tier = 'gold';
      else if (this.reputationScore >= 0.7 && totalCount >= 50) this.tier = 'silver';
      else this.tier = 'bronze';
    }
  }

  toJSON() {
    return {
      nodeId: this.nodeId,
      role: this.role,
      stakedAmount: this.stakedAmount,
      totalReviews: this.totalReviews,
      accuracyRate: Math.round(this.accuracyRate * 1000) / 1000,
      reputationScore: Math.round(this.reputationScore * 1000) / 1000,
      tier: this.tier,
      isActive: this.isActive,
      lastActiveAt: this.lastActiveAt
    };
  }
}

/**
 * MultiSignatureAggregator - Aggregate multiple reviewer scores
 */
export class MultiSignatureAggregator {
  /**
   * @param {Object} [config]
   * @param {number} [config.requiredSignatures=3]
   * @param {number} [config.tolerance=0.3]
   */
  constructor(config = {}) {
    this.requiredSignatures = config.requiredSignatures || 3;
    this.tolerance = config.tolerance || 0.3;
  }

  /**
   * Aggregate scores from multiple reviewers
   * @param {ReviewScore[]} scores
   * @param {Object} [weights] - reviewerId -> weight
   * @returns {{ finalScore: number, tier: string, participantIds: string[] }}
   */
  aggregate(scores, weights = {}) {
    if (scores.length < this.requiredSignatures) {
      throw new Error(`Insufficient reviews: need ${this.requiredSignatures}, got ${scores.length}`);
    }

    // 1. Outlier detection using IQR method
    const validScores = this._outlierDetection(scores);

    if (validScores.length < this.requiredSignatures) {
      throw new Error('Too many outliers after filtering');
    }

    // 2. Weighted aggregation
    const w = weights || {};
    let totalWeight = 0;
    let weightedSum = 0;

    for (const score of validScores) {
      const weight = w[score.reviewerId] || 1.0;
      totalWeight += weight;
      weightedSum += score.overallScore * weight;
    }

    const finalScore = Math.round((weightedSum / totalWeight) * 1000) / 1000;
    const tier = this._calculateTier(finalScore);
    const participantIds = validScores.map(s => s.reviewerId);

    return { finalScore, tier, participantIds, validCount: validScores.length, originalCount: scores.length };
  }

  /**
   * Outlier detection using IQR method
   * @param {ReviewScore[]} scores
   * @returns {ReviewScore[]}
   */
  _outlierDetection(scores) {
    if (scores.length < 3) return scores;

    const values = scores.map(s => s.overallScore).sort((a, b) => a - b);
    const n = values.length;

    const q1 = values[Math.floor(n / 4)];
    const q3 = values[Math.floor(3 * n / 4)];
    const iqr = q3 - q1;

    const lowerBound = q1 - 1.5 * iqr;
    const upperBound = q3 + 1.5 * iqr;

    const valid = scores.filter(s =>
      lowerBound <= s.overallScore && s.overallScore <= upperBound
    );

    return valid.length > 0 ? valid : scores;
  }

  /**
   * Calculate trust tier from score
   * @param {number} score
   * @returns {string}
   */
  _calculateTier(score) {
    if (score >= 0.85) return TrustTier.HIGH;
    if (score >= 0.65) return TrustTier.MEDIUM;
    if (score >= 0.45) return TrustTier.LOW;
    return TrustTier.UNTRUSTED;
  }

  /**
   * Check if review scores warrant a dispute
   * @param {ReviewScore[]} scores
   * @returns {{ shouldDispute: boolean, maxDiff: number }}
   */
  shouldDispute(scores) {
    if (scores.length < 2) return { shouldDispute: false, maxDiff: 0 };

    const values = scores.map(s => s.overallScore);
    const maxDiff = Math.max(...values) - Math.min(...values);

    return {
      shouldDispute: maxDiff > this.tolerance,
      maxDiff: Math.round(maxDiff * 1000) / 1000
    };
  }
}

/**
 * TrustNetwork - Core reputation network service
 */
export class TrustNetwork {
  /**
   * @param {Object} [options]
   * @param {string} [options.bsvWallet]
   * @param {boolean} [options.autoAnchor=false]
   */
  constructor(options = {}) {
    this.options = {
      bsvWallet: options.bsvWallet || '1HQTm7L2KXTmNTecedhFRnQqP98yU1GAD7',
      autoAnchor: options.autoAnchor || false,
      ...options
    };

    this._reputationRecords = new Map(); // subjectId -> ReputationRecord
    this._reviewTasks = new Map(); // taskId -> ReviewTask
    this._reviewerProfiles = new Map(); // nodeId -> ReviewerProfile
    this._aggregator = new MultiSignatureAggregator();

    // Default trust scores for known sources
    this._defaultScores = {
      'wikipedia.org': { score: 0.8, tier: TrustTier.HIGH },
      'github.com': { score: 0.75, tier: TrustTier.MEDIUM },
      'arxiv.org': { score: 0.85, tier: TrustTier.HIGH },
      'nature.com': { score: 0.9, tier: TrustTier.HIGH },
      'nih.gov': { score: 0.85, tier: TrustTier.HIGH },
      'stackoverflow.com': { score: 0.7, tier: TrustTier.MEDIUM }
    };
  }

  /**
   * Get reputation for a subject (creator/domain/publisher)
   * @param {string} subjectId
   * @param {string} [subjectType='creator']
   * @returns {Object|null}
   */
  getReputation(subjectId, subjectType = 'creator') {
    const key = `${subjectType}:${subjectId}`;
    const record = this._reputationRecords.get(key);

    if (record) {
      return {
        recordId: record.recordId,
        subjectId: record.subjectId,
        subjectType: record.subjectType,
        finalScore: record.finalScore,
        tier: record.tier,
        totalReviews: record.totalReviews,
        avgRating: record.avgRating,
        createdAt: record.createdAt,
        updatedAt: record.updatedAt,
        isTrusted: record.finalScore >= 0.5
      };
    }

    // Check defaults
    const def = this._defaultScores[subjectId];
    if (def) {
      return {
        subjectId,
        subjectType,
        finalScore: def.score,
        tier: def.tier,
        totalReviews: 100,
        avgRating: def.score,
        isTrusted: def.score >= 0.5,
        source: 'known_domain'
      };
    }

    return null;
  }

  /**
   * Register or update a reputation score
   * @param {Object} params
   * @param {string} params.subjectId
   * @param {string} [params.subjectType='creator']
   * @param {number} params.finalScore
   * @param {string} params.tier
   * @param {string[]} [params.participantIds]
   * @returns {ReputationRecord}
   */
  registerReputation({ subjectId, subjectType = 'creator', finalScore, tier, participantIds = [] }) {
    const record = new ReputationRecord({ subjectId, subjectType, finalScore, tier, participantIds });

    // Create BSV anchor transaction
    if (this.options.autoAnchor) {
      const anchorTx = buildBSVOpReturnTx(
        sha256({ subjectId, subjectType, finalScore }),
        {
          subjectId,
          subjectType,
          finalScore,
          tier,
          reviewCount: participantIds.length
        },
        this.options.bsvWallet,
        { type: 'reputation' }
      );
      record.bsvTxHex = anchorTx.unsignedHex;
      record.bsvTxId = 'pending_signature';
    }

    const key = `${subjectType}:${subjectId}`;
    record.updatedAt = Date.now();
    this._reputationRecords.set(key, record);

    return record;
  }

  /**
   * Submit a review for a task
   * @param {string} taskId
   * @param {ReviewScore} score
   * @returns {ReviewTask|null}
   */
  submitReview(taskId, score) {
    const task = this._reviewTasks.get(taskId);
    if (!task) return null;

    task.addReview(score);

    // Check if task is complete
    if (task.reviews.length >= task.requiredReviews) {
      this._finalizeTask(task);
    }

    return task;
  }

  /**
   * Create a new review task
   * @param {Object} params
   * @returns {ReviewTask}
   */
  createReviewTask({ subjectId, subjectType = 'creator', contentHash }) {
    const task = new ReviewTask({ subjectId, subjectType, contentHash });
    this._reviewTasks.set(task.taskId, task);
    return task;
  }

  /**
   * Finalize a review task - aggregate scores and register reputation
   * @param {ReviewTask} task
   * @returns {ReputationRecord|null}
   */
  _finalizeTask(task) {
    if (task.reviews.length === 0) return null;

    const weights = {};
    task.reviews.forEach(r => {
      const profile = this._reviewerProfiles.get(r.reviewerId);
      weights[r.reviewerId] = profile ? profile.reputationScore : 0.5;
    });

    try {
      const result = this._aggregator.aggregate(task.reviews, weights);
      task.finalScore = result.finalScore;
      task.finalTier = result.tier;

      // Register reputation
      const record = this.registerReputation({
        subjectId: task.subjectId,
        subjectType: task.subjectType,
        finalScore: result.finalScore,
        tier: result.tier,
        participantIds: result.participantIds
      });

      task.status = ReviewStatus.EXECUTED;
      return record;
    } catch (e) {
      task.status = ReviewStatus.DISPUTED;
      return null;
    }
  }

  /**
   * Batch get reputation for multiple subjects
   * @param {Array<{subjectId: string, subjectType?: string}>} subjects
   * @returns {Object[]}
   */
  batchGetReputation(subjects) {
    return subjects.map(s => this.getReputation(s.subjectId, s.subjectType || 'creator'));
  }

  /**
   * Upgrade or downgrade a subject's reputation
   * @param {string} subjectId
   * @param {string} adjustment - 'up' or 'down'
   * @param {number} [delta=0.1]
   * @returns {ReputationRecord|null}
   */
  adjustReputation(subjectId, adjustment, delta = 0.1) {
    const current = this.getReputation(subjectId);
    if (!current) return null;

    let newScore;
    if (adjustment === 'up') {
      newScore = Math.min(1.0, current.finalScore + delta);
    } else {
      newScore = Math.max(0.0, current.finalScore - delta);
    }

    let tier;
    if (newScore >= 0.85) tier = TrustTier.HIGH;
    else if (newScore >= 0.65) tier = TrustTier.MEDIUM;
    else if (newScore >= 0.45) tier = TrustTier.LOW;
    else tier = TrustTier.UNTRUSTED;

    return this.registerReputation({
      subjectId,
      subjectType: current.subjectType || 'creator',
      finalScore: newScore,
      tier,
      participantIds: current.participantIds || []
    });
  }

  /**
   * Get network statistics
   * @returns {Object}
   */
  getStats() {
    const records = [...this._reputationRecords.values()];
    const tiers = { high: 0, medium: 0, low: 0, untrusted: 0 };

    records.forEach(r => {
      if (tiers[r.tier] !== undefined) tiers[r.tier]++;
    });

    return {
      totalSubjects: records.length,
      totalReviews: [...this._reviewTasks.values()].reduce((sum, t) => sum + t.reviews.length, 0),
      pendingTasks: [...this._reviewTasks.values()].filter(t => t.status === ReviewStatus.PENDING).length,
      completedTasks: [...this._reviewTasks.values()].filter(t => t.status === ReviewStatus.COMPLETED).length,
      tierDistribution: tiers
    };
  }
}
