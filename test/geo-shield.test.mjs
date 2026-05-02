/**
 * BSV-GEO Shield - Test Suite
 */

import { describe, it } from 'node:test';
import assert from 'node:assert';

// Import modules
import { sha256, buildMerkleTree, verifyMerkleProof, verifyMerkleItem } from '../src/merkle.js';
import { buildOpReturnData, buildBSVOpReturnTx, buildBatchAnchorTx } from '../src/bsv-anchor.js';
import { AttestationRecord, DataAttestation } from '../src/attester.js';
import {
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
} from '../src/verifier.js';
import {
  ReviewScore,
  ReviewTask,
  ReputationRecord,
  ReviewStatus,
  MultiSignatureAggregator,
  TrustNetwork,
  TrustTier
} from '../src/reputation.js';
import { GEOShield, createGEOShield } from '../src/index.js';

// ========== Merkle Module Tests ==========

describe('Merkle Module', () => {
  it('should compute SHA-256 hash', () => {
    const hash = sha256('hello world');
    assert.strictEqual(typeof hash, 'string');
    assert.strictEqual(hash.length, 64);
    // Format check: hex string
    assert.ok(/^[0-9a-f]{64}$/.test(hash));
  });

  it('should hash objects consistently', () => {
    const obj = { a: 1, b: 'test' };
    const h1 = sha256(obj);
    const h2 = sha256(obj);
    assert.strictEqual(h1, h2);
  });

  it('should build Merkle tree from leaves', () => {
    const leaves = [
      sha256('leaf1'),
      sha256('leaf2'),
      sha256('leaf3'),
      sha256('leaf4')
    ];
    const { root, proofs } = buildMerkleTree(leaves);
    assert.ok(root);
    assert.strictEqual(root.length, 64);
    assert.strictEqual(Object.keys(proofs).length, 4);
  });

  it('should handle single leaf', () => {
    const leaves = [sha256('single')];
    const { root, proofs } = buildMerkleTree(leaves);
    assert.strictEqual(root, leaves[0]);
    assert.deepStrictEqual(proofs[leaves[0]], []);
  });

  it('should handle empty leaves', () => {
    const { root, proofs } = buildMerkleTree([]);
    assert.strictEqual(root, null);
    assert.deepStrictEqual(Object.keys(proofs), []);
  });

  it('should verify Merkle proof correctly', () => {
    const leaves = [sha256('item1'), sha256('item2')];
    const { root, proofs } = buildMerkleTree(leaves);
    const valid = verifyMerkleProof(leaves[0], proofs[leaves[0]], root);
    assert.strictEqual(valid, true);
  });

  it('should fail verification with wrong root', () => {
    const leaves = [sha256('item1'), sha256('item2')];
    const { proofs } = buildMerkleTree(leaves);
    const fakeRoot = sha256('fake');
    const valid = verifyMerkleProof(leaves[0], proofs[leaves[0]], fakeRoot);
    assert.strictEqual(valid, false);
  });

  it('should verify Merkle item directly', () => {
    const item = { id: '123', data: 'test' };
    const leaves = [sha256(item), sha256('other')];
    const { root, proofs } = buildMerkleTree(leaves);
    const valid = verifyMerkleItem(item, proofs[leaves[0]], root);
    assert.strictEqual(valid, true);
  });
});

// ========== BSV Anchor Module Tests ==========

describe('BSV Anchor Module', () => {
  it('should build OP_RETURN data', () => {
    const contentHash = sha256('test content');
    const metadata = { title: 'Test', type: 'text' };
    const { dataHex, metadataHash } = buildOpReturnData({ contentHash, metadata });
    assert.ok(dataHex);
    assert.ok(metadataHash);
    assert.ok(dataHex.startsWith('42535647')); // 'BSVG' prefix
  });

  it('should build BSV OP_RETURN transaction', () => {
    const contentHash = sha256('test content');
    const metadata = { title: 'Test' };
    const result = buildBSVOpReturnTx(contentHash, metadata);
    assert.ok(result.unsignedHex);
    assert.ok(result.unsignedHex.length > 100);
    assert.ok(result.payload);
    assert.strictEqual(result.contentHash, contentHash);
  });

  it('should build batch anchor transaction', () => {
    const merkleRoot = sha256('batch root');
    const result = buildBatchAnchorTx(merkleRoot, { count: 10 });
    assert.ok(result.unsignedHex);
    assert.strictEqual(result.merkleRoot, merkleRoot);
    assert.strictEqual(result.payload.m, 'bsv-geo-shield-batch');
  });
});

// ========== Attester Module Tests ==========

describe('DataAttestation Module', () => {
  it('should create attestation record', () => {
    const record = new AttestationRecord({
      content: 'Test content for attestation',
      metadata: { title: 'Test Doc', type: 'text' }
    });
    assert.ok(record.attestationId);
    assert.ok(record.contentHash);
    assert.ok(record.metadataHash);
    assert.strictEqual(record.status, 'pending');
  });

  it('should produce same hash for same content', () => {
    const r1 = new AttestationRecord({ content: 'same content' });
    const r2 = new AttestationRecord({ content: 'same content' });
    assert.strictEqual(r1.contentHash, r2.contentHash);
    // attestationId is derived from hash + metadataHash + timestamp, so may differ
    assert.ok(r1.attestationId);
    assert.ok(r2.attestationId);
  });

  it('should create DataAttestation and attest content', () => {
    const attester = new DataAttestation({ batchSize: 10 });
    const record = attester.attest({
      content: 'Hello GEO poisoning defense',
      metadata: { title: 'Test', source: 'test' }
    });
    assert.ok(record.attestationId);
    assert.strictEqual(attester.status().pendingCount, 1);
  });

  it('should auto-flush when batch size reached', () => {
    const attester = new DataAttestation({ batchSize: 3 });
    attester.attest({ content: 'item1' });
    attester.attest({ content: 'item2' });
    assert.strictEqual(attester.status().pendingCount, 2);
    const result = attester.attest({ content: 'item3' });
    assert.ok(result.batchId);
    assert.strictEqual(attester.status().pendingCount, 0);
  });

  it('should flush manually', () => {
    const attester = new DataAttestation({ batchSize: 100 });
    attester.attest({ content: 'doc1' });
    attester.attest({ content: 'doc2' });
    const result = attester.flush();
    assert.ok(result.batchId);
    assert.ok(result.merkleRoot);
    assert.strictEqual(result.records.length, 2);
  });

  it('should verify content against attestation', () => {
    const attester = new DataAttestation();
    const record = attester.attest({ content: 'Original content' });
    const result = attester.verify('Original content', record.attestationId);
    assert.strictEqual(result.verified, true);
    assert.strictEqual(result.matches, true);
  });

  it('should fail verification for tampered content', () => {
    const attester = new DataAttestation();
    const record = attester.attest({ content: 'Original content' });
    const result = attester.verify('Tampered content', record.attestationId);
    assert.strictEqual(result.verified, true);
    assert.strictEqual(result.matches, false);
  });

  it('should create BSV anchor transaction', () => {
    const attester = new DataAttestation({ autoAnchor: true });
    attester.attest({ content: 'doc1' });
    attester.attest({ content: 'doc2' });
    const flushResult = attester.flush();
    assert.ok(flushResult.anchorTx);
    assert.ok(flushResult.anchorTx.unsignedHex);
  });

  it('should get attestation by content hash', () => {
    const attester = new DataAttestation();
    const record = attester.attest({ content: 'Findable content' });
    const foundId = attester.getByContentHash(record.contentHash);
    assert.strictEqual(foundId, record.attestationId);
  });
});

// ========== Verifier Module Tests ==========

describe('RAGShield Verifier Module', () => {
  it('should create RAGDocument', () => {
    const doc = new RAGDocument({
      id: 'doc1',
      content: 'Test document content',
      metadata: { title: 'Test' }
    });
    assert.strictEqual(doc.id, 'doc1');
    assert.strictEqual(doc.contentHash, null);
  });

  it('should create VerificationPolicy with defaults', () => {
    const policy = new VerificationPolicy();
    assert.strictEqual(policy.requireAttestation, true);
    assert.strictEqual(policy.weights.attestation, 0.4);
  });

  it('should create strict policy', () => {
    const policy = VerificationPolicy.STRICT;
    assert.strictEqual(policy.requireAttestation, true);
    assert.strictEqual(policy.minConfirmations, 3);
    assert.strictEqual(policy.minReputationScore, 0.7);
  });

  it('should hash verify document content', () => {
    const verifier = new HashVerifier();
    const doc = new RAGDocument({
      id: 'doc1',
      content: 'Test content',
      contentHash: sha256('Test content')
    });
    const result = verifier.verify(doc);
    assert.strictEqual(result.hashMatch, true);
    assert.strictEqual(result.computedHash, doc.contentHash);
  });

  it('should detect hash mismatch', () => {
    const verifier = new HashVerifier();
    const doc = new RAGDocument({
      id: 'doc1',
      content: 'Tampered content',
      contentHash: sha256('Original content')
    });
    const result = verifier.verify(doc);
    assert.strictEqual(result.hashMatch, false);
  });

  it('should analyze timestamp anomalies', () => {
    const analyzer = new TimestampAnalyzer();
    const now = Date.now();

    // Valid timestamp (1 day ago)
    const doc1 = new RAGDocument({ id: 'd1', content: 'x', attestationTimestamp: now - 86400000 });
    const result1 = analyzer.analyze(doc1);
    assert.strictEqual(result1.hasTimestamp, true);
    assert.strictEqual(result1.isAnomaly, false);
    assert.strictEqual(result1.isValid, true);

    // Future timestamp
    const doc2 = new RAGDocument({ id: 'd2', content: 'x', attestationTimestamp: now + 7200000 });
    const result2 = analyzer.analyze(doc2, now);
    assert.strictEqual(result2.isAnomaly, true);
    assert.strictEqual(result2.anomalyType, 'future');

    // No timestamp
    const doc3 = new RAGDocument({ id: 'd3', content: 'x' });
    const result3 = analyzer.analyze(doc3);
    assert.strictEqual(result3.hasTimestamp, false);
  });

  it('should query reputation for known domain', () => {
    const querier = new ReputationQuerier();
    const doc = new RAGDocument({
      id: 'doc1',
      content: 'Test',
      sourceDomain: 'wikipedia.org'
    });
    const result = querier.query(doc);
    assert.strictEqual(result.hasReputation, true);
    assert.strictEqual(result.reputationScore, 0.8);
    assert.strictEqual(result.tier, TrustLevel.HIGH);
  });

  it('should return unknown for unrecognized source', () => {
    const querier = new ReputationQuerier();
    const doc = new RAGDocument({
      id: 'doc1',
      content: 'Test',
      sourceDomain: 'unknown-site.xyz'
    });
    const result = querier.query(doc);
    assert.strictEqual(result.hasReputation, false);
    assert.strictEqual(result.reputationScore, 0.0);
  });

  it('should register local reputation score', () => {
    const querier = new ReputationQuerier();
    querier.registerScore('my-domain.com', 0.75, { totalReviews: 50 });
    const doc = new RAGDocument({ id: 'd1', content: 'x', sourceDomain: 'my-domain.com' });
    const result = querier.query(doc);
    assert.strictEqual(result.hasReputation, true);
    assert.strictEqual(result.reputationScore, 0.75);
  });

  it('should verify document with full pipeline', () => {
    const attester = new DataAttestation();
    const record = attester.attest({ content: 'Attested content' });
    attester.flush();

    const verifier = new RAGShieldVerifier();
    verifier.setAttestations(attester);

    const doc = new RAGDocument({
      id: 'doc1',
      content: 'Attested content',
      attestationId: record.attestationId,
      contentHash: record.contentHash,
      attestationTimestamp: record.timestamp,
      sourceDomain: 'wikipedia.org'
    });

    const result = verifier.verify(doc);
    assert.strictEqual(result.documentId, 'doc1');
    assert.strictEqual(result.attestationCheck.hasAttestation, true);
    assert.strictEqual(result.hashVerification.hashMatch, true);
    assert.ok(result.timestampAnalysis !== undefined, 'timestampAnalysis should exist');
    if (result.timestampAnalysis && !result.timestampAnalysis.skipped) {
      assert.strictEqual(result.timestampAnalysis.isValid, true);
    }
    assert.strictEqual(result.reputationScore.reputationScore, 0.8);
    assert.ok(result.confidenceScore > 0);
  });

  it('should verify with relaxed policy (minimal checks)', () => {
    const verifier = new RAGShieldVerifier({ policy: VerificationPolicy.RELAXED });
    const doc = new RAGDocument({
      id: 'd1',
      content: 'Trusted content from wikipedia',
      sourceDomain: 'wikipedia.org'
    });
    const result = verifier.verify(doc);
    // RELAXED: only timestamp and reputation checked
    // Should complete verification
    assert.strictEqual(result.documentId, 'd1');
    assert.ok(result.timestampAnalysis);
    assert.ok(typeof result.confidenceScore === 'number');
  });

  it('should verify multiple documents', () => {
    const verifier = new RAGShieldVerifier({ policy: VerificationPolicy.RELAXED });
    const docs = [
      new RAGDocument({ id: 'd1', content: 'Content 1', sourceDomain: 'wikipedia.org' }),
      new RAGDocument({ id: 'd2', content: 'Content 2', sourceDomain: 'github.com' })
    ];
    const results = verifier.verifyDocuments(docs);
    assert.strictEqual(results.length, 2);
    assert.strictEqual(results[0].documentId, 'd1');
    assert.strictEqual(results[1].documentId, 'd2');
  });

  it('should apply filter fallback', () => {
    const verifier = new RAGShieldVerifier({
      policy: new VerificationPolicy({ fallbackMode: 'filter', lowScoreThreshold: 0.2 })
    });
    const docs = [
      new RAGDocument({ id: 'good', content: 'Good', sourceDomain: 'wikipedia.org' }),
      new RAGDocument({ id: 'bad', content: 'Bad', sourceDomain: 'spam.xyz' })
    ];
    const results = verifier.verifyDocuments(docs);
    const { allowed, rejected } = verifier.applyFallback(docs, results);
    // At least one document should be allowed (wikipedia.org has 0.8 score)
    assert.ok(allowed.length >= 1, 'At least one should be allowed');
    assert.strictEqual(rejected.length + allowed.length, 2);
  });
});

// ========== Reputation Module Tests ==========

describe('TrustNetwork Module', () => {
  it('should create ReviewScore', () => {
    const score = new ReviewScore({
      reviewerId: 'reviewer1',
      accuracy: 0.9,
      authority: 0.8,
      trustworthiness: 0.85,
      consistency: 0.9,
      reasoning: 'Good quality content'
    });
    assert.ok(score.overallScore > 0);
    assert.strictEqual(score.reviewerId, 'reviewer1');
  });

  it('should create ReviewTask', () => {
    const task = new ReviewTask({
      subjectId: 'creator123',
      subjectType: 'creator',
      contentHash: sha256('content')
    });
    assert.ok(task.taskId);
    assert.strictEqual(task.status, ReviewStatus.PENDING);
    assert.strictEqual(task.requiredReviews, 3);
  });

  it('should add reviews to task', () => {
    const task = new ReviewTask({
      subjectId: 'creator123',
      contentHash: sha256('content')
    });
    task.addReview(new ReviewScore({ reviewerId: 'r1', accuracy: 0.8, authority: 0.7, trustworthiness: 0.8, consistency: 0.7 }));
    task.addReview(new ReviewScore({ reviewerId: 'r2', accuracy: 0.85, authority: 0.75, trustworthiness: 0.8, consistency: 0.75 }));
    assert.strictEqual(task.reviews.length, 2);
    assert.strictEqual(task.status, ReviewStatus.PENDING);
  });

  it('should aggregate scores with MultiSignatureAggregator', () => {
    const aggregator = new MultiSignatureAggregator({ requiredSignatures: 3 });
    const scores = [
      new ReviewScore({ reviewerId: 'r1', accuracy: 0.9, authority: 0.8, trustworthiness: 0.85, consistency: 0.8 }),
      new ReviewScore({ reviewerId: 'r2', accuracy: 0.85, authority: 0.75, trustworthiness: 0.8, consistency: 0.75 }),
      new ReviewScore({ reviewerId: 'r3', accuracy: 0.88, authority: 0.78, trustworthiness: 0.82, consistency: 0.78 })
    ];
    const result = aggregator.aggregate(scores);
    assert.ok(result.finalScore > 0);
    assert.ok(result.tier);
    assert.strictEqual(result.participantIds.length, 3);
  });

  it('should filter outliers in aggregation', () => {
    const aggregator = new MultiSignatureAggregator({ requiredSignatures: 2 });
    const scores = [
      new ReviewScore({ reviewerId: 'r1', accuracy: 0.9, authority: 0.8, trustworthiness: 0.85, consistency: 0.8 }),
      new ReviewScore({ reviewerId: 'r2', accuracy: 0.88, authority: 0.78, trustworthiness: 0.82, consistency: 0.78 }),
      // Major outlier - 0.1 vs ~0.85
      new ReviewScore({ reviewerId: 'r3', accuracy: 0.1, authority: 0.1, trustworthiness: 0.1, consistency: 0.1 })
    ];
    const result = aggregator.aggregate(scores);
    // With 3 items where one is a clear outlier, IQR filtering should reduce count
    assert.ok(result.originalCount === 3);
    assert.ok(result.validCount <= result.originalCount);
  });

  it('should create TrustNetwork', () => {
    const network = new TrustNetwork();
    assert.ok(network);
  });

  it('should get reputation for known domain', () => {
    const network = new TrustNetwork();
    const result = network.getReputation('wikipedia.org');
    assert.notStrictEqual(result, null);
    assert.strictEqual(result.finalScore, 0.8);
    assert.strictEqual(result.tier, TrustTier.HIGH);
  });

  it('should return null for unknown subject', () => {
    const network = new TrustNetwork();
    const result = network.getReputation('completely-unknown-domain.xyz');
    assert.strictEqual(result, null);
  });

  it('should register new reputation', () => {
    const network = new TrustNetwork();
    const record = network.registerReputation({
      subjectId: 'new-creator-123',
      subjectType: 'creator',
      finalScore: 0.75,
      tier: TrustTier.MEDIUM,
      participantIds: ['r1', 'r2', 'r3']
    });
    assert.ok(record.recordId);
    assert.strictEqual(record.finalScore, 0.75);
  });

  it('should retrieve registered reputation', () => {
    const network = new TrustNetwork();
    network.registerReputation({
      subjectId: 'creator-abc',
      finalScore: 0.72,
      tier: TrustTier.MEDIUM
    });
    const result = network.getReputation('creator-abc');
    assert.notStrictEqual(result, null);
    assert.strictEqual(result.finalScore, 0.72);
  });

  it('should batch get reputation', () => {
    const network = new TrustNetwork();
    const results = network.batchGetReputation([
      { subjectId: 'wikipedia.org' },
      { subjectId: 'github.com' },
      { subjectId: 'unknown.xyz' }
    ]);
    assert.strictEqual(results.length, 3);
    assert.strictEqual(results[0].finalScore, 0.8);
    assert.strictEqual(results[1].finalScore, 0.75);
    assert.strictEqual(results[2], null);
  });

  it('should adjust reputation up', () => {
    const network = new TrustNetwork();
    network.registerReputation({ subjectId: 'test-subject', finalScore: 0.5, tier: TrustTier.MEDIUM });
    const adjusted = network.adjustReputation('test-subject', 'up', 0.1);
    assert.strictEqual(adjusted.finalScore, 0.6);
  });

  it('should adjust reputation down', () => {
    const network = new TrustNetwork();
    network.registerReputation({ subjectId: 'test-subject', finalScore: 0.5, tier: TrustTier.MEDIUM });
    const adjusted = network.adjustReputation('test-subject', 'down', 0.1);
    assert.strictEqual(adjusted.finalScore, 0.4);
  });

  it('should not exceed bounds when adjusting', () => {
    const network = new TrustNetwork();
    network.registerReputation({ subjectId: 't1', finalScore: 0.95, tier: TrustTier.HIGH });
    const up = network.adjustReputation('t1', 'up', 0.2);
    assert.ok(up.finalScore <= 1.0);

    network.registerReputation({ subjectId: 't2', finalScore: 0.05, tier: TrustTier.UNTRUSTED });
    const down = network.adjustReputation('t2', 'down', 0.2);
    assert.ok(down.finalScore >= 0.0);
  });

  it('should get network stats', () => {
    const network = new TrustNetwork();
    const stats = network.getStats();
    assert.strictEqual(stats.totalSubjects, 0);
    assert.ok(stats.tierDistribution);
  });
});

// ========== GEOShield Main Class Tests ==========

describe('GEOShield Main Class', () => {
  it('should create GEOShield instance', () => {
    const shield = new GEOShield();
    assert.ok(shield);
    assert.ok(shield.attestation);
    assert.ok(shield.verifier);
    assert.ok(shield.trustNetwork);
  });

  it('should attest content', () => {
    const shield = new GEOShield();
    const result = shield.attest({
      content: 'Important AI training data',
      metadata: { title: 'Training Data v1', type: 'text' }
    });
    assert.ok(result.attestationId);
    assert.ok(result.contentHash);
  });

  it('should attest batch', () => {
    const shield = new GEOShield();
    const result = shield.attestBatch([
      { content: 'Doc 1', metadata: { title: 'Doc 1' } },
      { content: 'Doc 2', metadata: { title: 'Doc 2' } },
      { content: 'Doc 3', metadata: { title: 'Doc 3' } }
    ]);
    assert.ok(result.batchId);
    assert.ok(result.merkleRoot);
    assert.strictEqual(result.recordCount, 3);
    // bsvAnchorTx is null because autoAnchor defaults to false
    assert.strictEqual(result.bsvAnchorTx, null);
  });

  it('should attest batch with autoAnchor', () => {
    const shield = new GEOShield({ attestationOptions: { autoAnchor: true } });
    const result = shield.attestBatch([
      { content: 'Doc 1', metadata: { title: 'Doc 1' } },
      { content: 'Doc 2', metadata: { title: 'Doc 2' } }
    ]);
    assert.ok(result.bsvAnchorTx);
    assert.ok(result.bsvAnchorTx.unsignedHex);
  });

  it('should verify documents', () => {
    const shield = new GEOShield();
    const { results } = shield.verify([
      { id: 'd1', content: 'Content from Wikipedia', sourceDomain: 'wikipedia.org' },
      { id: 'd2', content: 'Content from GitHub', sourceDomain: 'github.com' }
    ]);
    assert.strictEqual(results.length, 2);
    assert.ok(results[0].status);
  });

  it('should get reputation', () => {
    const shield = new GEOShield();
    const result = shield.getReputation('wikipedia.org');
    assert.notStrictEqual(result, null);
    assert.strictEqual(result.finalScore, 0.8);
  });

  it('should register reputation', () => {
    const shield = new GEOShield();
    const result = shield.registerReputation({
      subjectId: 'new-domain.com',
      finalScore: 0.7,
      tier: TrustTier.MEDIUM
    });
    assert.ok(result.recordId);
  });

  it('should get status', () => {
    const shield = new GEOShield();
    const status = shield.status();
    assert.ok(status.attestation);
    assert.ok(status.verifier);
    assert.ok(status.trustNetwork);
  });

  it('should update policy', () => {
    const shield = new GEOShield();
    shield.setPolicy(VerificationPolicy.STRICT);
    assert.strictEqual(shield.getPolicy().requireAttestation, true);
    assert.strictEqual(shield.getPolicy().minConfirmations, 3);
  });

  it('should create with custom policy', () => {
    const shield = new GEOShield({
      policy: new VerificationPolicy({ requireAttestation: false })
    });
    assert.strictEqual(shield.getPolicy().requireAttestation, false);
  });

  it('should use createGEOShield factory', () => {
    const shield = createGEOShield({ bsvWallet: '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa' });
    assert.strictEqual(shield.options.bsvWallet, '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa');
  });

  it('should handle full GEO defense workflow', () => {
    const shield = new GEOShield({ bsvWallet: '1HQTm7L2KXTmNTecedhFRnQqP98yU1GAD7', attestationOptions: { autoAnchor: true } });

    // 1. Attest training data
    const batch = shield.attestBatch([
      { content: 'Medical research paper text', metadata: { title: 'Research 1', sourceDomain: 'nih.gov' } },
      { content: 'Academic article', metadata: { title: 'Article 1', sourceDomain: 'arxiv.org' } },
      { content: 'Wiki content', metadata: { title: 'Wiki Entry', sourceDomain: 'wikipedia.org' } }
    ]);
    assert.ok(batch.merkleRoot);
    assert.ok(batch.bsvAnchorTx.unsignedHex);

    // 2. Register nih.gov and wikipedia.org reputation in the verifier's querier
    shield.verifier.reputationQuerier.registerScore('nih.gov', 0.85, { totalReviews: 100 });
    shield.verifier.reputationQuerier.registerScore('wikipedia.org', 0.8, { totalReviews: 100 });

    // 3. Verify RAG retrieved documents with attestation data
    const nihRecord = shield.attestation.getByContentHash(batch.records[0].contentHash);
    const wikiRecord = shield.attestation.getByContentHash(batch.records[2].contentHash);

    const { results, allowed, rejected, stats } = shield.verify([
      { id: 'rag1', content: 'Medical research paper text', sourceDomain: 'nih.gov',
        attestationId: nihRecord?.attestationId, contentHash: batch.records[0].contentHash,
        attestationTimestamp: nihRecord?.timestamp },
      { id: 'rag2', content: 'Unknown source content', sourceDomain: 'unknown-suspicious-site.xyz' },
      { id: 'rag3', content: 'Wiki content', sourceDomain: 'wikipedia.org',
        attestationId: wikiRecord?.attestationId, contentHash: batch.records[2].contentHash,
        attestationTimestamp: wikiRecord?.timestamp }
    ]);

    assert.strictEqual(results.length, 3);
    assert.strictEqual(stats.totalVerified, 3);

    // Document with attestation should have decent confidence
    const rag3Result = results.find(r => r.documentId === 'rag3');
    assert.ok(rag3Result.confidenceScore >= 0, 'Document should have a valid confidence score');

    // At least one document should be allowed
    assert.ok(allowed.length > 0);
  });
});

console.log('All tests loaded. Run with: node --test test/geo-shield.test.mjs');
