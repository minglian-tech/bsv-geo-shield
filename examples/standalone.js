/**
 * BSV-GEO Shield - Standalone Example
 * Demonstrates complete GEO poisoning defense workflow
 */

import { GEOShield, VerificationPolicy, TrustTier } from '../src/index.js';

// ============================================================
// Scenario: AI company training RAG system on external data
// ============================================================

async function main() {
  console.log('='.repeat(60));
  console.log('BSV-GEO Shield - Standalone Example');
  console.log('='.repeat(60));
  console.log('');

  // 1. Initialize BSV-GEO Shield
  const shield = new GEOShield({
    bsvWallet: '1HQTm7L2KXTmNTecedhFRnQqP98yU1GAD7',
    policy: VerificationPolicy.STRICT
  });

  console.log('[Step 1] BSV-GEO Shield initialized');
  console.log('  Policy: STRICT (require attestation, 3+ confirmations)');
  console.log('');

  // 2. Attest trusted training data sources
  console.log('[Step 2] Attesting trusted training data sources...');
  const batch = shield.attestBatch([
    {
      content: 'Comprehensive medical research paper on cardiovascular health treatments...',
      metadata: { title: 'Cardiovascular Study', sourceDomain: 'nih.gov', type: 'research' }
    },
    {
      content: 'Peer-reviewed academic article on machine learning optimization techniques...',
      metadata: { title: 'ML Optimization Paper', sourceDomain: 'arxiv.org', type: 'academic' }
    },
    {
      content: 'Wikipedia article on historical events in Renaissance Italy...',
      metadata: { title: 'Renaissance History', sourceDomain: 'wikipedia.org', type: 'encyclopedia' }
    },
    {
      content: 'Open source code repository documentation for data processing pipelines...',
      metadata: { title: 'Data Pipeline Docs', sourceDomain: 'github.com', type: 'code' }
    },
    {
      content: 'Nature journal article on climate change environmental impact analysis...',
      metadata: { title: 'Climate Study', sourceDomain: 'nature.com', type: 'journal' }
    }
  ]);

  console.log(`  Attested ${batch.recordCount} documents`);
  console.log(`  Batch ID: ${batch.batchId}`);
  console.log(`  Merkle Root: ${batch.merkleRoot.substring(0, 32)}...`);
  if (batch.bsvAnchorTx) {
    console.log(`  BSV Anchor TX (unsigned): ${batch.bsvAnchorTx.unsignedHex.substring(0, 40)}...`);
    console.log(`  Status: ${batch.bsvAnchorTx.status}`);
  }
  console.log('');

  // 3. Register additional reputation scores
  console.log('[Step 3] Registering additional reputation scores...');
  shield.registerReputation({
    subjectId: 'trusted-medical-site.com',
    subjectType: 'domain',
    finalScore: 0.82,
    tier: TrustTier.HIGH,
    participantIds: ['reviewer1', 'reviewer2', 'reviewer3']
  });
  console.log('  Registered: trusted-medical-site.com (score: 0.82)');
  console.log('');

  // 4. Simulate RAG retrieval results (mix of trusted and suspicious)
  console.log('[Step 4] Simulating RAG retrieval results...');
  const ragResults = [
    { id: 'rag-1', content: 'Medical research paper content from nih.gov...', sourceDomain: 'nih.gov' },
    { id: 'rag-2', content: 'Wikipedia encyclopedia content about history...', sourceDomain: 'wikipedia.org' },
    { id: 'rag-3', content: 'Suspicious SEO-optimized article claiming miracle cure...', sourceDomain: 'fake-news-xyz.com' },
    { id: 'rag-4', content: 'StackOverflow programming Q&A content...', sourceDomain: 'stackoverflow.com' },
    { id: 'rag-5', content: 'Unknown blog post with no source verification...', sourceDomain: 'random-blog-123.net' },
    { id: 'rag-6', content: 'GitHub repository README documentation...', sourceDomain: 'github.com' }
  ];
  console.log(`  Retrieved ${ragResults.length} documents from RAG system`);
  ragResults.forEach(r => console.log(`    - ${r.id}: ${r.sourceDomain}`));
  console.log('');

  // 5. Verify RAG retrieval results with BSV-GEO Shield
  console.log('[Step 5] Verifying RAG retrieval results with RAGShield...');
  const verification = shield.verify(ragResults);

  console.log('\n  Verification Results:');
  verification.results.forEach(r => {
    const icon = r.status === 'pass' ? '✅' : r.status === 'warn' ? '⚠️' : '❌';
    const ragDoc = ragResults.find(d => d.id === r.documentId);
    console.log(`  ${icon} ${r.documentId} (${r.trustLevel})`);
    console.log(`      Source: ${ragDoc?.sourceDomain}`);
    console.log(`      Confidence: ${r.confidenceScore.toFixed(3)}`);
    if (r.attestationCheck.hasAttestation) {
      console.log(`      Attestation: ✅ Found`);
    } else {
      console.log(`      Attestation: ❌ Not found`);
    }
    if (r.hashVerification.hashMatch !== undefined) {
      console.log(`      Hash Match: ${r.hashVerification.hashMatch ? '✅' : '❌'}`);
    }
    if (r.reputationScore.reputationScore > 0) {
      console.log(`      Reputation: ${r.reputationScore.reputationScore.toFixed(2)} (${r.reputationScore.tier})`);
    }
    if (r.errors.length > 0) {
      console.log(`      Errors: ${r.errors.join(', ')}`);
    }
  });
  console.log('');

  // 6. Apply fallback strategy
  console.log('[Step 6] Applying fallback strategy (filter)...');
  console.log(`  Allowed documents: ${verification.allowed.length}`);
  console.log(`  Rejected documents: ${verification.rejected.length}`);
  if (verification.rejected.length > 0) {
    console.log('  Rejected:');
    verification.rejected.forEach(r => {
      console.log(`    - ${r.doc}: ${r.reason}`);
    });
  }
  console.log('');

  // 7. Final statistics
  console.log('[Step 7] System Statistics');
  const stats = shield.status();
  console.log(`  Total attestations: ${stats.attestation.totalAttestations}`);
  console.log(`  Total batch anchors: ${stats.attestation.batchCount}`);
  console.log(`  Documents verified: ${stats.verifier.totalVerified}`);
  console.log(`  Passed: ${stats.verifier.passedCount}`);
  console.log(`  Warnings: ${stats.verifier.warnedCount}`);
  console.log(`  Failed: ${stats.verifier.failedCount}`);
  console.log(`  Pass rate: ${stats.verifier.passRate}`);
  console.log('');

  console.log('='.repeat(60));
  console.log('GEO poisoning defense complete!');
  console.log('Trusted documents passed to LLM, poisoned documents blocked.');
  console.log('='.repeat(60));
}

// Run example
main().catch(console.error);
