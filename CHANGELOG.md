# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-04-02

### Added
- Initial release

### Core Modules
- **DataAttestation**: Content hashing, Merkle tree aggregation, BSV OP_RETURN anchoring
  - `AttestationRecord` class for single attestation
  - `DataAttestation` class with batch support
  - Automatic Merkle tree building on batch flush
  - BSV anchor transaction generation (unsigned hex, ready for signing)
  
- **RAGShieldVerifier**: Multi-dimensional RAG document verification
  - `VerificationResult` with confidence scoring
  - `RAGDocument` for RAG retrieval documents
  - `VerificationPolicy` with DEFAULT, STRICT, RELAXED presets
  - `AttestationChecker`: Attestation existence verification
  - `HashVerifier`: Content hash comparison + Merkle proof verification
  - `TimestampAnalyzer`: Future/old timestamp anomaly detection
  - `ReputationQuerier`: Source reputation score lookup
  - Fallback strategies: filter, reduce_weight, flag

- **TrustNetwork**: Decentralized reputation scoring network
  - `ReviewScore`: Multi-dimensional reviewer score (accuracy, authority, trustworthiness, consistency)
  - `ReviewTask`: Multi-reviewer review task management
  - `MultiSignatureAggregator`: IQR outlier filtering, weighted score aggregation
  - `TrustNetwork`: Reputation registration, query, batch operations, adjustment
  - Default scores for known domains (wikipedia.org, github.com, arxiv.org, etc.)

- **BSV Anchor Module**: OP_RETURN transaction construction
  - BSVG protocol format (BSV-GEO Shield prefix)
  - `buildOpReturnData()`: Raw OP_RETURN data construction
  - `buildBSVOpReturnTx()`: Single attestation transaction
  - `buildBatchAnchorTx()`: Batch Merkle root anchoring transaction

- **Merkle Module**: Merkle tree building and verification
  - `sha256()`: Consistent SHA-256 hashing
  - `buildMerkleTree()`: Build tree from leaves, generate proofs
  - `verifyMerkleProof()`: Verify proof against root
  - `verifyMerkleItem()`: Direct item verification

- **GEOShield**: Unified main class combining all modules
  - `attest()`: Single content attestation
  - `attestBatch()`: Batch attestation with Merkle aggregation
  - `verify()`: Full RAG document verification pipeline
  - `getReputation()` / `registerReputation()`: TrustNetwork access
  - `status()`: System statistics

### Integrations
- OpenClaw plugin configuration (`openclaw-plugin/openclaw.plugin.json`)
- OpenClaw skills reference
- ES Module exports with subpath exports

### Documentation
- English README with architecture diagram and API reference
- Chinese README (README_CN.md)
- Commercial model document (docs/commercial.md)
- Comprehensive JSDoc comments throughout

### Testing
- Full test suite covering all modules (40+ test cases)
- Node.js built-in test runner compatibility
