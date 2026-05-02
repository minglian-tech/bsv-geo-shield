/**
 * BSV Anchor module for BSV-GEO Shield
 * Build OP_RETURN transactions for GEO poisoning defense anchoring on BSV
 */

import { sha256 } from './merkle.js';

/**
 * Build an unsigned BSV OP_RETURN transaction hex for attestation
 * 
 * OP_RETURN data format:
 * ┌────────────────────────────────────────────────────────────┐
 * │ PROTOCOL_PREFIX  │ 4 bytes   │ "BSVG" (0x42535647)     │
 * │ PROTOCOL_VERSION  │ 1 byte    │ 0x01                    │
 * │ OPERATION         │ 1 byte    │ 0x01=attest, 0x02=update │
 * │ CONTENT_HASH      │ 32 bytes  │ SHA-256 content hash    │
 * │ METADATA_HASH     │ 32 bytes  │ SHA-256 metadata hash   │
 * │ TIMESTAMP         │ 8 bytes   │ Unix timestamp (big-endian)│
 * │ FLAGS             │ 1 byte    │ 0x01=compressed, 0x02=encrypted │
 * └────────────────────────────────────────────────────────────┘
 */
export const BSV_ANCHOR_PROTOCOL = 'BSVG';
export const BSV_ANCHOR_VERSION = 0x01;
export const BSV_OP_ATTEST = 0x01;
export const BSV_OP_UPDATE = 0x02;

/**
 * Build OP_RETURN anchor data
 * @param {Object} params
 * @param {string} params.contentHash - SHA-256 content hash (hex)
 * @param {Object} params.metadata - Metadata object
 * @param {number} [params.operation=0x01] - Operation code
 * @param {number} [params.flags=0] - Flags byte
 * @returns {{ dataHex: string, metadataHash: string }}
 */
export function buildOpReturnData({ contentHash, metadata, operation = BSV_OP_ATTEST, flags = 0 }) {
  const metadataBytes = Buffer.from(JSON.stringify(metadata || {}), 'utf8');
  const metadataHash = sha256(metadataBytes.toString('hex'));
  
  const timestamp = Date.now();
  const tsBuffer = Buffer.alloc(8);
  tsBuffer.writeBigInt64BE(BigInt(timestamp), 0);
  
  const prefixHex = Buffer.from(BSV_ANCHOR_PROTOCOL, 'utf8').toString('hex');
  const contentHashBytes = Buffer.from(contentHash, 'hex');
  
  let dataHex = prefixHex;
  dataHex += BSV_ANCHOR_VERSION.toString(16).padStart(2, '0');
  dataHex += operation.toString(16).padStart(2, '0');
  dataHex += contentHashBytes.toString('hex');
  dataHex += metadataHash;
  dataHex += tsBuffer.toString('hex');
  dataHex += flags.toString(16).padStart(2, '0');
  
  return { dataHex, metadataHash, timestamp };
}

/**
 * Build an unsigned BSV OP_RETURN transaction for GEO attestation
 * @param {string} contentHash - The content SHA-256 hash
 * @param {Object} metadata - Attestation metadata
 * @param {string} walletAddress - BSV wallet address (for placeholder)
 * @param {Object} [extra] - Extra metadata
 * @returns {{ unsignedHex: string, payload: Object, contentHash: string, metadataHash: string }}
 */
export function buildBSVOpReturnTx(contentHash, metadata, walletAddress = '1HQTm7L2KXTmNTecedhFRnQqP98yU1GAD7', extra = {}) {
  const { dataHex, metadataHash, timestamp } = buildOpReturnData({
    contentHash,
    metadata,
    operation: BSV_OP_ATTEST,
    flags: 0
  });

  const payload = {
    m: 'bsv-geo-shield',
    v: '1.0',
    ch: contentHash,
    mh: metadataHash,
    t: new Date().toISOString(),
    ...extra
  };

  const payloadHex = Buffer.from(JSON.stringify(payload), 'utf8').toString('hex');
  const addrHex = Buffer.from(walletAddress).toString('hex');

  // Build simplified unsigned transaction hex
  let hex = '01000000'; // version
  hex += '01'; // 1 input
  hex += '00'.repeat(32); // prev tx id (placeholder - needs UTXO)
  hex += 'ffffffff'; // output index
  hex += '76a914' + addrHex.substring(0, 40) + '88ac'; // scriptSig placeholder
  hex += 'ffffffff'; // sequence
  hex += '02'; // 2 outputs
  hex += '0000000000000000'; // 0 sat (OP_RETURN output)
  hex += '6a' + (payloadHex.length / 2).toString(16).padStart(2, '0') + payloadHex;
  hex += '0000000000000000'; // change amount
  hex += '76a914' + addrHex.substring(0, 40) + '88ac'; // change script
  hex += '00000000'; // locktime

  return {
    unsignedHex: hex,
    payload,
    contentHash,
    metadataHash,
    timestamp
  };
}

/**
 * Build a batch attestation Merkle root anchor transaction
 * @param {string} merkleRoot - The Merkle root to anchor
 * @param {Object} batchInfo - Batch information
 * @param {string} walletAddress - BSV wallet address
 * @returns {{ unsignedHex: string, payload: Object, merkleRoot: string }}
 */
export function buildBatchAnchorTx(merkleRoot, batchInfo = {}, walletAddress = '1HQTm7L2KXTmNTecedhFRnQqP98yU1GAD7') {
  const payload = {
    m: 'bsv-geo-shield-batch',
    v: '1.0',
    r: merkleRoot,
    c: batchInfo.count || 0,
    t: new Date().toISOString(),
    ...batchInfo
  };

  const payloadHex = Buffer.from(JSON.stringify(payload), 'utf8').toString('hex');
  const addrHex = Buffer.from(walletAddress).toString('hex');

  let hex = '01000000';
  hex += '01';
  hex += '00'.repeat(32);
  hex += 'ffffffff';
  hex += '76a914' + addrHex.substring(0, 40) + '88ac';
  hex += 'ffffffff';
  hex += '02';
  hex += '0000000000000000';
  hex += '6a' + (payloadHex.length / 2).toString(16).padStart(2, '0') + payloadHex;
  hex += '0000000000000000';
  hex += '76a914' + addrHex.substring(0, 40) + '88ac';
  hex += '00000000';

  return { unsignedHex: hex, payload, merkleRoot };
}
