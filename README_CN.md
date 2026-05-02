# BSV-GEO Shield

**基于BSV区块链的GEO投毒防御系统 — 数据存证、RAG验证、信誉网络，保护AI系统免受投毒攻击。**

GEO（生成式引擎优化）投毒攻击通过污染训练数据、篡改向量数据库、注入恶意提示等手段，使AI输出错误或恶意信息。BSV-GEO Shield 实时验证RAG检索数据，在数据进入LLM之前完成多维度验证，确保只有可信数据进入生成流程。

开源免费，MIT协议 — 用户仅需自付BSV链上手续费（约$0.01/次锚定）。

## 核心功能

- **数据存证** — SHA-256哈希 → Merkle树聚合 → BSV OP_RETURN链上锚定
- **RAGShield验证** — RAG检索文档实时验证，拦截投毒内容
- **TrustNetwork信誉网络** — 去中心化内容来源信誉评分
- **风险评估** — 多维度评分：存证检查、哈希比对、时间戳分析、信誉查询
- **降级策略** — 过滤、降权、标记不可信内容
- **BSV链上锚定** — 不可篡改的链上证明，SPV轻量级验证

## 快速开始

```bash
npm install @mingchain/bsv-geo-shield
```

```javascript
import { GEOShield } from '@mingchain/bsv-geo-shield';

const shield = new GEOShield({
  bsvWallet: 'your-bsv-wallet-address'
});

// 存证训练数据
const batch = shield.attestBatch([
  { content: '医学研究文本...', metadata: { title: '研究论文', sourceDomain: 'nih.gov' } },
  { content: '学术文章...', metadata: { title: '论文', sourceDomain: 'arxiv.org' } }
]);
console.log('Merkle根:', batch.merkleRoot);
console.log('BSV锚定交易:', batch.bsvAnchorTx?.unsignedHex);

// 验证RAG检索文档
const { results, allowed, rejected, stats } = shield.verify([
  { id: 'doc1', content: '医学研究...', sourceDomain: 'nih.gov' },
  { id: 'doc2', content: '未知内容...', sourceDomain: '可疑网站.xyz' }
]);

results.forEach(r => {
  console.log(`${r.documentId}: ${r.status} (${r.trustLevel}) - 置信度 ${r.confidenceScore.toFixed(2)}`);
});
```

## 系统架构

```
┌──────────────┐    ┌───────────────┐    ┌─────────────────┐    ┌──────────────┐
│ 数据来源      │───▶│ DataAttestation│───▶│Merkle聚合       │───▶│ BSV锚定      │
│ (内容)        │    │ (哈希+索引)    │    │ (批量根哈希)    │    │ (OP_RETURN)  │
└──────────────┘    └───────────────┘    └─────────────────┘    └──────────────┘
                                                                      │
┌──────────────┐    ┌───────────────┐    ┌─────────────────┐         │
│ RAG检索结果  │───▶│RAGShield验证  │───▶│ TrustNetwork    │─────────┘
│ (文档列表)    │    │ (存证+哈希+   │    │ (信誉评分网络)  │
│              │    │  时间戳+信誉)  │    │                 │
└──────────────┘    └───────────────┘    └─────────────────┘
```

### 核心模块

| 模块 | 功能说明 |
|------|----------|
| `DataAttestation` | 内容哈希计算、Merkle树构建、BSV OP_RETURN存证交易生成 |
| `RAGShieldVerifier` | 多维度文档验证引擎（存证、哈希、时间戳、信誉） |
| `TrustNetwork` | 去中心化信誉评分网络，多签聚合，博弈论验证 |
| `BSV Anchor` | OP_RETURN交易构造器（生成待签名交易hex） |

## API 参考

### GEOShield 主类

```javascript
const shield = new GEOShield({
  bsvWallet: '...',
  policy: VerificationPolicy.STRICT  // default | strict | relaxed
});

// 单条存证
shield.attest({ content: '...', metadata: {...} });

// 批量存证（自动构建Merkle树）
shield.attestBatch([{ content, metadata }, ...]);

// 验证RAG检索文档
shield.verify([{ id, content, metadata, sourceDomain }, ...]);

// 查询信誉
shield.getReputation('wikipedia.org', 'domain');

// 注册信誉评分
shield.registerReputation({ subjectId, finalScore, tier });

// 系统状态
shield.status();
```

### DataAttestation 数据存证服务

```javascript
import { DataAttestation } from '@mingchain/bsv-geo-shield';

const attester = new DataAttestation({ batchSize: 50 });

// 创建存证
const record = attester.attest({ content: '...', metadata: {...} });

// 批量Flush：构建Merkle树，生成BSV锚定交易
const { batchId, merkleRoot, records, anchorTx } = attester.flush();

// 验证内容完整性
const result = attester.verify(content, attestationId);
```

### RAGShieldVerifier RAG验证引擎

```javascript
import { RAGShieldVerifier, RAGDocument, VerificationPolicy } from '@mingchain/bsv-geo-shield';

const verifier = new RAGShieldVerifier({ policy: VerificationPolicy.STRICT });
verifier.setAttestations(attester);

// 验证文档列表
const docs = [
  new RAGDocument({ id: 'd1', content: '...', sourceDomain: 'wikipedia.org' }),
  new RAGDocument({ id: 'd2', content: '...', sourceDomain: 'unknown.xyz' })
];

const results = verifier.verifyDocuments(docs);
const { allowed, rejected } = verifier.applyFallback(docs, results);
```

### TrustNetwork 信誉网络

```javascript
import { TrustNetwork, TrustTier } from '@mingchain/bsv-geo-shield';

const network = new TrustNetwork();

// 查询信誉评分
const rep = network.getReputation('wikipedia.org');
// { finalScore: 0.8, tier: 'high', totalReviews: 100, isTrusted: true }

// 注册新信誉
network.registerReputation({
  subjectId: 'new-source.com',
  finalScore: 0.7,
  tier: TrustTier.MEDIUM,
  participantIds: ['r1', 'r2', 'r3']
});

// 批量查询
network.batchGetReputation([
  { subjectId: 'wikipedia.org' },
  { subjectId: 'github.com' }
]);
```

## 验证策略

```javascript
import { VerificationPolicy } from '@mingchain/bsv-geo-shield';

// 标准策略（默认）
const standard = new VerificationPolicy();

// 严格策略：要求存证、3+确认数、0.7最低信誉分
const strict = VerificationPolicy.STRICT;

// 宽松策略：不要求存证
const relaxed = VerificationPolicy.RELAXED;

// 自定义策略
const custom = new VerificationPolicy({
  requireAttestation: true,
  minConfirmations: 1,
  verifyContentHash: true,
  checkTimestampAnomaly: true,
  checkReputation: true,
  minReputationScore: 0.5,
  weights: { attestation: 0.4, hash: 0.2, timestamp: 0.1, reputation: 0.3 },
  fallbackMode: 'filter', // filter | reduce_weight | flag
  lowScoreThreshold: 0.3
});
```

## BSV成本估算

每次BSV锚定交易手续费约 **$0.01**（按BSV价格$500计算）：

| 批量大小 | 单条成本 |
|----------|----------|
| 50条/批 | ~$0.0002 |
| 100条/批 | ~$0.0001 |
| 1000条/批 | ~$0.00001 |

默认配置（50条/批）下，每条数据验证成本低于 **$0.001**。

## 商业模式

**软件免费开源，区块链是商业。**

BSV-GEO Shield 采用MIT开源协议，软件本身免费使用。收入来源于BSV区块链使用 — 每次存证锚定都会产生BSV交易，推动BSV生态系统发展。

### 定价分层

- **免费层（当前）**：开源软件、自助部署、用户自付BSV手续费
- **托管层（未来）**：铭链科技运营SaaS API，无需BSV钱包，按次收费
- **企业层（未来）**：私有化部署、自定义策略、合规报告、SLA保障

详见 [docs/commercial.md](docs/commercial.md)。

## OpenClaw集成

在 `openclaw.plugin.json` 中添加：

```json
{
  "skills": ["skills/bsv-geo-shield"]
}
```

插件配置见 `openclaw-plugin/openclaw.plugin.json`。

## 许可协议

MIT — 详见 [LICENSE](LICENSE)

## 相关链接

- GitHub: https://github.com/minglian-tech/bsv-geo-shield
- npm: https://www.npmjs.com/package/@mingchain/bsv-geo-shield
- BSV区块链: https://bsvblockchain.org/
- 铭链科技: https://minglian.tech
