# StubVault Wire

StubVault Wire 是一套面向社区广场、商业街区与影院“第二观赛现场”离线服务台的二进制票根归档编解码、损坏重同步恢复与核销证据对账引擎。各现场临时服务台在离线状态下将票根登记（`ISSUE_STUB`）、联动商户权益核销（`REDEEM_PERK`）、备注订正（`AMEND_NOTE`）与批次封口（`CHECKPOINT_SEAL`）写入紧凑的 `SVAR` 二进制容器及 `STBF` v1/v2 同步帧流。赛后集中汇入各服务台导出的字节流时，引擎可在严格内存与膨胀比预算下抵御截断流、伪造超长帧头、内层比特流越界回引与脏字节干扰，完成前瞻重同步恢复、离线格式升级与保留原始字节证据的冲突核对。

针对夜市观赛专场单个临时服务台一晚连续写入数百条同服务台编号、同观赛分区、同商户联动券前缀的短记录场景，引擎额外提供**同代次跨帧共享历史窗口压缩模式**（`encodeArchive(..., { sharedWindow: true })`）：同一服务台、同一封口批次代次内的后序 v2 帧可通过 `0xA6` 共享字典比特流回引前序已确认记录还原出的明文窗口，显著压缩归档体积（30 条以上同场区记录较单帧独立 v2 压缩缩减 ≥35%）。每帧携带服务台字典键、代次号与前驱字典锚点（窗口内容 CRC32C），解码端逐帧校验链连续性：一旦发生坏帧跳过、同服务台序号缺口、异服务台记录混插或伪造前驱锚点，所有回引结果受缺失/失真前驱影响的后继帧都会被明确拦截为 `DICT_PREDECESSOR_POLLUTED` 隔离诊断（保留起止偏移与原始哈希），绝不静默拼出张冠李戴的票面数据；读到显式重置历史窗口的独立起始帧或合法 `CHECKPOINT_SEAL` 封口帧开启新代次后，后续合法记录立即恢复正常还原。编解码全程维护的跨帧历史与当帧滑动窗口总驻留字节数严格不超出 `DecodeBudget.maxSlidingWindowBytes`。被隔离帧在 `EvidenceLedger` 中作为待补前驱异常证据单独留存，不计入确认优惠金额、不误冻同服务台已确认票根；待补交缺失序号的独立重传记录或完整恢复卷后即可正常接续结算，仅当补交内容与既有已确认同序号记录逻辑摘要冲突时才置为 `FROZEN_CONFLICT`。该模式完全兼容原有单帧独立 v1/v2 归档的解码与升级。

仓库内所有二进制协议规范与 `fixtures/` 目录下的演练样本均为本地虚构合成数据，不依赖任何外部网络接口或在线服务。

## 目录与模块职责

- `src/protocol/constants.ts`：定义 `SVAR` 容器与 `STBF` v1/v2 帧二进制常量、共享字典帧/容器标志位、错误分类码、解码资源预算（`DecodeBudget`）以及票根业务字段约束。
- `src/protocol/checksum.ts`：提供表驱动 `CRC16-CCITT`（帧头快速同步校验）、`CRC32C`（压缩帧体完整性校验）、`SHA-256` 原始切片摘要及跨版本规范逻辑摘要计算。
- `src/protocol/bitstream.ts`：实现位级读写游标、位宽受限的最小编码变长整数，带窗口边界与膨胀比硬门禁的滑动窗口 LZ-RLE 压缩与防御性解压，以及 `0xA6` 跨帧共享字典比特流（链起始/显式重置标志、代次号、字典键与前驱锚点）编解码。
- `src/wire/frameCodec.ts`：负责 `SVAR` 16 字节容器头与 `STBF` 24 字节帧头编解码、前置内存预算拦截、v1 位图紧凑载荷与 v2 单层标量 TLV 扩展段解析，以及共享窗口链式编码器（`SharedWindowChainEncoder`）与解码侧字典链上下文（`SharedDictionaryContext`，锚点校验、序号连续性检查、污染隔离与代次重置）。
- `src/wire/resyncScanner.ts`：对损坏或夹杂伪造 `STBF` 魔数的畸形字节流执行有界前瞻重同步扫描，隔离损坏字节区间并恢复后续合法记录帧；对前驱字典受污染的完整帧产出带起止偏移与原始哈希的隔离诊断，不静默产出错误票面。
- `src/wire/upgrader.ts`：将历史 `STBF` v1 或混合版本归档（含共享字典帧与中段坏帧）无损升级为统一 v2 容器，逐帧核验升级前后规范逻辑摘要一致性，输出损坏旁路与字典隔离清单；升级产物在关闭重同步的干净重扫下 100% 自包含可读。
- `src/reconcile/evidenceLedger.ts`：维护多服务台票根生命周期与核销结算台账，区分完全相同字节重放（`EXACT_WIRE_DUP`）、跨版本重编码等价重复（`CROSS_VERSION_EQUIV_DUP`）与篡改冲突（`CONFLICTING_PAYLOAD_DUP`），完整保留每帧原始字节偏移和哈希证据链并冻结冲突票根；字典前驱受污染帧作为待补异常证据单独留存，不参与金额确认与冲突判定。
- `src/adversarial/fuzzCampaign.ts`：基于确定性伪随机种子构造超长帧头炸弹、零偏移与越界回引、伪魔数拼接、篡改重放字节流，以及跨帧窗口越界回引、跳帧后错位回引诱饵、伪造字典锚点、异服务台混插与封口代次重置等共享字典对抗向量，回归核验内存预算、隔离与恢复不变量。
- `src/cli/main.ts`：提供离线归档校验、诊断检查、格式升级与确定性对抗回归的终端入口。

## 构建、测试与运行方式

编译 TypeScript 生产代码：

```bash
npm run build
```

执行完整单元测试与对抗字节流回归测试：

```bash
npm test
```

使用本地合成演练夹具运行端到端损坏恢复、v1 至 v2 格式升级、重复与篡改对账及确定性回归验证：

```bash
node dist/cli/main.js fixture-verify --fixture fixtures/community-evening-spool.json
```

其他常用离线命令示例：

```bash
node dist/cli/main.js inspect --input archive.svar
node dist/cli/main.js upgrade --input legacy-v1.svar --output upgraded-v2.svar
node dist/cli/main.js fuzz-check --seed 20261210 --iterations 60
```
