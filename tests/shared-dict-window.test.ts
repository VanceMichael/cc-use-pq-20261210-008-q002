import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  BitWriter,
  buildCraftedSharedDictFrame,
  canonicalLogicalDigest,
  CONTAINER_FLAG_SHARED_DICT_WINDOW,
  crc16Ccitt,
  crc32c,
  decodeFrameHeaderAt,
  decodeRecordFrameAt,
  DEFAULT_DECODE_BUDGET,
  encodeArchive,
  encodeContainerHeader,
  encodeRecordFrame,
  EvidenceLedger,
  LZ_SHARED_STREAM_MAGIC_BYTE,
  repairFrameCrcs,
  runSharedDictAdversarialCampaign,
  scanArchiveStream,
  SHARED_DICT_FLAG_CHAIN_START,
  SharedWindowChainEncoder,
  STBF_HEADER_BYTES,
  StubRecord,
  upgradeArchiveToV2,
  WireCodecError,
} from '../src/index';

const BOOTH = 'BOOTH-NIGHT-E1';
const ZONE = 'SQUARE-NIGHT-A';
const NOTE = '夜市观赛专场商圈联动券登记';

function buildNightMarketRecords(count: number, startSeq = 1): StubRecord[] {
  const records: StubRecord[] = [];
  for (let i = 0; i < count; i += 1) {
    const serial = `STUB-NM-2026-${String(1000 + i)}`;
    if (i % 2 === 0) {
      records.push({
        boothId: BOOTH, recordSeq: startSeq + i, operation: 'ISSUE_STUB', stubSerial: serial,
        eventTimestampSec: 1_765_400_000 + i * 60, seatZone: ZONE, noteText: NOTE,
      });
    } else {
      records.push({
        boothId: BOOTH, recordSeq: startSeq + i, operation: 'REDEEM_PERK', stubSerial: serial,
        eventTimestampSec: 1_765_400_000 + i * 60,
        perkCode: `PERK-TEA-${1500 + (i % 3) * 500}`, discountCents: 1500 + (i % 3) * 500,
      });
    }
  }
  return records;
}

function buildSealedNightMarketRecords(preSeal: number, postSeal: number): StubRecord[] {
  const records = buildNightMarketRecords(preSeal);
  records.push({
    boothId: BOOTH, recordSeq: preSeal + 1, operation: 'CHECKPOINT_SEAL', stubSerial: 'SEAL-NM-BATCH1',
    eventTimestampSec: 1_765_401_000, sealedCount: preSeal,
  });
  for (let i = 0; i < postSeal; i += 1) {
    records.push({
      boothId: BOOTH, recordSeq: preSeal + 2 + i, operation: 'REDEEM_PERK',
      stubSerial: `STUB-NM-2026-${String(1000 + i)}`, eventTimestampSec: 1_765_401_100 + i * 60,
      perkCode: `PERK-TEA-${1500 + (i % 3) * 500}`, discountCents: 1500 + (i % 3) * 500,
    });
  }
  return records;
}

function corruptFrameBodyByte(archive: Buffer, frameStart: number, frameEnd: number, salt = 0x5a): Buffer {
  const mutated = Buffer.from(archive);
  const bodyLen = Math.max(1, frameEnd - frameStart - STBF_HEADER_BYTES);
  mutated[frameStart + STBF_HEADER_BYTES + (bodyLen >> 1)] ^= salt;
  return mutated;
}

function assertWireError(fn: () => unknown, expectedCode: string): void {
  assert.throws(fn, (err: unknown) => {
    assert.ok(err instanceof WireCodecError, `期望抛出 WireCodecError，实际为 ${String(err)}`);
    assert.equal(err.code, expectedCode);
    return true;
  });
}

describe('同代次跨帧共享历史窗口编解码无损一致性与体积、窗口门禁', () => {
  it('启用共享窗口的归档解码出与单帧独立编码完全一致的记录与逻辑摘要', () => {
    const records = buildNightMarketRecords(36);
    const sharedArchive = encodeArchive(records, { sharedWindow: true, venueEpoch: 2026 });
    const independentArchive = encodeArchive(records, { containerVersion: 2, frameVersion: 2, compress: true, venueEpoch: 2026 });

    const sharedScan = scanArchiveStream(sharedArchive);
    const independentScan = scanArchiveStream(independentArchive);
    assert.equal(sharedScan.isClean, true);
    assert.equal(sharedScan.quarantinedFrames.length, 0);
    assert.equal(sharedScan.frames.length, records.length);
    assert.equal(independentScan.frames.length, records.length);

    for (let i = 0; i < records.length; i += 1) {
      assert.equal(sharedScan.frames[i]!.logicalDigest, independentScan.frames[i]!.logicalDigest);
      assert.deepEqual(sharedScan.frames[i]!.record, independentScan.frames[i]!.record);
      assert.equal(sharedScan.frames[i]!.sharedDict, true);
      assert.equal(independentScan.frames[i]!.sharedDict, false);
    }
    assert.notEqual(
      (sharedScan.containerHeader!.flags & CONTAINER_FLAG_SHARED_DICT_WINDOW), 0,
      '共享窗口归档必须在容器头置位共享字典标志',
    );
    assert.equal((independentScan.containerHeader!.flags & CONTAINER_FLAG_SHARED_DICT_WINDOW), 0);
  });

  it('对连续 30 条以上同场区商圈记录归档总字节数缩减至少 35%，且窗口驻留不越上限', () => {
    const records = buildNightMarketRecords(36);
    const sharedArchive = encodeArchive(records, { sharedWindow: true });
    const independentArchive = encodeArchive(records, { containerVersion: 2, frameVersion: 2, compress: true });

    assert.ok(
      sharedArchive.byteLength <= Math.floor(independentArchive.byteLength * 0.65),
      `共享窗口归档 ${sharedArchive.byteLength}B 未较独立压缩 ${independentArchive.byteLength}B 缩减 35%`,
    );

    const scan = scanArchiveStream(sharedArchive);
    assert.ok(
      scan.maxDictWindowResidentBytes <= DEFAULT_DECODE_BUDGET.maxSlidingWindowBytes,
      `解码侧窗口驻留 ${scan.maxDictWindowResidentBytes} 超出上限 ${DEFAULT_DECODE_BUDGET.maxSlidingWindowBytes}`,
    );

    const chainEncoder = new SharedWindowChainEncoder();
    for (const record of records) chainEncoder.encodeRecord(record);
    assert.ok(
      chainEncoder.peakWindowResidentBytes <= DEFAULT_DECODE_BUDGET.maxSlidingWindowBytes,
      `编码侧窗口驻留 ${chainEncoder.peakWindowResidentBytes} 超出上限 ${DEFAULT_DECODE_BUDGET.maxSlidingWindowBytes}`,
    );
  });

  it('在收紧的 maxSlidingWindowBytes 预算下仍保持往返无损、驻留上限与 35% 缩减门禁', () => {
    const tightBudget = { maxSlidingWindowBytes: 512 };
    const records = buildNightMarketRecords(36);
    const sharedArchive = encodeArchive(records, { sharedWindow: true, budget: tightBudget });
    const independentArchive = encodeArchive(records, { containerVersion: 2, frameVersion: 2, compress: true, budget: tightBudget });

    const scan = scanArchiveStream(sharedArchive, { budget: tightBudget });
    assert.equal(scan.isClean, true);
    assert.equal(scan.frames.length, records.length);
    assert.ok(scan.maxDictWindowResidentBytes <= 512, `紧预算下窗口驻留 ${scan.maxDictWindowResidentBytes} 越界`);

    const chainEncoder = new SharedWindowChainEncoder(tightBudget);
    for (const record of records) chainEncoder.encodeRecord(record);
    assert.ok(chainEncoder.peakWindowResidentBytes <= 512);

    assert.ok(
      sharedArchive.byteLength <= Math.floor(independentArchive.byteLength * 0.65),
      `紧预算下共享窗口归档 ${sharedArchive.byteLength}B 未较独立压缩 ${independentArchive.byteLength}B 缩减 35%`,
    );

    const indepScan = scanArchiveStream(independentArchive, { budget: tightBudget });
    for (let i = 0; i < records.length; i += 1) {
      assert.equal(scan.frames[i]!.logicalDigest, indepScan.frames[i]!.logicalDigest);
    }
  });

  it('共享窗口模式仅支持 v2，拒绝 v1 帧版本与未压缩组合', () => {
    const records = buildNightMarketRecords(2);
    assertWireError(
      () => encodeArchive(records, { sharedWindow: true, frameVersion: 1 }),
      'FRAME_INVALID_FLAGS',
    );
    assertWireError(
      () => encodeArchive(records, { sharedWindow: true, compress: false }),
      'FRAME_INVALID_FLAGS',
    );
    assertWireError(
      () => encodeRecordFrame(records[0]!, { frameVersion: 1, sharedDict: { generation: 1, chainStart: true, explicitReset: false, window: Buffer.alloc(0) } }),
      'FRAME_INVALID_FLAGS',
    );

    const v1Frame = Buffer.from(encodeRecordFrame(records[0]!, { frameVersion: 1, compress: false }));
    v1Frame[5] = (v1Frame[5]! | 0x40) & 0xff;
    v1Frame.writeUInt16BE(crc16Ccitt(v1Frame, 0, 22), 22);
    assertWireError(() => decodeFrameHeaderAt(v1Frame, 0), 'FRAME_INVALID_FLAGS');

    const v2PlainFrame = Buffer.from(encodeRecordFrame(records[0]!, { frameVersion: 2, compress: false }));
    v2PlainFrame[5] = (v2PlainFrame[5]! | 0x40) & 0xff;
    v2PlainFrame.writeUInt16BE(crc16Ccitt(v2PlainFrame, 0, 22), 22);
    assertWireError(() => decodeFrameHeaderAt(v2PlainFrame, 0), 'FRAME_INVALID_FLAGS');
  });
});

describe('字典污染隔离：坏帧跳过、序号缺口、混插与伪造锚点', () => {
  it('中段坏帧被重同步跳过后，沿残缺历史窗口回引的后继帧全部被隔离且零静默错译', () => {
    const records = buildNightMarketRecords(10);
    const archive = encodeArchive(records, { sharedWindow: true });
    const cleanScan = scanArchiveStream(archive);
    const target = cleanScan.frames[3]!;
    const mutated = corruptFrameBodyByte(archive, target.startOffset, target.endOffset);

    const scan = scanArchiveStream(mutated, { resyncOnCorruption: true });
    assert.equal(scan.frames.length, 3);
    assert.equal(scan.quarantinedFrames.length, 6);
    assert.equal(scan.corruptSpans.length, 1);
    assert.equal(scan.isClean, false);

    const corpus = new Map(records.map((rec) => [rec.recordSeq, rec]));
    for (const frame of scan.frames) {
      const expected = corpus.get(frame.record.recordSeq)!;
      assert.equal(canonicalLogicalDigest(frame.record), canonicalLogicalDigest(expected));
    }
    assert.deepEqual(scan.quarantinedFrames.map((q) => q.recordSeq), [5, 6, 7, 8, 9, 10]);
    for (const quarantined of scan.quarantinedFrames) {
      assert.ok(quarantined.endOffset > quarantined.startOffset);
      assert.equal(quarantined.rawSha256.length, 64);
      assert.ok(quarantined.cause.length > 0);
      assert.notEqual(quarantined.dictKey, null);
      assert.equal(quarantined.dictGeneration, 1);
    }
  });

  it('同服务台序号缺口触发字典前驱污染隔离', () => {
    const records = buildNightMarketRecords(2);
    const encoder = new SharedWindowChainEncoder();
    const f1 = encoder.encodeRecord(records[0]!);
    const f2 = encoder.encodeRecord(records[1]!);
    const snapshot = encoder.snapshotChainState()!;
    assert.equal(snapshot.lastRecordSeq, 2);

    const gapRecord: StubRecord = { ...buildNightMarketRecords(3)[2]!, recordSeq: 4 };
    const gapFrame = encodeRecordFrame(gapRecord, {
      frameVersion: 2,
      sharedDict: { generation: snapshot.generation, chainStart: false, explicitReset: false, window: snapshot.window },
    });
    const stream = Buffer.concat([
      encodeContainerHeader({ containerVersion: 2, flags: CONTAINER_FLAG_SHARED_DICT_WINDOW }),
      f1, f2, gapFrame,
    ]);
    const scan = scanArchiveStream(stream);
    assert.equal(scan.frames.length, 2);
    assert.equal(scan.quarantinedFrames.length, 1);
    assert.match(scan.quarantinedFrames[0]!.cause, /序号缺口/);
  });

  it('不同服务台记录混插入活跃字典链时被明确隔离，且原链后续合法记录不受影响', () => {
    const records = buildNightMarketRecords(3);
    const encoder = new SharedWindowChainEncoder();
    const f1 = encoder.encodeRecord(records[0]!);
    const f2 = encoder.encodeRecord(records[1]!);
    const snapshot = encoder.snapshotChainState()!;
    const f3 = encoder.encodeRecord(records[2]!);

    const foreign: StubRecord = {
      boothId: 'BOOTH-INTRUDER-9', recordSeq: 3, operation: 'ISSUE_STUB', stubSerial: 'STUB-FORGED-1',
      eventTimestampSec: 1_765_410_000, seatZone: ZONE,
    };
    const foreignFrame = encodeRecordFrame(foreign, {
      frameVersion: 2,
      sharedDict: { generation: 1, chainStart: false, explicitReset: false, window: snapshot.window },
    });
    const stream = Buffer.concat([
      encodeContainerHeader({ containerVersion: 2, flags: CONTAINER_FLAG_SHARED_DICT_WINDOW }),
      f1, f2, foreignFrame, f3,
    ]);
    const scan = scanArchiveStream(stream);
    assert.equal(scan.quarantinedFrames.length, 1);
    assert.match(scan.quarantinedFrames[0]!.cause, /混插/);
    assert.equal(scan.frames.length, 3);
    assert.deepEqual(scan.frames.map((f) => f.record.recordSeq), [1, 2, 3]);
  });

  it('伪造前驱字典锚点的畸形链起始帧被拦截，合法独立起始帧立即恢复解码', () => {
    const records = buildNightMarketRecords(4);
    const encoderA = new SharedWindowChainEncoder();
    const f1 = encoderA.encodeRecord(records[0]!);
    const f2 = encoderA.encodeRecord(records[1]!);

    const forged = Buffer.from(f1);
    forged[STBF_HEADER_BYTES + 7] = (forged[STBF_HEADER_BYTES + 7]! ^ 0xa5) & 0xff;
    repairFrameCrcs(forged);

    const encoderB = new SharedWindowChainEncoder();
    const g1 = encoderB.encodeRecord({ ...records[2]!, recordSeq: 3 });
    const g2 = encoderB.encodeRecord({ ...records[3]!, recordSeq: 4 });

    const stream = Buffer.concat([
      encodeContainerHeader({ containerVersion: 2, flags: CONTAINER_FLAG_SHARED_DICT_WINDOW }),
      f1, f2, forged, g1, g2,
    ]);
    const scan = scanArchiveStream(stream, { resyncOnCorruption: true });
    assert.equal(scan.corruptSpans.length, 1);
    assert.equal(scan.corruptSpans[0]!.primaryErrorCode, 'DICT_HEADER_MALFORMED');
    assert.equal(scan.quarantinedFrames.length, 0);
    assert.equal(scan.frames.length, 4);
    assert.deepEqual(scan.frames.map((f) => f.record.recordSeq), [1, 2, 3, 4]);
    for (const frame of scan.frames) {
      const expected = records[frame.record.recordSeq - 1]!;
      assert.equal(canonicalLogicalDigest(frame.record), canonicalLogicalDigest(expected));
    }
  });

  it('跨帧窗口越界回引被拦截并归入损坏区间，后续链起始帧恢复正常', () => {
    const dictKey = crc32c(Buffer.from(BOOTH, 'utf8')) >>> 0;
    const writer = new BitWriter();
    writer.writeBits(LZ_SHARED_STREAM_MAGIC_BYTE, 8);
    writer.writeBits(SHARED_DICT_FLAG_CHAIN_START, 8);
    writer.writeBoundedVarint(1);
    writer.writeBits(dictKey, 32);
    writer.writeBits(0, 32);
    writer.writeBoundedVarint(16);
    writer.writeBits(0, 2);
    writer.writeBoundedVarint(2);
    writer.writeBits(0x41, 8);
    writer.writeBits(0x42, 8);
    writer.writeBits(2, 2);
    writer.writeBoundedVarint(64);
    writer.writeBoundedVarint(8);
    writer.writeBits(3, 2);
    const oobFrame = buildCraftedSharedDictFrame(writer.finish(), { recordSeq: 1, declaredUncompressedLength: 16 });

    const records = buildNightMarketRecords(2);
    const encoder = new SharedWindowChainEncoder();
    const g1 = encoder.encodeRecord(records[0]!);
    const g2 = encoder.encodeRecord(records[1]!);
    const stream = Buffer.concat([
      encodeContainerHeader({ containerVersion: 2, flags: CONTAINER_FLAG_SHARED_DICT_WINDOW }),
      oobFrame, g1, g2,
    ]);
    const scan = scanArchiveStream(stream, { resyncOnCorruption: true });
    assert.equal(scan.corruptSpans.length, 1);
    assert.equal(scan.corruptSpans[0]!.primaryErrorCode, 'BITSTREAM_BACKREF_OOB');
    assert.equal(scan.frames.length, 2);
    assert.deepEqual(scan.frames.map((f) => f.record.recordSeq), [1, 2]);
  });

  it('无上下文的独立共享延续帧被拒绝，链起始帧可独立解码', () => {
    const records = buildNightMarketRecords(2);
    const encoder = new SharedWindowChainEncoder();
    const f1 = encoder.encodeRecord(records[0]!);
    const f2 = encoder.encodeRecord(records[1]!);

    const standaloneStart = decodeRecordFrameAt(f1, 0);
    assert.equal(standaloneStart.record.recordSeq, 1);
    assert.equal(standaloneStart.sharedDict, true);
    assert.equal(standaloneStart.dictGeneration, 1);

    assertWireError(() => decodeRecordFrameAt(f2, 0), 'DICT_PREDECESSOR_POLLUTED');
  });
});

describe('封口代次重置恢复与离线升级自包含重整', () => {
  it('前半场坏块隔离前代次，合法 CHECKPOINT_SEAL 开启新代次后整卷业务立即恢复', () => {
    const records = buildSealedNightMarketRecords(5, 4);
    const archive = encodeArchive(records, { sharedWindow: true });
    const cleanScan = scanArchiveStream(archive);
    const target = cleanScan.frames[1]!;
    const mutated = corruptFrameBodyByte(archive, target.startOffset, target.endOffset);

    const scan = scanArchiveStream(mutated, { resyncOnCorruption: true });
    assert.deepEqual(scan.frames.map((f) => f.record.recordSeq), [1, 6, 7, 8, 9, 10]);
    assert.deepEqual(scan.quarantinedFrames.map((q) => q.recordSeq), [3, 4, 5]);

    const corpus = new Map(records.map((rec) => [rec.recordSeq, rec]));
    for (const frame of scan.frames) {
      const expected = corpus.get(frame.record.recordSeq)!;
      assert.equal(canonicalLogicalDigest(frame.record), canonicalLogicalDigest(expected));
    }
    const sealFrame = scan.frames.find((f) => f.record.operation === 'CHECKPOINT_SEAL')!;
    assert.equal(sealFrame.record.recordSeq, 6);
    const postSeal = scan.frames.filter((f) => f.record.recordSeq > 6);
    assert.equal(postSeal.length, 4);
    assert.ok(postSeal.every((f) => f.dictGeneration === 2));
  });

  it('对含共享窗口帧与中段坏帧的归档执行升级，输出 v2 归档关闭重同步后 100% 自包含可读且摘要严格相等', () => {
    const records = buildSealedNightMarketRecords(6, 3);
    const archive = encodeArchive(records, { sharedWindow: true });
    const cleanScan = scanArchiveStream(archive);
    const target = cleanScan.frames[2]!;
    const mutated = corruptFrameBodyByte(archive, target.startOffset, target.endOffset);

    const sourceScan = scanArchiveStream(mutated, { resyncOnCorruption: true });
    assert.ok(sourceScan.quarantinedFrames.length >= 1);

    const upgraded = upgradeArchiveToV2(mutated, { allowBypassCorruptSpans: true });
    assert.equal(upgraded.manifest.dictQuarantinedFrames, sourceScan.quarantinedFrames.length);
    assert.equal(upgraded.manifest.sharedDictFramesRecovered, sourceScan.frames.filter((f) => f.sharedDict).length);
    assert.equal(upgraded.manifest.logicalEquivalenceVerified, true);

    const rescan = scanArchiveStream(upgraded.upgradedBuffer, { resyncOnCorruption: false });
    assert.equal(rescan.isClean, true);
    assert.equal(rescan.frames.length, sourceScan.frames.length);
    assert.ok(rescan.frames.every((f) => !f.sharedDict), '默认升级输出必须为无跨帧依赖的自包含帧');
    for (let i = 0; i < sourceScan.frames.length; i += 1) {
      assert.equal(rescan.frames[i]!.logicalDigest, sourceScan.frames[i]!.logicalDigest);
    }

    const upgradedShared = upgradeArchiveToV2(mutated, { allowBypassCorruptSpans: true, sharedWindow: true });
    const rescanShared = scanArchiveStream(upgradedShared.upgradedBuffer, { resyncOnCorruption: false });
    assert.equal(rescanShared.isClean, true);
    assert.equal(rescanShared.frames.length, sourceScan.frames.length);
    for (let i = 0; i < sourceScan.frames.length; i += 1) {
      assert.equal(rescanShared.frames[i]!.logicalDigest, sourceScan.frames[i]!.logicalDigest);
    }
  });
});

describe('台账待补前驱异常证据与补交接续结算', () => {
  it('被隔离帧作为待补前驱证据留存偏移与哈希，不计入确认金额也不误冻同服务台票根', () => {
    const records: StubRecord[] = [
      { boothId: BOOTH, recordSeq: 1, operation: 'ISSUE_STUB', stubSerial: 'STUB-NM-A', eventTimestampSec: 1_765_400_000, seatZone: ZONE, noteText: NOTE },
      { boothId: BOOTH, recordSeq: 2, operation: 'ISSUE_STUB', stubSerial: 'STUB-NM-B', eventTimestampSec: 1_765_400_060, seatZone: ZONE, noteText: NOTE },
      { boothId: BOOTH, recordSeq: 3, operation: 'REDEEM_PERK', stubSerial: 'STUB-NM-B', eventTimestampSec: 1_765_400_120, perkCode: 'PERK-TEA-1500', discountCents: 1500 },
      { boothId: BOOTH, recordSeq: 4, operation: 'REDEEM_PERK', stubSerial: 'STUB-NM-A', eventTimestampSec: 1_765_400_180, perkCode: 'PERK-TEA-2200', discountCents: 2200 },
      { boothId: BOOTH, recordSeq: 5, operation: 'CHECKPOINT_SEAL', stubSerial: 'SEAL-NM-1', eventTimestampSec: 1_765_400_240, sealedCount: 4 },
    ];
    const archive = encodeArchive(records, { sharedWindow: true });
    const cleanScan = scanArchiveStream(archive);
    const target = cleanScan.frames[2]!;
    const mutated = corruptFrameBodyByte(archive, target.startOffset, target.endOffset);
    const scan = scanArchiveStream(mutated, { resyncOnCorruption: true });
    assert.equal(scan.quarantinedFrames.length, 1);
    assert.equal(scan.quarantinedFrames[0]!.recordSeq, 4);

    const ledger = new EvidenceLedger();
    const snap1 = ledger.ingestScanResult(scan, 'night-spool');
    assert.equal(snap1.summary.pendingPredecessorQuarantines, 1);
    assert.equal(snap1.summary.confirmedDiscountCents, 0);
    assert.equal(snap1.summary.frozenConflictStubs, 0);
    const stubA = snap1.stubs.find((s) => s.stubSerial === 'STUB-NM-A')!;
    const stubB = snap1.stubs.find((s) => s.stubSerial === 'STUB-NM-B')!;
    assert.equal(stubA.status, 'ISSUED');
    assert.equal(stubB.status, 'ISSUED');

    const pending = snap1.pendingPredecessorEvidence[0]!;
    assert.equal(pending.recordSeq, 4);
    assert.ok(pending.endOffset > pending.startOffset);
    assert.equal(pending.rawSha256.length, 64);
    assert.equal(pending.sourceLabel, 'night-spool');

    const retransmit = encodeArchive([records[2]!, records[3]!], { containerVersion: 2, frameVersion: 2, compress: true });
    const snap2 = ledger.ingestScanResult(scanArchiveStream(retransmit), 'independent-retransmit');
    assert.equal(snap2.summary.confirmedDiscountCents, 3700);
    assert.equal(snap2.summary.confirmedRedeemedStubs, 2);
    assert.equal(snap2.summary.frozenConflictStubs, 0);

    const forgedConflict = encodeArchive([
      { ...records[2]!, perkCode: 'PERK-FORGED-9900', discountCents: 9900 },
    ], { containerVersion: 2, frameVersion: 2, compress: true });
    const snap3 = ledger.ingestScanResult(scanArchiveStream(forgedConflict), 'forged-late-spool');
    assert.equal(snap3.summary.frozenConflictStubs, 1);
    assert.equal(snap3.summary.confirmedDiscountCents, 2200);
    const frozenB = snap3.stubs.find((s) => s.stubSerial === 'STUB-NM-B')!;
    assert.equal(frozenB.status, 'FROZEN_CONFLICT');
    const stillFineA = snap3.stubs.find((s) => s.stubSerial === 'STUB-NM-A')!;
    assert.equal(stillFineA.status, 'REDEEMED');
  });
});

describe('固定种子共享字典对抗回归', () => {
  it('60 轮五向量对抗变异下零静默错译、封口后 100% 恢复、升级自包含', () => {
    const report = runSharedDictAdversarialCampaign({ seed: 0x20261210, iterations: 60 });
    assert.equal(report.allInvariantsHeld, true, JSON.stringify(report.violations, null, 2));
    assert.equal(report.vectorCounts.MID_CHAIN_FRAME_DROP, 12);
    assert.equal(report.vectorCounts.FORGED_ANCHOR_DECOY, 12);
    assert.equal(report.vectorCounts.SEAL_GENERATION_RESET, 12);
    assert.equal(report.vectorCounts.CROSS_FRAME_BACKREF_OOB, 12);
    assert.equal(report.vectorCounts.BOOTH_INTERLEAVE_INJECTION, 12);
    assert.ok(report.totalQuarantinedFrames > 0);
    assert.equal(report.postResetRecoveryPassed, report.postResetRecoveryChecks);
    assert.ok(report.decodedFramesVerified > 0);
    assert.equal(report.upgradeSelfChecks, 60);
  });

  it('相同种子完全可复现，不同种子产生独立变异序列', () => {
    const reportA = runSharedDictAdversarialCampaign({ seed: 777, iterations: 20 });
    const reportB = runSharedDictAdversarialCampaign({ seed: 777, iterations: 20 });
    const reportC = runSharedDictAdversarialCampaign({ seed: 778, iterations: 20 });
    assert.deepEqual(reportA, reportB);
    assert.equal(reportA.allInvariantsHeld, true);
    assert.equal(reportC.allInvariantsHeld, true);
    assert.notDeepEqual(
      { quarantined: reportA.totalQuarantinedFrames, verified: reportA.decodedFramesVerified },
      { quarantined: reportC.totalQuarantinedFrames, verified: reportC.decodedFramesVerified },
    );
  });
});
