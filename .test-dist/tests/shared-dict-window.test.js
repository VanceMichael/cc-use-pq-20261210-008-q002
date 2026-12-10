"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
const strict_1 = __importDefault(require("node:assert/strict"));
const node_test_1 = require("node:test");
const index_1 = require("../src/index");
const BOOTH = 'BOOTH-NIGHT-E1';
const ZONE = 'SQUARE-NIGHT-A';
const NOTE = '夜市观赛专场商圈联动券登记';
function buildNightMarketRecords(count, startSeq = 1) {
    const records = [];
    for (let i = 0; i < count; i += 1) {
        const serial = `STUB-NM-2026-${String(1000 + i)}`;
        if (i % 2 === 0) {
            records.push({
                boothId: BOOTH, recordSeq: startSeq + i, operation: 'ISSUE_STUB', stubSerial: serial,
                eventTimestampSec: 1_765_400_000 + i * 60, seatZone: ZONE, noteText: NOTE,
            });
        }
        else {
            records.push({
                boothId: BOOTH, recordSeq: startSeq + i, operation: 'REDEEM_PERK', stubSerial: serial,
                eventTimestampSec: 1_765_400_000 + i * 60,
                perkCode: `PERK-TEA-${1500 + (i % 3) * 500}`, discountCents: 1500 + (i % 3) * 500,
            });
        }
    }
    return records;
}
function buildSealedNightMarketRecords(preSeal, postSeal) {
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
function corruptFrameBodyByte(archive, frameStart, frameEnd, salt = 0x5a) {
    const mutated = Buffer.from(archive);
    const bodyLen = Math.max(1, frameEnd - frameStart - index_1.STBF_HEADER_BYTES);
    mutated[frameStart + index_1.STBF_HEADER_BYTES + (bodyLen >> 1)] ^= salt;
    return mutated;
}
function assertWireError(fn, expectedCode) {
    strict_1.default.throws(fn, (err) => {
        strict_1.default.ok(err instanceof index_1.WireCodecError, `期望抛出 WireCodecError，实际为 ${String(err)}`);
        strict_1.default.equal(err.code, expectedCode);
        return true;
    });
}
(0, node_test_1.describe)('同代次跨帧共享历史窗口编解码无损一致性与体积、窗口门禁', () => {
    (0, node_test_1.it)('启用共享窗口的归档解码出与单帧独立编码完全一致的记录与逻辑摘要', () => {
        const records = buildNightMarketRecords(36);
        const sharedArchive = (0, index_1.encodeArchive)(records, { sharedWindow: true, venueEpoch: 2026 });
        const independentArchive = (0, index_1.encodeArchive)(records, { containerVersion: 2, frameVersion: 2, compress: true, venueEpoch: 2026 });
        const sharedScan = (0, index_1.scanArchiveStream)(sharedArchive);
        const independentScan = (0, index_1.scanArchiveStream)(independentArchive);
        strict_1.default.equal(sharedScan.isClean, true);
        strict_1.default.equal(sharedScan.quarantinedFrames.length, 0);
        strict_1.default.equal(sharedScan.frames.length, records.length);
        strict_1.default.equal(independentScan.frames.length, records.length);
        for (let i = 0; i < records.length; i += 1) {
            strict_1.default.equal(sharedScan.frames[i].logicalDigest, independentScan.frames[i].logicalDigest);
            strict_1.default.deepEqual(sharedScan.frames[i].record, independentScan.frames[i].record);
            strict_1.default.equal(sharedScan.frames[i].sharedDict, true);
            strict_1.default.equal(independentScan.frames[i].sharedDict, false);
        }
        strict_1.default.notEqual((sharedScan.containerHeader.flags & index_1.CONTAINER_FLAG_SHARED_DICT_WINDOW), 0, '共享窗口归档必须在容器头置位共享字典标志');
        strict_1.default.equal((independentScan.containerHeader.flags & index_1.CONTAINER_FLAG_SHARED_DICT_WINDOW), 0);
    });
    (0, node_test_1.it)('对连续 30 条以上同场区商圈记录归档总字节数缩减至少 35%，且窗口驻留不越上限', () => {
        const records = buildNightMarketRecords(36);
        const sharedArchive = (0, index_1.encodeArchive)(records, { sharedWindow: true });
        const independentArchive = (0, index_1.encodeArchive)(records, { containerVersion: 2, frameVersion: 2, compress: true });
        strict_1.default.ok(sharedArchive.byteLength <= Math.floor(independentArchive.byteLength * 0.65), `共享窗口归档 ${sharedArchive.byteLength}B 未较独立压缩 ${independentArchive.byteLength}B 缩减 35%`);
        const scan = (0, index_1.scanArchiveStream)(sharedArchive);
        strict_1.default.ok(scan.maxDictWindowResidentBytes <= index_1.DEFAULT_DECODE_BUDGET.maxSlidingWindowBytes, `解码侧窗口驻留 ${scan.maxDictWindowResidentBytes} 超出上限 ${index_1.DEFAULT_DECODE_BUDGET.maxSlidingWindowBytes}`);
        const chainEncoder = new index_1.SharedWindowChainEncoder();
        for (const record of records)
            chainEncoder.encodeRecord(record);
        strict_1.default.ok(chainEncoder.peakWindowResidentBytes <= index_1.DEFAULT_DECODE_BUDGET.maxSlidingWindowBytes, `编码侧窗口驻留 ${chainEncoder.peakWindowResidentBytes} 超出上限 ${index_1.DEFAULT_DECODE_BUDGET.maxSlidingWindowBytes}`);
    });
    (0, node_test_1.it)('在收紧的 maxSlidingWindowBytes 预算下仍保持往返无损、驻留上限与 35% 缩减门禁', () => {
        const tightBudget = { maxSlidingWindowBytes: 512 };
        const records = buildNightMarketRecords(36);
        const sharedArchive = (0, index_1.encodeArchive)(records, { sharedWindow: true, budget: tightBudget });
        const independentArchive = (0, index_1.encodeArchive)(records, { containerVersion: 2, frameVersion: 2, compress: true, budget: tightBudget });
        const scan = (0, index_1.scanArchiveStream)(sharedArchive, { budget: tightBudget });
        strict_1.default.equal(scan.isClean, true);
        strict_1.default.equal(scan.frames.length, records.length);
        strict_1.default.ok(scan.maxDictWindowResidentBytes <= 512, `紧预算下窗口驻留 ${scan.maxDictWindowResidentBytes} 越界`);
        const chainEncoder = new index_1.SharedWindowChainEncoder(tightBudget);
        for (const record of records)
            chainEncoder.encodeRecord(record);
        strict_1.default.ok(chainEncoder.peakWindowResidentBytes <= 512);
        strict_1.default.ok(sharedArchive.byteLength <= Math.floor(independentArchive.byteLength * 0.65), `紧预算下共享窗口归档 ${sharedArchive.byteLength}B 未较独立压缩 ${independentArchive.byteLength}B 缩减 35%`);
        const indepScan = (0, index_1.scanArchiveStream)(independentArchive, { budget: tightBudget });
        for (let i = 0; i < records.length; i += 1) {
            strict_1.default.equal(scan.frames[i].logicalDigest, indepScan.frames[i].logicalDigest);
        }
    });
    (0, node_test_1.it)('共享窗口模式仅支持 v2，拒绝 v1 帧版本与未压缩组合', () => {
        const records = buildNightMarketRecords(2);
        assertWireError(() => (0, index_1.encodeArchive)(records, { sharedWindow: true, frameVersion: 1 }), 'FRAME_INVALID_FLAGS');
        assertWireError(() => (0, index_1.encodeArchive)(records, { sharedWindow: true, compress: false }), 'FRAME_INVALID_FLAGS');
        assertWireError(() => (0, index_1.encodeRecordFrame)(records[0], { frameVersion: 1, sharedDict: { generation: 1, chainStart: true, explicitReset: false, window: Buffer.alloc(0) } }), 'FRAME_INVALID_FLAGS');
        const v1Frame = Buffer.from((0, index_1.encodeRecordFrame)(records[0], { frameVersion: 1, compress: false }));
        v1Frame[5] = (v1Frame[5] | 0x40) & 0xff;
        v1Frame.writeUInt16BE((0, index_1.crc16Ccitt)(v1Frame, 0, 22), 22);
        assertWireError(() => (0, index_1.decodeFrameHeaderAt)(v1Frame, 0), 'FRAME_INVALID_FLAGS');
        const v2PlainFrame = Buffer.from((0, index_1.encodeRecordFrame)(records[0], { frameVersion: 2, compress: false }));
        v2PlainFrame[5] = (v2PlainFrame[5] | 0x40) & 0xff;
        v2PlainFrame.writeUInt16BE((0, index_1.crc16Ccitt)(v2PlainFrame, 0, 22), 22);
        assertWireError(() => (0, index_1.decodeFrameHeaderAt)(v2PlainFrame, 0), 'FRAME_INVALID_FLAGS');
    });
});
(0, node_test_1.describe)('字典污染隔离：坏帧跳过、序号缺口、混插与伪造锚点', () => {
    (0, node_test_1.it)('中段坏帧被重同步跳过后，沿残缺历史窗口回引的后继帧全部被隔离且零静默错译', () => {
        const records = buildNightMarketRecords(10);
        const archive = (0, index_1.encodeArchive)(records, { sharedWindow: true });
        const cleanScan = (0, index_1.scanArchiveStream)(archive);
        const target = cleanScan.frames[3];
        const mutated = corruptFrameBodyByte(archive, target.startOffset, target.endOffset);
        const scan = (0, index_1.scanArchiveStream)(mutated, { resyncOnCorruption: true });
        strict_1.default.equal(scan.frames.length, 3);
        strict_1.default.equal(scan.quarantinedFrames.length, 6);
        strict_1.default.equal(scan.corruptSpans.length, 1);
        strict_1.default.equal(scan.isClean, false);
        const corpus = new Map(records.map((rec) => [rec.recordSeq, rec]));
        for (const frame of scan.frames) {
            const expected = corpus.get(frame.record.recordSeq);
            strict_1.default.equal((0, index_1.canonicalLogicalDigest)(frame.record), (0, index_1.canonicalLogicalDigest)(expected));
        }
        strict_1.default.deepEqual(scan.quarantinedFrames.map((q) => q.recordSeq), [5, 6, 7, 8, 9, 10]);
        for (const quarantined of scan.quarantinedFrames) {
            strict_1.default.ok(quarantined.endOffset > quarantined.startOffset);
            strict_1.default.equal(quarantined.rawSha256.length, 64);
            strict_1.default.ok(quarantined.cause.length > 0);
            strict_1.default.notEqual(quarantined.dictKey, null);
            strict_1.default.equal(quarantined.dictGeneration, 1);
        }
    });
    (0, node_test_1.it)('同服务台序号缺口触发字典前驱污染隔离', () => {
        const records = buildNightMarketRecords(2);
        const encoder = new index_1.SharedWindowChainEncoder();
        const f1 = encoder.encodeRecord(records[0]);
        const f2 = encoder.encodeRecord(records[1]);
        const snapshot = encoder.snapshotChainState();
        strict_1.default.equal(snapshot.lastRecordSeq, 2);
        const gapRecord = { ...buildNightMarketRecords(3)[2], recordSeq: 4 };
        const gapFrame = (0, index_1.encodeRecordFrame)(gapRecord, {
            frameVersion: 2,
            sharedDict: { generation: snapshot.generation, chainStart: false, explicitReset: false, window: snapshot.window },
        });
        const stream = Buffer.concat([
            (0, index_1.encodeContainerHeader)({ containerVersion: 2, flags: index_1.CONTAINER_FLAG_SHARED_DICT_WINDOW }),
            f1, f2, gapFrame,
        ]);
        const scan = (0, index_1.scanArchiveStream)(stream);
        strict_1.default.equal(scan.frames.length, 2);
        strict_1.default.equal(scan.quarantinedFrames.length, 1);
        strict_1.default.match(scan.quarantinedFrames[0].cause, /序号缺口/);
    });
    (0, node_test_1.it)('不同服务台记录混插入活跃字典链时被明确隔离，且原链后续合法记录不受影响', () => {
        const records = buildNightMarketRecords(3);
        const encoder = new index_1.SharedWindowChainEncoder();
        const f1 = encoder.encodeRecord(records[0]);
        const f2 = encoder.encodeRecord(records[1]);
        const snapshot = encoder.snapshotChainState();
        const f3 = encoder.encodeRecord(records[2]);
        const foreign = {
            boothId: 'BOOTH-INTRUDER-9', recordSeq: 3, operation: 'ISSUE_STUB', stubSerial: 'STUB-FORGED-1',
            eventTimestampSec: 1_765_410_000, seatZone: ZONE,
        };
        const foreignFrame = (0, index_1.encodeRecordFrame)(foreign, {
            frameVersion: 2,
            sharedDict: { generation: 1, chainStart: false, explicitReset: false, window: snapshot.window },
        });
        const stream = Buffer.concat([
            (0, index_1.encodeContainerHeader)({ containerVersion: 2, flags: index_1.CONTAINER_FLAG_SHARED_DICT_WINDOW }),
            f1, f2, foreignFrame, f3,
        ]);
        const scan = (0, index_1.scanArchiveStream)(stream);
        strict_1.default.equal(scan.quarantinedFrames.length, 1);
        strict_1.default.match(scan.quarantinedFrames[0].cause, /混插/);
        strict_1.default.equal(scan.frames.length, 3);
        strict_1.default.deepEqual(scan.frames.map((f) => f.record.recordSeq), [1, 2, 3]);
    });
    (0, node_test_1.it)('伪造前驱字典锚点的畸形链起始帧被拦截，合法独立起始帧立即恢复解码', () => {
        const records = buildNightMarketRecords(4);
        const encoderA = new index_1.SharedWindowChainEncoder();
        const f1 = encoderA.encodeRecord(records[0]);
        const f2 = encoderA.encodeRecord(records[1]);
        const forged = Buffer.from(f1);
        forged[index_1.STBF_HEADER_BYTES + 7] = (forged[index_1.STBF_HEADER_BYTES + 7] ^ 0xa5) & 0xff;
        (0, index_1.repairFrameCrcs)(forged);
        const encoderB = new index_1.SharedWindowChainEncoder();
        const g1 = encoderB.encodeRecord({ ...records[2], recordSeq: 3 });
        const g2 = encoderB.encodeRecord({ ...records[3], recordSeq: 4 });
        const stream = Buffer.concat([
            (0, index_1.encodeContainerHeader)({ containerVersion: 2, flags: index_1.CONTAINER_FLAG_SHARED_DICT_WINDOW }),
            f1, f2, forged, g1, g2,
        ]);
        const scan = (0, index_1.scanArchiveStream)(stream, { resyncOnCorruption: true });
        strict_1.default.equal(scan.corruptSpans.length, 1);
        strict_1.default.equal(scan.corruptSpans[0].primaryErrorCode, 'DICT_HEADER_MALFORMED');
        strict_1.default.equal(scan.quarantinedFrames.length, 0);
        strict_1.default.equal(scan.frames.length, 4);
        strict_1.default.deepEqual(scan.frames.map((f) => f.record.recordSeq), [1, 2, 3, 4]);
        for (const frame of scan.frames) {
            const expected = records[frame.record.recordSeq - 1];
            strict_1.default.equal((0, index_1.canonicalLogicalDigest)(frame.record), (0, index_1.canonicalLogicalDigest)(expected));
        }
    });
    (0, node_test_1.it)('跨帧窗口越界回引被拦截并归入损坏区间，后续链起始帧恢复正常', () => {
        const dictKey = (0, index_1.crc32c)(Buffer.from(BOOTH, 'utf8')) >>> 0;
        const writer = new index_1.BitWriter();
        writer.writeBits(index_1.LZ_SHARED_STREAM_MAGIC_BYTE, 8);
        writer.writeBits(index_1.SHARED_DICT_FLAG_CHAIN_START, 8);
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
        const oobFrame = (0, index_1.buildCraftedSharedDictFrame)(writer.finish(), { recordSeq: 1, declaredUncompressedLength: 16 });
        const records = buildNightMarketRecords(2);
        const encoder = new index_1.SharedWindowChainEncoder();
        const g1 = encoder.encodeRecord(records[0]);
        const g2 = encoder.encodeRecord(records[1]);
        const stream = Buffer.concat([
            (0, index_1.encodeContainerHeader)({ containerVersion: 2, flags: index_1.CONTAINER_FLAG_SHARED_DICT_WINDOW }),
            oobFrame, g1, g2,
        ]);
        const scan = (0, index_1.scanArchiveStream)(stream, { resyncOnCorruption: true });
        strict_1.default.equal(scan.corruptSpans.length, 1);
        strict_1.default.equal(scan.corruptSpans[0].primaryErrorCode, 'BITSTREAM_BACKREF_OOB');
        strict_1.default.equal(scan.frames.length, 2);
        strict_1.default.deepEqual(scan.frames.map((f) => f.record.recordSeq), [1, 2]);
    });
    (0, node_test_1.it)('无上下文的独立共享延续帧被拒绝，链起始帧可独立解码', () => {
        const records = buildNightMarketRecords(2);
        const encoder = new index_1.SharedWindowChainEncoder();
        const f1 = encoder.encodeRecord(records[0]);
        const f2 = encoder.encodeRecord(records[1]);
        const standaloneStart = (0, index_1.decodeRecordFrameAt)(f1, 0);
        strict_1.default.equal(standaloneStart.record.recordSeq, 1);
        strict_1.default.equal(standaloneStart.sharedDict, true);
        strict_1.default.equal(standaloneStart.dictGeneration, 1);
        assertWireError(() => (0, index_1.decodeRecordFrameAt)(f2, 0), 'DICT_PREDECESSOR_POLLUTED');
    });
});
(0, node_test_1.describe)('封口代次重置恢复与离线升级自包含重整', () => {
    (0, node_test_1.it)('前半场坏块隔离前代次，合法 CHECKPOINT_SEAL 开启新代次后整卷业务立即恢复', () => {
        const records = buildSealedNightMarketRecords(5, 4);
        const archive = (0, index_1.encodeArchive)(records, { sharedWindow: true });
        const cleanScan = (0, index_1.scanArchiveStream)(archive);
        const target = cleanScan.frames[1];
        const mutated = corruptFrameBodyByte(archive, target.startOffset, target.endOffset);
        const scan = (0, index_1.scanArchiveStream)(mutated, { resyncOnCorruption: true });
        strict_1.default.deepEqual(scan.frames.map((f) => f.record.recordSeq), [1, 6, 7, 8, 9, 10]);
        strict_1.default.deepEqual(scan.quarantinedFrames.map((q) => q.recordSeq), [3, 4, 5]);
        const corpus = new Map(records.map((rec) => [rec.recordSeq, rec]));
        for (const frame of scan.frames) {
            const expected = corpus.get(frame.record.recordSeq);
            strict_1.default.equal((0, index_1.canonicalLogicalDigest)(frame.record), (0, index_1.canonicalLogicalDigest)(expected));
        }
        const sealFrame = scan.frames.find((f) => f.record.operation === 'CHECKPOINT_SEAL');
        strict_1.default.equal(sealFrame.record.recordSeq, 6);
        const postSeal = scan.frames.filter((f) => f.record.recordSeq > 6);
        strict_1.default.equal(postSeal.length, 4);
        strict_1.default.ok(postSeal.every((f) => f.dictGeneration === 2));
    });
    (0, node_test_1.it)('对含共享窗口帧与中段坏帧的归档执行升级，输出 v2 归档关闭重同步后 100% 自包含可读且摘要严格相等', () => {
        const records = buildSealedNightMarketRecords(6, 3);
        const archive = (0, index_1.encodeArchive)(records, { sharedWindow: true });
        const cleanScan = (0, index_1.scanArchiveStream)(archive);
        const target = cleanScan.frames[2];
        const mutated = corruptFrameBodyByte(archive, target.startOffset, target.endOffset);
        const sourceScan = (0, index_1.scanArchiveStream)(mutated, { resyncOnCorruption: true });
        strict_1.default.ok(sourceScan.quarantinedFrames.length >= 1);
        const upgraded = (0, index_1.upgradeArchiveToV2)(mutated, { allowBypassCorruptSpans: true });
        strict_1.default.equal(upgraded.manifest.dictQuarantinedFrames, sourceScan.quarantinedFrames.length);
        strict_1.default.equal(upgraded.manifest.sharedDictFramesRecovered, sourceScan.frames.filter((f) => f.sharedDict).length);
        strict_1.default.equal(upgraded.manifest.logicalEquivalenceVerified, true);
        const rescan = (0, index_1.scanArchiveStream)(upgraded.upgradedBuffer, { resyncOnCorruption: false });
        strict_1.default.equal(rescan.isClean, true);
        strict_1.default.equal(rescan.frames.length, sourceScan.frames.length);
        strict_1.default.ok(rescan.frames.every((f) => !f.sharedDict), '默认升级输出必须为无跨帧依赖的自包含帧');
        for (let i = 0; i < sourceScan.frames.length; i += 1) {
            strict_1.default.equal(rescan.frames[i].logicalDigest, sourceScan.frames[i].logicalDigest);
        }
        const upgradedShared = (0, index_1.upgradeArchiveToV2)(mutated, { allowBypassCorruptSpans: true, sharedWindow: true });
        const rescanShared = (0, index_1.scanArchiveStream)(upgradedShared.upgradedBuffer, { resyncOnCorruption: false });
        strict_1.default.equal(rescanShared.isClean, true);
        strict_1.default.equal(rescanShared.frames.length, sourceScan.frames.length);
        for (let i = 0; i < sourceScan.frames.length; i += 1) {
            strict_1.default.equal(rescanShared.frames[i].logicalDigest, sourceScan.frames[i].logicalDigest);
        }
    });
});
(0, node_test_1.describe)('台账待补前驱异常证据与补交接续结算', () => {
    (0, node_test_1.it)('被隔离帧作为待补前驱证据留存偏移与哈希，不计入确认金额也不误冻同服务台票根', () => {
        const records = [
            { boothId: BOOTH, recordSeq: 1, operation: 'ISSUE_STUB', stubSerial: 'STUB-NM-A', eventTimestampSec: 1_765_400_000, seatZone: ZONE, noteText: NOTE },
            { boothId: BOOTH, recordSeq: 2, operation: 'ISSUE_STUB', stubSerial: 'STUB-NM-B', eventTimestampSec: 1_765_400_060, seatZone: ZONE, noteText: NOTE },
            { boothId: BOOTH, recordSeq: 3, operation: 'REDEEM_PERK', stubSerial: 'STUB-NM-B', eventTimestampSec: 1_765_400_120, perkCode: 'PERK-TEA-1500', discountCents: 1500 },
            { boothId: BOOTH, recordSeq: 4, operation: 'REDEEM_PERK', stubSerial: 'STUB-NM-A', eventTimestampSec: 1_765_400_180, perkCode: 'PERK-TEA-2200', discountCents: 2200 },
            { boothId: BOOTH, recordSeq: 5, operation: 'CHECKPOINT_SEAL', stubSerial: 'SEAL-NM-1', eventTimestampSec: 1_765_400_240, sealedCount: 4 },
        ];
        const archive = (0, index_1.encodeArchive)(records, { sharedWindow: true });
        const cleanScan = (0, index_1.scanArchiveStream)(archive);
        const target = cleanScan.frames[2];
        const mutated = corruptFrameBodyByte(archive, target.startOffset, target.endOffset);
        const scan = (0, index_1.scanArchiveStream)(mutated, { resyncOnCorruption: true });
        strict_1.default.equal(scan.quarantinedFrames.length, 1);
        strict_1.default.equal(scan.quarantinedFrames[0].recordSeq, 4);
        const ledger = new index_1.EvidenceLedger();
        const snap1 = ledger.ingestScanResult(scan, 'night-spool');
        strict_1.default.equal(snap1.summary.pendingPredecessorQuarantines, 1);
        strict_1.default.equal(snap1.summary.confirmedDiscountCents, 0);
        strict_1.default.equal(snap1.summary.frozenConflictStubs, 0);
        const stubA = snap1.stubs.find((s) => s.stubSerial === 'STUB-NM-A');
        const stubB = snap1.stubs.find((s) => s.stubSerial === 'STUB-NM-B');
        strict_1.default.equal(stubA.status, 'ISSUED');
        strict_1.default.equal(stubB.status, 'ISSUED');
        const pending = snap1.pendingPredecessorEvidence[0];
        strict_1.default.equal(pending.recordSeq, 4);
        strict_1.default.ok(pending.endOffset > pending.startOffset);
        strict_1.default.equal(pending.rawSha256.length, 64);
        strict_1.default.equal(pending.sourceLabel, 'night-spool');
        const retransmit = (0, index_1.encodeArchive)([records[2], records[3]], { containerVersion: 2, frameVersion: 2, compress: true });
        const snap2 = ledger.ingestScanResult((0, index_1.scanArchiveStream)(retransmit), 'independent-retransmit');
        strict_1.default.equal(snap2.summary.confirmedDiscountCents, 3700);
        strict_1.default.equal(snap2.summary.confirmedRedeemedStubs, 2);
        strict_1.default.equal(snap2.summary.frozenConflictStubs, 0);
        const forgedConflict = (0, index_1.encodeArchive)([
            { ...records[2], perkCode: 'PERK-FORGED-9900', discountCents: 9900 },
        ], { containerVersion: 2, frameVersion: 2, compress: true });
        const snap3 = ledger.ingestScanResult((0, index_1.scanArchiveStream)(forgedConflict), 'forged-late-spool');
        strict_1.default.equal(snap3.summary.frozenConflictStubs, 1);
        strict_1.default.equal(snap3.summary.confirmedDiscountCents, 2200);
        const frozenB = snap3.stubs.find((s) => s.stubSerial === 'STUB-NM-B');
        strict_1.default.equal(frozenB.status, 'FROZEN_CONFLICT');
        const stillFineA = snap3.stubs.find((s) => s.stubSerial === 'STUB-NM-A');
        strict_1.default.equal(stillFineA.status, 'REDEEMED');
    });
});
(0, node_test_1.describe)('固定种子共享字典对抗回归', () => {
    (0, node_test_1.it)('60 轮五向量对抗变异下零静默错译、封口后 100% 恢复、升级自包含', () => {
        const report = (0, index_1.runSharedDictAdversarialCampaign)({ seed: 0x20261210, iterations: 60 });
        strict_1.default.equal(report.allInvariantsHeld, true, JSON.stringify(report.violations, null, 2));
        strict_1.default.equal(report.vectorCounts.MID_CHAIN_FRAME_DROP, 12);
        strict_1.default.equal(report.vectorCounts.FORGED_ANCHOR_DECOY, 12);
        strict_1.default.equal(report.vectorCounts.SEAL_GENERATION_RESET, 12);
        strict_1.default.equal(report.vectorCounts.CROSS_FRAME_BACKREF_OOB, 12);
        strict_1.default.equal(report.vectorCounts.BOOTH_INTERLEAVE_INJECTION, 12);
        strict_1.default.ok(report.totalQuarantinedFrames > 0);
        strict_1.default.equal(report.postResetRecoveryPassed, report.postResetRecoveryChecks);
        strict_1.default.ok(report.decodedFramesVerified > 0);
        strict_1.default.equal(report.upgradeSelfChecks, 60);
    });
    (0, node_test_1.it)('相同种子完全可复现，不同种子产生独立变异序列', () => {
        const reportA = (0, index_1.runSharedDictAdversarialCampaign)({ seed: 777, iterations: 20 });
        const reportB = (0, index_1.runSharedDictAdversarialCampaign)({ seed: 777, iterations: 20 });
        const reportC = (0, index_1.runSharedDictAdversarialCampaign)({ seed: 778, iterations: 20 });
        strict_1.default.deepEqual(reportA, reportB);
        strict_1.default.equal(reportA.allInvariantsHeld, true);
        strict_1.default.equal(reportC.allInvariantsHeld, true);
        strict_1.default.notDeepEqual({ quarantined: reportA.totalQuarantinedFrames, verified: reportA.decodedFramesVerified }, { quarantined: reportC.totalQuarantinedFrames, verified: reportC.decodedFramesVerified });
    });
});
