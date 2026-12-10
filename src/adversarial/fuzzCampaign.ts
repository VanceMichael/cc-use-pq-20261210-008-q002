import { BitWriter } from '../protocol/bitstream';
import { canonicalLogicalDigest, crc16Ccitt, crc32c } from '../protocol/checksum';
import {
  DecodeBudget, FRAME_FLAG_COMPRESSED, FRAME_FLAG_SHARED_DICT, FRAME_OP_MASK, LZ_SHARED_STREAM_MAGIC_BYTE,
  LZ_STREAM_MAGIC_BYTE, OPERATION_TO_CODE, resolveDecodeBudget, SHARED_DICT_FLAG_CHAIN_START,
  STBF_HEADER_BYTES, STBF_MAGIC_BYTES, StubOperation, StubRecord, SVAR_HEADER_BYTES,
} from '../protocol/constants';
import { EvidenceLedger } from '../reconcile/evidenceLedger';
import { encodeArchive, encodeContainerHeader, encodeRecordFrame } from '../wire/frameCodec';
import { scanArchiveStream } from '../wire/resyncScanner';
import { upgradeArchiveToV2 } from '../wire/upgrader';

export type AdversarialVectorKind =
  | 'HEADER_LENGTH_BOMB' | 'BITSTREAM_BACKREF_OOB' | 'DECOY_STBF_GARBAGE_SPLICE'
  | 'CONTAINER_AND_PAYLOAD_BITFLIP' | 'MID_FRAME_TRUNCATION' | 'DUPLICATE_AND_TAMPER_INJECTION';

const ALL_VECTOR_KINDS: readonly AdversarialVectorKind[] = [
  'HEADER_LENGTH_BOMB', 'BITSTREAM_BACKREF_OOB', 'DECOY_STBF_GARBAGE_SPLICE',
  'CONTAINER_AND_PAYLOAD_BITFLIP', 'MID_FRAME_TRUNCATION', 'DUPLICATE_AND_TAMPER_INJECTION',
];

function rotl32(x: number, k: number): number {
  return ((x << k) | (x >>> (32 - k))) >>> 0;
}

export class DeterministicPrng {
  private s0: number;
  private s1: number;
  private s2: number;
  private s3: number;

  public constructor(seed: number) {
    let state = seed >>> 0;
    const nextSplitMix = (): number => {
      state = (state + 0x9e3779b9) >>> 0;
      let z = Math.imul(state ^ (state >>> 16), 0x85ebca6b) >>> 0;
      z = Math.imul(z ^ (z >>> 13), 0xc2b2ae35) >>> 0;
      return (z ^ (z >>> 16)) >>> 0;
    };
    this.s0 = nextSplitMix();
    this.s1 = nextSplitMix();
    this.s2 = nextSplitMix();
    this.s3 = nextSplitMix();
    if ((this.s0 | this.s1 | this.s2 | this.s3) === 0) this.s0 = 1;
  }

  public nextUint32(): number {
    const result = Math.imul(rotl32(Math.imul(this.s1, 5) >>> 0, 7), 9) >>> 0;
    const t = (this.s1 << 9) >>> 0;
    this.s2 = (this.s2 ^ this.s0) >>> 0;
    this.s3 = (this.s3 ^ this.s1) >>> 0;
    this.s1 = (this.s1 ^ this.s2) >>> 0;
    this.s0 = (this.s0 ^ this.s3) >>> 0;
    this.s2 = (this.s2 ^ t) >>> 0;
    this.s3 = rotl32(this.s3, 11);
    return result;
  }

  public nextInt(maxExclusive: number): number {
    return maxExclusive <= 1 ? 0 : this.nextUint32() % maxExclusive;
  }

  public nextBytes(length: number): Buffer {
    const out = Buffer.alloc(length);
    for (let i = 0; i < length; i += 4) {
      const word = this.nextUint32();
      out[i] = word & 0xff;
      if (i + 1 < length) out[i + 1] = (word >>> 8) & 0xff;
      if (i + 2 < length) out[i + 2] = (word >>> 16) & 0xff;
      if (i + 3 < length) out[i + 3] = (word >>> 24) & 0xff;
    }
    return out;
  }
}

export function buildCraftedFrameWithValidCrcs(
  bodyBytes: Uint8Array,
  options: {
    readonly frameVersion?: 1 | 2;
    readonly compressed?: boolean;
    readonly recordSeq?: number;
    readonly declaredCompressedLength?: number;
    readonly declaredUncompressedLength?: number;
  },
): Buffer {
  const opAndFlags = OPERATION_TO_CODE.ISSUE_STUB | ((options.compressed ?? true) ? FRAME_FLAG_COMPRESSED : 0);
  const header = Buffer.alloc(STBF_HEADER_BYTES);
  STBF_MAGIC_BYTES.copy(header, 0);
  header.writeUInt8(options.frameVersion ?? 2, 4);
  header.writeUInt8(opAndFlags, 5);
  header.writeUInt32BE((options.recordSeq ?? 900) >>> 0, 6);
  header.writeUInt32BE((options.declaredCompressedLength ?? bodyBytes.byteLength) >>> 0, 10);
  header.writeUInt32BE((options.declaredUncompressedLength ?? 64) >>> 0, 14);
  header.writeUInt32BE(crc32c(bodyBytes) >>> 0, 18);
  header.writeUInt16BE(crc16Ccitt(header, 0, 22), 22);
  return Buffer.concat([header, Buffer.from(bodyBytes)]);
}

function craftAdversarialBitstreamBody(variant: number): Buffer {
  if (variant === 0) {
    const writer = new BitWriter();
    writer.writeBits(LZ_STREAM_MAGIC_BYTE, 8);
    writer.writeBoundedVarint(16);
    writer.writeBits(0, 2);
    writer.writeBoundedVarint(2);
    writer.writeBits(0x41, 8);
    writer.writeBits(0x42, 8);
    writer.writeBits(2, 2);
    writer.writeBoundedVarint(0);
    writer.writeBoundedVarint(6);
    return writer.finish();
  }
  if (variant === 1) {
    const writer = new BitWriter();
    writer.writeBits(LZ_STREAM_MAGIC_BYTE, 8);
    writer.writeBoundedVarint(24);
    writer.writeBits(0, 2);
    writer.writeBoundedVarint(3);
    writer.writeBits(0x53, 8);
    writer.writeBits(0x54, 8);
    writer.writeBits(0x42, 8);
    writer.writeBits(2, 2);
    writer.writeBoundedVarint(48);
    writer.writeBoundedVarint(8);
    return writer.finish();
  }
  if (variant === 2) return Buffer.from([LZ_STREAM_MAGIC_BYTE, 0x80, 0x00, 0xc0]);
  return Buffer.from([LZ_STREAM_MAGIC_BYTE, 0xff, 0xff, 0xff, 0xff, 0x7f]);
}

function defaultSeedRecords(): readonly StubRecord[] {
  return [
    {
      boothId: 'BOOTH-PLAZA-E1', recordSeq: 1, operation: 'ISSUE_STUB',
      stubSerial: 'STUB-20261210-1001', eventTimestampSec: 1_765_362_010,
      seatZone: 'SQUARE-SCREEN-A', noteText: '街区北侧观赛区领票',
    },
    {
      boothId: 'BOOTH-PLAZA-E1', recordSeq: 2, operation: 'REDEEM_PERK',
      stubSerial: 'STUB-20261210-1001', eventTimestampSec: 1_765_363_200,
      perkCode: 'PERK-TEA-15OFF', discountCents: 1500,
    },
    {
      boothId: 'BOOTH-CINEMA-W2', recordSeq: 1, operation: 'ISSUE_STUB',
      stubSerial: 'STUB-20261210-2001', eventTimestampSec: 1_765_362_300,
      seatZone: 'HALL-3-ROW-F',
    },
  ];
}

export interface FuzzCampaignConfig {
  readonly seed: number;
  readonly iterations: number;
  readonly corpusRecords?: readonly StubRecord[];
  readonly budget?: Partial<DecodeBudget>;
}

export interface FuzzInvariantViolation {
  readonly iteration: number;
  readonly vectorKind: AdversarialVectorKind;
  readonly reason: string;
}

export interface FuzzCampaignReport {
  readonly seed: number;
  readonly iterations: number;
  readonly vectorCounts: Readonly<Record<AdversarialVectorKind, number>>;
  readonly totalResyncRecoveries: number;
  readonly totalDecoysRejected: number;
  readonly sentinelChecksAttempted: number;
  readonly sentinelChecksPassed: number;
  readonly maxObservedFrameBytes: number;
  readonly allInvariantsHeld: boolean;
  readonly violations: readonly FuzzInvariantViolation[];
}

export function runAdversarialCampaign(config: FuzzCampaignConfig): FuzzCampaignReport {
  const budget = resolveDecodeBudget(config.budget);
  const prng = new DeterministicPrng(config.seed);
  const baseRecords = config.corpusRecords && config.corpusRecords.length > 0 ? config.corpusRecords : defaultSeedRecords();

  const vectorCounts: Record<AdversarialVectorKind, number> = {
    HEADER_LENGTH_BOMB: 0, BITSTREAM_BACKREF_OOB: 0, DECOY_STBF_GARBAGE_SPLICE: 0,
    CONTAINER_AND_PAYLOAD_BITFLIP: 0, MID_FRAME_TRUNCATION: 0, DUPLICATE_AND_TAMPER_INJECTION: 0,
  };
  const violations: FuzzInvariantViolation[] = [];
  let totalResyncRecoveries = 0;
  let totalDecoysRejected = 0;
  let sentinelChecksAttempted = 0;
  let sentinelChecksPassed = 0;
  let maxObservedFrameBytes = 0;

  for (let iter = 0; iter < config.iterations; iter += 1) {
    const vectorKind = ALL_VECTOR_KINDS[iter % ALL_VECTOR_KINDS.length]!;
    vectorCounts[vectorKind] += 1;

    const sentinelSerial = `STUB-SENTINEL-${config.seed >>> 0}-${iter}`;
    const sentinelRecord: StubRecord = {
      boothId: 'BOOTH-SENTINEL-Z9', recordSeq: 10_000 + iter, operation: 'ISSUE_STUB',
      stubSerial: sentinelSerial, eventTimestampSec: 1_765_370_000 + iter, seatZone: 'SENTINEL-ZONE',
    };
    const containerHeader = encodeContainerHeader({ containerVersion: iter % 2 === 0 ? 1 : 2, venueEpoch: 12 });
    const prefixFrames = baseRecords.map((rec, idx) =>
      encodeRecordFrame(rec, { frameVersion: (idx + iter) % 2 === 0 ? 1 : 2, compress: (idx + iter) % 3 !== 0, budget }),
    );
    const sentinelFrame = encodeRecordFrame(sentinelRecord, { frameVersion: 2, compress: true, budget });

    let mutatedStream: Buffer;
    let expectSentinelRecovered = true;

    if (vectorKind === 'HEADER_LENGTH_BOMB') {
      const tinyBody = prng.nextBytes(20);
      const bombMode = prng.nextInt(3);
      const bombFrame = bombMode === 0
        ? buildCraftedFrameWithValidCrcs(tinyBody, { declaredCompressedLength: budget.maxFrameCompressedBytes + 2048, declaredUncompressedLength: 128 })
        : bombMode === 1
          ? buildCraftedFrameWithValidCrcs(tinyBody, { declaredCompressedLength: tinyBody.byteLength, declaredUncompressedLength: budget.maxFrameUncompressedBytes + 4096 })
          : buildCraftedFrameWithValidCrcs(tinyBody, {
              declaredCompressedLength: tinyBody.byteLength,
              declaredUncompressedLength: tinyBody.byteLength * (budget.maxExpansionRatio + 4) + budget.expansionGraceBytes,
            });
      mutatedStream = Buffer.concat([containerHeader, ...prefixFrames, bombFrame, sentinelFrame]);
    } else if (vectorKind === 'BITSTREAM_BACKREF_OOB') {
      const badBody = craftAdversarialBitstreamBody(prng.nextInt(4));
      const badFrame = buildCraftedFrameWithValidCrcs(badBody, { compressed: true, declaredCompressedLength: badBody.byteLength, declaredUncompressedLength: 32 });
      mutatedStream = Buffer.concat([containerHeader, prefixFrames[0]!, badFrame, ...prefixFrames.slice(1), sentinelFrame]);
    } else if (vectorKind === 'DECOY_STBF_GARBAGE_SPLICE') {
      const noise = prng.nextBytes(32 + prng.nextInt(96));
      STBF_MAGIC_BYTES.copy(noise, 4);
      const decoyWithHeaderCrc = buildCraftedFrameWithValidCrcs(prng.nextBytes(18), {
        declaredCompressedLength: 18, declaredUncompressedLength: 18, compressed: false,
      });
      decoyWithHeaderCrc[STBF_HEADER_BYTES + 2] = (decoyWithHeaderCrc[STBF_HEADER_BYTES + 2]! ^ 0xff) & 0xff;
      mutatedStream = Buffer.concat([containerHeader, prefixFrames[0]!, noise, decoyWithHeaderCrc, ...prefixFrames.slice(1), sentinelFrame]);
    } else if (vectorKind === 'CONTAINER_AND_PAYLOAD_BITFLIP') {
      const badContainer = Buffer.from(containerHeader);
      badContainer[prng.nextInt(SVAR_HEADER_BYTES)] ^= 1 << prng.nextInt(8);
      const damagedMiddle = Buffer.from(prefixFrames[1] ?? prefixFrames[0]!);
      const flipPos = STBF_HEADER_BYTES + prng.nextInt(Math.max(1, damagedMiddle.byteLength - STBF_HEADER_BYTES));
      if (flipPos < damagedMiddle.byteLength) damagedMiddle[flipPos] ^= 0x5a;
      mutatedStream = Buffer.concat([badContainer, prefixFrames[0]!, damagedMiddle, sentinelFrame]);
    } else if (vectorKind === 'MID_FRAME_TRUNCATION') {
      expectSentinelRecovered = false;
      const full = Buffer.concat([containerHeader, ...prefixFrames, sentinelFrame]);
      const cutAt = SVAR_HEADER_BYTES + prefixFrames[0]!.byteLength + 4 + prng.nextInt(Math.max(1, sentinelFrame.byteLength - 5));
      mutatedStream = full.subarray(0, Math.min(full.byteLength - 1, cutAt));
    } else {
      const exactDup = Buffer.from(prefixFrames[0]!);
      const v2Equiv = encodeRecordFrame(baseRecords[0]!, { frameVersion: 2, compress: true, budget });
      const tamperedRedeem = encodeRecordFrame({
        boothId: baseRecords[1]!.boothId, recordSeq: baseRecords[1]!.recordSeq, operation: 'REDEEM_PERK',
        stubSerial: baseRecords[1]!.stubSerial, eventTimestampSec: baseRecords[1]!.eventTimestampSec,
        perkCode: 'PERK-FORGED-MAX', discountCents: 99_900,
      }, { frameVersion: 2, compress: true, budget });
      mutatedStream = Buffer.concat([containerHeader, ...prefixFrames, exactDup, v2Equiv, tamperedRedeem, sentinelFrame]);
    }

    try {
      const scan = scanArchiveStream(mutatedStream, { resyncOnCorruption: true, budget });
      totalResyncRecoveries += scan.resyncCount;
      totalDecoysRejected += scan.decoyCandidatesRejected;

      for (const frame of scan.frames) {
        const rawLen = frame.endOffset - frame.startOffset;
        if (rawLen > maxObservedFrameBytes) maxObservedFrameBytes = rawLen;
        if (rawLen > budget.maxFrameCompressedBytes + STBF_HEADER_BYTES) {
          violations.push({ iteration: iter, vectorKind, reason: `单帧原始长度 ${rawLen} 超出预算上限` });
        }
      }
      if (expectSentinelRecovered) {
        sentinelChecksAttempted += 1;
        if (scan.frames.some((f) => f.record.stubSerial === sentinelSerial)) sentinelChecksPassed += 1;
        else violations.push({ iteration: iter, vectorKind, reason: `未能恢复尾随哨兵帧 ${sentinelSerial}` });
      }
      const upgraded = upgradeArchiveToV2(mutatedStream, { allowBypassCorruptSpans: true, budget });
      if (!upgraded.manifest.logicalEquivalenceVerified) {
        violations.push({ iteration: iter, vectorKind, reason: '升级归档未能保持逻辑摘要等价' });
      }
      const snapshot = new EvidenceLedger().ingestScanResult(scan, `fuzz-iter-${iter}`);
      if (vectorKind === 'DUPLICATE_AND_TAMPER_INJECTION' && snapshot.summary.frozenConflictStubs < 1) {
        violations.push({ iteration: iter, vectorKind, reason: '篡改重放注入未触发冲突票根冻结' });
      }
    } catch (err) {
      violations.push({ iteration: iter, vectorKind, reason: `未捕获异常: ${err instanceof Error ? err.message : String(err)}` });
    }
  }

  return {
    seed: config.seed >>> 0, iterations: config.iterations, vectorCounts,
    totalResyncRecoveries, totalDecoysRejected, sentinelChecksAttempted,
    sentinelChecksPassed, maxObservedFrameBytes,
    allInvariantsHeld: violations.length === 0, violations,
  };
}

export type SharedDictVectorKind =
  | 'MID_CHAIN_FRAME_DROP' | 'FORGED_ANCHOR_DECOY' | 'SEAL_GENERATION_RESET'
  | 'CROSS_FRAME_BACKREF_OOB' | 'BOOTH_INTERLEAVE_INJECTION';

const ALL_SHARED_DICT_VECTOR_KINDS: readonly SharedDictVectorKind[] = [
  'MID_CHAIN_FRAME_DROP', 'FORGED_ANCHOR_DECOY', 'SEAL_GENERATION_RESET',
  'CROSS_FRAME_BACKREF_OOB', 'BOOTH_INTERLEAVE_INJECTION',
];

export interface SharedDictFuzzConfig {
  readonly seed: number;
  readonly iterations: number;
  readonly budget?: Partial<DecodeBudget>;
}

export interface SharedDictInvariantViolation {
  readonly iteration: number;
  readonly vectorKind: SharedDictVectorKind;
  readonly reason: string;
}

export interface SharedDictFuzzReport {
  readonly seed: number;
  readonly iterations: number;
  readonly vectorCounts: Readonly<Record<SharedDictVectorKind, number>>;
  readonly totalQuarantinedFrames: number;
  readonly postResetRecoveryChecks: number;
  readonly postResetRecoveryPassed: number;
  readonly decodedFramesVerified: number;
  readonly upgradeSelfChecks: number;
  readonly allInvariantsHeld: boolean;
  readonly violations: readonly SharedDictInvariantViolation[];
}

export function repairFrameCrcs(frame: Buffer): void {
  const body = frame.subarray(STBF_HEADER_BYTES);
  frame.writeUInt32BE(crc32c(body) >>> 0, 18);
  frame.writeUInt16BE(crc16Ccitt(frame, 0, 22), 22);
}

export function buildCraftedSharedDictFrame(
  bodyBytes: Uint8Array,
  options: { readonly recordSeq: number; readonly operation?: StubOperation; readonly declaredUncompressedLength: number },
): Buffer {
  const opAndFlags = (OPERATION_TO_CODE[options.operation ?? 'ISSUE_STUB'] & FRAME_OP_MASK)
    | FRAME_FLAG_COMPRESSED | FRAME_FLAG_SHARED_DICT;
  const header = Buffer.alloc(STBF_HEADER_BYTES);
  STBF_MAGIC_BYTES.copy(header, 0);
  header.writeUInt8(2, 4);
  header.writeUInt8(opAndFlags, 5);
  header.writeUInt32BE(options.recordSeq >>> 0, 6);
  header.writeUInt32BE(bodyBytes.byteLength >>> 0, 10);
  header.writeUInt32BE(options.declaredUncompressedLength >>> 0, 14);
  header.writeUInt32BE(crc32c(bodyBytes) >>> 0, 18);
  header.writeUInt16BE(crc16Ccitt(header, 0, 22), 22);
  return Buffer.concat([header, Buffer.from(bodyBytes)]);
}

function craftCrossFrameOobBody(boothId: string): Buffer {
  const dictKey = crc32c(Buffer.from(boothId, 'utf8')) >>> 0;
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
  return writer.finish();
}

function buildNightMarketCorpus(prng: DeterministicPrng, iter: number): {
  readonly records: StubRecord[];
  readonly sealSeq: number;
  readonly sentinelSerial: string;
} {
  const booth = `BOOTH-NM-${prng.nextInt(4)}`;
  const preSeal = 4 + prng.nextInt(4);
  const postSeal = 3 + prng.nextInt(3);
  const records: StubRecord[] = [];
  const baseTs = 1_765_400_000 + iter * 1000;
  let seq = 1;
  for (let i = 0; i < preSeal; i += 1) {
    const serial = `STUB-NM-${iter % 7}-${1000 + i}`;
    if (i % 2 === 0) {
      records.push({
        boothId: booth, recordSeq: seq++, operation: 'ISSUE_STUB', stubSerial: serial,
        eventTimestampSec: baseTs + i * 60, seatZone: 'SQUARE-NIGHT-A', noteText: '夜市观赛专场商圈联动券登记',
      });
    } else {
      records.push({
        boothId: booth, recordSeq: seq++, operation: 'REDEEM_PERK', stubSerial: serial,
        eventTimestampSec: baseTs + i * 60, perkCode: `PERK-TEA-${1500 + (i % 3) * 500}`,
        discountCents: 1500 + (i % 3) * 500,
      });
    }
  }
  const sealSeq = seq;
  records.push({
    boothId: booth, recordSeq: seq++, operation: 'CHECKPOINT_SEAL', stubSerial: `SEAL-NM-${iter}`,
    eventTimestampSec: baseTs + 900, sealedCount: preSeal,
  });
  let sentinelSerial = '';
  for (let i = 0; i < postSeal; i += 1) {
    const serial = `STUB-NM2-${iter}-${2000 + i}`;
    if (i === postSeal - 1) sentinelSerial = serial;
    if (i % 2 === 0) {
      records.push({
        boothId: booth, recordSeq: seq++, operation: 'ISSUE_STUB', stubSerial: serial,
        eventTimestampSec: baseTs + 1000 + i * 60, seatZone: 'SQUARE-NIGHT-A', noteText: '夜市观赛专场商圈联动券登记',
      });
    } else {
      records.push({
        boothId: booth, recordSeq: seq++, operation: 'REDEEM_PERK', stubSerial: serial,
        eventTimestampSec: baseTs + 1000 + i * 60, perkCode: `PERK-TEA-${1500 + (i % 3) * 500}`,
        discountCents: 1500 + (i % 3) * 500,
      });
    }
  }
  return { records, sealSeq, sentinelSerial };
}

export function runSharedDictAdversarialCampaign(config: SharedDictFuzzConfig): SharedDictFuzzReport {
  const budget = resolveDecodeBudget(config.budget);
  const prng = new DeterministicPrng(config.seed);
  const vectorCounts: Record<SharedDictVectorKind, number> = {
    MID_CHAIN_FRAME_DROP: 0, FORGED_ANCHOR_DECOY: 0, SEAL_GENERATION_RESET: 0,
    CROSS_FRAME_BACKREF_OOB: 0, BOOTH_INTERLEAVE_INJECTION: 0,
  };
  const violations: SharedDictInvariantViolation[] = [];
  let totalQuarantinedFrames = 0;
  let postResetRecoveryChecks = 0;
  let postResetRecoveryPassed = 0;
  let decodedFramesVerified = 0;
  let upgradeSelfChecks = 0;

  for (let iter = 0; iter < config.iterations; iter += 1) {
    const vectorKind = ALL_SHARED_DICT_VECTOR_KINDS[iter % ALL_SHARED_DICT_VECTOR_KINDS.length]!;
    vectorCounts[vectorKind] += 1;
    const { records, sealSeq, sentinelSerial } = buildNightMarketCorpus(prng, iter);

    let archive: Buffer;
    try {
      archive = encodeArchive(records, { sharedWindow: true, budget });
    } catch (err) {
      violations.push({ iteration: iter, vectorKind, reason: `共享窗口归档编码失败: ${err instanceof Error ? err.message : String(err)}` });
      continue;
    }
    const cleanScan = scanArchiveStream(archive, { budget });
    if (!cleanScan.isClean || cleanScan.frames.length !== records.length) {
      violations.push({ iteration: iter, vectorKind, reason: '干净共享窗口归档未能完整无损解码' });
      continue;
    }
    const corpusBySeq = new Map(records.map((rec) => [rec.recordSeq, rec]));
    const spans = cleanScan.frames.map((frame) => ({ start: frame.startOffset, end: frame.endOffset }));
    const sealIndex = records.findIndex((rec) => rec.operation === 'CHECKPOINT_SEAL');
    const preSealLastIndex = sealIndex - 1;

    let mutated: Buffer;
    if (vectorKind === 'MID_CHAIN_FRAME_DROP' || vectorKind === 'SEAL_GENERATION_RESET') {
      const dropIndex = 1 + prng.nextInt(Math.max(1, preSealLastIndex - 1));
      mutated = Buffer.from(archive);
      const span = spans[dropIndex]!;
      const bodyLen = Math.max(1, span.end - span.start - STBF_HEADER_BYTES);
      const flipAt = span.start + STBF_HEADER_BYTES + prng.nextInt(bodyLen);
      mutated[flipAt] = (mutated[flipAt]! ^ 0x5a) & 0xff;
    } else if (vectorKind === 'FORGED_ANCHOR_DECOY') {
      const decoyIndex = 1 + prng.nextInt(Math.max(1, preSealLastIndex - 1));
      const span = spans[decoyIndex]!;
      const decoyFrame = Buffer.from(archive.subarray(span.start, span.end));
      decoyFrame[STBF_HEADER_BYTES + 7] = (decoyFrame[STBF_HEADER_BYTES + 7]! ^ 0xa5) & 0xff;
      repairFrameCrcs(decoyFrame);
      mutated = Buffer.concat([archive.subarray(0, span.start), decoyFrame, archive.subarray(span.end)]);
    } else if (vectorKind === 'CROSS_FRAME_BACKREF_OOB') {
      const insertAfter = prng.nextInt(preSealLastIndex);
      const oobBody = craftCrossFrameOobBody(records[0]!.boothId);
      const oobFrame = buildCraftedSharedDictFrame(oobBody, {
        recordSeq: records[insertAfter]!.recordSeq + 1,
        declaredUncompressedLength: 16,
      });
      const span = spans[insertAfter]!;
      mutated = Buffer.concat([archive.subarray(0, span.end), oobFrame, archive.subarray(span.end)]);
    } else {
      const insertAfter = prng.nextInt(preSealLastIndex);
      const foreign: StubRecord = {
        boothId: `BOOTH-INTRUDER-${prng.nextInt(9)}`, recordSeq: records[insertAfter]!.recordSeq + 1,
        operation: 'ISSUE_STUB', stubSerial: `STUB-FORGED-${iter}`, eventTimestampSec: 1_765_410_000 + iter,
        seatZone: 'SQUARE-NIGHT-A',
      };
      const foreignFrame = encodeRecordFrame(foreign, {
        frameVersion: 2, budget,
        sharedDict: { generation: 1, chainStart: false, explicitReset: false, window: Buffer.alloc(0) },
      });
      const span = spans[insertAfter]!;
      mutated = Buffer.concat([archive.subarray(0, span.end), foreignFrame, archive.subarray(span.end)]);
    }

    try {
      const scan = scanArchiveStream(mutated, { resyncOnCorruption: true, budget });
      totalQuarantinedFrames += scan.quarantinedFrames.length;

      for (const frame of scan.frames) {
        const expected = corpusBySeq.get(frame.record.recordSeq);
        if (!expected || canonicalLogicalDigest(frame.record) !== canonicalLogicalDigest(expected)) {
          violations.push({ iteration: iter, vectorKind, reason: `静默错译：seq=${frame.record.recordSeq} 还原内容与原始语料不一致` });
        } else {
          decodedFramesVerified += 1;
        }
      }

      postResetRecoveryChecks += 1;
      const sealRecovered = scan.frames.some((frame) => frame.record.recordSeq === sealSeq);
      const sentinelRecovered = scan.frames.some((frame) => frame.record.stubSerial === sentinelSerial);
      if (sealRecovered && sentinelRecovered) {
        postResetRecoveryPassed += 1;
      } else {
        violations.push({ iteration: iter, vectorKind, reason: `封口代次重置后未恢复：seal=${sealRecovered} sentinel=${sentinelRecovered}` });
      }

      if (vectorKind === 'MID_CHAIN_FRAME_DROP' && scan.quarantinedFrames.length < 1) {
        violations.push({ iteration: iter, vectorKind, reason: '中段坏帧跳过后未隔离任何后继依赖帧' });
      }
      if (vectorKind === 'FORGED_ANCHOR_DECOY' && scan.quarantinedFrames.length < 1) {
        violations.push({ iteration: iter, vectorKind, reason: '伪造前驱字典锚点帧未被隔离' });
      }
      if (vectorKind === 'BOOTH_INTERLEAVE_INJECTION' && scan.quarantinedFrames.length < 1) {
        violations.push({ iteration: iter, vectorKind, reason: '混插异服务台共享帧未被隔离' });
      }
      if (vectorKind === 'CROSS_FRAME_BACKREF_OOB' && !scan.corruptSpans.some((span) => span.primaryErrorCode === 'BITSTREAM_BACKREF_OOB')) {
        violations.push({ iteration: iter, vectorKind, reason: '跨帧窗口越界回引未被拦截' });
      }

      const upgraded = upgradeArchiveToV2(mutated, { allowBypassCorruptSpans: true, budget });
      upgradeSelfChecks += 1;
      if (!upgraded.manifest.logicalEquivalenceVerified || !upgraded.verifiedOutputScan.isClean) {
        violations.push({ iteration: iter, vectorKind, reason: '含共享字典帧归档升级后未通过自包含干净重扫' });
      }
      const snapshot = new EvidenceLedger().ingestScanResult(scan, `shared-dict-fuzz-${iter}`);
      if (snapshot.summary.pendingPredecessorQuarantines !== scan.quarantinedFrames.length) {
        violations.push({ iteration: iter, vectorKind, reason: '台账待补前驱证据数量与隔离帧不一致' });
      }
    } catch (err) {
      violations.push({ iteration: iter, vectorKind, reason: `未捕获异常: ${err instanceof Error ? err.message : String(err)}` });
    }
  }

  return {
    seed: config.seed >>> 0,
    iterations: config.iterations,
    vectorCounts,
    totalQuarantinedFrames,
    postResetRecoveryChecks,
    postResetRecoveryPassed,
    decodedFramesVerified,
    upgradeSelfChecks,
    allInvariantsHeld: violations.length === 0,
    violations,
  };
}
