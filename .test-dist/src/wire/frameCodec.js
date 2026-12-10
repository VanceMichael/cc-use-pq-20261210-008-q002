"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.SharedWindowChainEncoder = exports.SharedDictionaryContext = void 0;
exports.encodeContainerHeader = encodeContainerHeader;
exports.decodeContainerHeader = decodeContainerHeader;
exports.validateHeaderBudget = validateHeaderBudget;
exports.decodeFrameHeaderAt = decodeFrameHeaderAt;
exports.encodeRecordFrame = encodeRecordFrame;
exports.decodeRecordFrameAt = decodeRecordFrameAt;
exports.encodeArchive = encodeArchive;
const bitstream_1 = require("../protocol/bitstream");
const checksum_1 = require("../protocol/checksum");
const constants_1 = require("../protocol/constants");
function encodeContainerHeader(options) {
    const header = Buffer.alloc(constants_1.SVAR_HEADER_BYTES);
    constants_1.SVAR_MAGIC_BYTES.copy(header, 0);
    header.writeUInt8(options?.containerVersion ?? 2, 4);
    header.writeUInt8((options?.flags ?? 0) & 0xff, 5);
    header.writeUInt16BE((options?.venueEpoch ?? 1) & 0xffff, 6);
    header.writeUInt32BE((options?.createdAtSec ?? 1_765_360_000) >>> 0, 8);
    header.writeUInt16BE(0, 12);
    header.writeUInt16BE((0, checksum_1.crc16Ccitt)(header, 0, 14), 14);
    return header;
}
function decodeContainerHeader(source, byteOffset = 0) {
    if (source.byteLength - byteOffset < constants_1.SVAR_HEADER_BYTES) {
        throw new constants_1.WireCodecError('CONTAINER_TRUNCATED', `容器头不足 ${constants_1.SVAR_HEADER_BYTES} 字节`, byteOffset);
    }
    const view = Buffer.from(source.buffer, source.byteOffset + byteOffset, constants_1.SVAR_HEADER_BYTES);
    if (view.readUInt32BE(0) !== constants_1.SVAR_MAGIC_U32) {
        throw new constants_1.WireCodecError('CONTAINER_BAD_MAGIC', '归档文件起始魔数不是 SVAR', byteOffset);
    }
    const rawVersion = view.readUInt8(4);
    if (rawVersion !== 1 && rawVersion !== 2) {
        throw new constants_1.WireCodecError('CONTAINER_UNSUPPORTED_VERSION', `不支持的 SVAR 容器版本 ${rawVersion}`, byteOffset);
    }
    const flags = view.readUInt8(5);
    const venueEpoch = view.readUInt16BE(6);
    const createdAtSec = view.readUInt32BE(8);
    if (view.readUInt16BE(12) !== 0 || (flags & ~constants_1.CONTAINER_KNOWN_FLAGS_MASK) !== 0) {
        throw new constants_1.WireCodecError('CONTAINER_HEADER_CRC_MISMATCH', '容器头保留字段包含未知标志位', byteOffset);
    }
    const expectedCrc = (0, checksum_1.crc16Ccitt)(view, 0, 14);
    const actualCrc = view.readUInt16BE(14);
    if (expectedCrc !== actualCrc) {
        throw new constants_1.WireCodecError('CONTAINER_HEADER_CRC_MISMATCH', '容器头 CRC16 校验失败', byteOffset);
    }
    return { containerVersion: rawVersion, flags, venueEpoch, createdAtSec, headerCrc16: actualCrc };
}
function writeShortUtf8Field(target, text, maxBytes) {
    const bytes = Buffer.from(text, 'utf8');
    if (bytes.byteLength > 255 || bytes.byteLength > maxBytes) {
        throw new constants_1.WireCodecError('PAYLOAD_MALFORMED_FIELD', `短文本长度 ${bytes.byteLength} 超出单字节上限`);
    }
    target.push(Buffer.from([bytes.byteLength]), bytes);
}
function writeMediumUtf8Field(target, text, maxBytes) {
    const bytes = Buffer.from(text, 'utf8');
    if (bytes.byteLength > 0xffff || bytes.byteLength > maxBytes) {
        throw new constants_1.WireCodecError('PAYLOAD_MALFORMED_FIELD', `备注长度 ${bytes.byteLength} 超出预算 ${maxBytes}`);
    }
    const prefix = Buffer.alloc(2);
    prefix.writeUInt16BE(bytes.byteLength, 0);
    target.push(prefix, bytes);
}
function buildPresenceBitmap(record) {
    let bitmap = 0;
    if (record.seatZone !== undefined)
        bitmap |= constants_1.V1_BITMAP_SEAT_ZONE;
    if (record.perkCode !== undefined)
        bitmap |= constants_1.V1_BITMAP_PERK_CODE;
    if (record.discountCents !== undefined)
        bitmap |= constants_1.V1_BITMAP_DISCOUNT_CENTS;
    if (record.noteText !== undefined)
        bitmap |= constants_1.V1_BITMAP_NOTE_TEXT;
    if (record.sealedCount !== undefined)
        bitmap |= constants_1.V1_BITMAP_SEALED_COUNT;
    return bitmap;
}
function encodeScalarTlvSection(extensions, budget) {
    if (extensions.length > budget.maxTlvCount) {
        throw new constants_1.WireCodecError('PAYLOAD_TLV_COUNT_EXCEEDED', `TLV 条目数 ${extensions.length} 超出上限`);
    }
    const seenTags = new Set();
    const parts = [Buffer.from([extensions.length])];
    for (const item of extensions) {
        if (!Number.isInteger(item.tag) || item.tag < 1 || item.tag > 255) {
            throw new constants_1.WireCodecError('PAYLOAD_MALFORMED_FIELD', `非法 TLV 标签号 ${item.tag}`);
        }
        if (seenTags.has(item.tag)) {
            throw new constants_1.WireCodecError('PAYLOAD_TLV_DUPLICATE_TAG', `重复的同级 TLV 标签 0x${item.tag.toString(16)}`);
        }
        seenTags.add(item.tag);
        let wireType;
        let valueBytes;
        if (item.data.kind === 'utf8') {
            wireType = constants_1.TLV_WIRE_UTF8;
            valueBytes = Buffer.from(item.data.value, 'utf8');
            if (valueBytes.byteLength > budget.maxStringFieldBytes) {
                throw new constants_1.WireCodecError('PAYLOAD_MALFORMED_FIELD', 'TLV 文本值超出长度预算');
            }
        }
        else if (item.data.kind === 'uint32') {
            wireType = constants_1.TLV_WIRE_UINT32;
            if (!Number.isInteger(item.data.value) || item.data.value < 0 || item.data.value > 0xffffffff) {
                throw new constants_1.WireCodecError('PAYLOAD_MALFORMED_FIELD', 'TLV uint32 数值越界');
            }
            valueBytes = Buffer.alloc(4);
            valueBytes.writeUInt32BE(item.data.value >>> 0, 0);
        }
        else {
            wireType = constants_1.TLV_WIRE_BYTES;
            valueBytes = Buffer.from(item.data.value);
            if (valueBytes.byteLength > budget.maxStringFieldBytes) {
                throw new constants_1.WireCodecError('PAYLOAD_MALFORMED_FIELD', 'TLV 字节数组超出长度预算');
            }
        }
        const itemHeader = Buffer.alloc(4);
        itemHeader.writeUInt8(item.tag, 0);
        itemHeader.writeUInt8(wireType, 1);
        itemHeader.writeUInt16BE(valueBytes.byteLength, 2);
        parts.push(itemHeader, valueBytes);
    }
    return Buffer.concat(parts);
}
function encodeInnerRecordPayload(record, version, budget) {
    (0, constants_1.validateStubRecordDomain)(record, budget);
    const parts = [];
    writeShortUtf8Field(parts, record.boothId, budget.maxStringFieldBytes);
    writeShortUtf8Field(parts, record.stubSerial, budget.maxStringFieldBytes);
    const fixedCore = Buffer.alloc(5);
    fixedCore.writeUInt32BE(record.eventTimestampSec >>> 0, 0);
    const bitmap = buildPresenceBitmap(record);
    fixedCore.writeUInt8(bitmap, 4);
    parts.push(fixedCore);
    if ((bitmap & constants_1.V1_BITMAP_SEAT_ZONE) !== 0)
        writeShortUtf8Field(parts, record.seatZone, budget.maxStringFieldBytes);
    if ((bitmap & constants_1.V1_BITMAP_PERK_CODE) !== 0)
        writeShortUtf8Field(parts, record.perkCode, budget.maxStringFieldBytes);
    if ((bitmap & constants_1.V1_BITMAP_DISCOUNT_CENTS) !== 0) {
        const centsBuf = Buffer.alloc(4);
        centsBuf.writeUInt32BE(record.discountCents >>> 0, 0);
        parts.push(centsBuf);
    }
    if ((bitmap & constants_1.V1_BITMAP_NOTE_TEXT) !== 0)
        writeMediumUtf8Field(parts, record.noteText, budget.maxStringFieldBytes);
    if ((bitmap & constants_1.V1_BITMAP_SEALED_COUNT) !== 0) {
        const sealBuf = Buffer.alloc(4);
        sealBuf.writeUInt32BE(record.sealedCount >>> 0, 0);
        parts.push(sealBuf);
    }
    if (version === 1 && record.extensions && record.extensions.length > 0) {
        throw new constants_1.WireCodecError('FRAME_INVALID_FLAGS', 'STBF v1 帧不支持携带扩展 TLV 段');
    }
    const hasExtensions = version === 2 && Boolean(record.extensions && record.extensions.length > 0);
    if (hasExtensions)
        parts.push(encodeScalarTlvSection(record.extensions, budget));
    return { payload: Buffer.concat(parts), hasExtensions };
}
function validateHeaderBudget(header, budget = constants_1.DEFAULT_DECODE_BUDGET, byteOffset = 0) {
    if (header.compressedLength > budget.maxFrameCompressedBytes) {
        throw new constants_1.WireCodecError('BUDGET_COMPRESSED_SIZE_EXCEEDED', `声明压缩长度 ${header.compressedLength} 超出上限`, byteOffset);
    }
    if (header.uncompressedLength > budget.maxFrameUncompressedBytes) {
        throw new constants_1.WireCodecError('BUDGET_UNCOMPRESSED_SIZE_EXCEEDED', `声明解压长度 ${header.uncompressedLength} 超出上限`, byteOffset);
    }
    if (!header.compressed && header.compressedLength !== header.uncompressedLength) {
        throw new constants_1.WireCodecError('FRAME_INVALID_FLAGS', '未压缩帧的压缩长度与原始长度必须一致', byteOffset);
    }
    const maxAllowedByRatio = Math.max(budget.expansionGraceBytes, Math.max(1, header.compressedLength) * budget.maxExpansionRatio);
    if (header.uncompressedLength > maxAllowedByRatio) {
        throw new constants_1.WireCodecError('BUDGET_EXPANSION_RATIO_EXCEEDED', '帧头声明膨胀比超出预算门禁', byteOffset);
    }
}
function decodeFrameHeaderAt(source, byteOffset, budget = constants_1.DEFAULT_DECODE_BUDGET) {
    if (source.byteLength - byteOffset < constants_1.STBF_HEADER_BYTES) {
        throw new constants_1.WireCodecError('FRAME_TRUNCATED_HEADER', `剩余字节不足帧头长度 ${constants_1.STBF_HEADER_BYTES}`, byteOffset);
    }
    const view = Buffer.from(source.buffer, source.byteOffset + byteOffset, constants_1.STBF_HEADER_BYTES);
    if (view.readUInt32BE(0) !== constants_1.STBF_MAGIC_U32) {
        throw new constants_1.WireCodecError('FRAME_BAD_MAGIC', '帧同步魔数不是 STBF', byteOffset);
    }
    const expectedHeaderCrc = (0, checksum_1.crc16Ccitt)(view, 0, 22);
    const actualHeaderCrc = view.readUInt16BE(22);
    if (expectedHeaderCrc !== actualHeaderCrc) {
        throw new constants_1.WireCodecError('FRAME_HEADER_CRC_MISMATCH', '帧头 CRC16 不匹配', byteOffset);
    }
    const rawVersion = view.readUInt8(4);
    if (rawVersion !== 1 && rawVersion !== 2) {
        throw new constants_1.WireCodecError('FRAME_UNSUPPORTED_VERSION', `不支持的 STBF 帧版本 ${rawVersion}`, byteOffset);
    }
    const opAndFlags = view.readUInt8(5);
    if ((opAndFlags & ~constants_1.FRAME_KNOWN_BITS_MASK) !== 0) {
        throw new constants_1.WireCodecError('FRAME_INVALID_FLAGS', `帧头包含未知保留标志位 0x${opAndFlags.toString(16)}`, byteOffset);
    }
    const operation = constants_1.CODE_TO_OPERATION[opAndFlags & constants_1.FRAME_OP_MASK];
    if (!operation) {
        throw new constants_1.WireCodecError('FRAME_INVALID_FLAGS', `未知业务操作码 ${opAndFlags & constants_1.FRAME_OP_MASK}`, byteOffset);
    }
    const compressed = (opAndFlags & constants_1.FRAME_FLAG_COMPRESSED) !== 0;
    const hasExtensions = (opAndFlags & constants_1.FRAME_FLAG_HAS_EXT) !== 0;
    const sharedDict = (opAndFlags & constants_1.FRAME_FLAG_SHARED_DICT) !== 0;
    if (rawVersion === 1 && hasExtensions) {
        throw new constants_1.WireCodecError('FRAME_INVALID_FLAGS', 'STBF v1 帧禁止置位扩展 TLV 标志', byteOffset);
    }
    if (rawVersion === 1 && sharedDict) {
        throw new constants_1.WireCodecError('FRAME_INVALID_FLAGS', 'STBF v1 帧禁止置位跨帧共享字典标志', byteOffset);
    }
    if (sharedDict && !compressed) {
        throw new constants_1.WireCodecError('FRAME_INVALID_FLAGS', '跨帧共享字典帧必须同时置位压缩标志', byteOffset);
    }
    const header = {
        frameVersion: rawVersion,
        operation,
        compressed,
        hasExtensions,
        sharedDict,
        recordSeq: view.readUInt32BE(6),
        compressedLength: view.readUInt32BE(10),
        uncompressedLength: view.readUInt32BE(14),
        payloadCrc32c: view.readUInt32BE(18),
        headerCrc16: actualHeaderCrc,
    };
    validateHeaderBudget(header, budget, byteOffset);
    return header;
}
function decodeScalarTlvSection(payload, cursorStart, baseByteOffset, budget) {
    if (cursorStart >= payload.byteLength) {
        throw new constants_1.WireCodecError('PAYLOAD_TLV_TRUNCATED', '已置位扩展标志但缺少 TLV 计数头', baseByteOffset + cursorStart);
    }
    const count = payload[cursorStart];
    if (count === 0 || count > budget.maxTlvCount) {
        throw new constants_1.WireCodecError('PAYLOAD_TLV_COUNT_EXCEEDED', `非法 TLV 条目计数 ${count}`, baseByteOffset + cursorStart);
    }
    let cursor = cursorStart + 1;
    const seenTags = new Set();
    const entries = [];
    const view = Buffer.from(payload.buffer, payload.byteOffset, payload.byteLength);
    for (let idx = 0; idx < count; idx += 1) {
        if (cursor + 4 > payload.byteLength) {
            throw new constants_1.WireCodecError('PAYLOAD_TLV_TRUNCATED', 'TLV 头部在帧边界前截断', baseByteOffset + cursor);
        }
        const tag = view.readUInt8(cursor);
        const wireType = view.readUInt8(cursor + 1);
        const valueLen = view.readUInt16BE(cursor + 2);
        const itemOffset = baseByteOffset + cursor;
        cursor += 4;
        if (tag === 0)
            throw new constants_1.WireCodecError('PAYLOAD_MALFORMED_FIELD', 'TLV 标签不得为 0', itemOffset);
        if (seenTags.has(tag))
            throw new constants_1.WireCodecError('PAYLOAD_TLV_DUPLICATE_TAG', `重复 TLV 标签 0x${tag.toString(16)}`, itemOffset);
        seenTags.add(tag);
        if (cursor + valueLen > payload.byteLength) {
            throw new constants_1.WireCodecError('PAYLOAD_TLV_TRUNCATED', `TLV 声明长度 ${valueLen} 越出帧尾边界`, itemOffset);
        }
        const slice = payload.subarray(cursor, cursor + valueLen);
        cursor += valueLen;
        if (wireType === constants_1.TLV_WIRE_UTF8) {
            entries.push({ tag, data: { kind: 'utf8', value: (0, constants_1.decodeStrictUtf8)(slice, itemOffset, budget.maxStringFieldBytes) } });
        }
        else if (wireType === constants_1.TLV_WIRE_UINT32) {
            if (valueLen !== 4)
                throw new constants_1.WireCodecError('PAYLOAD_MALFORMED_FIELD', 'uint32 TLV 长度必须为 4', itemOffset);
            entries.push({ tag, data: { kind: 'uint32', value: Buffer.from(slice.buffer, slice.byteOffset, 4).readUInt32BE(0) } });
        }
        else if (wireType === constants_1.TLV_WIRE_BYTES) {
            if (valueLen > budget.maxStringFieldBytes)
                throw new constants_1.WireCodecError('PAYLOAD_MALFORMED_FIELD', '二进制 TLV 超出单字段预算', itemOffset);
            entries.push({ tag, data: { kind: 'bytes', value: Uint8Array.from(slice) } });
        }
        else {
            throw new constants_1.WireCodecError('PAYLOAD_MALFORMED_FIELD', `未知 TLV 标量编码类型 ${wireType}`, itemOffset);
        }
    }
    return { entries, nextCursor: cursor };
}
function decodeInnerRecordPayload(payload, header, baseByteOffset, budget) {
    const view = Buffer.from(payload.buffer, payload.byteOffset, payload.byteLength);
    let cursor = 0;
    const readShortString = () => {
        if (cursor + 1 > payload.byteLength)
            throw new constants_1.WireCodecError('PAYLOAD_MALFORMED_FIELD', '短文本长度字节截断', baseByteOffset + cursor);
        const len = view.readUInt8(cursor++);
        if (cursor + len > payload.byteLength)
            throw new constants_1.WireCodecError('PAYLOAD_MALFORMED_FIELD', '短文本越出载荷边界', baseByteOffset + cursor);
        const text = (0, constants_1.decodeStrictUtf8)(payload.subarray(cursor, cursor + len), baseByteOffset + cursor, budget.maxStringFieldBytes);
        cursor += len;
        return text;
    };
    const boothId = readShortString();
    const stubSerial = readShortString();
    if (cursor + 5 > payload.byteLength)
        throw new constants_1.WireCodecError('PAYLOAD_MALFORMED_FIELD', '固定核心字段截断', baseByteOffset + cursor);
    const eventTimestampSec = view.readUInt32BE(cursor);
    const bitmap = view.readUInt8(cursor + 4);
    cursor += 5;
    if ((bitmap & ~constants_1.V1_BITMAP_KNOWN_MASK) !== 0) {
        throw new constants_1.WireCodecError('PAYLOAD_MALFORMED_FIELD', `未知字段位图标志 0x${bitmap.toString(16)}`, baseByteOffset + cursor - 1);
    }
    let seatZone;
    let perkCode;
    let discountCents;
    let noteText;
    let sealedCount;
    if ((bitmap & constants_1.V1_BITMAP_SEAT_ZONE) !== 0)
        seatZone = readShortString();
    if ((bitmap & constants_1.V1_BITMAP_PERK_CODE) !== 0)
        perkCode = readShortString();
    if ((bitmap & constants_1.V1_BITMAP_DISCOUNT_CENTS) !== 0) {
        if (cursor + 4 > payload.byteLength)
            throw new constants_1.WireCodecError('PAYLOAD_MALFORMED_FIELD', '优惠金额字段截断', baseByteOffset + cursor);
        discountCents = view.readUInt32BE(cursor);
        cursor += 4;
    }
    if ((bitmap & constants_1.V1_BITMAP_NOTE_TEXT) !== 0) {
        if (cursor + 2 > payload.byteLength)
            throw new constants_1.WireCodecError('PAYLOAD_MALFORMED_FIELD', '备注长度前缀截断', baseByteOffset + cursor);
        const noteLen = view.readUInt16BE(cursor);
        cursor += 2;
        if (cursor + noteLen > payload.byteLength)
            throw new constants_1.WireCodecError('PAYLOAD_MALFORMED_FIELD', '备注文本截断', baseByteOffset + cursor);
        noteText = (0, constants_1.decodeStrictUtf8)(payload.subarray(cursor, cursor + noteLen), baseByteOffset + cursor, budget.maxStringFieldBytes);
        cursor += noteLen;
    }
    if ((bitmap & constants_1.V1_BITMAP_SEALED_COUNT) !== 0) {
        if (cursor + 4 > payload.byteLength)
            throw new constants_1.WireCodecError('PAYLOAD_MALFORMED_FIELD', '封口计数字段截断', baseByteOffset + cursor);
        sealedCount = view.readUInt32BE(cursor);
        cursor += 4;
    }
    let extensions;
    if (header.hasExtensions) {
        const parsedTlv = decodeScalarTlvSection(payload, cursor, baseByteOffset, budget);
        extensions = parsedTlv.entries;
        cursor = parsedTlv.nextCursor;
    }
    if (cursor !== payload.byteLength) {
        throw new constants_1.WireCodecError('PAYLOAD_MALFORMED_FIELD', `载荷残留 ${payload.byteLength - cursor} 字节未消费脏数据`, baseByteOffset + cursor);
    }
    const record = {
        boothId,
        recordSeq: header.recordSeq,
        operation: header.operation,
        stubSerial,
        eventTimestampSec,
        ...(seatZone !== undefined ? { seatZone } : {}),
        ...(perkCode !== undefined ? { perkCode } : {}),
        ...(discountCents !== undefined ? { discountCents } : {}),
        ...(noteText !== undefined ? { noteText } : {}),
        ...(sealedCount !== undefined ? { sealedCount } : {}),
        ...(extensions !== undefined ? { extensions } : {}),
    };
    (0, constants_1.validateStubRecordDomain)(record, budget, baseByteOffset);
    return record;
}
function assertFrameBodyBudgets(plainLength, bodyLength, budget) {
    if (bodyLength > budget.maxFrameCompressedBytes) {
        throw new constants_1.WireCodecError('BUDGET_COMPRESSED_SIZE_EXCEEDED', `帧体长度 ${bodyLength} 超出压缩帧上限`);
    }
    const maxAllowedByRatio = Math.max(budget.expansionGraceBytes, Math.max(1, bodyLength) * budget.maxExpansionRatio);
    if (plainLength > maxAllowedByRatio) {
        throw new constants_1.WireCodecError('BUDGET_EXPANSION_RATIO_EXCEEDED', '帧体膨胀比超出解码预算门禁，拒绝编码');
    }
}
function encodeRecordFrame(record, options) {
    const budget = (0, constants_1.resolveDecodeBudget)(options?.budget);
    const frameVersion = options?.frameVersion ?? 2;
    const sharedHint = options?.sharedDict;
    if (sharedHint) {
        if (frameVersion !== 2) {
            throw new constants_1.WireCodecError('FRAME_INVALID_FLAGS', '跨帧共享字典模式仅支持 STBF v2 帧');
        }
        if (options?.compress === false) {
            throw new constants_1.WireCodecError('FRAME_INVALID_FLAGS', '跨帧共享字典帧必须启用压缩编码');
        }
    }
    const shouldCompress = sharedHint ? true : (options?.compress ?? frameVersion === 2);
    const { payload: plainPayload, hasExtensions } = encodeInnerRecordPayload(record, frameVersion, budget);
    if (plainPayload.byteLength > budget.maxFrameUncompressedBytes) {
        throw new constants_1.WireCodecError('BUDGET_UNCOMPRESSED_SIZE_EXCEEDED', `记录长度 ${plainPayload.byteLength} 超出单帧上限`);
    }
    let bodyBytes;
    if (sharedHint) {
        const windowPrefix = (0, bitstream_1.trimSharedDictWindow)(sharedHint.window, budget);
        const dictHeader = {
            chainStart: sharedHint.chainStart,
            explicitReset: sharedHint.explicitReset,
            dictGeneration: sharedHint.generation,
            dictKey: (0, checksum_1.crc32c)(Buffer.from(record.boothId, 'utf8')) >>> 0,
            dictAnchor: (0, checksum_1.crc32c)(windowPrefix) >>> 0,
        };
        bodyBytes = (0, bitstream_1.compressLzRleShared)(plainPayload, windowPrefix, dictHeader, budget).stream;
    }
    else {
        bodyBytes = shouldCompress ? (0, bitstream_1.compressLzRle)(plainPayload, budget) : plainPayload;
    }
    assertFrameBodyBudgets(plainPayload.byteLength, bodyBytes.byteLength, budget);
    let opAndFlags = constants_1.OPERATION_TO_CODE[record.operation] & constants_1.FRAME_OP_MASK;
    if (shouldCompress)
        opAndFlags |= constants_1.FRAME_FLAG_COMPRESSED;
    if (hasExtensions)
        opAndFlags |= constants_1.FRAME_FLAG_HAS_EXT;
    if (sharedHint)
        opAndFlags |= constants_1.FRAME_FLAG_SHARED_DICT;
    const header = Buffer.alloc(constants_1.STBF_HEADER_BYTES);
    constants_1.STBF_MAGIC_BYTES.copy(header, 0);
    header.writeUInt8(frameVersion, 4);
    header.writeUInt8(opAndFlags, 5);
    header.writeUInt32BE(record.recordSeq >>> 0, 6);
    header.writeUInt32BE(bodyBytes.byteLength >>> 0, 10);
    header.writeUInt32BE(plainPayload.byteLength >>> 0, 14);
    header.writeUInt32BE((0, checksum_1.crc32c)(bodyBytes) >>> 0, 18);
    header.writeUInt16BE((0, checksum_1.crc16Ccitt)(header, 0, 22), 22);
    return Buffer.concat([header, bodyBytes]);
}
class SharedDictionaryContext {
    budget;
    active = null;
    peakWindowBytes = 0;
    constructor(budgetOverrides) {
        this.budget = (0, constants_1.resolveDecodeBudget)(budgetOverrides);
    }
    get peakWindowResidentBytes() {
        return this.peakWindowBytes;
    }
    get activeChainSnapshot() {
        if (!this.active)
            return null;
        const { boothId, generation, lastRecordSeq, polluted } = this.active;
        return { boothId, generation, lastRecordSeq, polluted };
    }
    clone() {
        const copy = new SharedDictionaryContext(this.budget);
        copy.active = this.active ? { ...this.active, window: Buffer.from(this.active.window) } : null;
        copy.peakWindowBytes = this.peakWindowBytes;
        return copy;
    }
    noteSkippedSpan() {
        if (this.active)
            this.active.polluted = true;
    }
    noteCheckpointSeal(boothId) {
        if (!this.active)
            return;
        const key = (0, checksum_1.crc32c)(Buffer.from(boothId, 'utf8')) >>> 0;
        if (this.active.dictKey === key)
            this.active = null;
    }
    beginSharedDecode(frameHeader, body, bodyStart) {
        const dictHeader = (0, bitstream_1.peekSharedDictStreamHeader)(body, bodyStart, this.budget);
        const isChainStart = dictHeader.chainStart || dictHeader.explicitReset;
        let initialWindow;
        let targetChain = null;
        if (isChainStart) {
            if (dictHeader.dictAnchor !== 0) {
                throw new constants_1.WireCodecError('DICT_HEADER_MALFORMED', '链起始/显式重置帧不得携带非空前驱字典锚点', bodyStart);
            }
            initialWindow = Buffer.alloc(0);
        }
        else {
            const chain = this.active;
            if (!chain) {
                throw new constants_1.WireCodecError('DICT_PREDECESSOR_POLLUTED', '帧声明跨帧共享回引，但当前不存在已确认的前驱字典链', bodyStart);
            }
            if (chain.polluted) {
                throw new constants_1.WireCodecError('DICT_PREDECESSOR_POLLUTED', '前驱字典链因中途坏帧跳读已被隔离，拒绝继续沿残缺历史窗口回引', bodyStart);
            }
            if (chain.dictKey !== dictHeader.dictKey) {
                throw new constants_1.WireCodecError('DICT_PREDECESSOR_POLLUTED', '帧声明的字典链服务台键与活跃链不符（不同服务台记录混插）', bodyStart);
            }
            if (chain.generation !== dictHeader.dictGeneration) {
                throw new constants_1.WireCodecError('DICT_PREDECESSOR_POLLUTED', `帧声明字典代次 ${dictHeader.dictGeneration} 与活跃链代次 ${chain.generation} 不一致`, bodyStart);
            }
            if (chain.anchorCrc !== dictHeader.dictAnchor) {
                throw new constants_1.WireCodecError('DICT_PREDECESSOR_POLLUTED', '前驱字典锚点校验失败，历史窗口内容可能残缺或错位', bodyStart);
            }
            if (frameHeader.recordSeq !== chain.lastRecordSeq + 1) {
                throw new constants_1.WireCodecError('DICT_PREDECESSOR_POLLUTED', `同服务台序号缺口：期望 ${chain.lastRecordSeq + 1}，实际 ${frameHeader.recordSeq}`, bodyStart);
            }
            initialWindow = chain.window;
            targetChain = chain;
        }
        let decoded;
        try {
            decoded = (0, bitstream_1.decompressLzRleShared)(body, initialWindow, this.budget, bodyStart);
        }
        catch (err) {
            if (targetChain)
                targetChain.polluted = true;
            throw err;
        }
        if (decoded.peakWindowResidentBytes > this.peakWindowBytes) {
            this.peakWindowBytes = decoded.peakWindowResidentBytes;
        }
        return {
            plainPayload: decoded.output,
            dictHeader,
            commit: (record) => {
                const boothKey = (0, checksum_1.crc32c)(Buffer.from(record.boothId, 'utf8')) >>> 0;
                if (boothKey !== dictHeader.dictKey) {
                    if (targetChain)
                        targetChain.polluted = true;
                    throw new constants_1.WireCodecError('DICT_PREDECESSOR_POLLUTED', '还原记录的服务台标识与字典链键不符，疑似伪造前驱字典锚点', bodyStart);
                }
                const nextAnchor = (0, checksum_1.crc32c)(decoded.finalWindow) >>> 0;
                if (targetChain) {
                    targetChain.window = decoded.finalWindow;
                    targetChain.anchorCrc = nextAnchor;
                    targetChain.lastRecordSeq = frameHeader.recordSeq;
                }
                else {
                    this.active = {
                        dictKey: dictHeader.dictKey,
                        boothId: record.boothId,
                        generation: dictHeader.dictGeneration,
                        window: decoded.finalWindow,
                        anchorCrc: nextAnchor,
                        lastRecordSeq: frameHeader.recordSeq,
                        polluted: false,
                    };
                }
            },
        };
    }
}
exports.SharedDictionaryContext = SharedDictionaryContext;
function decodeRecordFrameAt(source, byteOffset, frameIndex = 0, budgetOverrides, dictContext) {
    const budget = (0, constants_1.resolveDecodeBudget)(budgetOverrides);
    const header = decodeFrameHeaderAt(source, byteOffset, budget);
    const bodyStart = byteOffset + constants_1.STBF_HEADER_BYTES;
    const frameEnd = bodyStart + header.compressedLength;
    if (frameEnd > source.byteLength) {
        throw new constants_1.WireCodecError('FRAME_TRUNCATED_BODY', `帧体结束位置 ${frameEnd} 超出流长度 ${source.byteLength}`, byteOffset);
    }
    const bodySlice = source.subarray(bodyStart, frameEnd);
    if ((0, checksum_1.crc32c)(bodySlice) !== header.payloadCrc32c) {
        throw new constants_1.WireCodecError('FRAME_PAYLOAD_CRC_MISMATCH', '载荷 CRC32C 校验失败', bodyStart);
    }
    let plainPayload;
    let dictGeneration = null;
    let commitShared = null;
    if (header.sharedDict) {
        const ctx = dictContext ?? new SharedDictionaryContext(budget);
        const transaction = ctx.beginSharedDecode(header, bodySlice, bodyStart);
        plainPayload = transaction.plainPayload;
        dictGeneration = transaction.dictHeader.dictGeneration;
        commitShared = transaction.commit;
    }
    else {
        plainPayload = header.compressed ? (0, bitstream_1.decompressLzRle)(bodySlice, budget, bodyStart) : bodySlice;
    }
    if (plainPayload.byteLength !== header.uncompressedLength) {
        throw new constants_1.WireCodecError('BITSTREAM_LENGTH_MISMATCH', `解压长度 ${plainPayload.byteLength} 与声明 ${header.uncompressedLength} 不符`, bodyStart);
    }
    const record = decodeInnerRecordPayload(plainPayload, header, bodyStart, budget);
    if (commitShared)
        commitShared(record);
    if (dictContext && record.operation === 'CHECKPOINT_SEAL') {
        dictContext.noteCheckpointSeal(record.boothId);
    }
    return {
        frameIndex,
        startOffset: byteOffset,
        endOffset: frameEnd,
        frameVersion: header.frameVersion,
        wasCompressed: header.compressed,
        sharedDict: header.sharedDict,
        dictGeneration,
        headerCrc16: header.headerCrc16,
        payloadCrc32c: header.payloadCrc32c,
        rawSha256: (0, checksum_1.sha256Hex)(source, byteOffset, frameEnd),
        logicalDigest: (0, checksum_1.canonicalLogicalDigest)(record),
        record,
    };
}
class SharedWindowChainEncoder {
    budget;
    window = Buffer.alloc(0);
    chainOpen = false;
    activeBoothId = null;
    activeBoothKey = 0;
    lastSeq = 0;
    generations = new Map();
    peakWindowBytes = 0;
    constructor(budgetOverrides) {
        this.budget = (0, constants_1.resolveDecodeBudget)(budgetOverrides);
    }
    get peakWindowResidentBytes() {
        return this.peakWindowBytes;
    }
    snapshotChainState() {
        if (!this.chainOpen || this.activeBoothId === null)
            return null;
        return {
            boothId: this.activeBoothId,
            generation: this.generations.get(this.activeBoothId) ?? 1,
            window: Buffer.from(this.window),
            anchorCrc: (0, checksum_1.crc32c)(this.window) >>> 0,
            lastRecordSeq: this.lastSeq,
        };
    }
    encodeRecord(record) {
        const budget = this.budget;
        const { payload, hasExtensions } = encodeInnerRecordPayload(record, 2, budget);
        if (payload.byteLength > budget.maxFrameUncompressedBytes) {
            throw new constants_1.WireCodecError('BUDGET_UNCOMPRESSED_SIZE_EXCEEDED', `记录长度 ${payload.byteLength} 超出单帧上限`);
        }
        const boothKey = (0, checksum_1.crc32c)(Buffer.from(record.boothId, 'utf8')) >>> 0;
        const generation = this.generations.get(record.boothId) ?? 1;
        const isSeal = record.operation === 'CHECKPOINT_SEAL';
        const canContinue = !isSeal
            && this.chainOpen
            && this.activeBoothKey === boothKey
            && this.activeBoothId === record.boothId
            && record.recordSeq === this.lastSeq + 1;
        const chainStart = !canContinue;
        let encoded = this.encodeSharedFrame(record, payload, hasExtensions, {
            generation,
            chainStart,
            explicitReset: isSeal,
            window: chainStart ? Buffer.alloc(0) : this.window,
        }, boothKey);
        if (!chainStart && this.exceedsExpansionGate(payload.byteLength, encoded.bodyBytes.byteLength)) {
            encoded = this.encodeSharedFrame(record, payload, hasExtensions, {
                generation,
                chainStart: true,
                explicitReset: isSeal,
                window: Buffer.alloc(0),
            }, boothKey);
        }
        if (this.exceedsExpansionGate(payload.byteLength, encoded.bodyBytes.byteLength)) {
            throw new constants_1.WireCodecError('BUDGET_EXPANSION_RATIO_EXCEEDED', '共享字典帧膨胀比超出解码预算门禁，拒绝编码');
        }
        this.window = encoded.finalWindow;
        if (encoded.finalWindow.byteLength > this.peakWindowBytes) {
            this.peakWindowBytes = encoded.finalWindow.byteLength;
        }
        this.chainOpen = true;
        this.activeBoothId = record.boothId;
        this.activeBoothKey = boothKey;
        this.lastSeq = record.recordSeq;
        if (isSeal) {
            this.generations.set(record.boothId, generation + 1);
            this.chainOpen = false;
            this.window = Buffer.alloc(0);
        }
        return encoded.frame;
    }
    exceedsExpansionGate(plainLength, bodyLength) {
        const maxAllowed = Math.max(this.budget.expansionGraceBytes, Math.max(1, bodyLength) * this.budget.maxExpansionRatio);
        return plainLength > maxAllowed;
    }
    encodeSharedFrame(record, payload, hasExtensions, hint, boothKey) {
        const windowPrefix = (0, bitstream_1.trimSharedDictWindow)(hint.window, this.budget);
        const compressed = (0, bitstream_1.compressLzRleShared)(payload, windowPrefix, {
            chainStart: hint.chainStart,
            explicitReset: hint.explicitReset,
            dictGeneration: hint.generation,
            dictKey: boothKey,
            dictAnchor: (0, checksum_1.crc32c)(windowPrefix) >>> 0,
        }, this.budget);
        const body = compressed.stream;
        if (body.byteLength > this.budget.maxFrameCompressedBytes) {
            throw new constants_1.WireCodecError('BUDGET_COMPRESSED_SIZE_EXCEEDED', `帧体长度 ${body.byteLength} 超出压缩帧上限`);
        }
        let opAndFlags = constants_1.OPERATION_TO_CODE[record.operation] & constants_1.FRAME_OP_MASK;
        opAndFlags |= constants_1.FRAME_FLAG_COMPRESSED | constants_1.FRAME_FLAG_SHARED_DICT;
        if (hasExtensions)
            opAndFlags |= constants_1.FRAME_FLAG_HAS_EXT;
        const header = Buffer.alloc(constants_1.STBF_HEADER_BYTES);
        constants_1.STBF_MAGIC_BYTES.copy(header, 0);
        header.writeUInt8(2, 4);
        header.writeUInt8(opAndFlags, 5);
        header.writeUInt32BE(record.recordSeq >>> 0, 6);
        header.writeUInt32BE(body.byteLength >>> 0, 10);
        header.writeUInt32BE(payload.byteLength >>> 0, 14);
        header.writeUInt32BE((0, checksum_1.crc32c)(body) >>> 0, 18);
        header.writeUInt16BE((0, checksum_1.crc16Ccitt)(header, 0, 22), 22);
        return { frame: Buffer.concat([header, body]), bodyBytes: body, finalWindow: compressed.finalWindow };
    }
}
exports.SharedWindowChainEncoder = SharedWindowChainEncoder;
function encodeArchive(records, options) {
    const budget = (0, constants_1.resolveDecodeBudget)(options?.budget);
    if (records.length > budget.maxFramesPerArchive) {
        throw new constants_1.WireCodecError('FRAME_COUNT_EXCEEDED', `归档帧数量 ${records.length} 超出上限`);
    }
    const sharedWindow = options?.sharedWindow ?? false;
    const frameVersion = options?.frameVersion ?? options?.containerVersion ?? 2;
    const containerVersion = options?.containerVersion ?? frameVersion;
    if (sharedWindow) {
        if (frameVersion !== 2 || containerVersion !== 2) {
            throw new constants_1.WireCodecError('FRAME_INVALID_FLAGS', '跨帧共享窗口模式仅支持 STBF v2 帧与 SVAR v2 容器');
        }
        if (options?.compress === false) {
            throw new constants_1.WireCodecError('FRAME_INVALID_FLAGS', '跨帧共享窗口模式必须启用压缩编码');
        }
    }
    const containerHeader = encodeContainerHeader({
        containerVersion,
        flags: (options?.flags ?? 0) | (sharedWindow ? constants_1.CONTAINER_FLAG_SHARED_DICT_WINDOW : 0),
        venueEpoch: options?.venueEpoch,
        createdAtSec: options?.createdAtSec,
    });
    const chunks = [containerHeader];
    let totalBytes = containerHeader.byteLength;
    if (sharedWindow) {
        const chainEncoder = new SharedWindowChainEncoder(budget);
        for (const record of records) {
            const encodedFrame = chainEncoder.encodeRecord(record);
            totalBytes += encodedFrame.byteLength;
            if (totalBytes > budget.maxArchiveBytes) {
                throw new constants_1.WireCodecError('ARCHIVE_SIZE_EXCEEDED', `归档大小 ${totalBytes} 超出预算上限`);
            }
            chunks.push(encodedFrame);
        }
        return Buffer.concat(chunks);
    }
    for (const record of records) {
        const encodedFrame = encodeRecordFrame(record, { frameVersion, compress: options?.compress, budget });
        totalBytes += encodedFrame.byteLength;
        if (totalBytes > budget.maxArchiveBytes) {
            throw new constants_1.WireCodecError('ARCHIVE_SIZE_EXCEEDED', `归档大小 ${totalBytes} 超出预算上限`);
        }
        chunks.push(encodedFrame);
    }
    return Buffer.concat(chunks);
}
