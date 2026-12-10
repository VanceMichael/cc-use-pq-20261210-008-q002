"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.scanArchiveStream = scanArchiveStream;
const bitstream_1 = require("../protocol/bitstream");
const checksum_1 = require("../protocol/checksum");
const constants_1 = require("../protocol/constants");
const frameCodec_1 = require("./frameCodec");
function buildCorruptDiagnostic(source, startOffset, endOffset, code, message, resynced, recoveredAtOffset) {
    const safeEnd = Math.max(startOffset, Math.min(source.byteLength, endOffset));
    return {
        startOffset,
        endOffset: safeEnd,
        skippedBytes: safeEnd - startOffset,
        primaryErrorCode: code,
        message,
        resynced,
        recoveredAtOffset,
        rawSpanSha256: (0, checksum_1.sha256Hex)(source, startOffset, safeEnd),
        hexPreview: (0, checksum_1.hexSlicePreview)(source, startOffset, safeEnd, 24),
    };
}
function hasStbfMagicAt(source, pos) {
    return (pos + 4 <= source.byteLength &&
        source[pos] === 0x53 &&
        source[pos + 1] === 0x54 &&
        source[pos + 2] === 0x42 &&
        source[pos + 3] === 0x46);
}
function isNextBoundaryAligned(source, afterOffset, budget) {
    if (afterOffset === source.byteLength)
        return true;
    if (source.byteLength - afterOffset < constants_1.STBF_HEADER_BYTES || !hasStbfMagicAt(source, afterOffset)) {
        return false;
    }
    try {
        const nextHeader = (0, frameCodec_1.decodeFrameHeaderAt)(source, afterOffset, budget);
        return afterOffset + constants_1.STBF_HEADER_BYTES + nextHeader.compressedLength <= source.byteLength;
    }
    catch {
        return false;
    }
}
function searchForwardResync(source, searchStart, nextFrameIndex, budget, strictDualFrameLookahead, dictContext) {
    const maxCandidateStart = Math.min(source.byteLength - constants_1.STBF_HEADER_BYTES, searchStart + budget.maxRecoveryScanBytes);
    let decoysRejected = 0;
    let fallbackIsolatedCandidate = null;
    for (let pos = searchStart; pos <= maxCandidateStart; pos += 1) {
        if (!hasStbfMagicAt(source, pos))
            continue;
        try {
            (0, frameCodec_1.decodeFrameHeaderAt)(source, pos, budget);
        }
        catch {
            decoysRejected += 1;
            continue;
        }
        const trialContext = dictContext.clone();
        let candidateEnvelope;
        try {
            candidateEnvelope = (0, frameCodec_1.decodeRecordFrameAt)(source, pos, nextFrameIndex, budget, trialContext);
        }
        catch (err) {
            if (err instanceof constants_1.WireCodecError && err.code === 'DICT_PREDECESSOR_POLLUTED') {
                return {
                    recoveredEnvelope: null,
                    adoptedContext: trialContext,
                    quarantinedAtOffset: pos,
                    quarantineError: err,
                    decoysRejected,
                };
            }
            decoysRejected += 1;
            continue;
        }
        if (isNextBoundaryAligned(source, candidateEnvelope.endOffset, budget)) {
            return {
                recoveredEnvelope: candidateEnvelope,
                adoptedContext: trialContext,
                quarantinedAtOffset: null,
                quarantineError: null,
                decoysRejected,
            };
        }
        if (!strictDualFrameLookahead && fallbackIsolatedCandidate === null) {
            fallbackIsolatedCandidate = { envelope: candidateEnvelope, context: trialContext };
        }
        else {
            decoysRejected += 1;
        }
    }
    return {
        recoveredEnvelope: fallbackIsolatedCandidate ? fallbackIsolatedCandidate.envelope : null,
        adoptedContext: fallbackIsolatedCandidate ? fallbackIsolatedCandidate.context : null,
        quarantinedAtOffset: null,
        quarantineError: null,
        decoysRejected,
    };
}
function toCodecFailure(err, fallbackOffset) {
    if (err instanceof constants_1.WireCodecError) {
        return { code: err.code, message: err.message };
    }
    return { code: 'PAYLOAD_MALFORMED_FIELD', message: `[unexpected@${fallbackOffset}] ${err instanceof Error ? err.message : String(err)}` };
}
function tryBuildQuarantineDiagnostic(source, frameOffset, frameIndex, budget, cause) {
    try {
        const header = (0, frameCodec_1.decodeFrameHeaderAt)(source, frameOffset, budget);
        if (!header.sharedDict)
            return null;
        const endOffset = frameOffset + constants_1.STBF_HEADER_BYTES + header.compressedLength;
        if (endOffset > source.byteLength)
            return null;
        const body = source.subarray(frameOffset + constants_1.STBF_HEADER_BYTES, endOffset);
        if ((0, checksum_1.crc32c)(body) !== header.payloadCrc32c)
            return null;
        let dictKey = null;
        let dictGeneration = null;
        try {
            const dictHeader = (0, bitstream_1.peekSharedDictStreamHeader)(body, frameOffset + constants_1.STBF_HEADER_BYTES, budget);
            dictKey = dictHeader.dictKey;
            dictGeneration = dictHeader.dictGeneration;
        }
        catch {
            // 字典头本身畸形时仅保留帧级证据信息
        }
        return {
            diagnostic: {
                startOffset: frameOffset,
                endOffset,
                frameIndex,
                recordSeq: header.recordSeq,
                operation: header.operation,
                frameVersion: header.frameVersion,
                dictKey,
                dictGeneration,
                payloadCrc32c: header.payloadCrc32c,
                rawSha256: (0, checksum_1.sha256Hex)(source, frameOffset, endOffset),
                hexPreview: (0, checksum_1.hexSlicePreview)(source, frameOffset, endOffset, 24),
                cause,
            },
            endOffset,
        };
    }
    catch {
        return null;
    }
}
function scanArchiveStream(source, options) {
    const budget = (0, constants_1.resolveDecodeBudget)(options?.budget);
    const resyncOnCorruption = options?.resyncOnCorruption ?? true;
    const strictDualFrameLookahead = options?.strictDualFrameLookahead ?? false;
    const archiveSha256 = (0, checksum_1.sha256Hex)(source);
    if (source.byteLength > budget.maxArchiveBytes) {
        const span = buildCorruptDiagnostic(source, 0, source.byteLength, 'ARCHIVE_SIZE_EXCEEDED', `输入字节流长度 ${source.byteLength} 超出归档预算上限 ${budget.maxArchiveBytes}`, false, null);
        return {
            archiveSha256, totalBytes: source.byteLength, containerHeader: null, frames: [],
            corruptSpans: [span], quarantinedFrames: [], decoyCandidatesRejected: 0, resyncCount: 0,
            unrecoveredBytes: source.byteLength, maxDictWindowResidentBytes: 0, isClean: false,
        };
    }
    const frames = [];
    const corruptSpans = [];
    const quarantinedFrames = [];
    let dictContext = new frameCodec_1.SharedDictionaryContext(budget);
    let decoyCandidatesRejected = 0;
    let resyncCount = 0;
    let unrecoveredBytes = 0;
    let containerHeader = null;
    let cursor = 0;
    const quarantineFrameIndex = () => frames.length + quarantinedFrames.length;
    const tryQuarantineAt = (frameOffset, cause) => {
        const outcome = tryBuildQuarantineDiagnostic(source, frameOffset, quarantineFrameIndex(), budget, cause);
        if (!outcome)
            return null;
        quarantinedFrames.push(outcome.diagnostic);
        return outcome.endOffset;
    };
    try {
        containerHeader = (0, frameCodec_1.decodeContainerHeader)(source, 0);
        cursor = constants_1.SVAR_HEADER_BYTES;
    }
    catch (err) {
        const failure = toCodecFailure(err, 0);
        if (!resyncOnCorruption || source.byteLength < constants_1.STBF_HEADER_BYTES) {
            corruptSpans.push(buildCorruptDiagnostic(source, 0, source.byteLength, failure.code, failure.message, false, null));
            return {
                archiveSha256, totalBytes: source.byteLength, containerHeader: null, frames: [],
                corruptSpans, quarantinedFrames, decoyCandidatesRejected: 0, resyncCount: 0,
                unrecoveredBytes: source.byteLength, maxDictWindowResidentBytes: dictContext.peakWindowResidentBytes, isClean: false,
            };
        }
        const headerRecovery = searchForwardResync(source, 0, 0, budget, strictDualFrameLookahead, dictContext);
        decoyCandidatesRejected += headerRecovery.decoysRejected;
        if (headerRecovery.adoptedContext)
            dictContext = headerRecovery.adoptedContext;
        if (headerRecovery.quarantinedAtOffset !== null && headerRecovery.quarantineError) {
            corruptSpans.push(buildCorruptDiagnostic(source, 0, headerRecovery.quarantinedAtOffset, failure.code, failure.message, true, headerRecovery.quarantinedAtOffset));
            resyncCount += 1;
            const quarantineEnd = tryQuarantineAt(headerRecovery.quarantinedAtOffset, headerRecovery.quarantineError.message);
            if (quarantineEnd === null) {
                unrecoveredBytes += source.byteLength;
                return {
                    archiveSha256, totalBytes: source.byteLength, containerHeader, frames,
                    corruptSpans, quarantinedFrames, decoyCandidatesRejected, resyncCount,
                    unrecoveredBytes, maxDictWindowResidentBytes: dictContext.peakWindowResidentBytes, isClean: false,
                };
            }
            cursor = quarantineEnd;
        }
        else if (!headerRecovery.recoveredEnvelope) {
            corruptSpans.push(buildCorruptDiagnostic(source, 0, source.byteLength, failure.code, failure.message, false, null));
            return {
                archiveSha256, totalBytes: source.byteLength, containerHeader: null, frames: [],
                corruptSpans, quarantinedFrames, decoyCandidatesRejected, resyncCount: 0,
                unrecoveredBytes: source.byteLength, maxDictWindowResidentBytes: dictContext.peakWindowResidentBytes, isClean: false,
            };
        }
        else {
            const recovered = headerRecovery.recoveredEnvelope;
            corruptSpans.push(buildCorruptDiagnostic(source, 0, recovered.startOffset, failure.code, failure.message, true, recovered.startOffset));
            resyncCount += 1;
            frames.push(recovered);
            cursor = recovered.endOffset;
        }
    }
    while (cursor < source.byteLength) {
        if (frames.length + quarantinedFrames.length >= budget.maxFramesPerArchive) {
            unrecoveredBytes += source.byteLength - cursor;
            corruptSpans.push(buildCorruptDiagnostic(source, cursor, source.byteLength, 'FRAME_COUNT_EXCEEDED', `已解码帧数达到上限 ${budget.maxFramesPerArchive}`, false, null));
            break;
        }
        try {
            const envelope = (0, frameCodec_1.decodeRecordFrameAt)(source, cursor, frames.length, budget, dictContext);
            frames.push(envelope);
            cursor = envelope.endOffset;
        }
        catch (err) {
            const faultStart = cursor;
            const failure = toCodecFailure(err, faultStart);
            if (failure.code === 'DICT_PREDECESSOR_POLLUTED') {
                const quarantineEnd = tryQuarantineAt(faultStart, failure.message);
                if (quarantineEnd !== null) {
                    cursor = quarantineEnd;
                    continue;
                }
            }
            dictContext.noteSkippedSpan();
            if (!resyncOnCorruption || source.byteLength - (faultStart + 1) < constants_1.STBF_HEADER_BYTES) {
                unrecoveredBytes += source.byteLength - faultStart;
                corruptSpans.push(buildCorruptDiagnostic(source, faultStart, source.byteLength, failure.code, failure.message, false, null));
                break;
            }
            const outcome = searchForwardResync(source, faultStart + 1, frames.length, budget, strictDualFrameLookahead, dictContext);
            decoyCandidatesRejected += outcome.decoysRejected;
            if (outcome.adoptedContext)
                dictContext = outcome.adoptedContext;
            if (outcome.quarantinedAtOffset !== null && outcome.quarantineError) {
                corruptSpans.push(buildCorruptDiagnostic(source, faultStart, outcome.quarantinedAtOffset, failure.code, failure.message, true, outcome.quarantinedAtOffset));
                resyncCount += 1;
                const quarantineEnd = tryQuarantineAt(outcome.quarantinedAtOffset, outcome.quarantineError.message);
                if (quarantineEnd === null) {
                    unrecoveredBytes += source.byteLength - faultStart;
                    break;
                }
                cursor = quarantineEnd;
                continue;
            }
            if (!outcome.recoveredEnvelope) {
                unrecoveredBytes += source.byteLength - faultStart;
                corruptSpans.push(buildCorruptDiagnostic(source, faultStart, source.byteLength, failure.code, failure.message, false, null));
                break;
            }
            const recovered = outcome.recoveredEnvelope;
            corruptSpans.push(buildCorruptDiagnostic(source, faultStart, recovered.startOffset, failure.code, failure.message, true, recovered.startOffset));
            resyncCount += 1;
            frames.push(recovered);
            cursor = recovered.endOffset;
        }
    }
    return {
        archiveSha256,
        totalBytes: source.byteLength,
        containerHeader,
        frames,
        corruptSpans,
        quarantinedFrames,
        decoyCandidatesRejected,
        resyncCount,
        unrecoveredBytes,
        maxDictWindowResidentBytes: dictContext.peakWindowResidentBytes,
        isClean: containerHeader !== null && corruptSpans.length === 0 && quarantinedFrames.length === 0,
    };
}
