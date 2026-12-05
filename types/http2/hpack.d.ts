/**
 * Encode an ordered list of header fields into one HPACK block using a single growable buffer.
 * Optionally emits RFC 7541 §6.3 Dynamic Table Size Updates at the start of the block.
 * @param {HpackField[]} fields
 * @param {{ tableSizeUpdates?: number[] }} [opts]
 * @returns {Uint8Array}
 */
export function encodeHeaderBlock(fields: HpackField[], opts?: {
    tableSizeUpdates?: number[];
}): Uint8Array;
export const DEFAULT_HEADER_TABLE_SIZE: 4096;
/**
 * @typedef {object} HpackDecoderOptions
 * @property {number} [maxTableSize] advertised SETTINGS_HEADER_TABLE_SIZE, default 4096
 * @property {number} [maxHeaderListSize] decoded header list cap, default 262144
 */
/** Stateful HPACK decoder with an O(1) ring-buffer dynamic table. */
export class HpackDecoder {
    /** @param {HpackDecoderOptions} [opts] */
    constructor({ maxTableSize, maxHeaderListSize }?: HpackDecoderOptions);
    /** @private @type {Array<[string, string, number] | undefined>} */
    private _ring;
    /** @private */
    private _head;
    /** @private */
    private _count;
    /** @private */
    private _size;
    /** @private */
    private _maxSize;
    /** @private */
    private _limit;
    /** @private */
    private _maxHeaderListSize;
    /** Current number of entries in the dynamic table. */
    get dynamicLength(): number;
    /** @private */
    private _evictOldest;
    /** @private */
    private _lookup;
    /** @private */
    private _insert;
    /** @private */
    private _resize;
    /**
     * Decode one HPACK header block into an ordered list of [name, value] pairs.
     * @param {Uint8Array} block
     * @returns {Array<[string, string]>}
     */
    decode(block: Uint8Array): Array<[string, string]>;
    /** @private */
    private _literal;
}
export type HpackField = {
    /**
     * lowercased field name
     */
    name: string;
    /**
     * field value
     */
    value: string;
    /**
     * default 'incremental'
     */
    indexing?: "without" | "incremental" | "never" | undefined;
};
export type HpackDecoderOptions = {
    /**
     * advertised SETTINGS_HEADER_TABLE_SIZE, default 4096
     */
    maxTableSize?: number | undefined;
    /**
     * decoded header list cap, default 262144
     */
    maxHeaderListSize?: number | undefined;
};
/** RFC 7541 Appendix A (1-based; index 0 is unused). */
export const STATIC_TABLE: string[][];
export const STATIC_COUNT: number;
