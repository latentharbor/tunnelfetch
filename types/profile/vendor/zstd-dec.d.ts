/**
 * Make a fail-closed `zstd` BodyDecoder: `(ReadableStream<Uint8Array>) => ReadableStream<Uint8Array>`.
 * @param {{ maxOutputBytes?: number, windowLogMax?: number }} [opts]
 * @returns {(stream: ReadableStream<Uint8Array>) => ReadableStream<Uint8Array>}
 */
export function makeZstdDecoder({ maxOutputBytes, windowLogMax, }?: {
    maxOutputBytes?: number;
    windowLogMax?: number;
}): (stream: ReadableStream<Uint8Array>) => ReadableStream<Uint8Array>;
export const buildId: "0a52f071dfdb";
export namespace _wasm {
    export { _mod as module };
    export const shared: WebAssembly.Exports;
}
/** Ready-made `zstd` decoder with the defaults: `decoders: { zstd }`. */
export const zstd: (stream: ReadableStream<Uint8Array>) => ReadableStream<Uint8Array>;
declare const _mod: WebAssembly.Module;
export {};
