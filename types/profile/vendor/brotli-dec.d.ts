/**
 * Make a fail-closed `br` BodyDecoder: `(ReadableStream<Uint8Array>) => ReadableStream<Uint8Array>`.
 * @param {{ maxOutputBytes?: number }} [opts]
 * @returns {(stream: ReadableStream<Uint8Array>) => ReadableStream<Uint8Array>}
 */
export function makeBrotliDecoder({ maxOutputBytes }?: {
    maxOutputBytes?: number;
}): (stream: ReadableStream<Uint8Array>) => ReadableStream<Uint8Array>;
export const buildId: "c64433b01d64";
export namespace _wasm {
    export { _mod as module };
    export const shared: WebAssembly.Exports;
}
/** Ready-made `br` decoder with the default output cap: `decoders: { br }`. */
export const br: (stream: ReadableStream<Uint8Array>) => ReadableStream<Uint8Array>;
declare const _mod: WebAssembly.Module;
export {};
