export const WARMUP_HOSTNAME: "warmup.invalid";
export const WARMUP_NOW: 1893456000000;
export namespace WARMUP_FIXTURE {
    function clientPrivPkcs8(): Uint8Array<ArrayBufferLike>;
    function clientPubRaw(): Uint8Array<ArrayBufferLike>;
    function clientRandom(): Uint8Array<ArrayBufferLike>;
    function legacySessionId(): Uint8Array<ArrayBufferLike>;
    function clientHello(): Uint8Array<ArrayBufferLike>;
    function serverBytes(): Uint8Array<ArrayBufferLike>;
    function rootDer(): Uint8Array<ArrayBufferLike>;
}
