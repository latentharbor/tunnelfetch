/**
 * @typedef {object} WarmupReport
 * @property {boolean} ok
 * @property {number} iterations
 * @property {string | null} error
 */
/**
 * Warm the hot path by replaying a recorded proxy + TLS + HTTP exchange. Never throws.
 * @param {{ iterations?: number }} [opts] replay count (default 5, clamped to 1..10)
 * @returns {Promise<WarmupReport>}
 */
export function warmup({ iterations }?: {
    iterations?: number;
}): Promise<WarmupReport>;
export type WarmupReport = {
    ok: boolean;
    iterations: number;
    error: string | null;
};
