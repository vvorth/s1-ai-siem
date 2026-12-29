/** JSON that keeps 17-19 digit ids exact: unsafe integers are re-emitted as their source text. */
export function parseExact(text) {
  return JSON.parse(text, (_k, v, ctx) => (
    typeof v === 'number' && Number.isInteger(v) && !Number.isSafeInteger(v) && /^-?\d+$/.test(ctx?.source ?? '')
      ? JSON.rawJSON(ctx.source) : v));
}
export const isRaw = v => JSON.isRawJSON(v);
