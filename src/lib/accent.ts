/**
 * Deterministic Paul Tol `dark` qualitative scheme (11 stops, each >= 4.5:1 contrast on white).
 * Hex values only per Paul Tol attribution policy (no invented color names).
 */
export const TOL_DARK_ACCENTS: readonly string[] = [
  "#4477BB",
  "#CC4466",
  "#228833",
  "#2255AA",
  "#993366",
  "#006644",
  "#117788",
  "#882288",
  "#BB4488",
  "#775500",
  "#444444",
];

/**
 * Computes a stable accent hex token from a 64-bit decimal-string Discord Snowflake.
 */
export function guildAccentColor(guildId: string): string {
  let hash = 2166136261;
  for (let i = 0; i < guildId.length; i += 1) {
    hash ^= guildId.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  const index = (hash >>> 0) % TOL_DARK_ACCENTS.length;
  return TOL_DARK_ACCENTS[index] ?? "#4477BB";
}

/**
 * Returns the trailing 4 characters of a Snowflake for disambiguated UI badges.
 */
export function guildLast4(guildId: string): string {
  return guildId.slice(-4);
}
