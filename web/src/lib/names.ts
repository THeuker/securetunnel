// Letters that Unicode does not split into a base letter and an accent.
const LETTERS: Record<string, string> = { ß: 'ss', æ: 'ae', ø: 'o', œ: 'oe', đ: 'd', ł: 'l', þ: 'th', ı: 'i' }

const MAX = 63

// shortName suggests a short name for a display name, by the server's rule:
// lowercase letters, digits and dashes, starting with a letter or digit, at
// most 63 characters. "iAUTOMATION" becomes "iautomation", "Café & Co." becomes
// "cafe-co". Accents are dropped, apostrophes vanish and every other run of
// characters becomes one dash. A name with no usable characters gives "".
export function shortName(display: string): string {
  return display
    .toLowerCase()
    .normalize('NFKD')
    .replace(/\p{M}/gu, '')
    .replace(/[ßæøœđłþı]/g, (c) => LETTERS[c])
    .replace(/['’]/g, '')
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+/, '')
    .slice(0, MAX)
    .replace(/-+$/, '')
}
