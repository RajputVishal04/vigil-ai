const EMAIL_RE = /\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b/g;
const UPI_PA_PARAM_RE = /(\bpa=)([^&\s]+)/gi;
const UPI_VPA_RE = /\b[a-zA-Z0-9._-]{2,}@[a-zA-Z][a-zA-Z0-9]{1,}\b/g;
const PAN_RE = /\b[A-Z]{5}[0-9]{4}[A-Z]\b/g;
const AADHAAR_GROUPED_RE = /\b\d{4}[\s-]\d{4}[\s-]\d{4}\b(?![\s-]\d{4})/g;
const CARD_GROUPED_RE = /\b\d{4}[\s-]\d{4}[\s-]\d{4}[\s-]\d{4}\b/g;
const INTL_PHONE_RE = /\+\d{1,3}[\s.-]?(?:\(\d{1,5}\)[\s.-]?)?(?:\d[\s.-]?){6,13}\d\b/g;
const INDIAN_PHONE_RE = /(?<![/\w.-])(?:0|91[\s-])?[6-9]\d{4}[\s.-]?\d{5}\b/g;
const UNGROUPED_LONG_DIGITS_RE = /(?<![/?&#=.\w-])\b\d{11,16}\b(?![\w-])/g;
const EPOCH_MS_TIMESTAMP_RE = /^1[6-9]\d{11}$/;
const ACCOUNT_CONTEXT_RE = /\b(?:a\/c|acct|account|card)\b/i;

/**
 * Strip personal data (emails, UPI IDs, PAN, Aadhaar, phone numbers, and account/card numbers)
 * before publishing a Threat Radar alert, while preserving helplines (1930) and UPI amounts.
 */
export function maskPersonalInfo(input: string): string {
  const masked = input
    .replace(EMAIL_RE, '[REDACTED_EMAIL]')
    .replace(UPI_PA_PARAM_RE, '$1[REDACTED_UPI]')
    .replace(UPI_VPA_RE, '[REDACTED_UPI]')
    .replace(PAN_RE, '[REDACTED_PAN]')
    .replace(CARD_GROUPED_RE, '[REDACTED_ACCOUNT]')
    .replace(AADHAAR_GROUPED_RE, '[REDACTED_AADHAAR]')
    .replace(INTL_PHONE_RE, '[REDACTED_PHONE]')
    .replace(INDIAN_PHONE_RE, '[REDACTED_PHONE]')
    .replace(UNGROUPED_LONG_DIGITS_RE, (match: string, offset: number, source: string) => {
      if (EPOCH_MS_TIMESTAMP_RE.test(match)) {
        return match;
      }
      if (match.length === 12) {
        const prefixWindow = source.slice(Math.max(0, offset - 24), offset);
        return ACCOUNT_CONTEXT_RE.test(prefixWindow)
          ? '[REDACTED_ACCOUNT]'
          : '[REDACTED_AADHAAR]';
      }
      return '[REDACTED_ACCOUNT]';
    })
    .replace(/\s+/g, ' ')
    .trim();

  return masked.length > 260 ? `${masked.slice(0, 257)}...` : masked;
}
