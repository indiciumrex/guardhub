/**
 * Builds the Content-Security-Policy for one request. Scripts are allowed only with the
 * per-request nonce ('strict-dynamic' lets Next's nonce'd loader pull its own chunks).
 * 'unsafe-eval' is added in development only (React Refresh needs it).
 * Styles allow 'unsafe-inline': Next/React emit some inline style attributes that a nonce
 * cannot cover; style injection is far lower risk than script injection.
 *
 * `payments` (the checkout page only): iyzico's Subscription Checkout Form runs in the page. Its
 * bootstrap script gets the page nonce ('strict-dynamic' then trusts what it loads); its styles,
 * images, fonts, API calls, frames and 3-D Secure form posts may reach iyzico's hosts only.
 */
export const PAYMENT_SOURCES = ["https://*.iyzipay.com"];

export function isPaymentPage(pathname: string): boolean {
  return pathname === "/account/plan/checkout" || pathname.startsWith("/account/plan/checkout/");
}

export function buildCsp(nonce: string, isDev: boolean, payments = false): string {
  const pay = payments ? PAYMENT_SOURCES : [];
  const directives: Record<string, string[]> = {
    "default-src": ["'self'"],
    "script-src": [
      "'self'",
      `'nonce-${nonce}'`,
      "'strict-dynamic'",
      ...pay,
      ...(isDev ? ["'unsafe-eval'"] : []),
    ],
    "style-src": ["'self'", "'unsafe-inline'", ...pay],
    "img-src": ["'self'", "data:", "blob:", ...pay],
    "font-src": ["'self'", ...pay],
    "connect-src": ["'self'", ...pay],
    ...(payments ? { "frame-src": ["'self'", ...pay] } : {}),
    "object-src": ["'none'"],
    "base-uri": ["'self'"],
    "form-action": ["'self'", ...pay],
    "frame-ancestors": ["'none'"],
    "manifest-src": ["'self'"],
    "worker-src": ["'self'"],
  };
  return Object.entries(directives)
    .map(([name, values]) => `${name} ${values.join(" ")}`)
    .join("; ");
}

export function generateNonce(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  let binary = "";
  bytes.forEach((byte) => {
    binary += String.fromCharCode(byte);
  });
  return btoa(binary);
}
