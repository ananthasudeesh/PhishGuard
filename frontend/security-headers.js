const commonHeaders = {
  "X-Frame-Options": "DENY",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "Permissions-Policy":
    "camera=(), microphone=(), geolocation=()",
};

const commonPolicy = [
  "default-src 'self'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data: blob:",
  "font-src 'self' data:",
  "object-src 'none'",
  "frame-ancestors 'none'",
  "base-uri 'self'",
  "form-action 'self'",
];

export const securityHeaders = {
  ...commonHeaders,
  "Content-Security-Policy": [
    ...commonPolicy,
    "script-src 'self' 'unsafe-inline'",
    "connect-src 'self' http://127.0.0.1:8000 http://localhost:8000 ws://127.0.0.1:5173 ws://localhost:5173",
  ].join("; "),
};

export const productionSecurityHeaders = {
  ...commonHeaders,
  "Content-Security-Policy": [
    ...commonPolicy,
    "script-src 'self'",
    "connect-src 'self' http://127.0.0.1:8000 http://localhost:8000",
  ].join("; "),
};
