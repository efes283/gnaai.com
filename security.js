const crypto = require("crypto");

// Basic server-side security middleware for GnaAI.
// This is defense-in-depth: it cannot make a browser frontend uneditable.

const rateBuckets = new Map();

function clientKey(req) {
  // Do not trust X-Forwarded-For unless you explicitly configure a trusted proxy.
  return req.ip || req.socket.remoteAddress || "unknown";
}

function rateLimit({ windowMs = 60_000, max = 60, name = "default" } = {}) {
  return (req, res, next) => {
    const now = Date.now();
    const key = `${name}:${clientKey(req)}`;
    let bucket = rateBuckets.get(key);

    if (!bucket || now - bucket.start >= windowMs) {
      bucket = { start: now, count: 0 };
      rateBuckets.set(key, bucket);
    }

    bucket.count += 1;
    const remaining = Math.max(0, max - bucket.count);
    const reset = Math.ceil((bucket.start + windowMs) / 1000);

    res.setHeader("RateLimit-Limit", String(max));
    res.setHeader("RateLimit-Remaining", String(remaining));
    res.setHeader("RateLimit-Reset", String(reset));

    if (bucket.count > max) {
      return res.status(429).json({
        error: "Terlalu banyak permintaan. Silakan coba lagi nanti."
      });
    }

    next();
  };
}

function securityHeaders(req, res, next) {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
  res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  res.setHeader("Cross-Origin-Opener-Policy", "same-origin");
  res.setHeader("X-Permitted-Cross-Domain-Policies", "none");
  res.removeHeader("X-Powered-By");
  next();
}

function noStoreApi(req, res, next) {
  if (req.path.startsWith("/api/")) {
    res.setHeader("Cache-Control", "no-store");
  }
  next();
}

function sameOriginApi(req, res, next) {
  if (!req.path.startsWith("/api/")) return next();
  if (["GET", "HEAD", "OPTIONS"].includes(req.method)) return next();

  const origin = req.get("origin");
  const host = req.get("host");

  // Non-browser clients may not send Origin; don't reject those automatically.
  if (!origin) return next();

  try {
    const originUrl = new URL(origin);
    if (originUrl.host !== host) {
      return res.status(403).json({ error: "Origin tidak diizinkan." });
    }
  } catch (_) {
    return res.status(403).json({ error: "Origin tidak valid." });
  }

  next();
}

function validateChat(req, res, next) {
  const { userId, message } = req.body || {};

  if (typeof userId !== "string" || userId.length < 3 || userId.length > 128) {
    return res.status(400).json({ error: "userId tidak valid." });
  }

  if (typeof message !== "string" || !message.trim()) {
    return res.status(400).json({ error: "message wajib diisi." });
  }

  if (message.length > 8000) {
    return res.status(413).json({ error: "Pesan terlalu panjang. Maksimal 8000 karakter." });
  }

  // Avoid accepting arbitrary object/prototype data from the client.
  if (Object.getPrototypeOf(req.body) !== Object.prototype) {
    return res.status(400).json({ error: "Format request tidak valid." });
  }

  next();
}

function cleanupRateBuckets() {
  const now = Date.now();
  for (const [key, bucket] of rateBuckets) {
    if (now - bucket.start > 10 * 60_000) rateBuckets.delete(key);
  }
}

setInterval(cleanupRateBuckets, 5 * 60_000).unref();

function randomRequestId() {
  return crypto.randomUUID();
}

module.exports = {
  securityHeaders,
  noStoreApi,
  sameOriginApi,
  validateChat,
  rateLimit,
  randomRequestId
};
