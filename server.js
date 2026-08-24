require("dotenv").config();

const express = require("express");
const path = require("path");
const security = require("./security");

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const GEMINI_API_KEY = process.env.GEMINI_API_KEY;

if (!GEMINI_API_KEY) {
  console.error("ERROR: GEMINI_API_KEY tidak ditemukan di file .env");
  process.exit(1);
}

// Jangan set trust proxy sembarangan. Jika nanti memakai reverse proxy,
// konfigurasi sesuai jumlah proxy yang benar-benar kamu kontrol.
app.disable("x-powered-by");

app.use(security.securityHeaders);
app.use(security.noStoreApi);
app.use(security.sameOriginApi);
app.use(express.json({ limit: "32kb", strict: true }));

const publicDir = path.join(__dirname, "public");
app.use(express.static(publicDir, {
  index: "index.html",
  dotfiles: "deny",
  etag: true,
  maxAge: process.env.NODE_ENV === "production" ? "1h" : 0
}));

// Rate limit umum dan limit khusus chat.
app.use("/api", security.rateLimit({
  name: "api",
  windowMs: 60_000,
  max: 120
}));

app.get("/api/health", (req, res) => {
  res.json({
    ok: true,
    service: "GnaAI",
    provider: "Google Gemini"
  });
});

const chatLimiter = security.rateLimit({
  name: "chat",
  windowMs: 60_000,
  max: 20
});

const conversations = new Map();
const MAX_HISTORY = 40;
const MAX_USERS_IN_MEMORY = 5000;

function normalizeText(value) {
  return String(value).replace(/\u0000/g, "").trim();
}

app.post("/api/chat", chatLimiter, security.validateChat, async (req, res) => {
  const requestId = security.randomRequestId();
  res.setHeader("X-Request-Id", requestId);

  try {
    const userId = normalizeText(req.body.userId);
    const message = normalizeText(req.body.message);

    let history = conversations.get(userId) || [];

    history.push({
      role: "user",
      parts: [{ text: message }]
    });

    history = history.slice(-MAX_HISTORY);

    const response = await fetch(
      "https://generativelanguage.googleapis.com/v1beta/models/gemini-flash-latest:generateContent",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-goog-api-key": GEMINI_API_KEY
        },
        body: JSON.stringify({
          contents: history,
          generationConfig: {
            temperature: 0.7,
            maxOutputTokens: 2048
          }
        })
      }
    );

    let data = {};
    try {
      data = await response.json();
    } catch (_) {}

    if (!response.ok) {
      console.error(`[${requestId}] Gemini status ${response.status}`);
      return res.status(response.status >= 500 ? 502 : response.status).json({
        error: data?.error?.message || "Gemini API mengalami masalah."
      });
    }

    const reply = data?.candidates?.[0]?.content?.parts
      ?.map(part => part.text || "")
      .join("")
      .trim();

    if (!reply) {
      return res.status(502).json({
        error: "Gemini tidak mengembalikan jawaban."
      });
    }

    history.push({
      role: "model",
      parts: [{ text: reply }]
    });

    // Hindari pertumbuhan memori tanpa batas.
    if (!conversations.has(userId) && conversations.size >= MAX_USERS_IN_MEMORY) {
      const oldest = conversations.keys().next().value;
      conversations.delete(oldest);
    }

    conversations.set(userId, history.slice(-MAX_HISTORY));

    res.json({ reply });
  } catch (error) {
    console.error(`[${requestId}] Server error:`, error?.message || error);
    res.status(500).json({
      error: "Terjadi kesalahan pada server."
    });
  }
});

// Fallback ke index untuk navigasi SPA-style, tanpa mengekspos file lain.
app.get("*", (req, res, next) => {
  if (req.path.startsWith("/api/")) {
    return res.status(404).json({ error: "Endpoint tidak ditemukan." });
  }
  res.sendFile(path.join(publicDir, "index.html"), err => {
    if (err) next(err);
  });
});

app.use((err, req, res, next) => {
  if (err instanceof SyntaxError && "body" in err) {
    return res.status(400).json({ error: "JSON request tidak valid." });
  }
  console.error("Unhandled error:", err?.message || err);
  res.status(500).json({ error: "Terjadi kesalahan pada server." });
});

app.listen(PORT, () => {
  console.log(`GnaAI berjalan di http://localhost:${PORT}`);
});
