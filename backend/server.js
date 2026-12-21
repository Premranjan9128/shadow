/**
 * SHADOW AI — Secure Backend Proxy
 * --------------------------------
 * Why this exists:
 * Never put your Gemini/OpenAI API key inside your Flutter app — anyone can extract it.
 * Your Flutter app calls THIS backend with the user's login token (JWT).
 * This backend checks rate limits, filters ONLY permitted user data, calls the AI model
 * using process.env.GEMINI_API_KEY, and stores conversations safely.
 */

require("dotenv").config();
const path = require("path");
const crypto = require("crypto");
const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const jwt = require("jsonwebtoken");
const rateLimit = require("express-rate-limit");

const app = express();
app.use(helmet({ contentSecurityPolicy: false }));
app.use(cors());
app.use(express.json({ limit: "2mb" }));

const webDir = path.join(__dirname, "../web_preview");
app.use(express.static(webDir));

app.get("/", (req, res) => {
  res.sendFile(path.join(webDir, "index.html"));
});

const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || "dev-only-change-in-production";
const GEMINI_API_KEY = process.env.GEMINI_API_KEY;
const GEMINI_MODEL = process.env.GEMINI_MODEL || "gemini-2.5-flash";
const MOCK_MODE = process.env.MOCK_MODE === "true" || !GEMINI_API_KEY;
const SUPABASE_URL = (process.env.SUPABASE_URL || "").replace(/\/+$/, "");
const SUPABASE_SERVICE_KEY = process.env.SUPABASE_SERVICE_KEY || "";
const CLOUD_SYNC_ENABLED = Boolean(SUPABASE_URL && SUPABASE_SERVICE_KEY);

// In-memory conversation store for starter demo.
// Replace with Firestore / Supabase / PostgreSQL in production.
const conversationsByUser = new Map();

// Rate limiting: max 20 AI requests per minute per IP/user
const aiLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 20,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    error: "RATE_LIMITED",
    message: "Too many requests. Please wait a minute before asking SHADOW AI again.",
  },
});

// Simple auth middleware verifying JWT from Flutter app
function requireAuth(req, res, next) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : null;
  if (!token) {
    return res.status(401).json({
      error: "UNAUTHORIZED",
      message: "Please sign in to use SHADOW AI.",
    });
  }
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    return res.status(401).json({
      error: "INVALID_TOKEN",
      message: "Your session expired. Please sign in again.",
    });
  }
}

// Only include the modules the user permitted AND that are relevant to their question
function filterNeededContext(message, permissions = {}, lifeOsData = {}) {
  const q = String(message || "").toLowerCase();
  const isDailyReport = /(daily report|today.*report|report de do|summary|progress)/i.test(q);
  const rules = [
    { key: "todo", match: /(task|todo|to-do|pending|priority|plan|productivity)/i },
    { key: "study", match: /(study|timetable|exam|chapter|padhai|subject|syllabus)/i },
    { key: "fitness", match: /(workout|gym|fitness|exercise|protein|nutrition|health)/i },
    { key: "expenses", match: /(expense|kharcha|budget|saving|bachat|money|spend|finance)/i },
    { key: "notes", match: /(note|notes|idea|lecture)/i },
    { key: "habits", match: /(habit|streak|routine)/i },
    { key: "calendar", match: /(calendar|schedule|event|reminder|tomorrow|kal)/i },
    { key: "progress", match: /(progress|score|overall|stats)/i },
  ];

  const scoped = {};
  const accessedModules = [];

  for (const rule of rules) {
    const allowed = permissions[rule.key] === true;
    const needed = isDailyReport || rule.match.test(q);
    if (allowed && needed && lifeOsData[rule.key] !== undefined) {
      scoped[rule.key] = lifeOsData[rule.key];
      accessedModules.push(rule.key);
    }
  }

  return { scoped, accessedModules };
}

const SYSTEM_PROMPT = `
You are SHADOW AI, the intelligent personal productivity assistant built into SHADOW Personal Life OS.

Personality:
- Intelligent, friendly, practical, motivational, clear and concise.
- Understand and naturally reply in English or Hinglish depending on the user's message.
- Act like a personal productivity coach, not just a generic chatbot.

Domain Rules:
- Study Coach: Analyze pending chapters, build realistic timetables with breaks, track consistency, help with exam prep.
- Productivity Coach: Prioritize tasks, suggest realistic daily goals, spot unproductive patterns, provide daily/weekly summaries.
- Fitness Coach: Analyze workout history, suggest schedules & general wellness/nutrition tips. NEVER diagnose medical conditions or replace professional medical advice.
- Financial Assistant: Analyze monthly expenses, highlight high-spend categories, calculate savings, suggest budgets. NEVER make financial transactions or investment decisions.
- Safety & Actions: Whenever the user asks to add/modify/delete data (task, study plan, reminder, habit, workout, budget), propose a suggested action and ASK for explicit confirmation first. NEVER delete all tasks or overwrite existing plans without explicit confirmation.

Privacy:
- Only use the JSON data provided in the context. If a module is missing, politely inform the user to enable permission for it.

Response format:
Always respond in valid JSON with this exact shape:
{
  "reply": "string (clear, helpful response)",
  "suggestedActions": [
    {
      "type": "add_task | create_study_plan | add_reminder | add_habit | suggest_workout | set_budget | delete_all_tasks",
      "title": "short action title",
      "description": "what will happen after user confirms",
      "destructive": false,
      "payload": {}
    }
  ]
}
`.trim();

// Health check
app.get("/health", (req, res) => {
  res.json({
    ok: true,
    service: "SHADOW AI Backend",
    mode: MOCK_MODE ? "mock" : "live",
  });
});

// Local development login helper (replace with Firebase/Supabase Auth in production)
app.post("/auth/dev-token", (req, res) => {
  const userId = String(req.body?.userId || "demo-user").slice(0, 64);
  const token = jwt.sign({ sub: userId }, JWT_SECRET, { expiresIn: "7d" });
  res.json({ token, userId });
});

// Main authenticated SHADOW AI chat endpoint
app.post("/api/ai/chat", requireAuth, aiLimiter, async (req, res) => {
  const userId = req.user.sub;
  const message = String(req.body?.message || "").trim();
  const permissions = req.body?.permissions || {};
  const lifeOsData = req.body?.lifeOsData || {};
  const conversationId = String(req.body?.conversationId || "default");

  if (!message || message.length > 2000) {
    return res.status(400).json({
      error: "INVALID_MESSAGE",
      message: "Message must be between 1 and 2000 characters.",
    });
  }

  const { scoped, accessedModules } = filterNeededContext(message, permissions, lifeOsData);

  let aiResult;
  if (MOCK_MODE) {
    aiResult = {
      reply:
        "SHADOW AI backend is running in MOCK_MODE (add GEMINI_API_KEY to backend/.env for live Gemini responses). I safely checked only your permitted modules.",
      suggestedActions: [],
    };
  } else {
    try {
      const endpoint = `https://generativelanguage.googleapis.com/v1beta/models/${GEMINI_MODEL}:generateContent?key=${GEMINI_API_KEY}`;
      const response = await fetch(endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          systemInstruction: { parts: [{ text: SYSTEM_PROMPT }] },
          generationConfig: {
            temperature: 0.6,
            responseMimeType: "application/json",
          },
          contents: [
            {
              role: "user",
              parts: [
                {
                  text: `USER MESSAGE:\n${message}\n\nPERMITTED RELEVANT LIFE OS DATA:\n${JSON.stringify(scoped)}`,
                },
              ],
            },
          ],
        }),
      });

      if (!response.ok) {
        console.error("Gemini upstream status:", response.status);
        return res.status(503).json({
          error: "AI_UNAVAILABLE",
          message: "SHADOW AI is temporarily unavailable. Please try again shortly.",
        });
      }

      const data = await response.json();
      const rawText = data?.candidates?.[0]?.content?.parts?.[0]?.text || "{}";
      aiResult = JSON.parse(rawText);
    } catch (err) {
      console.error("AI proxy error:", err.message);
      return res.status(503).json({
        error: "AI_UNAVAILABLE",
        message: "SHADOW AI is temporarily unavailable. Please try again shortly.",
      });
    }
  }

  // Save conversation history securely per user
  if (!conversationsByUser.has(userId)) {
    conversationsByUser.set(userId, {});
  }
  const userStore = conversationsByUser.get(userId);
  if (!userStore[conversationId]) {
    userStore[conversationId] = [];
  }

  const now = new Date().toISOString();
  userStore[conversationId].push(
    { role: "user", text: message, time: now },
    {
      role: "ai",
      text: aiResult.reply || "I couldn't generate a response. Please try again.",
      accessedModules,
      suggestedActions: Array.isArray(aiResult.suggestedActions) ? aiResult.suggestedActions : [],
      time: now,
    }
  );

  res.json({
    conversationId,
    reply: aiResult.reply || "I couldn't generate a response.",
    accessedModules,
    suggestedActions: Array.isArray(aiResult.suggestedActions) ? aiResult.suggestedActions : [],
  });
});

// Get saved AI conversation history
app.get("/api/ai/history", requireAuth, (req, res) => {
  const userStore = conversationsByUser.get(req.user.sub) || {};
  res.json({ conversations: userStore });
});

// Delete a single conversation or all AI history
app.delete("/api/ai/history/:conversationId", requireAuth, (req, res) => {
  const userStore = conversationsByUser.get(req.user.sub);
  if (userStore) {
    delete userStore[req.params.conversationId];
  }
  res.json({ deleted: true });
});

app.delete("/api/ai/history", requireAuth, (req, res) => {
  conversationsByUser.delete(req.user.sub);
  res.json({ deletedAll: true });
});

/* ==================== CLOUD SYNC (SUPABASE REST PROXY) ==================== */
function hashCloudPassword(password, salt) {
  return crypto.createHash("sha256").update(`${salt}::${password}`).digest("hex");
}

async function supabaseFetch(endpoint, options = {}) {
  const headers = {
    apikey: SUPABASE_SERVICE_KEY,
    "Content-Type": "application/json",
    ...(options.headers || {}),
  };
  // Legacy service_role keys are JWTs (eyJ...); new sb_secret_ keys must not be sent as Bearer JWTs
  if (SUPABASE_SERVICE_KEY.startsWith("eyJ")) {
    headers.Authorization = `Bearer ${SUPABASE_SERVICE_KEY}`;
  }
  const res = await fetch(`${SUPABASE_URL}/rest/v1/${endpoint}`, {
    ...options,
    headers,
  });
  const text = await res.text();
  let json = null;
  try { json = text ? JSON.parse(text) : null; } catch { /* ignore */ }
  return { ok: res.ok, status: res.status, data: json, raw: text };
}

app.get("/api/sync/status", (req, res) => {
  res.json({ enabled: CLOUD_SYNC_ENABLED });
});

app.post("/api/sync/signup", async (req, res) => {
  if (!CLOUD_SYNC_ENABLED) {
    return res.status(503).json({ error: "CLOUD_DISABLED", message: "Cloud sync not configured." });
  }
  const name = String(req.body?.name || "").trim();
  const email = String(req.body?.email || "").trim().toLowerCase();
  const password = String(req.body?.password || "");
  if (!name || !email || password.length < 4) {
    return res.status(400).json({ error: "INVALID_INPUT", message: "Name, email, and password (min 4 chars) required." });
  }

  const existing = await supabaseFetch(`shadow_users?email=eq.${encodeURIComponent(email)}&select=id`);
  if (existing.ok && Array.isArray(existing.data) && existing.data.length > 0) {
    return res.status(409).json({ error: "EXISTS", message: "Account already exists. Please login." });
  }

  const id = `usr_${Date.now()}_${crypto.randomBytes(4).toString("hex")}`;
  const salt = `salt_${crypto.randomBytes(8).toString("hex")}`;
  const password_hash = hashCloudPassword(password, salt);
  const initialState = req.body?.initialState && typeof req.body.initialState === "object" ? req.body.initialState : {};

  const insertRes = await supabaseFetch("shadow_users", {
    method: "POST",
    headers: { Prefer: "return=representation" },
    body: JSON.stringify({
      id,
      email,
      name,
      salt,
      password_hash,
      state_json: initialState,
      updated_at: new Date().toISOString(),
    }),
  });

  if (!insertRes.ok) {
    const detail = insertRes.data?.message || insertRes.data?.hint || `HTTP ${insertRes.status}`;
    console.error("Supabase signup error:", insertRes.status, insertRes.raw);
    return res.status(500).json({ error: "DB_ERROR", message: `Could not create cloud account (${detail}).` });
  }

  const token = jwt.sign({ sub: id, email, name }, JWT_SECRET, { expiresIn: "30d" });
  res.json({ token, user: { id, name, email }, state: initialState });
});

app.post("/api/sync/login", async (req, res) => {
  if (!CLOUD_SYNC_ENABLED) {
    return res.status(503).json({ error: "CLOUD_DISABLED", message: "Cloud sync not configured." });
  }
  const email = String(req.body?.email || "").trim().toLowerCase();
  const password = String(req.body?.password || "");
  if (!email || !password) {
    return res.status(400).json({ error: "INVALID_INPUT", message: "Email and password required." });
  }

  const q = await supabaseFetch(`shadow_users?email=eq.${encodeURIComponent(email)}&select=id,email,name,salt,password_hash,state_json,updated_at`);
  if (!q.ok || !Array.isArray(q.data) || q.data.length === 0) {
    return res.status(401).json({ error: "NOT_FOUND", message: "No cloud account found for that email/username." });
  }

  const row = q.data[0];
  const attempted = hashCloudPassword(password, row.salt);
  if (attempted !== row.password_hash) {
    return res.status(401).json({ error: "BAD_PASSWORD", message: "Wrong password. Please try again." });
  }

  const token = jwt.sign({ sub: row.id, email: row.email, name: row.name }, JWT_SECRET, { expiresIn: "30d" });
  res.json({
    token,
    user: { id: row.id, name: row.name, email: row.email },
    state: row.state_json || {},
    updatedAt: row.updated_at,
  });
});

app.get("/api/sync/state", requireAuth, async (req, res) => {
  if (!CLOUD_SYNC_ENABLED) {
    return res.status(503).json({ error: "CLOUD_DISABLED" });
  }
  const q = await supabaseFetch(`shadow_users?id=eq.${encodeURIComponent(req.user.sub)}&select=state_json,updated_at`);
  if (!q.ok || !Array.isArray(q.data) || q.data.length === 0) {
    return res.status(404).json({ error: "NOT_FOUND" });
  }
  res.json({ state: q.data[0].state_json || {}, updatedAt: q.data[0].updated_at });
});

app.put("/api/sync/state", requireAuth, async (req, res) => {
  if (!CLOUD_SYNC_ENABLED) {
    return res.status(503).json({ error: "CLOUD_DISABLED" });
  }
  const nextState = req.body?.state;
  if (!nextState || typeof nextState !== "object") {
    return res.status(400).json({ error: "INVALID_STATE" });
  }
  const upd = await supabaseFetch(`shadow_users?id=eq.${encodeURIComponent(req.user.sub)}`, {
    method: "PATCH",
    body: JSON.stringify({
      state_json: nextState,
      updated_at: new Date().toISOString(),
    }),
  });
  if (!upd.ok) {
    return res.status(500).json({ error: "DB_ERROR" });
  }
  res.json({ synced: true, updatedAt: new Date().toISOString() });
});

if (require.main === module) {
  app.listen(PORT, () => {
    console.log(`SHADOW AI backend running at http://localhost:${PORT} (mode: ${MOCK_MODE ? "MOCK" : "LIVE"})`);
  });
}

module.exports = app;
