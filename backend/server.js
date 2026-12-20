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
const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const jwt = require("jsonwebtoken");
const rateLimit = require("express-rate-limit");

const app = express();
app.use(helmet({ contentSecurityPolicy: false }));
app.use(cors());
app.use(express.json({ limit: "256kb" }));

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

if (require.main === module) {
  app.listen(PORT, () => {
    console.log(`SHADOW AI backend running at http://localhost:${PORT} (mode: ${MOCK_MODE ? "MOCK" : "LIVE"})`);
  });
}

module.exports = app;
