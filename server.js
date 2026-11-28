// SolSwap Mini backend — Node.js 20+
const express = require("express");
const helmet = require("helmet");
const cors = require("cors");
const rateLimit = require("express-rate-limit");

const app = express();
app.use(helmet({ crossOriginEmbedderPolicy: false }));
const allowedOrigins = (process.env.ALLOWED_ORIGINS || "").split(",").map(x => x.trim()).filter(Boolean);
app.use(cors({
  origin: (origin, callback) => {
    if (!origin || allowedOrigins.includes(origin)) return callback(null, true);
    return callback(new Error("Origin not allowed by CORS"));
  },
  methods: ["GET", "POST"],
  allowedHeaders: ["Content-Type"]
}));
app.use(express.json({ limit: "1mb" }));

const PORT = process.env.PORT || 3000;
const JUPITER_API_KEY = process.env.JUPITER_API_KEY;
const REFERRAL_ACCOUNT = process.env.JUPITER_REFERRAL_ACCOUNT;
const REFERRAL_FEE_BPS = 50; // 0.5%

if (!JUPITER_API_KEY) console.error("Missing JUPITER_API_KEY environment variable.");
if (!REFERRAL_ACCOUNT) console.error("Missing JUPITER_REFERRAL_ACCOUNT environment variable.");

const limiter = rateLimit({ windowMs: 60 * 1000, limit: 30, standardHeaders: true, legacyHeaders: false });
app.use("/api/", limiter);

function validPublicKey(value) {
  return typeof value === "string" &&
    /^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(value);
}

app.post("/api/order", async (req, res) => {
  try {
    if (!JUPITER_API_KEY || !REFERRAL_ACCOUNT) {
      return res.status(503).json({ error: "Backend এখনো configure করা হয়নি: Jupiter API Key এবং Referral Account সেট করতে হবে।" });
    }
    const { inputMint, outputMint, amount, taker, slippageBps } = req.body || {};
    if (!validPublicKey(inputMint) || !validPublicKey(outputMint) ||
        typeof amount !== "string" || !/^[1-9][0-9]*$/.test(amount)) {
      return res.status(400).json({ error: "Invalid mint address or amount." });
    }
    if (taker && !validPublicKey(taker)) return res.status(400).json({ error: "Invalid taker wallet address." });
    const slip = Number(slippageBps);
    if (!Number.isInteger(slip) || slip < 10 || slip > 3000) return res.status(400).json({ error: "Slippage must be between 0.1% and 30%." });

    const params = new URLSearchParams({
      inputMint, outputMint, amount,
      slippageBps: String(slip),
      referralAccount: REFERRAL_ACCOUNT,
      referralFee: String(REFERRAL_FEE_BPS)
    });
    if (taker) params.set("taker", taker);

    const upstream = await fetch("https://api.jup.ag/swap/v2/order?" + params.toString(), {
      headers: { "x-api-key": JUPITER_API_KEY }
    });
    const data = await upstream.json();
    if (!upstream.ok) return res.status(upstream.status).json({ error: data.error || data.message || "Jupiter order request failed." });
    res.json(data);
  } catch (err) {
    console.error("order error:", err);
    res.status(500).json({ error: "Order request failed." });
  }
});

app.post("/api/execute", async (req, res) => {
  try {
    if (!JUPITER_API_KEY) return res.status(503).json({ error: "Backend API key is not configured." });
    const { signedTransaction, requestId } = req.body || {};
    if (typeof signedTransaction !== "string" || signedTransaction.length > 500000 ||
        typeof requestId !== "string" || requestId.length > 200) {
      return res.status(400).json({ error: "Invalid signed transaction or requestId." });
    }
    const upstream = await fetch("https://api.jup.ag/swap/v2/execute", {
      method: "POST",
      headers: { "Content-Type": "application/json", "x-api-key": JUPITER_API_KEY },
      body: JSON.stringify({ signedTransaction, requestId })
    });
    const data = await upstream.json();
    if (!upstream.ok) return res.status(upstream.status).json({ error: data.error || data.message || "Jupiter execute failed." });
    res.json(data);
  } catch (err) {
    console.error("execute error:", err);
    res.status(500).json({ error: "Swap execution request failed." });
  }
});

app.get("/health", (_req, res) => res.json({ ok: true, service: "SolSwap Mini API" }));
app.listen(PORT, () => console.log(`SolSwap Mini API listening on ${PORT}`));
