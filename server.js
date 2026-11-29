
// SolSwap Mini — Hardened Backend
// Node.js 20+

const express = require("express");
const helmet = require("helmet");
const cors = require("cors");
const rateLimit = require("express-rate-limit");

const app = express();

app.disable("x-powered-by");

// Render-এর reverse proxy-র পেছনে সঠিক client IP শনাক্ত করতে
app.set("trust proxy", 1);

app.use(
  helmet({
    crossOriginEmbedderPolicy: false
  })
);

// Environment variables
const PORT = process.env.PORT || 3000;
const JUPITER_API_KEY = process.env.JUPITER_API_KEY;
const REFERRAL_ACCOUNT = process.env.JUPITER_REFERRAL_ACCOUNT;
const SOLANA_RPC_URL = process.env.SOLANA_RPC_URL;

const JUPITER_BASE = "https://api.jup.ag/swap/v2";
const REFERRAL_FEE_BPS = 50;
const REQUEST_TIMEOUT = 15000;

// Allowed frontend origins
const allowedOrigins = (process.env.ALLOWED_ORIGINS || "")
  .split(",")
  .map(x => x.trim())
  .filter(Boolean);

app.use(cors({
  origin: (origin, callback) => {
    if (!origin || allowedOrigins.includes(origin)) {
      return callback(null, true);
    }

    return callback(new Error("Origin not allowed"));
  },
  methods: ["GET", "POST", "OPTIONS"],
  allowedHeaders: ["Content-Type"]
}));

// Limit incoming JSON size
app.use(express.json({
  limit: "600kb",
  strict: true
}));

// Startup configuration checks
if (!JUPITER_API_KEY) {
  console.error("Missing JUPITER_API_KEY");
}

if (!REFERRAL_ACCOUNT) {
  console.error("Missing JUPITER_REFERRAL_ACCOUNT");
}

if (!SOLANA_RPC_URL) {
  console.warn("SOLANA_RPC_URL is not configured. Balance proxy will be unavailable.");
}

// Rate limiters
const generalLimiter = rateLimit({
  windowMs: 60 * 1000,
  limit: 30,
  standardHeaders: true,
  legacyHeaders: false
});

const orderLimiter = rateLimit({
  windowMs: 60 * 1000,
  limit: 20,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    error: "Too many order requests. Please wait."
  }
});

const executeLimiter = rateLimit({
  windowMs: 60 * 1000,
  limit: 5,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    error: "Too many execution requests. Please wait."
  }
});

const balanceLimiter = rateLimit({
  windowMs: 60 * 1000,
  limit: 30,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    error: "Too many balance requests. Please wait."
  }
});

app.use("/api/", generalLimiter);

// Base58 public key validation
function validPublicKey(value) {
  if (typeof value !== "string") return false;
  if (value.length < 32 || value.length > 44) return false;

  const alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

  let number = 0n;

  for (const char of value) {
    const digit = alphabet.indexOf(char);

    if (digit < 0) return false;

    number = number * 58n + BigInt(digit);
  }

  let bytes = 0;

  while (number > 0n) {
    number >>= 8n;
    bytes++;
  }

  // Leading '1' characters represent zero bytes.
  for (const char of value) {
    if (char !== "1") break;
    bytes++;
  }

  return bytes === 32;
}

function validAmount(value) {
  return (
    typeof value === "string" &&
    /^[1-9][0-9]{0,29}$/.test(value)
  );
}

function safeErrorMessage(data, fallback) {
  if (data && typeof data.error === "string") {
    return data.error.slice(0, 300);
  }

  if (data && typeof data.message === "string") {
    return data.message.slice(0, 300);
  }

  return fallback;
}

async function fetchJson(url, options = {}) {
  const response = await fetch(url, {
    ...options,
    signal: AbortSignal.timeout(REQUEST_TIMEOUT)
  });

  const text = await response.text();

  let data;

  try {
    data = JSON.parse(text);
  } catch {
    throw new Error("Invalid response from upstream service.");
  }

  return {
    ok: response.ok,
    status: response.status,
    data
  };
}

// ------------------------------------
// Jupiter ORDER / QUOTE
// ------------------------------------

app.post("/api/order", orderLimiter, async (req, res) => {
  try {
    if (!JUPITER_API_KEY || !REFERRAL_ACCOUNT) {
      return res.status(503).json({
        error: "Jupiter backend is not configured."
      });
    }

    const {
      inputMint,
      outputMint,
      amount,
      taker,
      slippageBps
    } = req.body || {};

    if (
      !validPublicKey(inputMint) ||
      !validPublicKey(outputMint) ||
      inputMint === outputMint ||
      !validAmount(amount)
    ) {
      return res.status(400).json({
        error: "Invalid mint address or amount."
      });
    }

    if (taker !== undefined && !validPublicKey(taker)) {
      return res.status(400).json({
        error: "Invalid taker wallet address."
      });
    }

    const slip = Number(slippageBps);

    if (
      !Number.isInteger(slip) ||
      slip < 10 ||
      slip > 3000
    ) {
      return res.status(400).json({
        error: "Slippage must be between 0.1% and 30%."
      });
    }

    const params = new URLSearchParams({
      inputMint,
      outputMint,
      amount,
      slippageBps: String(slip),
      referralAccount: REFERRAL_ACCOUNT,
      referralFee: String(REFERRAL_FEE_BPS)
    });

    if (taker) {
      params.set("taker", taker);
    }

    const result = await fetchJson(
      `${JUPITER_BASE}/order?${params.toString()}`,
      {
        method: "GET",
        headers: {
          "x-api-key": JUPITER_API_KEY
        }
      }
    );

    if (!result.ok) {
      return res.status(502).json({
        error: safeErrorMessage(
          result.data,
          "Jupiter order request failed."
        )
      });
    }

    return res.json(result.data);

  } catch (err) {
    console.error("Order error:", err.message);

    return res.status(502).json({
      error: "Order request failed or timed out."
    });
  }
});

// ------------------------------------
// Jupiter EXECUTE
// ------------------------------------

app.post("/api/execute", executeLimiter, async (req, res) => {
  try {
    if (!JUPITER_API_KEY) {
      return res.status(503).json({
        error: "Jupiter API key is not configured."
      });
    }

    const {
      signedTransaction,
      requestId
    } = req.body || {};

    if (
      typeof signedTransaction !== "string" ||
      signedTransaction.length > 500000 ||
      signedTransaction.length < 100 ||
      !/^[A-Za-z0-9+/]+={0,2}$/.test(signedTransaction) ||
      typeof requestId !== "string" ||
      requestId.length < 1 ||
      requestId.length > 200
    ) {
      return res.status(400).json({
        error: "Invalid signed transaction or requestId."
      });
    }

    const transactionBuffer = Buffer.from(
      signedTransaction,
      "base64"
    );

    if (
      transactionBuffer.length === 0 ||
      transactionBuffer.length > 375000
    ) {
      return res.status(400).json({
        error: "Invalid transaction size."
      });
    }

    const result = await fetchJson(
      `${JUPITER_BASE}/execute`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-api-key": JUPITER_API_KEY
        },
        body: JSON.stringify({
          signedTransaction,
          requestId
        })
      }
    );

    if (!result.ok) {
      return res.status(502).json({
        error: safeErrorMessage(
          result.data,
          "Jupiter execute request failed."
        )
      });
    }

    // Preserve Jupiter's response, including Success/Failed status.
    // A Success response alone is not independent proof of referral fee receipt.
    return res.json(result.data);

  } catch (err) {
    console.error("Execute error:", err.message);

    return res.status(502).json({
      error: "Swap execution request failed or timed out."
    });
  }
});

// ------------------------------------
// SOLANA RPC BALANCE PROXY
// ------------------------------------

app.post("/api/balance", balanceLimiter, async (req, res) => {
  try {
    if (!SOLANA_RPC_URL) {
      return res.status(503).json({
        error: "Solana RPC is not configured."
      });
    }

    const { owner, mint } = req.body || {};

    if (!validPublicKey(owner)) {
      return res.status(400).json({
        error: "Invalid wallet address."
      });
    }

    if (mint !== undefined && !validPublicKey(mint)) {
      return res.status(400).json({
        error: "Invalid token mint address."
      });
    }

    const rpcCall = async (method, params) => {
      const result = await fetchJson(SOLANA_RPC_URL, {
        method: "POST",
        headers: {
          "Content-Type": "application/json"
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: "solswap-mini",
          method,
          params
        })
      });

      if (!result.ok || result.data.error) {
        throw new Error("Solana RPC request failed.");
      }

      return result.data.result;
    };

    const solResult = await rpcCall(
      "getBalance",
      [owner, { commitment: "confirmed" }]
    );

    let tokenAccounts = [];

    if (mint) {
      const tokenResult = await rpcCall(
        "getTokenAccountsByOwner",
        [
          owner,
          { mint },
          { encoding: "jsonParsed", commitment: "confirmed" }
        ]
      );

      tokenAccounts = (tokenResult.value || []).map(account => {
        const info =
          account.account?.data?.parsed?.info;

        return {
          address: account.pubkey,
          amount: info?.tokenAmount?.amount || "0",
          decimals: info?.tokenAmount?.decimals ?? null,
          uiAmount: info?.tokenAmount?.uiAmount ?? null
        };
      });
    }

    return res.json({
      ok: true,
      owner,
      solLamports: solResult.value,
      sol: solResult.value / 1_000_000_000,
      tokenAccounts
    });

  } catch (err) {
    console.error("Balance proxy error:", err.message);

    return res.status(502).json({
      error: "Unable to verify wallet balance through RPC."
    });
  }
});

// ------------------------------------
// HEALTH CHECK
// ------------------------------------

app.get("/health", (_req, res) => {
  res.json({
    ok: true,
    service: "SolSwap Mini API",
    rpcConfigured: Boolean(SOLANA_RPC_URL),
    jupiterConfigured: Boolean(JUPITER_API_KEY),
    referralConfigured: Boolean(REFERRAL_ACCOUNT)
  });
});

// ------------------------------------
// ERROR HANDLER
// ------------------------------------

app.use((err, _req, res, _next) => {
  console.error("Server error:", err.message);

  if (err.message === "Origin not allowed") {
    return res.status(403).json({
      error: "Origin not allowed."
    });
  }

  if (err.type === "entity.too.large") {
    return res.status(413).json({
      error: "Request body is too large."
    });
  }

  return res.status(500).json({
    error: "Internal server error."
  });
});

app.listen(PORT, () => {
  console.log(`SolSwap Mini API listening on ${PORT}`);
});
