
// SolSwap Mini — Hardened Backend
// Node.js 20+

const express = require("express");
const helmet = require("helmet");
const cors = require("cors");
const rateLimit = require("express-rate-limit");

const app = express();

app.disable("x-powered-by");
app.set("trust proxy", 1);

app.use(
  helmet({
    crossOriginEmbedderPolicy: false
  })
);

// ------------------------------------
// ENVIRONMENT VARIABLES
// ------------------------------------

const PORT = process.env.PORT || 3000;

const JUPITER_API_KEY = process.env.JUPITER_API_KEY;
const REFERRAL_ACCOUNT = process.env.JUPITER_REFERRAL_ACCOUNT;
const SOLANA_RPC_URL = process.env.SOLANA_RPC_URL;

const JUPITER_BASE = "https://api.jup.ag/swap/v2";

const REFERRAL_FEE_BPS = 50;
const REQUEST_TIMEOUT = 15000;

const TOKEN_PROGRAM =
  "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";

const TOKEN_2022_PROGRAM =
  "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb";

const VALID_TOKEN_PROGRAMS = new Set([
  TOKEN_PROGRAM,
  TOKEN_2022_PROGRAM
]);

// ------------------------------------
// CORS
// ------------------------------------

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

app.use(express.json({
  limit: "600kb",
  strict: true
}));

// ------------------------------------
// STARTUP CHECKS
// ------------------------------------

if (!JUPITER_API_KEY) {
  console.error("Missing JUPITER_API_KEY");
}

if (!REFERRAL_ACCOUNT) {
  console.error("Missing JUPITER_REFERRAL_ACCOUNT");
}

if (!SOLANA_RPC_URL) {
  console.warn("SOLANA_RPC_URL is not configured.");
}

// ------------------------------------
// RATE LIMITERS
// ------------------------------------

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

const mintLimiter = rateLimit({
  windowMs: 60 * 1000,
  limit: 30,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    error: "Too many mint requests. Please wait."
  }
});

app.use("/api/", generalLimiter);

// ------------------------------------
// VALIDATION HELPERS
// ------------------------------------

function validPublicKey(value) {
  if (typeof value !== "string") return false;
  if (value.length < 32 || value.length > 44) return false;

  const alphabet =
    "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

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

// ------------------------------------
// UPSTREAM JSON REQUEST
// ------------------------------------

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
// SOLANA RPC HELPER
// ------------------------------------

async function rpcCall(method, params) {
  if (!SOLANA_RPC_URL) {
    throw new Error("Solana RPC is not configured.");
  }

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

  if (!result.data.result) {
    throw new Error("Invalid Solana RPC result.");
  }

  return result.data.result;
}

// ------------------------------------
// TOKEN MINT VERIFICATION
// ------------------------------------

async function getMintDetails(mint) {
  const result = await rpcCall(
    "getAccountInfo",
    [
      mint,
      {
        encoding: "jsonParsed",
        commitment: "confirmed"
      }
    ]
  );

  const account = result.value;

  if (!account) {
    throw new Error("Token mint account not found.");
  }

  const program = account.owner;

  if (!VALID_TOKEN_PROGRAMS.has(program)) {
    throw new Error("Unsupported token program.");
  }

  const parsed = account.data?.parsed;

  if (!parsed || parsed.type !== "mint") {
    throw new Error("Address is not a valid token mint.");
  }

  const decimals = parsed.info?.decimals;

  if (
    !Number.isInteger(decimals) ||
    decimals < 0 ||
    decimals > 18
  ) {
    throw new Error("Invalid token decimals.");
  }

  return {
    mint,
    decimals,
    tokenProgram: program,
    supply: parsed.info?.supply || null,
    initialized: parsed.info?.isInitialized === true
  };
}

// ------------------------------------
// JUPITER ORDER / QUOTE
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
// JUPITER EXECUTE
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

    // Jupiter response is preserved.
    // This is not independent proof of referral fee receipt.
    return res.json(result.data);

  } catch (err) {
    console.error("Execute error:", err.message);

    return res.status(502).json({
      error: "Swap execution request failed or timed out."
    });
  }
});

// ------------------------------------
// TOKEN MINT API
// ------------------------------------

app.post("/api/mint", mintLimiter, async (req, res) => {
  try {
    const { mint } = req.body || {};

    if (!validPublicKey(mint)) {
      return res.status(400).json({
        error: "Invalid token mint address."
      });
    }

    const details = await getMintDetails(mint);

    return res.json({
      ok: true,
      ...details
    });

  } catch (err) {
    console.error("Mint verification error:", err.message);

    return res.status(502).json({
      error: "Unable to verify token mint through RPC."
    });
  }
});

// ------------------------------------
// SOLANA RPC BALANCE API
// ------------------------------------

app.post("/api/balance", balanceLimiter, async (req, res) => {
  try {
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

    // Get SOL balance.
    const solResult = await rpcCall(
      "getBalance",
      [
        owner,
        { commitment: "confirmed" }
      ]
    );

    const solLamports = solResult.value;

    if (
      !Number.isSafeInteger(solLamports) ||
      solLamports < 0
    ) {
      throw new Error("Invalid SOL balance response.");
    }

    let tokenAccounts = [];
    let tokenAmount = "0";
    let mintDetails = null;

    if (mint) {
      // Verify mint before reading token accounts.
      mintDetails = await getMintDetails(mint);

      const tokenResult = await rpcCall(
        "getTokenAccountsByOwner",
        [
          owner,
          { mint },
          {
            encoding: "jsonParsed",
            commitment: "confirmed"
          }
        ]
      );

      let total = 0n;

      tokenAccounts = (tokenResult.value || []).map(account => {
        const info =
          account.account?.data?.parsed?.info;

        const rawAmount =
          info?.tokenAmount?.amount || "0";

        if (!/^[0-9]+$/.test(rawAmount)) {
          throw new Error("Invalid token account amount.");
        }

        total += BigInt(rawAmount);

        return {
          address: account.pubkey,
          amount: rawAmount,
          decimals: info?.tokenAmount?.decimals ?? null,
          uiAmount: info?.tokenAmount?.uiAmount ?? null
        };
      });

      tokenAmount = total.toString();
    }

    return res.json({
      ok: true,
      owner,

      solLamports,
      sol: solLamports / 1_000_000_000,

      mint: mint || null,

      mintDecimals: mintDetails
        ? mintDetails.decimals
        : null,

      tokenProgram: mintDetails
        ? mintDetails.tokenProgram
        : null,

      tokenAmount,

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

// ------------------------------------
// START SERVER
// ------------------------------------

app.listen(PORT, () => {
  console.log(`SolSwap Mini API listening on ${PORT}`);
});
