require('dotenv').config();

// ── Pre-flight checks (BUG-005, BUG-006): fast-fail on missing critical env vars ──
const REQUIRED_ENV = ['MONGODB_URI', 'TELEGRAM_BOT_TOKEN', 'TELEGRAM_CHAT_ID'];
for (const key of REQUIRED_ENV) {
  if (!process.env[key]) {
    console.error(`FATAL: Required environment variable ${key} is not set. Exiting.`);
    process.exit(1);
  }
}

const crypto = require('crypto');
const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const TelegramBot = require('node-telegram-bot-api');

const Wallet = require('./models/wallet');
const { verifyX402Payment } = require('./middleware/verifyX402Payment');
const { requireAdminAuth } = require('./middleware/requireAdminAuth');
const { requireAccess } = require('./middleware/requireAccess');
const { writeAuditLog, hashIp, AUDIT_LOG_PATH } = require('./auditLog');
const { formatWalletResponse } = require('./utils/response');
const workflowState = require('./utils/workflowState');
const { PendingStore } = require('./utils/workflowState');
const {
  WALLET_ADDRESS_REGEX,
  TX_HASH_REGEX,
  LIQUIDITY_VALUE_REGEX,
  HTML_TAG_REGEX,
  MAX_DESCRIPTION_LENGTH,
  MAX_PROJECT_NAME_LENGTH
} = require('./constants');
const {
  parsePremiumInput,
  validatePremiumFields,
  buildPremiumPreview,
  buildDeletePreview,
  PREMIUM_HELP_TEXT,
  PREMIUM_INPUT_KEYS,
  CAMEL_TO_KEY,
  SENSITIVE_FIELDS,
  buildEditCurrentValues,
  buildDiffPreview,
  buildBulkDiffPreview,
  CALLBACK
} = require('./botUtils');

const createWalletRoutes = require('./routes/wallets');
const createAdminRoutes = require('./routes/admin');
const createBotHandlers = require('./bot/handlers');
const setupBotWorkflows = require('./bot/workflows');

const app = express();
const PORT = process.env.PORT || 3000;

// Trust the first proxy (nginx, cloudflare, etc.) so req.ip reflects the real client IP.
// Deployment topology: client -> CDN/LB (Cloudflare) -> nginx reverse proxy -> this app.
// Only 1 hop is trusted because the nginx layer directly fronts this process.
app.set('trust proxy', 1);

app.use(helmet());

const allowedOrigins = (process.env.ALLOWED_ORIGIN || 'https://suspected.dev')
  .split(',')
  .map(o => o.trim())
  .filter(Boolean);

app.use(cors({
  origin: function (origin, callback) {
    if (!origin) return callback(null, true);
    if (allowedOrigins.includes(origin)) return callback(null, true);
    callback(new Error('Not allowed by CORS'));
  },
  methods: ['GET', 'POST', 'PATCH'],
  allowedHeaders: ['Content-Type', 'x402-payment', 'x-admin-token', 'x-telegram-admin-token']
}));
app.use(express.json({ limit: '50kb' }));

app.use('/api/', rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 100
}));

const submitRateLimit = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 5,
  message: { success: false, message: 'Too many reports submitted. Please try again later.' }
});

const adminPremiumRateLimit = rateLimit({
  windowMs: 60 * 60 * 1000,
  max: 20,
  keyGenerator: (req) => {
    const token = req.headers['x-telegram-admin-token'] || req.headers['x402-payment'] || req.ip;
    return crypto.createHash('sha256').update(String(token)).digest('hex');
  },
  message: { success: false, message: 'Rate limit exceeded. Max 20 updates per hour per admin token.' }
});

/**
 * ==========================
 * DATABASE
 * ==========================
 */
mongoose.connect(process.env.MONGODB_URI)
  .then(() => console.log('MongoDB Connected'))
  .catch(err => {
    console.error('MongoDB initial connection error:', err.message);
  });

mongoose.connection.on('error', err => {
  console.error('MongoDB connection error:', err.message);
});

mongoose.connection.on('disconnected', () => {
  console.warn('MongoDB disconnected — attempting automatic reconnect');
});

/**
 * ==========================
 * TELEGRAM BOT
 * ==========================
 */
const bot = new TelegramBot(process.env.TELEGRAM_BOT_TOKEN, { polling: true });
const chatId = process.env.TELEGRAM_CHAT_ID;

// SECURITY: Warn if TELEGRAM_BOT_TOKEN appears to be a test/dev token in production
if (process.env.NODE_ENV === 'production') {
  const token = process.env.TELEGRAM_BOT_TOKEN;
  if (token && (token.includes('test') || token.includes('TEST') || token.length < 30)) {
    console.warn('SECURITY WARNING: TELEGRAM_BOT_TOKEN appears to be a test/dev token. Ensure a production token is configured.');
  }
}

// Track bot connection status (issue #15, BUG-009: recover on any successful event)
let botConnected = true;
bot.on('polling_error', () => { botConnected = false; });
bot.on('message', () => { botConnected = true; });
bot.on('callback_query', () => { botConnected = true; });

// SECURITY: Rate limiting for bot command processing to prevent abuse
const botRateLimiter = new Map();
const BOT_RATE_LIMIT = 30; // max messages per minute
const BOT_RATE_WINDOW_MS = 60 * 1000;

function checkBotRateLimit(chatIdKey) {
  const now = Date.now();
  const entry = botRateLimiter.get(chatIdKey);
  if (!entry || now - entry.windowStart > BOT_RATE_WINDOW_MS) {
    botRateLimiter.set(chatIdKey, { count: 1, windowStart: now });
    return true;
  }
  if (entry.count >= BOT_RATE_LIMIT) return false;
  entry.count++;
  return true;
}

const telegramAdminAuth = requireAdminAuth('telegram');

// PendingStore instances
const pendingPremiumEntry = new PendingStore(5 * 60 * 1000);
const pendingPremiumData = new PendingStore(5 * 60 * 1000);
const pendingFieldEdit = new PendingStore(10 * 60 * 1000);
const pendingEditConfirm = new PendingStore(5 * 60 * 1000);
const pendingBulkEdit = new PendingStore(5 * 60 * 1000);
const pendingDelete = new PendingStore(5 * 60 * 1000);

// Per-admin edit rate limiter
const adminEditRateLimiter = new Map();
const EDIT_RATE_LIMIT     = 5;
const EDIT_RATE_WINDOW_MS = 60 * 60 * 1000;

// Workflow constants
const PREMIUM_WORKFLOW_FIELDS = [
  'addLiquidityValue',
  'removeLiquidityValue',
  'walletFunding',
  'tokensCreated',
  'forensicNotes',
  'crossProjectLinks'
];

const ARRAY_PREMIUM_FIELDS = new Set(['tokensCreated', 'crossProjectLinks']);

const WORKFLOW_FIELD_PROMPTS = {
  addLiquidityValue:    'Step 1/6 — ADD_LIQ\nEnter add-liquidity value (e.g. 45.2 SOL).\nSend /skip to leave blank.',
  removeLiquidityValue: 'Step 2/6 — REM_LIQ\nEnter remove-liquidity value (e.g. 0.3 SOL).\nSend /skip to leave blank.',
  walletFunding:        'Step 3/6 — FUNDING\nEnter wallet funding source (plain text, max 200 chars, no HTML).\nSend /skip to leave blank.',
  tokensCreated:        'Step 4/6 — TOKENS\nEnter token addresses as comma-separated Solana Base58 values.\nSend /skip to leave blank.',
  forensicNotes:        'Step 5/6 — NOTES\nEnter free-form forensic notes.\nSend /skip to leave blank.',
  crossProjectLinks:    'Step 6/6 — LINKS\nEnter related wallet addresses as comma-separated Solana Base58 values.\nSend /skip to leave blank.'
};

function checkAdminEditRateLimit(adminChatId) {
  const now   = Date.now();
  const entry = adminEditRateLimiter.get(adminChatId);
  if (!entry || now - entry.windowStart > EDIT_RATE_WINDOW_MS) {
    adminEditRateLimiter.set(adminChatId, { count: 1, windowStart: now });
    return true;
  }
  if (entry.count >= EDIT_RATE_LIMIT) return false;
  entry.count++;
  return true;
}

// Notify admin about new reports
const requestForensicInput = async (wallet) => {
  await bot.sendMessage(
    chatId,
    `📋 New Report — Case #${wallet.caseNumber}\n\n📍 Wallet: ${wallet.walletAddress}\n📝 ${wallet.evidence?.description || '(no description)'}\n\nIsi forensic data dan gunakan tombol di bawah:`,
    {
      reply_markup: {
        inline_keyboard: [
          [
            { text: '🔍 Review',           callback_data: `review:${wallet._id}` },
            { text: '✅ Verify',           callback_data: `verify:${wallet._id}` }
          ],
          [
            { text: '❌ Reject',           callback_data: `reject:${wallet._id}` },
            { text: '📝 Add Premium Data', callback_data: `premium:add:${wallet._id}` }
          ]
        ]
      }
    }
  );
};

/**
 * Look up a verified wallet by case number or Solana address.
 */
async function lookupVerifiedWallet(query, withPremium = false) {
  const selectStr = withPremium ? '+premiumForensics' : undefined;

  if (/^\d+$/.test(query)) {
    const wallet = await (selectStr
      ? Wallet.findOne({ caseNumber: parseInt(query, 10), status: 'verified' }).select(selectStr)
      : Wallet.findOne({ caseNumber: parseInt(query, 10), status: 'verified' }));
    if (!wallet) return { wallet: null, error: '❌ No verified wallet found for that case number or address.' };
    return { wallet, error: null };
  }

  if (WALLET_ADDRESS_REGEX.test(query)) {
    const wallet = await (selectStr
      ? Wallet.findOne({ walletAddress: query, status: 'verified' }).select(selectStr)
      : Wallet.findOne({ walletAddress: query, status: 'verified' }));
    if (!wallet) return { wallet: null, error: '❌ No verified wallet found for that case number or address.' };
    return { wallet, error: null };
  }

  return { wallet: null, error: '❌ Invalid input. Provide a numeric case number or a valid Solana wallet address.' };
}

/**
 * Show workflow confirmation after all fields collected.
 */
async function showWorkflowConfirmation(adminChatId, state) {
  const { walletId, walletAddress, caseNumber, collectedData } = state;
  const confirmKey = crypto.randomBytes(8).toString('hex');
  pendingPremiumData.set(confirmKey, {
    walletId,
    walletAddress,
    caseNumber,
    parsed: collectedData
  });

  const preview = buildPremiumPreview(caseNumber, walletAddress, collectedData);
  await bot.sendMessage(chatId, preview, {
    reply_markup: {
      inline_keyboard: [[
        { text: '✅ Confirm', callback_data: `premium:confirm:add:${confirmKey}` },
        { text: '❌ Cancel',  callback_data: `cancel:add:${confirmKey}` }
      ]]
    }
  });
}

/**
 * ==========================
 * ROUTES
 * ==========================
 */
const constants = {
  WALLET_ADDRESS_REGEX,
  TX_HASH_REGEX,
  LIQUIDITY_VALUE_REGEX,
  HTML_TAG_REGEX,
  MAX_DESCRIPTION_LENGTH,
  MAX_PROJECT_NAME_LENGTH
};

app.use(createWalletRoutes({
  Wallet,
  formatWalletResponse,
  verifyX402Payment,
  requireAccess,
  submitRateLimit,
  requestForensicInput,
  getBotConnected: () => botConnected,
  constants
}));

app.use(createAdminRoutes({
  Wallet,
  formatWalletResponse,
  validatePremiumFields,
  requireAccess,
  requireAdminAuth,
  adminPremiumRateLimit,
  writeAuditLog,
  hashIp,
  AUDIT_LOG_PATH,
  constants
}));

/**
 * ==========================
 * BOT HANDLERS
 * ==========================
 */
const { routeCallback } = createBotHandlers({
  bot, chatId, Wallet, workflowState,
  pendingPremiumData, pendingPremiumEntry, pendingFieldEdit,
  pendingEditConfirm, pendingBulkEdit, pendingDelete,
  writeAuditLog, PREMIUM_WORKFLOW_FIELDS, WORKFLOW_FIELD_PROMPTS,
  checkAdminEditRateLimit, EDIT_RATE_LIMIT,
  CAMEL_TO_KEY, SENSITIVE_FIELDS,
  buildPremiumPreview, buildDeletePreview, buildEditCurrentValues,
  buildDiffPreview, buildBulkDiffPreview, CALLBACK,
  ARRAY_PREMIUM_FIELDS, validatePremiumFields
});

setupBotWorkflows({
  bot, chatId, Wallet, workflowState,
  pendingPremiumEntry, pendingFieldEdit, pendingEditConfirm,
  pendingBulkEdit, pendingPremiumData, pendingDelete,
  PREMIUM_INPUT_KEYS, PREMIUM_WORKFLOW_FIELDS, WORKFLOW_FIELD_PROMPTS,
  ARRAY_PREMIUM_FIELDS, parsePremiumInput, validatePremiumFields,
  buildPremiumPreview, buildBulkDiffPreview, buildDiffPreview,
  CAMEL_TO_KEY, SENSITIVE_FIELDS, showWorkflowConfirmation, CALLBACK,
  lookupVerifiedWallet, buildEditCurrentValues, buildDeletePreview,
  PREMIUM_HELP_TEXT, WALLET_ADDRESS_REGEX
});

bot.on('callback_query', async (query) => {
  // SECURITY: Rate limit bot command processing
  const queryChatId = String(query.message?.chat?.id || query.from?.id || '');
  if (!checkBotRateLimit(queryChatId)) {
    await bot.answerCallbackQuery(query.id, { text: '⚠️ Rate limit exceeded. Please wait.' });
    return;
  }

  if (!telegramAdminAuth(query)) {
    await bot.answerCallbackQuery(query.id, { text: '⛔ Unauthorized.' });
    return;
  }

  try {
    if (!await routeCallback(query)) {
      await bot.answerCallbackQuery(query.id, { text: 'Unknown action' });
    }
  } catch (err) {
    console.error('[bot] callback_query error:', err);
    try {
      await bot.answerCallbackQuery(query.id, { text: '❌ An error occurred. Please try again.' });
    } catch (_) { /* ignore secondary failure */ }
  }
});

// Periodic cleanup
setInterval(() => {
  workflowState.cleanup();
  // SECURITY: Clean up stale bot rate limiter entries to prevent memory growth
  const now = Date.now();
  for (const [key, entry] of botRateLimiter) {
    if (now - entry.windowStart > BOT_RATE_WINDOW_MS) {
      botRateLimiter.delete(key);
    }
  }
}, 5 * 60 * 1000);

/**
 * ==========================
 * PROCESS ERROR HANDLERS (BUG-002)
 * ==========================
 * Catch unhandled rejections and uncaught exceptions to prevent silent crashes.
 * Log the error and trigger graceful shutdown so resources are cleaned up.
 */
process.on('unhandledRejection', (reason, promise) => {
  console.error('[FATAL] Unhandled promise rejection:', reason);
  gracefulShutdown('unhandledRejection');
});

process.on('uncaughtException', (err) => {
  console.error('[FATAL] Uncaught exception:', err);
  gracefulShutdown('uncaughtException');
});

/**
 * ==========================
 * GRACEFUL SHUTDOWN (issue #12)
 * ==========================
 */
let server;

function gracefulShutdown(signal) {
  console.log(`${signal} received. Shutting down gracefully...`);

  // Force exit after 10 seconds if cleanup stalls
  const forceExitTimeout = setTimeout(() => {
    console.error('Graceful shutdown timed out. Forcing exit.');
    process.exit(1);
  }, 10000);
  forceExitTimeout.unref(); // Don't keep process alive just for this timer

  bot.stopPolling();
  mongoose.connection.close(false).then(() => {
    console.log('MongoDB connection closed.');
    if (server) {
      server.close(() => {
        console.log('HTTP server closed.');
        process.exit(0);
      });
    } else {
      process.exit(0);
    }
  }).catch(() => process.exit(1));
}

process.on('SIGTERM', () => gracefulShutdown('SIGTERM'));
process.on('SIGINT', () => gracefulShutdown('SIGINT'));

server = app.listen(PORT, '0.0.0.0', () => {
  console.log(`Server running on ${PORT}`);
  if (!process.env.X402_PAYMENT_SECRET) {
    console.warn('WARNING: X402_PAYMENT_SECRET is not set. The premium endpoint will reject all requests.');
  }
});
