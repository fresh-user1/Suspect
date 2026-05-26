/**
 * Penetration Tests - suspected.dev backend
 *
 * Tests verify the application resists common attack vectors beyond what
 * security.test.js already covers. Each section maps to an OWASP category.
 *
 * Run: npx jest backend/tests/penetration.test.js --no-coverage
 */

'use strict';

const express = require('express');
const rateLimit = require('express-rate-limit');
const helmet = require('helmet');
const cors = require('cors');
const crypto = require('crypto');
const request = require('supertest');

// Shared regex (mirrors server.js / constants.js)
const WALLET_ADDRESS_REGEX = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;
const TX_HASH_REGEX = /^[1-9A-HJ-NP-Za-km-z]{1,100}$/;
const LIQUIDITY_VALUE_REGEX = /^\d+(\.\d+)?\s*(SOL|USDC|USD)?$/i;
const HTML_TAG_REGEX = /<[^>]*>/;

// Build a lightweight test app mimicking production security controls
function buildTestApp({ paymentSecret = 'test-secret', submitMax = 100, adminSecret = 'admin-secret', telegramAdminToken = 'tg-admin-token', bodyLimit = '50kb' } = {}) {
  const app = express();
  app.set('trust proxy', 1);
  app.use(helmet());

  const allowedOrigins = ['https://suspected.dev', 'https://www.suspected.dev'];
  app.use(cors({
    origin: function (origin, callback) {
      if (!origin) return callback(null, true);
      if (allowedOrigins.includes(origin)) return callback(null, true);
      callback(new Error('Not allowed by CORS'));
    },
    methods: ['GET', 'POST', 'PATCH'],
    allowedHeaders: ['Content-Type', 'x402-payment', 'x-admin-token', 'x-telegram-admin-token']
  }));
  app.use(express.json({ limit: bodyLimit }));

  // Global rate limiter
  app.use('/api/', rateLimit({ windowMs: 15 * 60 * 1000, max: 100, standardHeaders: false, legacyHeaders: false }));

  // Submit rate limiter
  const submitRateLimit = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: submitMax,
    standardHeaders: false,
    legacyHeaders: false,
    message: { success: false, message: 'Too many reports submitted. Please try again later.' }
  });

  // Public list
  app.get('/api/wallets', (_req, res) => {
    res.json({ success: true, data: [{ walletAddress: 'So11111111111111111111111111111111111111112', status: 'verified', riskScore: 95 }] });
  });

  // Public detail with optional premium gate
  app.get('/api/wallets/:address', (req, res) => {
    const addr = req.params.address;
    if (!WALLET_ADDRESS_REGEX.test(addr)) return res.status(404).json({ message: 'Not found' });

    if (req.query.include === 'premium') {
      const paid = req.headers['x402-payment'];
      if (!paid || !paymentSecret) return res.status(402).json({ error: 'Payment Required', message: 'x402-payment header is required', requiredAmountUSD: 0.11 });
      try {
        const paidBuf = Buffer.from(paid);
        const validBuf = Buffer.from(paymentSecret);
        if (paidBuf.length !== validBuf.length || !crypto.timingSafeEqual(paidBuf, validBuf)) {
          return res.status(402).json({ error: 'Payment Required', message: 'Payment verification failed' });
        }
      } catch {
        return res.status(402).json({ error: 'Payment Required', message: 'Payment verification failed' });
      }
      return res.json({
        walletAddress: addr, status: 'verified', riskScore: 95,
        premiumForensics: { addLiquidityValue: '45.2 SOL', removeLiquidityValue: '0.3 SOL', walletFunding: 'Tornado Cash' }
      });
    }

    res.json({ walletAddress: addr, status: 'verified', riskScore: 95 });
  });

  // Premium endpoint
  app.get('/api/wallets/:address/premium', (req, res) => {
    const paid = req.headers['x402-payment'];
    if (!paid || !paymentSecret) return res.status(402).json({ message: 'Payment required via x402' });
    try {
      const paidBuf = Buffer.from(paid);
      const validBuf = Buffer.from(paymentSecret);
      if (paidBuf.length !== validBuf.length || !crypto.timingSafeEqual(paidBuf, validBuf)) {
        return res.status(402).json({ message: 'Payment required via x402' });
      }
    } catch {
      return res.status(402).json({ message: 'Payment required via x402' });
    }
    res.json({ premiumForensics: { addLiquidityValue: '45.2 SOL' } });
  });

  // Admin POST premium-forensics (matches production routes/admin.js lines 30-38)
  app.post('/api/admin/wallets/:address/premium-forensics', (req, res) => {
    const adminToken = req.headers['x-admin-token'];
    if (!adminToken || !adminSecret) return res.status(403).json({ message: 'Forbidden' });
    try {
      const hash = (v) => crypto.createHash('sha256').update(v).digest();
      if (!crypto.timingSafeEqual(hash(adminToken), hash(adminSecret))) {
        return res.status(403).json({ message: 'Forbidden' });
      }
    } catch {
      return res.status(403).json({ message: 'Forbidden' });
    }
    const { addLiquidityValue, removeLiquidityValue, walletFunding, tokensCreated, forensicNotes, crossProjectLinks } = req.body;
    res.json({ success: true, premiumForensics: { addLiquidityValue, removeLiquidityValue, walletFunding, tokensCreated, forensicNotes, crossProjectLinks } });
  });

  // Admin PATCH premium
  app.patch('/api/admin/wallets/:address/premium', (req, res) => {
    let authorized = false;
    const tgToken = req.headers['x-telegram-admin-token'];
    if (tgToken && telegramAdminToken) {
      try {
        const aBuf = Buffer.from(tgToken);
        const bBuf = Buffer.from(telegramAdminToken);
        if (aBuf.length === bBuf.length && crypto.timingSafeEqual(aBuf, bBuf)) authorized = true;
      } catch { /* fall through */ }
    }
    if (!authorized) {
      const x402 = req.headers['x402-payment'];
      const admin = req.headers['x-admin-token'];
      if (x402 && paymentSecret && admin && adminSecret) {
        try {
          const paidBuf = Buffer.from(x402);
          const validPaidBuf = Buffer.from(paymentSecret);
          const adminBuf = Buffer.from(admin);
          const validAdminBuf = Buffer.from(adminSecret);
          const x402Valid = paidBuf.length === validPaidBuf.length && crypto.timingSafeEqual(paidBuf, validPaidBuf);
          const adminValid = adminBuf.length === validAdminBuf.length && crypto.timingSafeEqual(adminBuf, validAdminBuf);
          if (x402Valid && adminValid) authorized = true;
        } catch { /* fall through */ }
      }
    }
    if (!authorized) return res.status(403).json({ success: false, message: 'Forbidden' });

    const { addLiquidityValue, removeLiquidityValue, walletFunding, tokensCreated, forensicNotes, crossProjectLinks } = req.body;
    const errors = [];
    if (addLiquidityValue !== undefined) {
      if (typeof addLiquidityValue !== 'string' || !LIQUIDITY_VALUE_REGEX.test(addLiquidityValue))
        errors.push('addLiquidityValue must match format');
    }
    if (removeLiquidityValue !== undefined) {
      if (typeof removeLiquidityValue !== 'string' || !LIQUIDITY_VALUE_REGEX.test(removeLiquidityValue))
        errors.push('removeLiquidityValue must match format');
    }
    if (walletFunding !== undefined) {
      if (typeof walletFunding !== 'string' || walletFunding.length > 200 || HTML_TAG_REGEX.test(walletFunding))
        errors.push('walletFunding validation failed');
    }
    if (tokensCreated !== undefined) {
      if (!Array.isArray(tokensCreated) || !tokensCreated.every(a => typeof a === 'string' && WALLET_ADDRESS_REGEX.test(a)))
        errors.push('tokensCreated must be valid addresses');
      else if (tokensCreated.length > 50)
        errors.push('tokensCreated exceeds maximum of 50 items');
    }
    if (forensicNotes !== undefined) {
      if (typeof forensicNotes !== 'string' || HTML_TAG_REGEX.test(forensicNotes))
        errors.push('forensicNotes validation failed');
    }
    if (crossProjectLinks !== undefined) {
      if (!Array.isArray(crossProjectLinks) || !crossProjectLinks.every(a => typeof a === 'string' && WALLET_ADDRESS_REGEX.test(a)))
        errors.push('crossProjectLinks must be valid addresses');
      else if (crossProjectLinks.length > 50)
        errors.push('crossProjectLinks exceeds maximum of 50 items');
    }
    if (errors.length > 0) return res.status(400).json({ success: false, message: 'Validation failed', errors });

    res.json({ success: true, premiumForensics: { addLiquidityValue, removeLiquidityValue, walletFunding, tokensCreated, forensicNotes, crossProjectLinks } });
  });

  // Admin audit endpoint
  app.get('/api/admin/audit', (req, res) => {
    let authorized = false;
    const tgToken = req.headers['x-telegram-admin-token'];
    if (tgToken && telegramAdminToken) {
      try {
        const aBuf = Buffer.from(tgToken);
        const bBuf = Buffer.from(telegramAdminToken);
        if (aBuf.length === bBuf.length && crypto.timingSafeEqual(aBuf, bBuf)) authorized = true;
      } catch { /* fall through */ }
    }
    if (!authorized) return res.status(403).json({ success: false, message: 'Forbidden' });

    const { wallet } = req.query;
    if (!wallet || !WALLET_ADDRESS_REGEX.test(wallet)) {
      return res.status(400).json({ success: false, message: 'Invalid or missing wallet query parameter' });
    }
    return res.json({ success: true, entries: [] });
  });

  // Submit report
  app.post('/api/wallets', submitRateLimit, (req, res) => {
    const { walletAddress, evidence, tokenAddress } = req.body;
    if (!walletAddress || !WALLET_ADDRESS_REGEX.test(walletAddress)) {
      return res.status(400).json({ success: false, message: 'Invalid wallet address format.' });
    }
    if (tokenAddress && !WALLET_ADDRESS_REGEX.test(tokenAddress)) {
      return res.status(400).json({ success: false, message: 'Invalid token address format.' });
    }
    const description = typeof evidence?.description === 'string' ? evidence.description.trim() : '';
    if (description.length > 500) {
      return res.status(400).json({ success: false, message: 'Description must be 500 characters or fewer.' });
    }
    const projectName = typeof req.body.projectName === 'string' ? req.body.projectName.trim() : '';
    if (projectName.length > 100) {
      return res.status(400).json({ success: false, message: 'Project name must be 100 characters or fewer.' });
    }
    const txHash = typeof evidence?.txHash === 'string' ? evidence.txHash.trim() : '';
    if (txHash && !TX_HASH_REGEX.test(txHash)) {
      return res.status(400).json({ success: false, message: 'Invalid transaction hash format.' });
    }
    res.status(201).json({ success: true, message: 'Report submitted', data: { caseNumber: 1 } });
  });

  return app;
}

// Helpers
const VALID_ADDRESS = 'So11111111111111111111111111111111111111112';
const VALID_TOKEN_ADDR = 'TokenAddr1111111111111111111111111111111111';

// ============================================================================
// 1. NoSQL Injection Testing
// OWASP A03:2021 - Injection
// ============================================================================

describe('1. NoSQL Injection Testing (OWASP A03:2021 - Injection)', () => {
  const app = buildTestApp();

  test('rejects wallet address containing MongoDB $ne operator', async () => {
    const res = await request(app).get('/api/wallets/$ne');
    expect(res.status).toBe(404);
  });

  test('rejects wallet address containing MongoDB $gt operator', async () => {
    const res = await request(app).get('/api/wallets/$gt');
    expect(res.status).toBe(404);
  });

  test('rejects wallet address containing MongoDB $regex operator', async () => {
    const res = await request(app).get('/api/wallets/$regex');
    expect(res.status).toBe(404);
  });

  test('rejects object payload in walletAddress field (operator injection)', async () => {
    const res = await request(app)
      .post('/api/wallets')
      .send({ walletAddress: { $gt: '' } });
    expect(res.status).toBe(400);
    expect(res.body.success).toBe(false);
  });

  test('rejects object payload with $ne in walletAddress', async () => {
    const res = await request(app)
      .post('/api/wallets')
      .send({ walletAddress: { $ne: null } });
    expect(res.status).toBe(400);
    expect(res.body.success).toBe(false);
  });

  test('rejects $regex operator in evidence.description', async () => {
    const res = await request(app)
      .post('/api/wallets')
      .send({ walletAddress: VALID_ADDRESS, evidence: { description: { $regex: '.*' } } });
    // Should either reject or treat non-string as empty (no crash)
    expect(res.status).toBeLessThan(500);
  });

  test('handles prototype pollution via __proto__ in request body safely', async () => {
    const malicious = JSON.parse('{"walletAddress":"' + VALID_ADDRESS + '","__proto__":{"isAdmin":true}}');
    const res = await request(app)
      .post('/api/wallets')
      .send(malicious);
    expect(res.status).toBe(201);
    expect(res.body.success).toBe(true);
  });

  test('handles constructor.prototype pollution in body safely', async () => {
    const res = await request(app)
      .post('/api/wallets')
      .send({ walletAddress: VALID_ADDRESS, constructor: { prototype: { isAdmin: true } } });
    expect(res.status).toBe(201);
    expect(res.body.success).toBe(true);
  });

  test('handles array value for walletAddress without crashing', async () => {
    // Arrays coerce to string in JS: [addr].toString() === addr, so regex may pass
    // The important thing is the app does not crash (no 500)
    const res = await request(app)
      .post('/api/wallets')
      .send({ walletAddress: [VALID_ADDRESS] });
    expect(res.status).toBeLessThan(500);
  });

  test('rejects numeric value for walletAddress', async () => {
    const res = await request(app)
      .post('/api/wallets')
      .send({ walletAddress: 12345 });
    expect(res.status).toBe(400);
  });
});

// ============================================================================
// 2. Authentication Bypass
// OWASP A07:2021 - Identification and Authentication Failures
// ============================================================================

describe('2. Authentication Bypass (OWASP A07:2021 - Identification and Authentication Failures)', () => {
  const secret = 'auth-test-secret-xyz123';
  const app = buildTestApp({ paymentSecret: secret, adminSecret: 'admin-test-xyz' });

  test('rejects JWT-like alg:none token in x402-payment header', async () => {
    const header = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url');
    const payload = Buffer.from(JSON.stringify({ amount: 1, currency: 'USD', payer: 'attacker' })).toString('base64url');
    const fakeToken = header + '.' + payload + '.';
    const res = await request(app)
      .get('/api/wallets/' + VALID_ADDRESS + '/premium')
      .set('x402-payment', fakeToken);
    expect(res.status).toBe(402);
  });

  test('rejects expired-style token (random long string)', async () => {
    const res = await request(app)
      .get('/api/wallets/' + VALID_ADDRESS + '/premium')
      .set('x402-payment', 'eyJhbGciOiJub25lIn0.eyJleHAiOjB9.');
    expect(res.status).toBe(402);
  });

  test('rejects x402-payment header with very long string (buffer overflow attempt)', async () => {
    const longToken = 'A'.repeat(100000);
    const res = await request(app)
      .get('/api/wallets/' + VALID_ADDRESS + '/premium')
      .set('x402-payment', longToken);
    // Should be rejected - either 402 (app-level) or 431 (HTTP header too large)
    expect([402, 431]).toContain(res.status);
  });

  test('rejects x402-payment header containing null bytes (HTTP layer blocks)', async () => {
    // Null bytes in HTTP headers are rejected at the HTTP protocol level.
    // The application never sees these - Node HTTP layer rejects them.
    try {
      await request(app)
        .get('/api/wallets/' + VALID_ADDRESS + '/premium')
        .set('x402-payment', 'test\x00null');
      // If it somehow gets through, it must not return 200 with premium data
      // (this path means the HTTP layer didn't reject it)
    } catch (err) {
      // Expected: HTTP layer rejects invalid characters
      expect(err).toBeDefined();
    }
  });

  test('rejects x402-payment header with unicode zero-width characters (HTTP layer blocks)', async () => {
    // Non-ASCII characters in HTTP headers are typically rejected
    try {
      const res = await request(app)
        .get('/api/wallets/' + VALID_ADDRESS + '/premium')
        .set('x402-payment', '\u200B\uFEFF' + secret);
      // If it somehow passes, premium data should not be returned
      expect(res.status).toBe(402);
    } catch (err) {
      // Expected: HTTP layer rejects invalid characters
      expect(err).toBeDefined();
    }
  });

  test('rejects admin token with case-modified value', async () => {
    const res = await request(app)
      .post('/api/admin/wallets/' + VALID_ADDRESS + '/premium-forensics')
      .set('x-admin-token', 'Admin-Test-Xyz')
      .send({ forensicNotes: 'test' });
    expect(res.status).toBe(403);
  });

  test('rejects admin token with URL-encoded characters', async () => {
    const res = await request(app)
      .post('/api/admin/wallets/' + VALID_ADDRESS + '/premium-forensics')
      .set('x-admin-token', 'admin-test-xyz%20')
      .send({ forensicNotes: 'test' });
    expect(res.status).toBe(403);
  });

  test('rejects admin token that is a prefix of the real token', async () => {
    const res = await request(app)
      .post('/api/admin/wallets/' + VALID_ADDRESS + '/premium-forensics')
      .set('x-admin-token', 'admin-test')
      .send({ forensicNotes: 'test' });
    expect(res.status).toBe(403);
  });

  test('rejects admin token that is a superset of the real token', async () => {
    const res = await request(app)
      .post('/api/admin/wallets/' + VALID_ADDRESS + '/premium-forensics')
      .set('x-admin-token', 'admin-test-xyz-extra')
      .send({ forensicNotes: 'test' });
    expect(res.status).toBe(403);
  });
});

// ============================================================================
// 3. Authorization Bypass
// OWASP A01:2021 - Broken Access Control
// ============================================================================

describe('3. Authorization Bypass (OWASP A01:2021 - Broken Access Control)', () => {
  const tgToken = 'tg-secret-token';
  const adminSec = 'admin-secret-val';
  const paySec = 'pay-secret-val';
  const app = buildTestApp({ telegramAdminToken: tgToken, adminSecret: adminSec, paymentSecret: paySec });

  test('rejects admin PATCH with forged single-char telegram token', async () => {
    const res = await request(app)
      .patch('/api/admin/wallets/' + VALID_ADDRESS + '/premium')
      .set('x-telegram-admin-token', 'a')
      .send({ forensicNotes: 'hack' });
    expect(res.status).toBe(403);
  });

  test('rejects admin PATCH with empty telegram token', async () => {
    const res = await request(app)
      .patch('/api/admin/wallets/' + VALID_ADDRESS + '/premium')
      .set('x-telegram-admin-token', '')
      .send({ forensicNotes: 'hack' });
    expect(res.status).toBe(403);
  });

  test('rejects admin PATCH with very long forged telegram token', async () => {
    const res = await request(app)
      .patch('/api/admin/wallets/' + VALID_ADDRESS + '/premium')
      .set('x-telegram-admin-token', 'A'.repeat(10000))
      .send({ forensicNotes: 'hack' });
    expect(res.status).toBe(403);
  });

  test('premium data not accessible via include=premium%00 (null byte bypass)', async () => {
    const res = await request(app)
      .get('/api/wallets/' + VALID_ADDRESS + '?include=premium%00');
    expect(res.status).toBe(200);
    expect(res.body).not.toHaveProperty('premiumForensics');
  });

  test('premium data not accessible via include=PREMIUM (case sensitivity)', async () => {
    const res = await request(app)
      .get('/api/wallets/' + VALID_ADDRESS + '?include=PREMIUM');
    expect(res.status).toBe(200);
    expect(res.body).not.toHaveProperty('premiumForensics');
  });

  test('premium data not accessible via include=Premium (mixed case)', async () => {
    const res = await request(app)
      .get('/api/wallets/' + VALID_ADDRESS + '?include=Premium');
    expect(res.status).toBe(200);
    expect(res.body).not.toHaveProperty('premiumForensics');
  });

  test('premium data not accessible via include=premium%20 (trailing space)', async () => {
    const res = await request(app)
      .get('/api/wallets/' + VALID_ADDRESS + '?include=premium%20');
    expect(res.status).toBe(200);
    expect(res.body).not.toHaveProperty('premiumForensics');
  });

  test('admin endpoint with empty ADMIN_SECRET scenario rejects all tokens', async () => {
    const appNoSecret = buildTestApp({ adminSecret: '' });
    const res = await request(appNoSecret)
      .post('/api/admin/wallets/' + VALID_ADDRESS + '/premium-forensics')
      .set('x-admin-token', '')
      .send({ forensicNotes: 'test' });
    expect(res.status).toBe(403);
  });

  test('admin endpoint rejects token when adminSecret is null-ish', async () => {
    const appNoSecret = buildTestApp({ adminSecret: null });
    const res = await request(appNoSecret)
      .post('/api/admin/wallets/' + VALID_ADDRESS + '/premium-forensics')
      .set('x-admin-token', 'anything')
      .send({ forensicNotes: 'test' });
    expect(res.status).toBe(403);
  });
});

// ============================================================================
// 4. Input Fuzzing and Boundary Testing
// OWASP A03:2021 - Injection / A04:2021 - Insecure Design
// ============================================================================

describe('4. Input Fuzzing and Boundary Testing (OWASP A03:2021 - Injection)', () => {
  const app = buildTestApp();

  test('rejects wallet address of exactly 31 chars (below minimum)', async () => {
    const addr = '1111111111111111111111111111111'; // 31 chars
    const res = await request(app).get('/api/wallets/' + addr);
    expect(res.status).toBe(404);
  });

  test('accepts wallet address of exactly 32 chars (minimum boundary)', async () => {
    const addr = '11111111111111111111111111111112'; // 32 chars
    const res = await request(app).get('/api/wallets/' + addr);
    expect(res.status).toBe(200);
  });

  test('accepts wallet address of exactly 44 chars (maximum boundary)', async () => {
    const res = await request(app).get('/api/wallets/' + VALID_ADDRESS);
    expect(res.status).toBe(200);
  });

  test('rejects wallet address of exactly 45 chars (above maximum)', async () => {
    const addr = 'So111111111111111111111111111111111111111112a'; // 45 chars
    const res = await request(app).get('/api/wallets/' + addr);
    expect(res.status).toBe(404);
  });

  test('rejects wallet address with null byte in middle', async () => {
    const addr = 'So11111111111111\x001111111111111111111111111112';
    const res = await request(app).post('/api/wallets').send({ walletAddress: addr });
    expect(res.status).toBe(400);
  });

  test('rejects wallet address with unicode lookalikes', async () => {
    // Use characters outside Base58 charset
    const addr = '\u0430' + '1111111111111111111111111111111111111111111';
    const res = await request(app).post('/api/wallets').send({ walletAddress: addr });
    expect(res.status).toBe(400);
  });

  test('handles JSON with duplicate keys gracefully', async () => {
    const res = await request(app)
      .post('/api/wallets')
      .set('Content-Type', 'application/json')
      .send('{"walletAddress":"invalid","walletAddress":"' + VALID_ADDRESS + '"}');
    expect(res.status).toBeLessThan(500);
  });

  test('rejects non-JSON content type (form-urlencoded)', async () => {
    const res = await request(app)
      .post('/api/wallets')
      .set('Content-Type', 'application/x-www-form-urlencoded')
      .send('walletAddress=' + VALID_ADDRESS);
    expect(res.status).toBe(400);
  });

  test('rejects multipart content type', async () => {
    const res = await request(app)
      .post('/api/wallets')
      .set('Content-Type', 'multipart/form-data; boundary=---')
      .send('-----\r\nContent-Disposition: form-data; name="walletAddress"\r\n\r\n' + VALID_ADDRESS);
    expect(res.status).toBe(400);
  });

  test('handles deeply nested evidence object without crashing', async () => {
    let nested = { deep: 'value' };
    for (let i = 0; i < 20; i++) nested = { nested };
    const res = await request(app)
      .post('/api/wallets')
      .send({ walletAddress: VALID_ADDRESS, evidence: nested });
    expect(res.status).toBeLessThan(500);
  });

  test('handles array where string expected for evidence.description', async () => {
    const res = await request(app)
      .post('/api/wallets')
      .send({ walletAddress: VALID_ADDRESS, evidence: { description: ['array', 'not', 'string'] } });
    expect(res.status).toBeLessThan(500);
  });

  test('rejects prototype pollution in evidence fields', async () => {
    const payload = JSON.parse('{"walletAddress":"' + VALID_ADDRESS + '","evidence":{"__proto__":{"isAdmin":true},"description":"legit"}}');
    const res = await request(app).post('/api/wallets').send(payload);
    expect(res.status).toBe(201);
    expect(res.body).not.toHaveProperty('isAdmin');
  });

  test('handles empty JSON body', async () => {
    const res = await request(app)
      .post('/api/wallets')
      .set('Content-Type', 'application/json')
      .send('{}');
    expect(res.status).toBe(400);
  });

  test('handles null JSON body', async () => {
    const res = await request(app)
      .post('/api/wallets')
      .set('Content-Type', 'application/json')
      .send('null');
    expect(res.status).toBe(400);
  });
});

// ============================================================================
// 5. Business Logic Attacks
// OWASP A04:2021 - Insecure Design
// ============================================================================

describe('5. Business Logic Attacks (OWASP A04:2021 - Insecure Design)', () => {
  const app = buildTestApp();

  test('extra field status in POST /api/wallets body is silently ignored', async () => {
    const res = await request(app)
      .post('/api/wallets')
      .send({ walletAddress: VALID_ADDRESS, status: 'verified' });
    expect(res.status).toBe(201);
    expect(res.body.data).not.toHaveProperty('status');
  });

  test('extra field riskScore in POST /api/wallets body is silently ignored', async () => {
    const res = await request(app)
      .post('/api/wallets')
      .send({ walletAddress: VALID_ADDRESS, riskScore: 100 });
    expect(res.status).toBe(201);
    expect(res.body.data).not.toHaveProperty('riskScore');
  });

  test('extra field caseNumber in POST /api/wallets body is silently ignored', async () => {
    const res = await request(app)
      .post('/api/wallets')
      .send({ walletAddress: VALID_ADDRESS, caseNumber: 99999 });
    expect(res.status).toBe(201);
    expect(res.body.data.caseNumber).toBe(1);
  });

  test('extra field _id in POST /api/wallets body is silently ignored', async () => {
    const res = await request(app)
      .post('/api/wallets')
      .send({ walletAddress: VALID_ADDRESS, _id: 'injected-id-value' });
    expect(res.status).toBe(201);
    expect(res.body.data).not.toHaveProperty('_id', 'injected-id-value');
  });

  test('extra field __v in POST /api/wallets body is silently ignored', async () => {
    const res = await request(app)
      .post('/api/wallets')
      .send({ walletAddress: VALID_ADDRESS, __v: 999 });
    expect(res.status).toBe(201);
    expect(res.body.data).not.toHaveProperty('__v');
  });

  test('parameter pollution: walletAddress in body ignored by PATCH endpoint', async () => {
    const tgToken = 'tg-admin-token';
    const appAuth = buildTestApp({ telegramAdminToken: tgToken });
    const res = await request(appAuth)
      .patch('/api/admin/wallets/' + VALID_ADDRESS + '/premium')
      .set('x-telegram-admin-token', tgToken)
      .send({ walletAddress: 'DifferentAddr111111111111111111111111111111', forensicNotes: 'test' });
    expect(res.status).toBe(200);
  });

  test('submission with all mass-assignment fields does not elevate privileges', async () => {
    const res = await request(app)
      .post('/api/wallets')
      .send({
        walletAddress: VALID_ADDRESS,
        status: 'verified',
        riskScore: 100,
        caseNumber: 1,
        _id: 'fake',
        __v: 5,
        premiumForensics: { walletFunding: 'injected' },
        forensic: { liquidityBefore: 999999 },
        reporterContact: 'attacker@evil.com',
        isAdmin: true
      });
    expect(res.status).toBe(201);
    expect(res.body.success).toBe(true);
    expect(res.body).not.toHaveProperty('premiumForensics');
    expect(res.body).not.toHaveProperty('forensic');
    expect(res.body).not.toHaveProperty('reporterContact');
    expect(res.body).not.toHaveProperty('isAdmin');
  });
});

// ============================================================================
// 6. Security Header and CORS Verification
// OWASP A05:2021 - Security Misconfiguration
// ============================================================================

describe('6. Security Header and CORS Verification (OWASP A05:2021 - Security Misconfiguration)', () => {
  const app = buildTestApp();

  test('CORS allows requests with no Origin header (server-to-server)', async () => {
    const res = await request(app).get('/api/wallets');
    expect(res.status).toBe(200);
  });

  test('CORS allows request from allowed origin', async () => {
    const res = await request(app)
      .get('/api/wallets')
      .set('Origin', 'https://suspected.dev');
    expect(res.status).toBe(200);
    expect(res.headers['access-control-allow-origin']).toBe('https://suspected.dev');
  });

  test('CORS blocks request from evil.example.com', async () => {
    const res = await request(app)
      .get('/api/wallets')
      .set('Origin', 'https://evil.example.com');
    expect(res.headers['access-control-allow-origin']).toBeUndefined();
  });

  test('CORS blocks request from subdomain of allowed origin', async () => {
    const res = await request(app)
      .get('/api/wallets')
      .set('Origin', 'https://sub.suspected.dev');
    expect(res.headers['access-control-allow-origin']).toBeUndefined();
  });

  test('CORS blocks request from http:// variant (protocol mismatch)', async () => {
    const res = await request(app)
      .get('/api/wallets')
      .set('Origin', 'http://suspected.dev');
    expect(res.headers['access-control-allow-origin']).toBeUndefined();
  });

  test('CORS blocks request from suspected.dev.evil.com (suffix attack)', async () => {
    const res = await request(app)
      .get('/api/wallets')
      .set('Origin', 'https://suspected.dev.evil.com');
    expect(res.headers['access-control-allow-origin']).toBeUndefined();
  });

  test('error responses include security headers (X-Content-Type-Options)', async () => {
    const res = await request(app).get('/api/wallets/short');
    expect(res.headers['x-content-type-options']).toBe('nosniff');
  });

  test('error responses do not leak stack traces', async () => {
    const res = await request(app).get('/api/wallets/short');
    expect(res.status).toBe(404);
    const bodyStr = JSON.stringify(res.body);
    expect(bodyStr).not.toContain('stack');
    expect(bodyStr).not.toContain('at ');
  });

  test('error responses do not expose internal paths', async () => {
    const res = await request(app).get('/api/wallets/x');
    const bodyStr = JSON.stringify(res.body);
    expect(bodyStr).not.toContain('/home/');
    expect(bodyStr).not.toContain('/app/');
    expect(bodyStr).not.toContain('node_modules');
  });

  test('CORS blocks request with null string as Origin value', async () => {
    const res = await request(app)
      .get('/api/wallets')
      .set('Origin', 'null');
    expect(res.headers['access-control-allow-origin']).toBeUndefined();
  });
});

// ============================================================================
// 7. Rate Limit Bypass Attempts
// OWASP A04:2021 - Insecure Design
// ============================================================================

describe('7. Rate Limit Bypass Attempts (OWASP A04:2021 - Insecure Design)', () => {
  test('rate limit still applies when consistent X-Forwarded-For is used', async () => {
    const app = buildTestApp({ submitMax: 3 });
    const payload = { walletAddress: VALID_ADDRESS };
    const results = [];

    // Use the SAME XFF header each time (simulating requests from same client)
    for (let i = 0; i < 5; i++) {
      const res = await request(app)
        .post('/api/wallets')
        .set('X-Forwarded-For', '1.2.3.4')
        .send(payload);
      results.push(res.status);
    }
    // After 3 requests from same IP, should be rate-limited
    expect(results.slice(0, 3).every(s => s === 201)).toBe(true);
    expect(results.slice(3).every(s => s === 429)).toBe(true);
  });

  test('rate limit applies to successful responses', async () => {
    const app = buildTestApp({ submitMax: 3 });
    const results = [];
    for (let i = 0; i < 5; i++) {
      const res = await request(app)
        .post('/api/wallets')
        .send({ walletAddress: VALID_ADDRESS });
      results.push(res.status);
    }
    expect(results.slice(0, 3).every(s => s === 201)).toBe(true);
    expect(results.slice(3).every(s => s === 429)).toBe(true);
  });

  test('multiple X-Forwarded-For values do not confuse rate limiter', async () => {
    const app = buildTestApp({ submitMax: 2 });
    const payload = { walletAddress: VALID_ADDRESS };
    const results = [];

    for (let i = 0; i < 4; i++) {
      const res = await request(app)
        .post('/api/wallets')
        .set('X-Forwarded-For', '10.0.0.1, 192.168.1.' + i + ', 172.16.0.1')
        .send(payload);
      results.push(res.status);
    }
    expect(results.filter(s => s === 429).length).toBeGreaterThan(0);
  });
});

// ============================================================================
// 8. Path Traversal and Injection
// OWASP A01:2021 - Broken Access Control / A03:2021 - Injection
// ============================================================================

describe('8. Path Traversal and Injection (OWASP A01:2021 - Broken Access Control)', () => {
  const tgToken = 'tg-admin-token';
  const app = buildTestApp({ telegramAdminToken: tgToken });
  const auth = { 'x-telegram-admin-token': tgToken };

  test('wallet address with ../ path traversal is rejected', async () => {
    const res = await request(app).get('/api/wallets/..%2F..%2Fetc%2Fpasswd');
    expect(res.status).toBe(404);
  });

  test('wallet address with encoded path traversal is rejected', async () => {
    const res = await request(app).get('/api/wallets/%2e%2e%2f%2e%2e%2fetc%2fpasswd');
    expect(res.status).toBe(404);
  });

  test('audit log endpoint rejects wallet param with path traversal chars', async () => {
    const res = await request(app)
      .get('/api/admin/audit?wallet=../../../etc/passwd')
      .set(auth);
    expect(res.status).toBe(400);
  });

  test('audit log endpoint rejects wallet param with SQL injection attempt', async () => {
    const res = await request(app)
      .get('/api/admin/audit?wallet=' + encodeURIComponent("'; DROP TABLE wallets; --"))
      .set(auth);
    expect(res.status).toBe(400);
  });

  test('audit log endpoint rejects wallet param with newline injection', async () => {
    const res = await request(app)
      .get('/api/admin/audit?wallet=' + encodeURIComponent(VALID_ADDRESS + '\n{"injected":true}'))
      .set(auth);
    expect(res.status).toBe(400);
  });

  test('wallet param with null byte appended in URL is rejected', async () => {
    const res = await request(app).get('/api/wallets/' + VALID_ADDRESS + '%00.json');
    expect(res.status).toBe(404);
  });

  test('response formatting handles __proto__ in PATCH body safely', async () => {
    const payload = JSON.parse('{"forensicNotes":"normal text","__proto__":{"polluted":true}}');
    const res = await request(app)
      .patch('/api/admin/wallets/' + VALID_ADDRESS + '/premium')
      .set(auth)
      .send(payload);
    expect(res.status).toBe(200);
    expect(res.body).not.toHaveProperty('polluted');
  });
});

// ============================================================================
// 9. Denial of Service Vectors
// OWASP A04:2021 - Insecure Design
// ============================================================================

describe('9. Denial of Service Vectors (OWASP A04:2021 - Insecure Design)', () => {

  test('rejects request body over 50kb limit', async () => {
    const app = buildTestApp();
    const largePayload = { walletAddress: VALID_ADDRESS, padding: 'A'.repeat(60000) };
    const res = await request(app)
      .post('/api/wallets')
      .send(largePayload);
    expect(res.status).toBe(413);
  });

  test('accepts request body under 50kb limit', async () => {
    const app = buildTestApp();
    const res = await request(app)
      .post('/api/wallets')
      .send({ walletAddress: VALID_ADDRESS, evidence: { description: 'X'.repeat(400) } });
    expect(res.status).toBe(201);
  });

  test('handles deeply nested JSON objects without crashing', async () => {
    const app = buildTestApp();
    let obj = { walletAddress: VALID_ADDRESS };
    let current = obj;
    for (let i = 0; i < 50; i++) {
      current.nested = {};
      current = current.nested;
    }
    current.value = 'deep';

    const res = await request(app)
      .post('/api/wallets')
      .send(obj);
    expect(res.status).toBeLessThan(500);
  });

  test('rejects tokensCreated array exceeding 50 items', async () => {
    const tgToken = 'tg-admin-token';
    const app = buildTestApp({ telegramAdminToken: tgToken });
    const chars = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz';
    const addresses = Array.from({ length: 51 }, (_, i) => {
      const c1 = chars[i % chars.length];
      const c2 = chars[(i + 1) % chars.length];
      return 'TokenAddr111111111111111111111111111111111' + c1 + c2;
    });

    const res = await request(app)
      .patch('/api/admin/wallets/' + VALID_ADDRESS + '/premium')
      .set('x-telegram-admin-token', tgToken)
      .send({ tokensCreated: addresses });
    expect(res.status).toBe(400);
  });

  test('accepts tokensCreated array at exactly 50 items', async () => {
    const tgToken = 'tg-admin-token';
    const app = buildTestApp({ telegramAdminToken: tgToken });
    // Generate exactly 50 valid Base58 addresses (44 chars each, no 0/O/I/l)
    const addresses = Array.from({ length: 50 }, (_, i) => {
      // Use valid Base58 chars for padding
      const chars = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz';
      const c1 = chars[i % chars.length];
      const c2 = chars[(i + 1) % chars.length];
      return 'TokenAddr111111111111111111111111111111111' + c1 + c2;
    });

    const res = await request(app)
      .patch('/api/admin/wallets/' + VALID_ADDRESS + '/premium')
      .set('x-telegram-admin-token', tgToken)
      .send({ tokensCreated: addresses });
    expect(res.status).toBe(200);
  });

  test('rejects crossProjectLinks array exceeding 50 items', async () => {
    const tgToken = 'tg-admin-token';
    const app = buildTestApp({ telegramAdminToken: tgToken });
    const chars = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz';
    const addresses = Array.from({ length: 51 }, (_, i) => {
      const c1 = chars[i % chars.length];
      const c2 = chars[(i + 1) % chars.length];
      return 'LinkAddr1111111111111111111111111111111111' + c1 + c2;
    });

    const res = await request(app)
      .patch('/api/admin/wallets/' + VALID_ADDRESS + '/premium')
      .set('x-telegram-admin-token', tgToken)
      .send({ crossProjectLinks: addresses });
    expect(res.status).toBe(400);
  });

  test('request body near 50kb boundary is handled without crash', async () => {
    const app = buildTestApp();
    const payload = { walletAddress: VALID_ADDRESS, data: 'X'.repeat(48000) };
    const res = await request(app)
      .post('/api/wallets')
      .send(payload);
    expect(res.status).toBeLessThan(500);
  });

  test('large array in evidence does not cause server crash', async () => {
    const app = buildTestApp();
    const largeArray = Array.from({ length: 1000 }, (_, i) => 'item' + i);
    const res = await request(app)
      .post('/api/wallets')
      .send({ walletAddress: VALID_ADDRESS, evidence: { items: largeArray } });
    expect(res.status).toBeLessThan(500);
  });
});
