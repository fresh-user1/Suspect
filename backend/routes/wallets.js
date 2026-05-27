'use strict';

/**
 * Public wallet API routes.
 *
 * Exports a factory function that receives dependencies and returns an Express Router.
 */
module.exports = function createWalletRoutes({ Wallet, formatWalletResponse, verifyX402Payment, requireAccess, submitRateLimit, requestForensicInput, getBotConnected, constants }) {
  const express = require('express');
  const router = express.Router();

  const {
    WALLET_ADDRESS_REGEX,
    TX_HASH_REGEX,
    MAX_DESCRIPTION_LENGTH,
    MAX_PROJECT_NAME_LENGTH
  } = constants;

  const mongoose = require('mongoose');

  // HEALTH CHECK
  router.get('/api/health', (_req, res) => {
    const dbState = mongoose.connection.readyState;
    const dbStatus = ['disconnected', 'connected', 'connecting', 'disconnecting'][dbState] || 'unknown';
    const isHealthy = dbState === 1;
    res.status(isHealthy ? 200 : 503).json({
      success: isHealthy,
      status: isHealthy ? 'ok' : 'degraded',
      db: dbStatus,
      botConnected: getBotConnected(),
      timestamp: new Date().toISOString()
    });
  });

  // PUBLIC LIST
  router.get('/api/wallets', async (req, res) => {
    try {
      const limitParam = parseInt(req.query.limit, 10);
      const limit = Number.isFinite(limitParam) && limitParam > 0 && limitParam <= 1000 ? limitParam : 50;
      const offsetParam = parseInt(req.query.offset, 10);
      // SECURITY: Cap offset to prevent MongoDB skip() query amplification attacks.
      // Large skip values cause MongoDB to scan and discard all preceding documents.
      const MAX_OFFSET = 10000;
      const offset = Number.isFinite(offsetParam) && offsetParam >= 0 ? Math.min(offsetParam, MAX_OFFSET) : 0;
      const wallets = await Wallet.find({ status: 'verified' })
        .select('-forensic -premiumForensics -__v')
        .skip(offset)
        .limit(limit);
      res.json({ success: true, data: wallets.map(w => formatWalletResponse(w)), pagination: { limit, offset } });
    } catch (err) {
      console.error('GET /api/wallets error:', err.message);
      res.status(500).json({ success: false, message: 'Internal server error' });
    }
  });

  // PUBLIC DETAIL with optional premium gate
  function premiumQueryGate(req, res, next) {
    if (req.query.include === 'premium') {
      return requireAccess('premium', { amountUSD: 0.11 })(req, res, next);
    }
    return requireAccess('public')(req, res, next);
  }

  router.get('/api/wallets/:address', premiumQueryGate, async (req, res) => {
    try {
      // SECURITY: Random delay (0-50ms) to prevent timing-based enumeration
      // of wallet existence. Without this, an attacker could distinguish between
      // existing and non-existing wallets based on response time differences.
      await new Promise(r => setTimeout(r, Math.random() * 50));

      const hasPremiumAccess = req.hasPremiumAccess === true;
      const selectFields = hasPremiumAccess
        ? '-forensic -__v +premiumForensics'
        : '-forensic -__v';

      const wallet = await Wallet.findOne({
        walletAddress: req.params.address,
        status: 'verified'
      }).select(selectFields);

      if (!wallet) return res.status(404).json({ message: 'Not found' });

      res.json(formatWalletResponse(wallet, { hasPremiumAccess }));
    } catch (err) {
      console.error('GET /api/wallets/:address error:', err.message);
      res.status(500).json({ message: 'Internal server error' });
    }
  });

  // EXPLICIT PREMIUM UNLOCK ENDPOINT (x402 payment required)
  router.post('/api/wallets/:address/premium/access', verifyX402Payment(0.11), async (req, res) => {
    try {
      const wallet = await Wallet.findOne({
        walletAddress: req.params.address,
        status: 'verified'
      }).select('+premiumForensics');

      if (!wallet) return res.status(404).json({ message: 'Not found' });

      res.json({
        payerAddress:    req.x402.payerAddress,
        forensic:        wallet.forensic        || null,
        premiumForensics: wallet.premiumForensics || null
      });
    } catch (err) {
      console.error('POST /api/wallets/:address/premium/access error:', err.message);
      res.status(500).json({ message: 'Internal server error' });
    }
  });

  // SUBMIT REPORT
  router.post('/api/wallets', submitRateLimit, async (req, res) => {
    try {
      const { walletAddress, evidence, tokenAddress } = req.body;

      if (!walletAddress || !WALLET_ADDRESS_REGEX.test(walletAddress)) {
        return res.status(400).json({ success: false, message: 'Invalid wallet address format.' });
      }

      if (tokenAddress && !WALLET_ADDRESS_REGEX.test(tokenAddress)) {
        return res.status(400).json({ success: false, message: 'Invalid token address format.' });
      }

      const description = typeof evidence?.description === 'string' ? evidence.description.trim() : '';
      if (description.length > MAX_DESCRIPTION_LENGTH) {
        return res.status(400).json({ success: false, message: `Description must be ${MAX_DESCRIPTION_LENGTH} characters or fewer.` });
      }

      const projectName = typeof req.body.projectName === 'string' ? req.body.projectName.trim() : '';
      if (projectName.length > MAX_PROJECT_NAME_LENGTH) {
        return res.status(400).json({ success: false, message: `Project name must be ${MAX_PROJECT_NAME_LENGTH} characters or fewer.` });
      }

      const txHash = typeof evidence?.txHash === 'string' ? evidence.txHash.trim() : '';
      if (txHash && !TX_HASH_REGEX.test(txHash)) {
        return res.status(400).json({ success: false, message: 'Invalid transaction hash format.' });
      }

      const existing = await Wallet.findOneAndUpdate(
        { walletAddress },
        { $inc: { reportCount: 1 } },
        { new: true }
      );

      if (existing) {
        return res.json({ success: true, message: 'Report added to existing case', data: { caseNumber: existing.caseNumber } });
      }

      // No existing document - create new one
      try {
        const wallet = new Wallet({
          walletAddress,
          evidence: {
            txHash: txHash || undefined,
            description: description || undefined
          },
          projectName: projectName || undefined,
          tokenAddress: tokenAddress || undefined
        });

        await wallet.save();
        await requestForensicInput(wallet);

        return res.status(201).json({ success: true, message: 'Report submitted', data: { caseNumber: wallet.caseNumber } });
      } catch (saveErr) {
        // SECURITY: Handle duplicate key error from race condition gracefully
        if (saveErr.code === 11000) {
          const existingWallet = await Wallet.findOneAndUpdate(
            { walletAddress },
            { $inc: { reportCount: 1 } },
            { new: true }
          );
          if (existingWallet) {
            return res.json({ success: true, message: 'Report added to existing case', data: { caseNumber: existingWallet.caseNumber } });
          }
        }
        throw saveErr;
      }
    } catch (err) {
      console.error('POST /api/wallets error:', err.message);
      res.status(500).json({ success: false, message: 'Internal server error' });
    }
  });

  // PREMIUM ENDPOINT (x402 REQUIRED)
  router.get('/api/wallets/:address/premium', verifyX402Payment({ mode: 'basic' }), async (req, res) => {
    try {
      const wallet = await Wallet.findOne({
        walletAddress: req.params.address,
        status: 'verified'
      }).select('+premiumForensics');

      if (!wallet) return res.status(404).json({ message: 'Not found' });

      res.json({
        forensic: wallet.forensic || null,
        premiumForensics: wallet.premiumForensics || null
      });
    } catch (err) {
      console.error('GET /api/wallets/:address/premium error:', err.message);
      res.status(500).json({ message: 'Internal server error' });
    }
  });

  return router;
};
