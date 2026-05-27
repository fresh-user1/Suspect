'use strict';

/**
 * Admin API routes.
 *
 * Exports a factory function that receives dependencies and returns an Express Router.
 * Uses validatePremiumFields from botUtils.js for DRY validation (issue #6).
 * Uses async readline + createReadStream for audit log reading (issue #10).
 */
const readline = require('readline');
const fs = require('fs');
const crypto = require('crypto');
const { stripDangerousKeys } = require('../utils/sanitize');

module.exports = function createAdminRoutes({ Wallet, formatWalletResponse, validatePremiumFields, requireAccess, requireAdminAuth, adminPremiumRateLimit, writeAuditLog, hashIp, AUDIT_LOG_PATH, constants }) {
  const express = require('express');
  const router = express.Router();

  const { WALLET_ADDRESS_REGEX, LIQUIDITY_VALUE_REGEX, HTML_TAG_REGEX } = constants;

  /**
   * ADMIN ENDPOINT - Update premiumForensics (X-Admin-Token required)
   */
  router.post('/api/admin/wallets/:address/premium-forensics', adminPremiumRateLimit, async (req, res) => {
    const adminToken = req.headers['x-admin-token'];
    const validAdminToken = process.env.ADMIN_SECRET;

    if (!adminToken || !validAdminToken) {
      return res.status(403).json({ message: 'Forbidden' });
    }

    try {
      const hash = (v) => crypto.createHash('sha256').update(v).digest();
      if (!crypto.timingSafeEqual(hash(adminToken), hash(validAdminToken))) {
        return res.status(403).json({ message: 'Forbidden' });
      }
    } catch {
      return res.status(403).json({ message: 'Forbidden' });
    }

    try {
      const wallet = await Wallet.findOne({ walletAddress: req.params.address }).select('+premiumForensics');
      if (!wallet) return res.status(404).json({ message: 'Not found' });

      const {
        addLiquidityValue,
        removeLiquidityValue,
        walletFunding,
        tokensCreated,
        forensicNotes,
        crossProjectLinks
      } = req.body;

      // Build data object for validatePremiumFields (DRY fix - issue #6)
      const data = {};
      if (addLiquidityValue !== undefined) data.addLiquidityValue = addLiquidityValue;
      if (removeLiquidityValue !== undefined) data.removeLiquidityValue = removeLiquidityValue;
      if (walletFunding !== undefined) data.walletFunding = walletFunding;
      if (tokensCreated !== undefined) data.tokensCreated = tokensCreated;
      if (forensicNotes !== undefined) data.forensicNotes = forensicNotes;
      if (crossProjectLinks !== undefined) data.crossProjectLinks = crossProjectLinks;

      const errors = validatePremiumFields(data);

      if (errors.length > 0) {
        return res.status(400).json({ success: false, message: 'Validation failed', errors });
      }

      const update = { updatedAt: new Date() };
      if (addLiquidityValue !== undefined) update.addLiquidityValue = String(addLiquidityValue);
      if (removeLiquidityValue !== undefined) update.removeLiquidityValue = String(removeLiquidityValue);
      if (walletFunding !== undefined) update.walletFunding = String(walletFunding);
      if (Array.isArray(tokensCreated)) update.tokensCreated = tokensCreated.map(String);
      if (forensicNotes !== undefined) update.forensicNotes = String(forensicNotes);
      if (Array.isArray(crossProjectLinks)) update.crossProjectLinks = crossProjectLinks.map(String);

      wallet.set('premiumForensics', Object.assign(
        wallet.premiumForensics ? wallet.premiumForensics.toObject() : {},
        // SECURITY: Sanitize update object to prevent prototype pollution
        stripDangerousKeys(update)
      ));
      await wallet.save();

      writeAuditLog({
        timestamp: new Date().toISOString(),
        action: 'premium_update',
        walletAddress: req.params.address,
        caseNumber: wallet.caseNumber,
        changedBy: { source: 'api', identifier: 'admin-secret' },
        fieldsChanged: Object.keys(req.body).filter(k => req.body[k] !== undefined && ['addLiquidityValue', 'removeLiquidityValue', 'walletFunding', 'tokensCreated', 'forensicNotes', 'crossProjectLinks'].includes(k)),
        before: {},
        after: update,
        ipHash: hashIp(req.ip)
      });

      res.json({ success: true, premiumForensics: wallet.premiumForensics });
    } catch (err) {
      console.error('POST /api/admin/wallets/:address/premium-forensics error:', err.message);
      res.status(500).json({ message: 'Internal server error' });
    }
  });

  /**
   * ADMIN PATCH ENDPOINT - Partial update of premiumForensics
   */
  router.patch('/api/admin/wallets/:address/premium', adminPremiumRateLimit, requireAccess('admin', { adminSources: ['telegram', 'jwt'] }), async (req, res) => {
    const {
      addLiquidityValue,
      removeLiquidityValue,
      walletFunding,
      tokensCreated,
      forensicNotes,
      crossProjectLinks
    } = req.body;

    // Build data object for validatePremiumFields (DRY fix - issue #6)
    const data = {};
    if (addLiquidityValue !== undefined) data.addLiquidityValue = addLiquidityValue;
    if (removeLiquidityValue !== undefined) data.removeLiquidityValue = removeLiquidityValue;
    if (walletFunding !== undefined) data.walletFunding = walletFunding;
    if (tokensCreated !== undefined) data.tokensCreated = tokensCreated;
    if (forensicNotes !== undefined) data.forensicNotes = forensicNotes;
    if (crossProjectLinks !== undefined) data.crossProjectLinks = crossProjectLinks;

    const errors = validatePremiumFields(data);

    if (errors.length > 0) {
      return res.status(400).json({ success: false, message: 'Validation failed', errors });
    }

    try {
      const wallet = await Wallet.findOne({ walletAddress: req.params.address }).select('+premiumForensics');
      if (!wallet) return res.status(404).json({ success: false, message: 'Not found' });

      const existing = wallet.premiumForensics ? wallet.premiumForensics.toObject() : {};
      const fieldsChanged = [];
      const update = { updatedAt: new Date() };
      const before = {};
      const after  = {};

      if (addLiquidityValue !== undefined)   { before.addLiquidityValue   = existing.addLiquidityValue   ?? null; after.addLiquidityValue   = addLiquidityValue;   update.addLiquidityValue   = addLiquidityValue;   fieldsChanged.push('addLiquidityValue'); }
      if (removeLiquidityValue !== undefined) { before.removeLiquidityValue = existing.removeLiquidityValue ?? null; after.removeLiquidityValue = removeLiquidityValue; update.removeLiquidityValue = removeLiquidityValue; fieldsChanged.push('removeLiquidityValue'); }
      if (walletFunding !== undefined)        { before.walletFunding        = existing.walletFunding        ?? null; after.walletFunding        = walletFunding;        update.walletFunding        = walletFunding;        fieldsChanged.push('walletFunding'); }
      if (tokensCreated !== undefined)        { before.tokensCreated        = existing.tokensCreated        ?? [];   after.tokensCreated        = tokensCreated;        update.tokensCreated        = tokensCreated;        fieldsChanged.push('tokensCreated'); }
      if (forensicNotes !== undefined)        { before.forensicNotes        = existing.forensicNotes        ?? null; after.forensicNotes        = forensicNotes;        update.forensicNotes        = forensicNotes;        fieldsChanged.push('forensicNotes'); }
      if (crossProjectLinks !== undefined)    { before.crossProjectLinks    = existing.crossProjectLinks    ?? [];   after.crossProjectLinks    = crossProjectLinks;    update.crossProjectLinks    = crossProjectLinks;    fieldsChanged.push('crossProjectLinks'); }

      // SECURITY: Sanitize update object to prevent prototype pollution
      wallet.set('premiumForensics', Object.assign({}, existing, stripDangerousKeys(update)));
      await wallet.save();

      const timestamp = new Date().toISOString();
      const changedBySource     = req.adminAuth.source;
      const changedByIdentifier = req.adminAuth.payerAddress
        ? `wallet:${req.adminAuth.payerAddress}`
        : `${req.adminAuth.source}-admin`;
      writeAuditLog({
        timestamp,
        action:        'premium_update',
        walletAddress: req.params.address,
        caseNumber:    wallet.caseNumber,
        changedBy:     { source: changedBySource, identifier: changedByIdentifier },
        fieldsChanged,
        before,
        after,
        ipHash:        hashIp(req.ip)
      });

      return res.json({
        success: true,
        wallet: formatWalletResponse(wallet, { hasPremiumAccess: true }),
        auditLog: {
          updatedBy: 'admin',
          timestamp,
          fieldsChanged
        }
      });
    } catch (err) {
      res.status(500).json({ success: false, message: 'Internal server error' });
    }
  });

  // GET /api/admin/audit - return last 50 audit entries for a wallet (async stream-based, issue #10)
  router.get('/api/admin/audit', requireAdminAuth('api'), async (req, res) => {
    const { wallet } = req.query;

    if (!wallet || !WALLET_ADDRESS_REGEX.test(wallet)) {
      return res.status(400).json({ success: false, message: 'Invalid or missing wallet query parameter' });
    }

    try {
      // Check if file exists first
      try {
        fs.accessSync(AUDIT_LOG_PATH, fs.constants.R_OK);
      } catch (accessErr) {
        if (accessErr.code === 'ENOENT') return res.json({ success: true, entries: [] });
        throw accessErr;
      }

      const entries = [];
      const rl = readline.createInterface({
        input: fs.createReadStream(AUDIT_LOG_PATH),
        crlfDelay: Infinity
      });
      for await (const line of rl) {
        if (!line) continue;
        try {
          const entry = JSON.parse(line);
          if (entry.walletAddress === wallet) entries.push(entry);
        } catch (e) {
          process.stderr.write(`[audit] invalid JSON line skipped: ${e.message}\n`);
        }
      }
      return res.json({ success: true, entries: entries.slice(-50) });
    } catch (err) {
      res.status(500).json({ success: false, message: 'Internal server error' });
    }
  });

  return router;
};
