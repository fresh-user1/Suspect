'use strict';

const mongoose = require('mongoose');
const { stripDangerousKeys } = require('../utils/sanitize');

/**
 * Telegram bot callback query handlers.
 *
 * Exports a factory function that receives dependencies and returns { routeCallback }.
 */
module.exports = function createBotHandlers(deps) {
  const { bot, chatId, Wallet, workflowState, pendingPremiumData, pendingPremiumEntry, pendingFieldEdit, pendingEditConfirm, pendingBulkEdit, pendingDelete, writeAuditLog, PREMIUM_WORKFLOW_FIELDS, WORKFLOW_FIELD_PROMPTS, checkAdminEditRateLimit, EDIT_RATE_LIMIT, CAMEL_TO_KEY, SENSITIVE_FIELDS, buildPremiumPreview, buildDeletePreview, buildEditCurrentValues, buildDiffPreview, buildBulkDiffPreview, CALLBACK, ARRAY_PREMIUM_FIELDS, validatePremiumFields } = deps;

  // Fail fast if critical dependencies are missing
  const requiredDeps = ['bot', 'chatId', 'Wallet', 'workflowState', 'writeAuditLog', 'validatePremiumFields'];
  for (const dep of requiredDeps) {
    if (deps[dep] === undefined) {
      throw new Error(`createBotHandlers: missing required dependency "${dep}"`);
    }
  }

  // BUG-010: Validate MongoDB ObjectId format before calling findById
  function isValidObjectId(id) {
    return mongoose.Types.ObjectId.isValid(id) && String(new mongoose.Types.ObjectId(id)) === id;
  }

  /**
   * handle: review:<walletId>
   */
  async function handleReview(query, parts) {
    const walletId = parts.slice(1).join(':');
    if (!isValidObjectId(walletId)) {
      return bot.answerCallbackQuery(query.id, { text: '❌ Invalid wallet ID.' });
    }
    const wallet = await Wallet.findById(walletId);
    if (!wallet) {
      return bot.answerCallbackQuery(query.id, { text: '❌ Wallet not found.' });
    }
    await bot.answerCallbackQuery(query.id, { text: 'Loading details…' });
    await bot.sendMessage(
      chatId,
      `🔍 Case #${wallet.caseNumber}\n\n` +
      `📍 Address: ${wallet.walletAddress}\n` +
      `📊 Status: ${wallet.status}\n` +
      `⚠️ Risk Score: ${wallet.riskScore ?? 'N/A'}\n` +
      `📝 Description: ${wallet.evidence?.description || '(none)'}\n` +
      `🔗 Tx Hash: ${wallet.evidence?.txHash || '(none)'}\n` +
      `🗂 Reports: ${wallet.reportCount ?? 1}`
    );
    return true;
  }

  /**
   * handle: reject:<walletId>
   */
  async function handleReject(query, parts) {
    const walletId = parts.slice(1).join(':');
    if (!isValidObjectId(walletId)) {
      return bot.answerCallbackQuery(query.id, { text: '❌ Invalid wallet ID.' });
    }
    const wallet = await Wallet.findById(walletId);
    if (!wallet) {
      return bot.answerCallbackQuery(query.id, { text: '❌ Wallet not found.' });
    }
    wallet.status = 'rejected';
    await wallet.save();
    await bot.answerCallbackQuery(query.id, { text: '❌ Case rejected.' });
    await bot.sendMessage(chatId, `❌ Case #${wallet.caseNumber} has been rejected.`);
    return true;
  }

  /**
   * handle: verify:<walletId>
   */
  async function handleVerify(query, parts) {
    const walletId = parts.slice(1).join(':');
    if (!isValidObjectId(walletId)) {
      return bot.answerCallbackQuery(query.id, { text: '❌ Invalid wallet ID.' });
    }
    const wallet = await Wallet.findById(walletId);
    if (!wallet) {
      return bot.answerCallbackQuery(query.id, { text: '❌ Wallet not found.' });
    }

    if (!wallet.forensic?.liquidityBefore) {
      return bot.answerCallbackQuery(query.id, { text: 'Isi forensic dulu!' });
    }

    wallet.status = 'verified';
    await wallet.save();

    await bot.sendMessage(chatId,
      `✅ Case #${wallet.caseNumber} Verified\nRisk Score: ${wallet.riskScore}`,
      {
        reply_markup: {
          inline_keyboard: [[
            { text: '🔐 Set Premium Forensics', callback_data: `setpremium:${wallet._id}` }
          ]]
        }
      }
    );
    return true;
  }

  /**
   * handle: setpremium:<walletId>
   */
  async function handleSetPremium(query, parts) {
    const walletId = parts.slice(1).join(':');
    if (!isValidObjectId(walletId)) {
      return bot.answerCallbackQuery(query.id, { text: '❌ Invalid wallet ID.' });
    }
    const wallet = await Wallet.findById(walletId);
    if (!wallet) return bot.answerCallbackQuery(query.id, { text: '❌ Wallet not found.' });

    await bot.answerCallbackQuery(query.id, { text: 'Kirim data premium forensic.' });
    await bot.sendMessage(chatId,
      `📋 Case #${wallet.caseNumber} — Premium Forensics\n\nKirim dengan format:\n\nAddLiquidityValue:\nRemoveLiquidityValue:\nWalletFunding:\nTokensCreated:\nForensicNotes:\nCrossProjectLinks:\nWalletId: ${wallet._id}`
    );
    return true;
  }

  /**
   * handle: premium:add:<walletId>
   */
  async function handlePremiumAdd(query, parts) {
    const walletId = parts.slice(2).join(':');
    if (!isValidObjectId(walletId)) {
      return bot.answerCallbackQuery(query.id, { text: '❌ Invalid wallet ID.' });
    }
    const wallet = await Wallet.findById(walletId);
    if (!wallet) {
      return bot.answerCallbackQuery(query.id, { text: '❌ Wallet not found.' });
    }

    const adminChatId = String(query.message.chat.id);

    const existing = workflowState.get(adminChatId);
    if (existing) {
      await bot.answerCallbackQuery(query.id, { text: '⚠️ Workflow already active.' });
      await bot.sendMessage(
        chatId,
        `⚠️ You already have an active premium data entry in progress (Case #${existing.caseNumber}).\n\n` +
        `Send /cancel to discard it, then click [📝 Add Premium Data] again.`
      );
      return true;
    }

    workflowState.set(adminChatId, {
      workflow:      'premium_add',
      walletId:      wallet._id,
      walletAddress: wallet.walletAddress,
      caseNumber:    wallet.caseNumber,
      currentField:  PREMIUM_WORKFLOW_FIELDS[0],
      collectedData: {}
    });

    await bot.answerCallbackQuery(query.id, { text: 'Starting premium data entry…' });
    await bot.sendMessage(
      chatId,
      `📝 Premium data entry for Case #${wallet.caseNumber}\n(${wallet.walletAddress})\n\n` +
      `Answer each prompt in sequence.\nSend /skip to leave a field blank.\nSend /cancel to abort.\n\n` +
      WORKFLOW_FIELD_PROMPTS[PREMIUM_WORKFLOW_FIELDS[0]]
    );
    return true;
  }

  /**
   * handle: premium:edit:<field>:<walletId>
   */
  async function handlePremiumEdit(query, parts) {
    const fieldName = parts[2];
    const walletId  = parts.slice(3).join(':');

    if (!isValidObjectId(walletId)) {
      return bot.answerCallbackQuery(query.id, { text: '❌ Invalid wallet ID.' });
    }
    const wallet = await Wallet.findById(walletId).select('+premiumForensics');
    if (!wallet) {
      return bot.answerCallbackQuery(query.id, { text: '❌ Wallet not found.' });
    }
    if (wallet.status !== 'verified') {
      return bot.answerCallbackQuery(query.id, { text: '❌ Wallet is not verified.' });
    }

    const currentData = wallet.premiumForensics ? wallet.premiumForensics.toObject() : {};
    const oldValue    = currentData[fieldName];
    const fieldLabel  = CAMEL_TO_KEY[fieldName] || fieldName;

    const fmt = (val) => {
      if (val === undefined || val === null) return '(not set)';
      return Array.isArray(val) ? val.join(', ') : String(val);
    };

    pendingFieldEdit.set(String(query.message.chat.id), {
      walletId:      wallet._id,
      walletAddress: wallet.walletAddress,
      caseNumber:    wallet.caseNumber,
      fieldName,
      oldValue
    });

    await bot.answerCallbackQuery(query.id, { text: `Editing ${fieldLabel}…` });
    await bot.sendMessage(
      chatId,
      `✏️ Enter new value for ${fieldLabel} (Case #${wallet.caseNumber}):\n\nCurrent: ${fmt(oldValue)}\n\nFor TOKENS and LINKS, send comma-separated Base58 addresses.\nSend /canceledit to cancel.`
    );
    return true;
  }

  /**
   * handle: premium:confirm:<subtype>:<key>
   */
  async function handlePremiumConfirm(query, parts) {
    const subtype    = parts[2];
    const confirmKey = parts.slice(3).join(':');

    if (subtype === 'add') {
      const pendingData = pendingPremiumData.get(confirmKey);
      if (!pendingData) {
        return bot.answerCallbackQuery(query.id, {
          text: '❌ Confirmation expired. Please click [📝 Add Premium Data] again.'
        });
      }
      pendingPremiumData.delete(confirmKey);

      const wallet = await Wallet.findById(pendingData.walletId).select('+premiumForensics');
      if (!wallet) {
        return bot.answerCallbackQuery(query.id, { text: '❌ Wallet not found.' });
      }

      const { parsed } = pendingData;
      const existing = wallet.premiumForensics ? wallet.premiumForensics.toObject() : {};
      const update = { updatedAt: new Date() };
      const fieldsChanged = [];
      const before = {};
      const after  = {};

      if (parsed.addLiquidityValue !== undefined)   { before.addLiquidityValue   = existing.addLiquidityValue   ?? null; after.addLiquidityValue   = parsed.addLiquidityValue;   update.addLiquidityValue   = parsed.addLiquidityValue;   fieldsChanged.push('addLiquidityValue'); }
      if (parsed.removeLiquidityValue !== undefined) { before.removeLiquidityValue = existing.removeLiquidityValue ?? null; after.removeLiquidityValue = parsed.removeLiquidityValue; update.removeLiquidityValue = parsed.removeLiquidityValue; fieldsChanged.push('removeLiquidityValue'); }
      if (parsed.walletFunding !== undefined)        { before.walletFunding        = existing.walletFunding        ?? null; after.walletFunding        = parsed.walletFunding;        update.walletFunding        = parsed.walletFunding;        fieldsChanged.push('walletFunding'); }
      if (parsed.tokensCreated !== undefined)        { before.tokensCreated        = existing.tokensCreated        ?? [];   after.tokensCreated        = parsed.tokensCreated;        update.tokensCreated        = parsed.tokensCreated;        fieldsChanged.push('tokensCreated'); }
      if (parsed.forensicNotes !== undefined)        { before.forensicNotes        = existing.forensicNotes        ?? null; after.forensicNotes        = parsed.forensicNotes;        update.forensicNotes        = parsed.forensicNotes;        fieldsChanged.push('forensicNotes'); }
      if (parsed.crossProjectLinks !== undefined)    { before.crossProjectLinks    = existing.crossProjectLinks    ?? [];   after.crossProjectLinks    = parsed.crossProjectLinks;    update.crossProjectLinks    = parsed.crossProjectLinks;    fieldsChanged.push('crossProjectLinks'); }

      // SECURITY: Sanitize update object to prevent prototype pollution via Object.assign
      wallet.set('premiumForensics', Object.assign({}, existing, stripDangerousKeys(update)));
      await wallet.save();

      writeAuditLog({
        timestamp:  new Date().toISOString(),
        action:     'premium_update',
        walletAddress: wallet.walletAddress,
        caseNumber: wallet.caseNumber,
        changedBy:  { source: 'telegram', identifier: `chat.id:${query.from.id}` },
        fieldsChanged,
        before,
        after
      });

      await bot.answerCallbackQuery(query.id, { text: '✅ Saved!' });
      await bot.sendMessage(
        chatId,
        `✅ Premium forensics saved for Case #${wallet.caseNumber}.\nFields updated: ${fieldsChanged.join(', ') || 'none'}`
      );
      return true;
    }

    if (subtype === 'edit') {
      const confirmData = pendingEditConfirm.get(confirmKey);
      if (!confirmData) {
        return bot.answerCallbackQuery(query.id, {
          text: '❌ Confirmation expired. Use /edit_premium to start again.'
        });
      }
      pendingEditConfirm.delete(confirmKey);

      if (!checkAdminEditRateLimit(String(chatId))) {
        await bot.answerCallbackQuery(query.id, { text: '🚫 Rate limit reached.' });
        await bot.sendMessage(chatId, `🚫 Rate limit reached: max ${EDIT_RATE_LIMIT} edits per hour per admin. Please wait before making more changes.`);
        return true;
      }

      const wallet = await Wallet.findById(confirmData.walletId).select('+premiumForensics');
      if (!wallet) {
        return bot.answerCallbackQuery(query.id, { text: '❌ Wallet not found.' });
      }
      if (wallet.status !== 'verified') {
        return bot.answerCallbackQuery(query.id, { text: '❌ Wallet is no longer verified.' });
      }

      const beforeValues = {};
      const afterValues  = {};
      const update       = { updatedAt: new Date() };

      beforeValues[confirmData.fieldName] = confirmData.oldValue;
      afterValues[confirmData.fieldName]  = confirmData.newValue;
      update[confirmData.fieldName]       = confirmData.newValue;

      wallet.set('premiumForensics', Object.assign(
        wallet.premiumForensics ? wallet.premiumForensics.toObject() : {},
        stripDangerousKeys(update)
      ));
      await wallet.save();

      writeAuditLog({
        timestamp:     new Date().toISOString(),
        action:        'premium_update',
        walletAddress: wallet.walletAddress,
        caseNumber:    wallet.caseNumber,
        changedBy:     { source: 'telegram', identifier: `chat.id:${query.from.id}` },
        fieldsChanged: [confirmData.fieldName],
        before:        beforeValues,
        after:         afterValues
      });

      await bot.answerCallbackQuery(query.id, { text: '✅ Updated!' });
      await bot.sendMessage(
        chatId,
        `✅ ${CAMEL_TO_KEY[confirmData.fieldName] || confirmData.fieldName} updated for Case #${wallet.caseNumber}.`
      );
      return true;
    }

    if (subtype === 'bulk') {
      const bulkData = pendingBulkEdit.get(confirmKey);
      if (!bulkData) {
        return bot.answerCallbackQuery(query.id, {
          text: '❌ Confirmation expired. Use /edit_premium and send NEW_VALUES: ... again.'
        });
      }
      pendingBulkEdit.delete(confirmKey);

      if (!checkAdminEditRateLimit(String(chatId))) {
        await bot.answerCallbackQuery(query.id, { text: '🚫 Rate limit reached.' });
        await bot.sendMessage(chatId, `🚫 Rate limit reached: max ${EDIT_RATE_LIMIT} edits per hour per admin.`);
        return true;
      }

      const wallet = await Wallet.findById(bulkData.walletId).select('+premiumForensics');
      if (!wallet) {
        return bot.answerCallbackQuery(query.id, { text: '❌ Wallet not found.' });
      }
      if (wallet.status !== 'verified') {
        return bot.answerCallbackQuery(query.id, { text: '❌ Wallet is no longer verified.' });
      }

      const { parsed, currentData } = bulkData;
      const update        = { updatedAt: new Date() };
      const fieldsChanged = [];
      const beforeValues  = {};
      const afterValues   = {};

      for (const camelField of Object.keys(CAMEL_TO_KEY)) {
        if (parsed[camelField] !== undefined) {
          update[camelField]       = parsed[camelField];
          beforeValues[camelField] = currentData[camelField];
          afterValues[camelField]  = parsed[camelField];
          fieldsChanged.push(camelField);
        }
      }

      wallet.set('premiumForensics', Object.assign(
        wallet.premiumForensics ? wallet.premiumForensics.toObject() : {},
        stripDangerousKeys(update)
      ));
      await wallet.save();

      writeAuditLog({
        timestamp:     new Date().toISOString(),
        action:        'premium_update',
        walletAddress: wallet.walletAddress,
        caseNumber:    wallet.caseNumber,
        changedBy:     { source: 'telegram', identifier: `chat.id:${query.from.id}` },
        fieldsChanged,
        before:        beforeValues,
        after:         afterValues
      });

      await bot.answerCallbackQuery(query.id, { text: '✅ Saved!' });
      await bot.sendMessage(
        chatId,
        `✅ Bulk premium update saved for Case #${wallet.caseNumber}.\nFields updated: ${fieldsChanged.join(', ') || 'none'}`
      );
      return true;
    }

    return false;
  }

  /**
   * handle: premium:delete:<confirmKey>
   */
  async function handlePremiumDelete(query, parts) {
    const confirmKey = parts.slice(2).join(':');
    const pending    = pendingDelete.get(confirmKey);

    if (!pending) {
      await bot.answerCallbackQuery(query.id, { text: '❌ Delete request expired or not found.' });
      return true;
    }

    pendingDelete.delete(confirmKey);

    const { walletId, walletAddress, caseNumber, premiumSnapshot } = pending;

    const wallet = await Wallet.findById(walletId).select('+premiumForensics');
    if (!wallet) {
      await bot.answerCallbackQuery(query.id, { text: '❌ Wallet not found.' });
      return true;
    }

    if (wallet.status !== 'verified') {
      await bot.answerCallbackQuery(query.id, { text: '❌ Wallet is no longer verified.' });
      return true;
    }

    if (wallet.premiumForensics) {
      for (const field of PREMIUM_WORKFLOW_FIELDS) {
        wallet.premiumForensics[field] = undefined;
      }
      // BUG-007: Also clear updatedAt to avoid stale metadata
      wallet.premiumForensics.updatedAt = undefined;
    }
    await wallet.save();

    // BUG-001: writeAuditLog is fire-and-forget (callback-based), do not await
    writeAuditLog({
      action:        'premium_delete',
      walletAddress,
      caseNumber,
      changedBy:     { source: 'telegram', identifier: String(query.from?.id || 'unknown') },
      fieldsChanged: Object.keys(premiumSnapshot).filter(k => premiumSnapshot[k] !== undefined),
      before:        premiumSnapshot,
      after:         {},
      ipHash:        null
    });

    await bot.answerCallbackQuery(query.id, { text: '🗑️ Deleted.' });
    await bot.sendMessage(
      chatId,
      `🗑️ Premium data deleted for Case #${caseNumber}\n(${walletAddress})`
    );
    return true;
  }

  /**
   * handle: cancel:<subtype>:<key>
   */
  async function handleCancel(query, parts) {
    const subtype    = parts[1];
    const confirmKey = parts.slice(2).join(':');

    if (subtype === 'add') {
      pendingPremiumData.delete(confirmKey);
      await bot.answerCallbackQuery(query.id, { text: 'Cancelled.' });
      await bot.sendMessage(chatId, '❌ Premium data entry cancelled.');
      return true;
    }

    if (subtype === 'edit') {
      pendingEditConfirm.delete(confirmKey);
      await bot.answerCallbackQuery(query.id, { text: 'Cancelled.' });
      await bot.sendMessage(chatId, '❌ Field edit cancelled.');
      return true;
    }

    if (subtype === 'bulk') {
      pendingBulkEdit.delete(confirmKey);
      await bot.answerCallbackQuery(query.id, { text: 'Cancelled.' });
      await bot.sendMessage(chatId, '❌ Bulk edit cancelled.');
      return true;
    }

    if (subtype === 'delete') {
      pendingDelete.delete(confirmKey);
      await bot.answerCallbackQuery(query.id, { text: 'Cancelled.' });
      await bot.sendMessage(chatId, '❌ Premium data deletion cancelled.');
      return true;
    }

    return false;
  }

  /**
   * Route a Telegram callback_query to the correct handler.
   */
  async function routeCallback(query) {
    const data  = query.data || '';
    const parts = data.split(':');

    if (data.startsWith(CALLBACK.PREMIUM_CONFIRM)) return handlePremiumConfirm(query, parts);
    if (data.startsWith(CALLBACK.PREMIUM_ADD))     return handlePremiumAdd(query, parts);
    if (data.startsWith(CALLBACK.PREMIUM_EDIT))    return handlePremiumEdit(query, parts);
    if (data.startsWith(CALLBACK.PREMIUM_DELETE))  return handlePremiumDelete(query, parts);
    if (data.startsWith(CALLBACK.VERIFY))          return handleVerify(query, parts);
    if (data.startsWith(CALLBACK.CANCEL))          return handleCancel(query, parts);
    if (data.startsWith('review:'))                return handleReview(query, parts);
    if (data.startsWith('reject:'))                return handleReject(query, parts);
    if (data.startsWith('setpremium:'))            return handleSetPremium(query, parts);

    return false;
  }

  return { routeCallback };
};
