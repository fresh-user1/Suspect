'use strict';

/**
 * Telegram bot message handlers and text command handlers.
 *
 * Registers a single bot.on('message') dispatcher (issue #9) and onText commands.
 * All chatId auth checks use a shared isAdminChat function (issue #8).
 */
const crypto = require('crypto');
const mongoose = require('mongoose');

module.exports = function setupBotWorkflows(deps) {
  const { bot, chatId, Wallet, workflowState, pendingPremiumEntry, pendingFieldEdit, pendingEditConfirm, pendingBulkEdit, pendingPremiumData, pendingDelete, PREMIUM_INPUT_KEYS, PREMIUM_WORKFLOW_FIELDS, WORKFLOW_FIELD_PROMPTS, ARRAY_PREMIUM_FIELDS, parsePremiumInput, validatePremiumFields, buildPremiumPreview, buildBulkDiffPreview, buildDiffPreview, CAMEL_TO_KEY, SENSITIVE_FIELDS, showWorkflowConfirmation, CALLBACK, lookupVerifiedWallet, buildEditCurrentValues, buildDeletePreview, PREMIUM_HELP_TEXT, WALLET_ADDRESS_REGEX } = deps;

  // Fail fast if critical dependencies are missing
  const requiredDeps = ['bot', 'chatId', 'Wallet', 'workflowState', 'validatePremiumFields', 'parsePremiumInput'];
  for (const dep of requiredDeps) {
    if (deps[dep] === undefined) {
      throw new Error(`setupBotWorkflows: missing required dependency "${dep}"`);
    }
  }

  // Shared auth check (issue #8): consolidate all chatId checks
  function isAdminChat(msg) {
    return String(msg.chat.id) === String(chatId);
  }

  // ── Sub-handlers ────────────────────────────────────────────────────────────

  async function handleLegacyForensicInput(msg) {
    const lines = msg.text.split('\n');
    const data = {};

    lines.forEach(line => {
      const colonIndex = line.indexOf(':');
      if (colonIndex === -1) return;
      const key = line.substring(0, colonIndex).trim();
      const value = line.substring(colonIndex + 1).trim();
      if (key && value) data[key] = value;
    });

    // SECURITY: Require a WalletId field to prevent race condition where forensic
    // data could be applied to the wrong wallet via findOne({ status: 'pending' })
    if (!data.WalletId) {
      await bot.sendMessage(chatId,
        '⚠️ Missing WalletId field. Please include WalletId in your forensic input.\n\n' +
        'Format:\nWalletId: <wallet_id>\nLiquidityBefore: ...\nLiquidityAfter: ...\nDrainDurationHours: ...\nDetectedPattern: ...\nWalletFunding: ...'
      );
      return;
    }

    // SECURITY: Validate ObjectId to prevent NoSQL injection
    if (!mongoose.Types.ObjectId.isValid(data.WalletId)) {
      await bot.sendMessage(chatId, '❌ Invalid WalletId format.');
      return;
    }

    // Basic numeric validation for forensic data
    const liquidityBefore = Number(data.LiquidityBefore);
    const liquidityAfter = Number(data.LiquidityAfter);
    const drainDuration = Number(data.DrainDurationHours);
    if (!Number.isFinite(liquidityBefore) || !Number.isFinite(liquidityAfter) || !Number.isFinite(drainDuration)) {
      return; // silently ignore malformed forensic data
    }

    // Validate detectedPattern contains only strings
    const detectedPattern = data.DetectedPattern?.split(',').map(s => s.trim()).filter(Boolean) || [];
    if (!detectedPattern.every(item => typeof item === 'string')) {
      return; // silently ignore malformed pattern data
    }

    // SECURITY: Use findById with explicit WalletId instead of findOne({ status: 'pending' })
    // to prevent TOCTOU race condition where concurrent requests could target wrong wallet
    const wallet = await Wallet.findById(data.WalletId);

    if (!wallet) {
      await bot.sendMessage(chatId, `❌ Wallet not found for ID: ${data.WalletId}`);
      return;
    }

    wallet.forensic = {
      liquidityBefore,
      liquidityAfter,
      drainDurationHours: drainDuration,
      detectedPattern,
      walletFunding: data.WalletFunding
    };

    await wallet.save();

    await bot.sendMessage(chatId,
      `Forensic saved. Klik verify.`,
      {
        reply_markup: {
          inline_keyboard: [[
            { text: '✅ Verify', callback_data: `verify:${wallet._id}` }
          ]]
        }
      }
    );
  }

  const ALLOWED_PREMIUM_KEYS = new Set([
    'AddLiquidityValue', 'RemoveLiquidityValue', 'WalletFunding',
    'TokensCreated', 'ForensicNotes', 'CrossProjectLinks', 'WalletId'
  ]);

  async function handleLegacyPremiumInput(msg) {
    const lines = msg.text.split('\n');
    const data = {};

    lines.forEach(line => {
      const colonIndex = line.indexOf(':');
      if (colonIndex === -1) return;
      const key = line.substring(0, colonIndex).trim();
      const value = line.substring(colonIndex + 1).trim();
      if (key && value && ALLOWED_PREMIUM_KEYS.has(key)) data[key] = value;
    });

    if (!data.WalletId) return;

    // SECURITY: Validate ObjectId format before database query to prevent
    // CastError exceptions and potential injection via malformed IDs
    if (!mongoose.Types.ObjectId.isValid(data.WalletId)) {
      await bot.sendMessage(chatId, `❌ Invalid WalletId format: ${data.WalletId}`);
      return;
    }

    const wallet = await Wallet.findById(data.WalletId);
    if (!wallet) {
      await bot.sendMessage(chatId, `❌ Wallet ID tidak ditemukan: ${data.WalletId}`);
      return;
    }

    // Validate using shared validation logic
    const premiumFields = {
      addLiquidityValue: data.AddLiquidityValue || undefined,
      removeLiquidityValue: data.RemoveLiquidityValue || undefined,
      walletFunding: data.WalletFunding || undefined,
      tokensCreated: data.TokensCreated ? data.TokensCreated.split(',').map(s => s.trim()).filter(Boolean) : undefined,
      forensicNotes: data.ForensicNotes || undefined,
      crossProjectLinks: data.CrossProjectLinks ? data.CrossProjectLinks.split(',').map(s => s.trim()).filter(Boolean) : undefined
    };

    const errors = validatePremiumFields(premiumFields);
    if (errors.length > 0) {
      await bot.sendMessage(chatId, `❌ Validation failed:\n${errors.map(e => '• ' + e).join('\n')}`);
      return;
    }

    wallet.set('premiumForensics', {
      addLiquidityValue: premiumFields.addLiquidityValue || null,
      removeLiquidityValue: premiumFields.removeLiquidityValue || null,
      walletFunding: premiumFields.walletFunding || null,
      tokensCreated: premiumFields.tokensCreated || [],
      forensicNotes: premiumFields.forensicNotes || null,
      crossProjectLinks: premiumFields.crossProjectLinks || [],
      updatedAt: new Date()
    });

    await wallet.save();

    await bot.sendMessage(chatId, `🔐 Premium forensics saved for Case #${wallet.caseNumber}.`);
  }

  async function handleStructuredPremiumInput(msg, pending) {
    const parsed = parsePremiumInput(msg.text);

    const errors = validatePremiumFields(parsed);
    if (errors.length > 0) {
      await bot.sendMessage(
        chatId,
        `❌ Validation failed for Case #${pending.caseNumber}:\n\n${errors.map(e => `• ${e}`).join('\n')}\n\nPlease correct the format and try again. Use /premium_help for guidance.`
      );
      return;
    }

    const confirmKey = crypto.randomBytes(8).toString('hex');
    pendingPremiumData.set(confirmKey, {
      walletId:      pending.walletId,
      walletAddress: pending.walletAddress,
      caseNumber:    pending.caseNumber,
      parsed
    });

    pendingPremiumEntry.delete(String(msg.chat.id));

    const preview = buildPremiumPreview(pending.caseNumber, pending.walletAddress, parsed);
    await bot.sendMessage(chatId, preview, {
      reply_markup: {
        inline_keyboard: [[
          { text: '✅ Confirm', callback_data: `premium:confirm:add:${confirmKey}` },
          { text: '❌ Cancel',  callback_data: `cancel:add:${confirmKey}` }
        ]]
      }
    });
  }

  async function handleWorkflowStep(msg, state) {
    const adminChatId = String(msg.chat.id);
    const text = msg.text.trim();

    try {
      if (text === '/skip') {
        const currentIndex = PREMIUM_WORKFLOW_FIELDS.indexOf(state.currentField);
        const nextIndex    = currentIndex + 1;

        if (nextIndex >= PREMIUM_WORKFLOW_FIELDS.length) {
          workflowState.clear(adminChatId);
          await showWorkflowConfirmation(adminChatId, state);
        } else {
          const nextField = PREMIUM_WORKFLOW_FIELDS[nextIndex];
          workflowState.set(adminChatId, Object.assign({}, state, { currentField: nextField }));
          await bot.sendMessage(chatId, WORKFLOW_FIELD_PROMPTS[nextField]);
        }
        return;
      }

      if (text.startsWith('/')) return;

      const { currentField } = state;
      let parsedValue;
      if (ARRAY_PREMIUM_FIELDS.has(currentField)) {
        parsedValue = text.split(',').map(s => s.trim()).filter(Boolean);
      } else {
        parsedValue = text;
      }

      const errors = validatePremiumFields({ [currentField]: parsedValue });
      if (errors.length > 0) {
        await bot.sendMessage(
          chatId,
          `❌ Invalid value:\n\n${errors.map(e => `• ${e}`).join('\n')}\n\nPlease try again or send /skip to leave blank.`
        );
        return;
      }

      const collectedData = Object.assign({}, state.collectedData, { [currentField]: parsedValue });
      const currentIndex  = PREMIUM_WORKFLOW_FIELDS.indexOf(currentField);
      const nextIndex     = currentIndex + 1;

      if (nextIndex >= PREMIUM_WORKFLOW_FIELDS.length) {
        workflowState.clear(adminChatId);
        await showWorkflowConfirmation(adminChatId, Object.assign({}, state, { collectedData }));
      } else {
        const nextField = PREMIUM_WORKFLOW_FIELDS[nextIndex];
        workflowState.set(adminChatId, Object.assign({}, state, { currentField: nextField, collectedData }));
        await bot.sendMessage(chatId, WORKFLOW_FIELD_PROMPTS[nextField]);
      }
    } catch (err) {
      console.error('[bot] premium_add workflow error:', err);
      workflowState.clear(adminChatId);
      try {
        await bot.sendMessage(chatId, '❌ An error occurred during premium data entry. The workflow has been reset. Please try again.');
      } catch (_) { /* ignore secondary failure */ }
    }
  }

  async function handleFieldEditInput(msg) {
    const pending = pendingFieldEdit.get(String(msg.chat.id));
    if (!pending) return;

    const { fieldName, oldValue, walletId, walletAddress, caseNumber } = pending;
    pendingFieldEdit.delete(String(msg.chat.id));

    const fieldLabel = CAMEL_TO_KEY[fieldName] || fieldName;

    let newValue;
    if (ARRAY_PREMIUM_FIELDS.has(fieldName)) {
      newValue = msg.text.split(',').map(s => s.trim()).filter(Boolean);
    } else {
      newValue = msg.text.trim();
    }

    const errors = validatePremiumFields({ [fieldName]: newValue });
    if (errors.length > 0) {
      await bot.sendMessage(
        chatId,
        `❌ Invalid value for ${fieldLabel}:\n\n${errors.map(e => `• ${e}`).join('\n')}\n\nPlease use /edit_premium to try again. Use /premium_help for field rules.`
      );
      return;
    }

    const isSensitive = SENSITIVE_FIELDS.has(fieldName);
    const confirmKey  = crypto.randomBytes(8).toString('hex');
    pendingEditConfirm.set(confirmKey, {
      walletId,
      walletAddress,
      caseNumber,
      fieldName,
      oldValue,
      newValue
    });

    const preview = buildDiffPreview(caseNumber, fieldLabel, oldValue, newValue, isSensitive);
    await bot.sendMessage(chatId, preview, {
      reply_markup: {
        inline_keyboard: [[
          { text: '✅ Confirm', callback_data: `premium:confirm:edit:${confirmKey}` },
          { text: '❌ Cancel',  callback_data: `cancel:edit:${confirmKey}` }
        ]]
      }
    });
  }

  async function handleBulkNewValues(msg) {
    const content = msg.text.slice('NEW_VALUES:'.length).trim();
    if (!content) {
      await bot.sendMessage(
        chatId,
        '❌ No values provided after NEW_VALUES:.\n\nFormat:\nNEW_VALUES:\nADD_LIQ: 45.2 SOL\nFUNDING: Mixer (Tornado)'
      );
      return;
    }

    const lines         = content.split('\n');
    const firstLine     = lines[0].trim();
    const fieldContent  = lines.slice(1).join('\n');

    let wallet;
    if (/^\d+$/.test(firstLine)) {
      wallet = await Wallet.findOne({ caseNumber: parseInt(firstLine, 10), status: 'verified' }).select('+premiumForensics');
    } else if (WALLET_ADDRESS_REGEX.test(firstLine)) {
      wallet = await Wallet.findOne({ walletAddress: firstLine, status: 'verified' }).select('+premiumForensics');
    } else {
      await bot.sendMessage(
        chatId,
        '❌ First line of NEW_VALUES: must be a case number or wallet address.\n\nFormat:\nNEW_VALUES: [caseNumber or walletAddress]\nADD_LIQ: 45.2 SOL\nFUNDING: Mixer (Tornado)'
      );
      return;
    }

    if (!wallet) {
      await bot.sendMessage(chatId, '❌ No verified wallet found for that identifier.');
      return;
    }

    if (!fieldContent.trim()) {
      await bot.sendMessage(chatId, '❌ No field values found after the case identifier. Use /premium_help for format.');
      return;
    }

    const parsed = parsePremiumInput(fieldContent);
    const errors = validatePremiumFields(parsed);
    if (errors.length > 0) {
      await bot.sendMessage(
        chatId,
        `❌ Validation failed:\n\n${errors.map(e => `• ${e}`).join('\n')}\n\nUse /premium_help for field format.`
      );
      return;
    }

    if (Object.keys(parsed).length === 0) {
      await bot.sendMessage(chatId, '❌ No recognised fields found. Use /premium_help for the correct format.');
      return;
    }

    const currentData = wallet.premiumForensics ? wallet.premiumForensics.toObject() : {};
    const preview     = buildBulkDiffPreview(wallet.caseNumber, wallet.walletAddress, currentData, parsed);
    const confirmKey  = crypto.randomBytes(8).toString('hex');

    pendingBulkEdit.set(confirmKey, {
      walletId:      wallet._id,
      walletAddress: wallet.walletAddress,
      caseNumber:    wallet.caseNumber,
      currentData,
      parsed
    });

    await bot.sendMessage(chatId, preview, {
      reply_markup: {
        inline_keyboard: [[
          { text: '✅ Confirm All', callback_data: `premium:confirm:bulk:${confirmKey}` },
          { text: '❌ Cancel',      callback_data: `cancel:bulk:${confirmKey}` }
        ]]
      }
    });
  }

  // ── Single message dispatcher (issue #9, BUG-003: top-level try/catch) ─────
  bot.on('message', async (msg) => {
    try {
      if (!isAdminChat(msg)) return;
      if (!msg.text) return;

      const text = msg.text.trim();

      // Priority 1: Active workflow (premium_add multi-step)
      const state = workflowState.get(String(msg.chat.id));
      if (state && state.workflow === 'premium_add') {
        if (text === '/cancel') return; // handled by onText
        await handleWorkflowStep(msg, state);
        return;
      }

      // Priority 2: Pending field edit
      if (pendingFieldEdit.get(String(msg.chat.id)) && !text.startsWith('/')) {
        await handleFieldEditInput(msg);
        return;
      }

      // Priority 3: NEW_VALUES: format
      if (text.startsWith('NEW_VALUES:')) {
        await handleBulkNewValues(msg);
        return;
      }

      // Priority 4: Structured premium format (after pendingPremiumEntry is active)
      const pending = pendingPremiumEntry.get(String(msg.chat.id));
      if (pending) {
        const hasFormatKey = Object.keys(PREMIUM_INPUT_KEYS).some(k => msg.text.includes(k + ':'));
        if (hasFormatKey) {
          await handleStructuredPremiumInput(msg, pending);
          return;
        }
      }

      // Priority 5: Legacy format detection
      if (msg.text.includes('AddLiquidityValue') && msg.text.includes('WalletId')) {
        await handleLegacyPremiumInput(msg);
        return;
      }

      if (msg.text.includes('LiquidityBefore')) {
        await handleLegacyForensicInput(msg);
        return;
      }
    } catch (err) {
      console.error('[bot] message dispatcher error:', err);
    }
  });

  // ── onText command handlers ─────────────────────────────────────────────────

  bot.onText(/\/premium_help/, async (msg) => {
    if (!isAdminChat(msg)) return;
    await bot.sendMessage(chatId, PREMIUM_HELP_TEXT);
  });

  bot.onText(/\/edit_premium(?:\s+(.+))?/, async (msg, match) => {
    if (!isAdminChat(msg)) return;

    const query = match[1]?.trim();
    if (!query) {
      await bot.sendMessage(
        chatId,
        'Usage: /edit_premium [caseNumber] or [walletAddress]\n\nExample:\n  /edit_premium 42\n  /edit_premium So11111111111111111111111111111111111111112'
      );
      return;
    }

    let wallet;
    if (/^\d+$/.test(query)) {
      wallet = await Wallet.findOne({ caseNumber: parseInt(query, 10), status: 'verified' }).select('+premiumForensics');
    } else if (WALLET_ADDRESS_REGEX.test(query)) {
      wallet = await Wallet.findOne({ walletAddress: query, status: 'verified' }).select('+premiumForensics');
    } else {
      await bot.sendMessage(chatId, '❌ Invalid input. Provide a numeric case number or a valid Solana wallet address.');
      return;
    }

    if (!wallet) {
      await bot.sendMessage(chatId, '❌ No verified wallet found for that case number or address.');
      return;
    }

    const currentData = wallet.premiumForensics ? wallet.premiumForensics.toObject() : {};
    const editText    = buildEditCurrentValues(wallet.caseNumber, wallet.walletAddress, currentData);

    await bot.sendMessage(chatId, editText, {
      reply_markup: {
        inline_keyboard: [
          [
            { text: '✏️ ADD_LIQ', callback_data: `premium:edit:addLiquidityValue:${wallet._id}` },
            { text: '✏️ REM_LIQ', callback_data: `premium:edit:removeLiquidityValue:${wallet._id}` }
          ],
          [
            { text: '✏️ FUNDING', callback_data: `premium:edit:walletFunding:${wallet._id}` },
            { text: '✏️ TOKENS',  callback_data: `premium:edit:tokensCreated:${wallet._id}` }
          ],
          [
            { text: '✏️ NOTES',  callback_data: `premium:edit:forensicNotes:${wallet._id}` },
            { text: '✏️ LINKS',  callback_data: `premium:edit:crossProjectLinks:${wallet._id}` }
          ]
        ]
      }
    });
  });

  bot.onText(/\/add_premium(?:\s+(.+))?/, async (msg, match) => {
    if (!isAdminChat(msg)) return;

    const query = match[1]?.trim();
    if (!query) {
      await bot.sendMessage(
        chatId,
        'Usage: /add_premium [caseNumber] or [walletAddress]\n\nExample:\n  /add_premium 42\n  /add_premium So11111111111111111111111111111111111111112'
      );
      return;
    }

    const { wallet, error } = await lookupVerifiedWallet(query, false);
    if (error) {
      await bot.sendMessage(chatId, error);
      return;
    }

    const adminChatId = String(msg.chat.id);

    const existing = workflowState.get(adminChatId);
    if (existing) {
      await bot.sendMessage(
        chatId,
        `⚠️ You already have an active premium data entry in progress (Case #${existing.caseNumber}).\n\n` +
        `Send /cancel to discard it, then try again.`
      );
      return;
    }

    workflowState.set(adminChatId, {
      workflow:      'premium_add',
      walletId:      wallet._id,
      walletAddress: wallet.walletAddress,
      caseNumber:    wallet.caseNumber,
      currentField:  PREMIUM_WORKFLOW_FIELDS[0],
      collectedData: {}
    });

    await bot.sendMessage(
      chatId,
      `📝 Premium data entry for Case #${wallet.caseNumber}\n(${wallet.walletAddress})\n\n` +
      `Answer each prompt in sequence.\nSend /skip to leave a field blank.\nSend /cancel to abort.\n\n` +
      WORKFLOW_FIELD_PROMPTS[PREMIUM_WORKFLOW_FIELDS[0]]
    );
  });

  bot.onText(/\/delete_premium(?:\s+(.+))?/, async (msg, match) => {
    if (!isAdminChat(msg)) return;

    const query = match[1]?.trim();
    if (!query) {
      await bot.sendMessage(
        chatId,
        'Usage: /delete_premium [caseNumber] or [walletAddress]\n\nExample:\n  /delete_premium 42\n  /delete_premium So11111111111111111111111111111111111111112'
      );
      return;
    }

    const { wallet, error } = await lookupVerifiedWallet(query, true);
    if (error) {
      await bot.sendMessage(chatId, error);
      return;
    }

    const currentData = wallet.premiumForensics ? wallet.premiumForensics.toObject() : {};
    const confirmKey  = crypto.randomBytes(8).toString('hex');

    pendingDelete.set(confirmKey, {
      walletId:         wallet._id,
      walletAddress:    wallet.walletAddress,
      caseNumber:       wallet.caseNumber,
      premiumSnapshot:  currentData
    });
    const preview = buildDeletePreview(wallet.caseNumber, wallet.walletAddress, currentData);
    await bot.sendMessage(chatId, preview, {
      reply_markup: {
        inline_keyboard: [[
          { text: '🗑️ Delete', callback_data: `${CALLBACK.PREMIUM_DELETE}${confirmKey}` },
          { text: '❌ Cancel', callback_data: `cancel:delete:${confirmKey}` }
        ]]
      }
    });
  });

  bot.onText(/^\/cancel$/, async (msg) => {
    if (!isAdminChat(msg)) return;
    const adminChatId = String(msg.chat.id);
    const state = workflowState.get(adminChatId);
    if (state) {
      workflowState.clear(adminChatId);
      await bot.sendMessage(chatId, '❌ Premium data workflow cancelled.');
    } else {
      await bot.sendMessage(chatId, 'No active workflow to cancel. Use /canceledit to cancel a field-edit prompt.');
    }
  });

  bot.onText(/\/canceledit/, async (msg) => {
    if (!isAdminChat(msg)) return;
    const pending = pendingFieldEdit.get(String(msg.chat.id));
    if (pending) {
      pendingFieldEdit.delete(String(msg.chat.id));
      await bot.sendMessage(chatId, '❌ Field edit cancelled.');
    } else {
      await bot.sendMessage(chatId, 'No active field edit to cancel.');
    }
  });
};
