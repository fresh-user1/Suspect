'use strict';

/**
 * sanitize — prototype pollution protection utility
 *
 * Strips dangerous keys (__proto__, constructor, prototype) from objects
 * to prevent prototype pollution attacks when using Object.assign() with
 * user-influenced data.
 */

const DANGEROUS_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

/**
 * Returns a shallow copy of the object with dangerous prototype-polluting
 * keys removed. Does not mutate the input.
 *
 * @param {object} obj - Object to sanitize (typically user-influenced data)
 * @returns {object} Sanitized copy with __proto__, constructor, prototype keys removed
 */
function stripDangerousKeys(obj) {
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return obj;
  const cleaned = {};
  for (const key of Object.keys(obj)) {
    if (!DANGEROUS_KEYS.has(key)) {
      cleaned[key] = obj[key];
    }
  }
  return cleaned;
}

module.exports = { stripDangerousKeys };
