/**
 * oopsec — Bundle Scanner
 *
 * Scans the extracted JS bundle from an APK — this is what hackers actually see.
 * If a secret is found here, it's 100% exposed to the world.
 */

const fs = require('fs');
const { SECRET_PATTERNS } = require('../rules/secret-patterns');
const { RN_PATTERNS } = require('../rules/rn-patterns');

/**
 * Scan a JS bundle file for secrets and vulnerabilities
 * @param {string} bundlePath - Path to the extracted JS bundle
 * @returns {{ findings: Array, stats: object }}
 */
function scanBundle(bundlePath) {
  if (!fs.existsSync(bundlePath)) {
    return {
      findings: [],
      stats: { scanned: false, reason: 'Bundle file not found' },
    };
  }

  const content = fs.readFileSync(bundlePath, 'utf-8');
  const findings = [];

  const allPatterns = [
    ...SECRET_PATTERNS.map((p) => ({ ...p, source: 'secret' })),
    ...RN_PATTERNS.map((p) => ({ ...p, source: 'rn-specific' })),
  ];

  for (const pattern of allPatterns) {
    // Reset regex lastIndex
    pattern.regex.lastIndex = 0;
    let match;

    while ((match = pattern.regex.exec(content)) !== null) {
      // Get surrounding context (50 chars before and after)
      const start = Math.max(0, match.index - 50);
      const end = Math.min(content.length, match.index + match[0].length + 50);
      const context = content.substring(start, end);

      // Mask the actual secret value for safe display
      const matchedValue = match[0];
      const maskedValue =
        matchedValue.length > 8
          ? matchedValue.substring(0, 4) + '****' + matchedValue.substring(matchedValue.length - 4)
          : '****';

      findings.push({
        rule: pattern.name,
        severity: pattern.severity,
        source: 'apk-bundle',
        description: pattern.description,
        fix: pattern.fix || null,
        match: maskedValue,
        context: context.replace(/\n/g, ' ').trim(),
        confirmed: true, // Found in bundle = 100% exposed
      });
    }
  }

  const stats = {
    scanned: true,
    bundleSizeBytes: content.length,
    bundleSizeMB: (content.length / (1024 * 1024)).toFixed(2),
    totalFindings: findings.length,
    critical: findings.filter((f) => f.severity === 'critical').length,
    high: findings.filter((f) => f.severity === 'high').length,
    medium: findings.filter((f) => f.severity === 'medium').length,
    low: findings.filter((f) => f.severity === 'low').length,
  };

  return { findings, stats };
}

module.exports = { scanBundle };
