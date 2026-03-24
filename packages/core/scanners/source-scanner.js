/**
 * oopsec — Source Scanner
 *
 * Scans your project source files (JS/TS) for secrets, hardcoded keys,
 * and React Native specific vulnerabilities.
 */

const fs = require('fs');
const path = require('path');
const { SECRET_PATTERNS } = require('../rules/secret-patterns');
const { RN_PATTERNS } = require('../rules/rn-patterns');

const IGNORED_DIRS = [
  'node_modules',
  '.git',
  'build',
  'dist',
  'android/build',
  'ios/build',
  'ios/Pods',
  '.expo',
  '__tests__',
  'coverage',
];

const SCAN_EXTENSIONS = ['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'];

/**
 * Recursively get all scannable files
 */
function getFiles(dir, fileList = []) {
  if (!fs.existsSync(dir)) return fileList;

  const items = fs.readdirSync(dir);
  for (const item of items) {
    const fullPath = path.join(dir, item);

    if (IGNORED_DIRS.includes(item)) continue;

    const stat = fs.statSync(fullPath);
    if (stat.isDirectory()) {
      getFiles(fullPath, fileList);
    } else if (SCAN_EXTENSIONS.includes(path.extname(item).toLowerCase())) {
      fileList.push(fullPath);
    }
  }

  return fileList;
}

/**
 * Scan project source files for secrets and vulnerabilities
 * @param {string} projectDir - Root directory of the RN project
 * @returns {{ findings: Array, stats: object }}
 */
function scanSource(projectDir) {
  const files = getFiles(projectDir);
  const findings = [];
  let totalLines = 0;

  const allPatterns = [
    ...SECRET_PATTERNS.map((p) => ({ ...p, source: 'secret' })),
    ...RN_PATTERNS.map((p) => ({ ...p, source: 'rn-specific' })),
  ];

  for (const filePath of files) {
    const content = fs.readFileSync(filePath, 'utf-8');
    const lines = content.split('\n');
    totalLines += lines.length;
    const relativePath = path.relative(projectDir, filePath);

    for (const pattern of allPatterns) {
      pattern.regex.lastIndex = 0;
      let match;

      while ((match = pattern.regex.exec(content)) !== null) {
        // Find line number
        const beforeMatch = content.substring(0, match.index);
        const lineNumber = beforeMatch.split('\n').length;

        // Mask the value
        const matchedValue = match[0];
        const maskedValue =
          matchedValue.length > 8
            ? matchedValue.substring(0, 4) + '****' + matchedValue.substring(matchedValue.length - 4)
            : '****';

        findings.push({
          rule: pattern.name,
          severity: pattern.severity,
          source: 'source-code',
          file: relativePath,
          line: lineNumber,
          description: pattern.description,
          fix: pattern.fix || null,
          match: maskedValue,
          confirmed: false, // Found in source — needs APK scan to confirm exposure
        });
      }
    }
  }

  const stats = {
    scanned: true,
    filesScanned: files.length,
    totalLines,
    totalFindings: findings.length,
    critical: findings.filter((f) => f.severity === 'critical').length,
    high: findings.filter((f) => f.severity === 'high').length,
    medium: findings.filter((f) => f.severity === 'medium').length,
    low: findings.filter((f) => f.severity === 'low').length,
  };

  return { findings, stats };
}

module.exports = { scanSource };
