/**
 * oopsec — Log Scanner
 *
 * Detects console.log and other logging statements that may leak
 * sensitive information in production builds.
 */

const fs = require('fs');
const path = require('path');

const IGNORED_DIRS = [
  'node_modules', '.git', 'build', 'dist', '__tests__',
  'coverage', '.expo', 'android/build', 'ios/build', 'ios/Pods',
];

const SCAN_EXTENSIONS = ['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'];

const LOG_PATTERNS = [
  {
    name: 'Console Log in Production Code',
    severity: 'low',
    regex: /console\s*\.\s*log\s*\(/g,
    description:
      'console.log found. On Android, these appear in logcat and are readable by other apps and anyone with USB access.',
  },
  {
    name: 'Console Log with Sensitive Data',
    severity: 'high',
    regex: /console\s*\.\s*(?:log|warn|error|info|debug)\s*\([^)]*(?:token|password|secret|key|auth|session|jwt|credential|apiKey|api_key|bearer|cookie|ssn|credit)[^)]*\)/gi,
    description:
      'Logging statement references sensitive data. This data appears in system logs and is accessible to attackers.',
    fix: 'Remove logging of sensitive data. Use a production-safe logger that strips sensitive fields.',
  },
  {
    name: 'Console Log Logging Full Request/Response',
    severity: 'medium',
    regex: /console\s*\.\s*(?:log|warn|error|info|debug)\s*\([^)]*(?:response|request|req\.body|res\.data|headers)[^)]*\)/gi,
    description:
      'Logging full HTTP requests/responses may expose headers, tokens, and user data.',
    fix: 'Log only non-sensitive fields from requests and responses.',
  },
  {
    name: 'Console Log Logging User Data',
    severity: 'medium',
    regex: /console\s*\.\s*(?:log|warn|error|info|debug)\s*\([^)]*(?:user|email|phone|address|name|profile)[^)]*\)/gi,
    description:
      'Logging user PII (personal identifiable information) may violate privacy regulations.',
    fix: 'Remove PII from log statements or mask/redact sensitive fields.',
  },
];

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
 * Scan project files for logging issues
 * @param {string} projectDir
 * @returns {{ findings: Array, stats: object }}
 */
function scanLogs(projectDir) {
  const files = getFiles(projectDir);
  const findings = [];
  let totalLogStatements = 0;

  for (const filePath of files) {
    const content = fs.readFileSync(filePath, 'utf-8');
    const relativePath = path.relative(projectDir, filePath);

    for (const pattern of LOG_PATTERNS) {
      pattern.regex.lastIndex = 0;
      let match;

      while ((match = pattern.regex.exec(content)) !== null) {
        totalLogStatements++;
        const beforeMatch = content.substring(0, match.index);
        const lineNumber = beforeMatch.split('\n').length;

        findings.push({
          rule: pattern.name,
          severity: pattern.severity,
          source: 'log-scan',
          file: relativePath,
          line: lineNumber,
          description: pattern.description,
          fix: pattern.fix || 'Remove console.log statements from production code.',
        });
      }
    }
  }

  // Check for babel-plugin-transform-remove-console
  const packageJsonPath = path.join(projectDir, 'package.json');
  const babelConfigPath = path.join(projectDir, 'babel.config.js');

  let hasLogRemovalPlugin = false;

  if (fs.existsSync(babelConfigPath)) {
    const babelContent = fs.readFileSync(babelConfigPath, 'utf-8');
    hasLogRemovalPlugin = babelContent.includes('transform-remove-console');
  }

  if (!hasLogRemovalPlugin && totalLogStatements > 0) {
    findings.push({
      rule: 'No Console Log Removal Plugin',
      severity: 'medium',
      source: 'log-scan',
      file: 'babel.config.js',
      description:
        `Found ${totalLogStatements} log statements but no babel-plugin-transform-remove-console configured. All logs will appear in production.`,
      fix: 'Install babel-plugin-transform-remove-console and add it to your Babel config for production builds.',
    });
  }

  const stats = {
    scanned: true,
    filesScanned: files.length,
    totalLogStatements,
    totalFindings: findings.length,
    critical: findings.filter((f) => f.severity === 'critical').length,
    high: findings.filter((f) => f.severity === 'high').length,
    medium: findings.filter((f) => f.severity === 'medium').length,
    low: findings.filter((f) => f.severity === 'low').length,
  };

  return { findings, stats };
}

module.exports = { scanLogs };
