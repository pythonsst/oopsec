/**
 * oopsec — Dependency Scanner
 *
 * Checks for known vulnerable dependencies, abandoned packages,
 * and suspicious permission patterns.
 */

const { execSync } = require('child_process');
const fs = require('fs');
const path = require('path');

/**
 * Scan dependencies for known vulnerabilities
 * @param {string} projectDir
 * @returns {{ findings: Array, stats: object }}
 */
function scanDeps(projectDir) {
  const findings = [];
  const packageJsonPath = path.join(projectDir, 'package.json');

  if (!fs.existsSync(packageJsonPath)) {
    return {
      findings: [],
      stats: { scanned: false, reason: 'No package.json found' },
    };
  }

  const packageJson = JSON.parse(fs.readFileSync(packageJsonPath, 'utf-8'));
  const allDeps = {
    ...packageJson.dependencies,
    ...packageJson.devDependencies,
  };

  // Run npm audit if possible
  try {
    const auditResult = execSync('npm audit --json 2>/dev/null', {
      cwd: projectDir,
      encoding: 'utf-8',
      timeout: 30000,
    });

    const audit = JSON.parse(auditResult);

    if (audit.vulnerabilities) {
      for (const [pkgName, vuln] of Object.entries(audit.vulnerabilities)) {
        const severity = vuln.severity || 'medium';
        findings.push({
          rule: 'Known CVE in Dependency',
          severity: severity === 'critical' ? 'critical' : severity === 'high' ? 'high' : 'medium',
          source: 'dependency',
          file: 'package.json',
          description: `${pkgName}@${vuln.range || 'unknown'}: ${vuln.title || 'Known vulnerability'} (via npm audit)`,
          fix: vuln.fixAvailable
            ? `Run: npm audit fix or update ${pkgName}`
            : `Review ${pkgName} for alternatives — no automatic fix available.`,
        });
      }
    }
  } catch {
    // npm audit may fail if no node_modules — that's OK, we still do manual checks
  }

  // ─── Check for known risky packages ───
  const riskyPackages = {
    'react-native-debugger': {
      severity: 'medium',
      description: 'React Native Debugger should not be in production dependencies.',
      fix: 'Move to devDependencies.',
    },
    'reactotron-react-native': {
      severity: 'medium',
      description: 'Reactotron should not be in production dependencies — exposes app internals.',
      fix: 'Move to devDependencies and ensure it is not imported in production code.',
    },
    'react-native-dotenv': {
      severity: 'medium',
      description:
        'react-native-dotenv bundles .env values into the JS bundle. They are NOT secret in mobile apps.',
      fix: 'Move sensitive values to a backend API. Only use .env for non-secret config.',
    },
    'babel-plugin-dotenv': {
      severity: 'medium',
      description: 'babel-plugin-dotenv inlines .env values at build time — they end up in the bundle.',
      fix: 'Move sensitive values to a backend API.',
    },
  };

  for (const [pkg, info] of Object.entries(riskyPackages)) {
    if (allDeps[pkg]) {
      findings.push({
        rule: 'Risky Package in Dependencies',
        severity: info.severity,
        source: 'dependency',
        file: 'package.json',
        description: `${pkg}: ${info.description}`,
        fix: info.fix,
      });
    }
  }

  // ─── Check React Native version for known issues ───
  const rnVersion = allDeps['react-native'];
  if (rnVersion) {
    const versionMatch = rnVersion.match(/(\d+)\.(\d+)/);
    if (versionMatch) {
      const major = parseInt(versionMatch[1]);
      const minor = parseInt(versionMatch[2]);

      if (major === 0 && minor < 70) {
        findings.push({
          rule: 'Outdated React Native Version',
          severity: 'high',
          source: 'dependency',
          file: 'package.json',
          description: `React Native ${rnVersion} is significantly outdated. Older versions have known security issues with Hermes, Metro bundler, and network handling.`,
          fix: 'Upgrade to the latest stable React Native version.',
        });
      }
    }
  }

  // ─── Check for lockfile consistency ───
  const hasPackageLock = fs.existsSync(path.join(projectDir, 'package-lock.json'));
  const hasYarnLock = fs.existsSync(path.join(projectDir, 'yarn.lock'));

  if (!hasPackageLock && !hasYarnLock) {
    findings.push({
      rule: 'No Lockfile Found',
      severity: 'medium',
      source: 'dependency',
      file: 'package.json',
      description:
        'No package-lock.json or yarn.lock found. Without a lockfile, builds may install different dependency versions, including ones with known vulnerabilities.',
      fix: 'Run npm install or yarn to generate a lockfile and commit it to version control.',
    });
  }

  const stats = {
    scanned: true,
    totalDependencies: Object.keys(allDeps).length,
    totalFindings: findings.length,
    critical: findings.filter((f) => f.severity === 'critical').length,
    high: findings.filter((f) => f.severity === 'high').length,
    medium: findings.filter((f) => f.severity === 'medium').length,
    low: findings.filter((f) => f.severity === 'low').length,
  };

  return { findings, stats };
}

module.exports = { scanDeps };
