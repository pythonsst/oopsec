/**
 * oopsec — Core Engine
 *
 * Orchestrates all scanners and produces a unified audit report.
 */

const { scanSource } = require('./scanners/source-scanner');
const { scanConfig } = require('./scanners/config-scanner');
const { scanLogs } = require('./scanners/log-scanner');
const { scanDeps } = require('./scanners/dep-scanner');
const { extractAPK, cleanup } = require('./scanners/apk-extractor');
const { scanBundle } = require('./scanners/bundle-scanner');

/**
 * Run a full security audit on a React Native project
 *
 * @param {object} options
 * @param {string} options.projectDir - Path to the RN project root
 * @param {string} [options.apkPath] - Optional path to an APK file
 * @param {string[]} [options.scanners] - Which scanners to run (default: all)
 * @param {boolean} [options.verbose] - Show detailed output
 * @returns {object} Full audit report
 */
async function audit(options = {}) {
  const {
    projectDir = process.cwd(),
    apkPath = null,
    scanners = ['source', 'config', 'logs', 'deps', 'apk'],
    verbose = false,
  } = options;

  const report = {
    timestamp: new Date().toISOString(),
    projectDir,
    apkPath,
    findings: [],
    stats: {
      totalFindings: 0,
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
    },
    scannerResults: {},
    score: 100,
  };

  // ─── Source Scanner ───
  if (scanners.includes('source')) {
    const result = scanSource(projectDir);
    report.scannerResults.source = result.stats;
    report.findings.push(...result.findings);
  }

  // ─── Config Scanner ───
  if (scanners.includes('config')) {
    const result = scanConfig(projectDir);
    report.scannerResults.config = result.stats;
    report.findings.push(...result.findings);
  }

  // ─── Log Scanner ───
  if (scanners.includes('logs')) {
    const result = scanLogs(projectDir);
    report.scannerResults.logs = result.stats;
    report.findings.push(...result.findings);
  }

  // ─── Dependency Scanner ───
  if (scanners.includes('deps')) {
    const result = scanDeps(projectDir);
    report.scannerResults.deps = result.stats;
    report.findings.push(...result.findings);
  }

  // ─── APK Scanner ───
  if (scanners.includes('apk') && apkPath) {
    let tempDir = null;
    try {
      const extracted = extractAPK(apkPath);
      tempDir = extracted.tempDir;

      report.scannerResults.apk = {
        ...extracted.metadata,
        hasBundle: extracted.hasBundle,
        hasSourceMap: extracted.hasSourceMap,
      };

      // Source map in APK is an automatic critical finding
      if (extracted.hasSourceMap) {
        report.findings.push({
          rule: 'Source Map in APK',
          severity: 'critical',
          source: 'apk-bundle',
          description:
            'Source map file found inside the APK! This exposes your ENTIRE source code — every file, every comment, every variable name — to anyone who downloads your app.',
          fix: 'Disable source maps in your Metro/Hermes build config for release builds.',
          confirmed: true,
        });
      }

      if (extracted.hasBundle) {
        const bundleResult = scanBundle(extracted.bundlePath);
        report.scannerResults.bundle = bundleResult.stats;
        report.findings.push(...bundleResult.findings);

        // Cross-reference: mark source findings as confirmed if also in bundle
        const bundleRules = new Set(
          bundleResult.findings.map((f) => f.rule + ':' + f.match)
        );
        for (const finding of report.findings) {
          if (
            finding.source === 'source-code' &&
            bundleRules.has(finding.rule + ':' + finding.match)
          ) {
            finding.confirmed = true;
            finding.confirmedInBundle = true;
          }
        }
      }
    } catch (err) {
      report.scannerResults.apk = { error: err.message };
    } finally {
      if (tempDir) cleanup(tempDir);
    }
  }

  // ─── Calculate totals and score ───
  report.stats.totalFindings = report.findings.length;
  report.stats.critical = report.findings.filter((f) => f.severity === 'critical').length;
  report.stats.high = report.findings.filter((f) => f.severity === 'high').length;
  report.stats.medium = report.findings.filter((f) => f.severity === 'medium').length;
  report.stats.low = report.findings.filter((f) => f.severity === 'low').length;

  // Score calculation: start at 100, deduct points per finding
  const deductions = { critical: 20, high: 10, medium: 5, low: 2 };
  for (const finding of report.findings) {
    report.score -= deductions[finding.severity] || 0;
    // Confirmed findings (in APK bundle) double the deduction
    if (finding.confirmed) {
      report.score -= deductions[finding.severity] || 0;
    }
  }
  report.score = Math.max(0, report.score);

  return report;
}

module.exports = { audit };
