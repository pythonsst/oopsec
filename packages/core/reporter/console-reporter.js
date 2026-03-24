/**
 * oopsec — Console Reporter
 *
 * Formats and displays audit results in the terminal with
 * colors, severity indicators, and a security score.
 */

const chalk = require('chalk');

const SEVERITY_ICONS = {
  critical: chalk.red.bold('  CRITICAL'),
  high: chalk.redBright('  HIGH    '),
  medium: chalk.yellow('  MEDIUM  '),
  low: chalk.gray('  LOW     '),
};

const SEVERITY_COLORS = {
  critical: chalk.red,
  high: chalk.redBright,
  medium: chalk.yellow,
  low: chalk.gray,
};

/**
 * Print the full audit report to the console
 * @param {object} report - The audit report from core/index.js
 */
function printReport(report) {
  console.log('');
  console.log(chalk.bold.white('  oopsec') + chalk.gray(' — security audit report'));
  console.log(chalk.gray('  ─'.repeat(30)));
  console.log('');

  // ─── Findings by severity ───
  const severityOrder = ['critical', 'high', 'medium', 'low'];

  for (const severity of severityOrder) {
    const findings = report.findings.filter((f) => f.severity === severity);
    if (findings.length === 0) continue;

    for (const finding of findings) {
      const icon = SEVERITY_ICONS[severity];
      const color = SEVERITY_COLORS[severity];
      const confirmed = finding.confirmed ? chalk.red(' [CONFIRMED IN APK]') : '';

      console.log(`${icon}  ${chalk.white.bold(finding.rule)}${confirmed}`);

      if (finding.file) {
        const location = finding.line
          ? `${finding.file}:${finding.line}`
          : finding.file;
        console.log(chalk.gray(`             ${location}`));
      }

      console.log(chalk.gray(`             ${finding.description}`));

      if (finding.fix) {
        console.log(chalk.cyan(`             Fix: ${finding.fix}`));
      }

      if (finding.match) {
        console.log(chalk.gray(`             Match: ${finding.match}`));
      }

      console.log('');
    }
  }

  // ─── Passed checks ───
  const passedScanners = [];
  if (report.scannerResults.source?.scanned && report.scannerResults.source?.totalFindings === 0) {
    passedScanners.push('Source code secrets');
  }
  if (report.scannerResults.config?.scanned && report.scannerResults.config?.totalFindings === 0) {
    passedScanners.push('Build configuration');
  }
  if (report.scannerResults.logs?.scanned && report.scannerResults.logs?.totalFindings === 0) {
    passedScanners.push('Log statements');
  }
  if (report.scannerResults.deps?.scanned && report.scannerResults.deps?.totalFindings === 0) {
    passedScanners.push('Dependencies');
  }

  if (passedScanners.length > 0) {
    for (const scanner of passedScanners) {
      console.log(chalk.green(`  PASSED    ${scanner}`));
    }
    console.log('');
  }

  // ─── APK info ───
  if (report.scannerResults.apk && !report.scannerResults.apk.error) {
    console.log(chalk.gray('  ─'.repeat(30)));
    console.log(chalk.bold('  APK Analysis'));
    console.log(chalk.gray(`  Size: ${report.scannerResults.apk.apkSizeMB} MB`));
    console.log(chalk.gray(`  Files extracted: ${report.scannerResults.apk.extractedFiles?.length || 0}`));
    if (report.scannerResults.bundle) {
      console.log(chalk.gray(`  JS Bundle: ${report.scannerResults.bundle.bundleSizeMB} MB`));
    }
    console.log('');
  }

  // ─── Summary ───
  console.log(chalk.gray('  ─'.repeat(30)));
  console.log('');

  const scoreColor =
    report.score >= 80
      ? chalk.green
      : report.score >= 50
        ? chalk.yellow
        : chalk.red;

  console.log(
    `  ${chalk.bold('Score:')} ${scoreColor.bold(report.score + '/100')} ${getScoreEmoji(report.score)}`
  );
  console.log('');

  if (report.stats.critical > 0) {
    console.log(chalk.red.bold(`  ${report.stats.critical} Critical`));
  }
  if (report.stats.high > 0) {
    console.log(chalk.redBright(`  ${report.stats.high} High`));
  }
  if (report.stats.medium > 0) {
    console.log(chalk.yellow(`  ${report.stats.medium} Medium`));
  }
  if (report.stats.low > 0) {
    console.log(chalk.gray(`  ${report.stats.low} Low`));
  }

  if (report.stats.totalFindings === 0) {
    console.log(chalk.green.bold('  No security issues found!'));
  }

  console.log('');

  // ─── Verdict ───
  if (report.stats.critical > 0) {
    console.log(
      chalk.red.bold('  Your app has critical security issues that must be fixed before shipping.')
    );
  } else if (report.stats.high > 0) {
    console.log(
      chalk.yellow.bold('  Your app has high severity issues. Review and fix before release.')
    );
  } else if (report.stats.medium > 0) {
    console.log(
      chalk.yellow('  Some improvements recommended. Your app is mostly secure.')
    );
  } else {
    console.log(chalk.green.bold('  Your app looks secure. Ship it!'));
  }

  console.log('');
}

function getScoreEmoji(score) {
  if (score >= 90) return '';
  if (score >= 70) return '';
  if (score >= 50) return '';
  return '';
}

/**
 * Print a JSON report (for CI/CD pipelines)
 * @param {object} report
 */
function printJSON(report) {
  console.log(JSON.stringify(report, null, 2));
}

module.exports = { printReport, printJSON };
