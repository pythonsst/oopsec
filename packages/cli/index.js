#!/usr/bin/env node

/**
 * oopsec — CLI
 *
 * Your app got caught. Security auditor for React Native apps.
 *
 * Usage:
 *   npx oopsec                    Scan current directory
 *   npx oopsec --apk app.apk     Scan an APK file (the killer feature)
 *   npx oopsec --json             Output JSON for CI/CD
 *   npx oopsec --fail-on high     Exit with code 1 if high+ severity found
 */

const { Command } = require('commander');
const chalk = require('chalk');
const ora = require('ora');
const path = require('path');
const { audit } = require('../core/index');
const { printReport, printJSON } = require('../core/reporter/console-reporter');
const pkg = require('../../package.json');

const program = new Command();

program
  .name('oopsec')
  .description(
    'Your app got caught. Security auditor for React Native apps.'
  )
  .version(pkg.version)
  .option('-d, --dir <path>', 'Project directory to scan', process.cwd())
  .option('-a, --apk <path>', 'Path to APK file to scan')
  .option('-j, --json', 'Output results as JSON')
  .option(
    '-f, --fail-on <severity>',
    'Exit with code 1 if findings at this severity or higher (critical, high, medium, low)'
  )
  .option(
    '-s, --scanners <list>',
    'Comma-separated list of scanners to run (source,config,logs,deps,apk)',
    'source,config,logs,deps,apk'
  )
  .option('-v, --verbose', 'Show detailed output')
  .action(async (options) => {
    if (!options.json) {
      console.log('');
      console.log(chalk.red.bold('  oopsec') + chalk.gray(' v' + pkg.version));
      console.log(chalk.white('  Your app got caught.'));
      console.log('');
    }

    const spinner = options.json ? null : ora('Scanning your app for security issues...').start();

    try {
      const report = await audit({
        projectDir: path.resolve(options.dir),
        apkPath: options.apk ? path.resolve(options.apk) : null,
        scanners: options.scanners.split(',').map((s) => s.trim()),
        verbose: options.verbose,
      });

      if (spinner) spinner.stop();

      if (options.json) {
        printJSON(report);
      } else {
        printReport(report);
      }

      // Exit with error code if --fail-on is set
      if (options.failOn) {
        const severityLevels = { critical: 4, high: 3, medium: 2, low: 1 };
        const threshold = severityLevels[options.failOn.toLowerCase()];

        if (!threshold) {
          console.error(
            chalk.red(`Invalid severity: ${options.failOn}. Use: critical, high, medium, low`)
          );
          process.exit(2);
        }

        const hasFailure = report.findings.some(
          (f) => severityLevels[f.severity] >= threshold
        );

        if (hasFailure) {
          process.exit(1);
        }
      }
    } catch (error) {
      if (spinner) spinner.fail('Scan failed');
      console.error(chalk.red(`\n  Error: ${error.message}\n`));
      if (options.verbose) {
        console.error(error.stack);
      }
      process.exit(2);
    }
  });

program.parse();
