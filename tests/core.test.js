const { describe, it } = require('node:test');
const assert = require('node:assert');
const path = require('path');
const fs = require('fs');
const os = require('os');
const { audit } = require('../packages/core/index');

describe('Core Audit Engine', () => {
  it('should return a valid report structure', async () => {
    const report = await audit({
      projectDir: path.join(__dirname, 'fixtures', 'empty-project'),
      scanners: ['source'],
    });

    assert.ok(report.timestamp, 'Report should have timestamp');
    assert.ok(report.findings !== undefined, 'Report should have findings array');
    assert.ok(report.stats, 'Report should have stats');
    assert.ok(typeof report.score === 'number', 'Report should have a numeric score');
  });

  it('should detect secrets in a test project', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'oopsec-test-'));
    const srcDir = path.join(tmpDir, 'src');
    fs.mkdirSync(srcDir, { recursive: true });

    // Create a file with a fake Firebase key
    fs.writeFileSync(
      path.join(srcDir, 'config.js'),
      'const FIREBASE_KEY = "AIzaSyA1234567890abcdefghijklmnopqrstuv";\n'
    );

    const report = await audit({
      projectDir: tmpDir,
      scanners: ['source'],
    });

    assert.ok(report.findings.length > 0, 'Should find at least one issue');
    assert.ok(
      report.findings.some((f) => f.rule === 'Firebase API Key'),
      'Should detect Firebase API key'
    );

    // Cleanup
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('should calculate score correctly', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'oopsec-test-'));
    const srcDir = path.join(tmpDir, 'src');
    fs.mkdirSync(srcDir, { recursive: true });

    // Create file with critical secret
    fs.writeFileSync(
      path.join(srcDir, 'keys.js'),
      'const key = "sk_live_' + 'a1b2c3d4e5f6g7h8i9j0k1l2' + '";\n'
    );

    const report = await audit({
      projectDir: tmpDir,
      scanners: ['source'],
    });

    assert.ok(report.score < 100, 'Score should be less than 100 with findings');

    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('should return score 100 for clean project', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'oopsec-test-'));
    const srcDir = path.join(tmpDir, 'src');
    fs.mkdirSync(srcDir, { recursive: true });

    // Create a clean file with no secrets
    fs.writeFileSync(
      path.join(srcDir, 'app.js'),
      'const greeting = "Hello World";\n'
    );

    const report = await audit({
      projectDir: tmpDir,
      scanners: ['source'],
    });

    assert.strictEqual(report.score, 100, 'Clean project should score 100');
    assert.strictEqual(report.findings.length, 0, 'Clean project should have no findings');

    fs.rmSync(tmpDir, { recursive: true, force: true });
  });
});
