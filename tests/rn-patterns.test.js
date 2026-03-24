const { describe, it } = require('node:test');
const assert = require('node:assert');
const { RN_PATTERNS } = require('../packages/core/rules/rn-patterns');

describe('React Native Patterns', () => {
  it('should have patterns defined', () => {
    assert.ok(RN_PATTERNS.length > 0, 'Should have at least one pattern');
  });

  it('should detect AsyncStorage with sensitive keys', () => {
    const pattern = RN_PATTERNS.find((p) => p.name === 'Sensitive Data in AsyncStorage');
    assert.ok(pattern, 'AsyncStorage pattern should exist');

    pattern.regex.lastIndex = 0;
    const match = pattern.regex.exec('AsyncStorage.setItem("token", userToken)');
    assert.ok(match, 'Should match AsyncStorage with token key');
  });

  it('should detect cleartext HTTP URLs', () => {
    const pattern = RN_PATTERNS.find((p) => p.name === 'Cleartext HTTP URL');
    assert.ok(pattern, 'HTTP URL pattern should exist');

    pattern.regex.lastIndex = 0;
    const match = pattern.regex.exec('const API = "http://api.example.com/v1"');
    assert.ok(match, 'Should match HTTP URL');
  });

  it('should NOT flag localhost HTTP URLs', () => {
    const pattern = RN_PATTERNS.find((p) => p.name === 'Cleartext HTTP URL');
    assert.ok(pattern, 'HTTP URL pattern should exist');

    pattern.regex.lastIndex = 0;
    const match = pattern.regex.exec('const API = "http://localhost:3000/api"');
    assert.ok(!match, 'Should NOT match localhost HTTP URL');
  });

  it('should detect console.log with sensitive data', () => {
    const pattern = RN_PATTERNS.find((p) => p.name === 'Console Log with Sensitive Data');
    assert.ok(pattern, 'Console log pattern should exist');

    pattern.regex.lastIndex = 0;
    const match = pattern.regex.exec('console.log("User token:", token)');
    assert.ok(match, 'Should match console.log with token');
  });

  it('should detect WebView JS injection', () => {
    const pattern = RN_PATTERNS.find((p) => p.name === 'WebView JavaScript Injection Enabled');
    assert.ok(pattern, 'WebView pattern should exist');

    pattern.regex.lastIndex = 0;
    const match = pattern.regex.exec('<WebView javaScriptEnabled={true} />');
    assert.ok(match, 'Should match WebView with JS enabled');
  });

  it('every pattern should have required fields', () => {
    for (const pattern of RN_PATTERNS) {
      assert.ok(pattern.name, `Pattern should have a name`);
      assert.ok(pattern.severity, `${pattern.name} should have a severity`);
      assert.ok(pattern.regex, `${pattern.name} should have a regex`);
      assert.ok(pattern.description, `${pattern.name} should have a description`);
      assert.ok(pattern.fix, `${pattern.name} should have a fix recommendation`);
    }
  });
});
