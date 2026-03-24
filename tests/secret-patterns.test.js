const { describe, it } = require('node:test');
const assert = require('node:assert');
const { SECRET_PATTERNS } = require('../packages/core/rules/secret-patterns');

describe('Secret Patterns', () => {
  it('should have patterns defined', () => {
    assert.ok(SECRET_PATTERNS.length > 0, 'Should have at least one pattern');
  });

  it('should detect Firebase API keys', () => {
    const pattern = SECRET_PATTERNS.find((p) => p.name === 'Firebase API Key');
    assert.ok(pattern, 'Firebase pattern should exist');

    pattern.regex.lastIndex = 0;
    const match = pattern.regex.exec('const key = "AIzaSyA1234567890abcdefghijklmnopqrstuv"');
    assert.ok(match, 'Should match Firebase API key');
  });

  it('should detect AWS Access Key IDs', () => {
    const pattern = SECRET_PATTERNS.find((p) => p.name === 'AWS Access Key ID');
    assert.ok(pattern, 'AWS pattern should exist');

    pattern.regex.lastIndex = 0;
    const match = pattern.regex.exec('const aws = "AKIAIOSFODNN7EXAMPLE"');
    assert.ok(match, 'Should match AWS Access Key ID');
  });

  it('should detect Stripe secret keys', () => {
    const pattern = SECRET_PATTERNS.find((p) => p.name === 'Stripe Secret Key');
    assert.ok(pattern, 'Stripe pattern should exist');

    pattern.regex.lastIndex = 0;
    const match = pattern.regex.exec('const stripe = "sk_live_' + 'a1b2c3d4e5f6g7h8i9j0k1l2' + '"');
    assert.ok(match, 'Should match Stripe secret key');
  });

  it('should detect GitHub PATs', () => {
    const pattern = SECRET_PATTERNS.find((p) => p.name === 'GitHub Personal Access Token');
    assert.ok(pattern, 'GitHub PAT pattern should exist');

    pattern.regex.lastIndex = 0;
    const match = pattern.regex.exec('const token = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij"');
    assert.ok(match, 'Should match GitHub PAT');
  });

  it('should detect private keys', () => {
    const pattern = SECRET_PATTERNS.find((p) => p.name === 'Private Key');
    assert.ok(pattern, 'Private key pattern should exist');

    pattern.regex.lastIndex = 0;
    const match = pattern.regex.exec('-----BEGIN RSA PRIVATE KEY-----');
    assert.ok(match, 'Should match private key header');
  });

  it('should detect JWT tokens', () => {
    const pattern = SECRET_PATTERNS.find((p) => p.name === 'JWT Token');
    assert.ok(pattern, 'JWT pattern should exist');

    pattern.regex.lastIndex = 0;
    const match = pattern.regex.exec(
      'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U'
    );
    assert.ok(match, 'Should match JWT token');
  });

  it('every pattern should have required fields', () => {
    for (const pattern of SECRET_PATTERNS) {
      assert.ok(pattern.name, `Pattern should have a name`);
      assert.ok(pattern.severity, `${pattern.name} should have a severity`);
      assert.ok(pattern.regex, `${pattern.name} should have a regex`);
      assert.ok(pattern.description, `${pattern.name} should have a description`);
      assert.ok(
        ['critical', 'high', 'medium', 'low'].includes(pattern.severity),
        `${pattern.name} severity should be valid`
      );
    }
  });
});
