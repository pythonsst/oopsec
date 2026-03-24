/**
 * oopsec — React Native specific vulnerability patterns
 *
 * These detect RN-specific security issues that generic tools miss.
 */

const RN_PATTERNS = [
  // ─── AsyncStorage Misuse ───
  {
    name: 'Sensitive Data in AsyncStorage',
    severity: 'high',
    regex: /AsyncStorage\s*\.\s*setItem\s*\(\s*['"](?:token|auth|password|secret|session|jwt|api_key|apiKey|accessToken|refreshToken|credit_card|ssn)['"]/gi,
    description:
      'AsyncStorage is unencrypted. Sensitive data like tokens and passwords should use react-native-keychain or expo-secure-store instead.',
    fix: 'Use `react-native-keychain` or `expo-secure-store` for sensitive data storage.',
  },

  // ─── Insecure HTTP ───
  {
    name: 'Cleartext HTTP URL',
    severity: 'high',
    regex: /['"`]http:\/\/(?!localhost|127\.0\.0\.1|10\.|192\.168\.|0\.0\.0\.0)[^'"`\s]+['"`]/g,
    description:
      'HTTP URL detected (not HTTPS). Data sent over HTTP can be intercepted by anyone on the network.',
    fix: 'Change all API URLs to use HTTPS.',
  },

  // ─── Deep Link Vulnerabilities ───
  {
    name: 'Unvalidated Deep Link Handler',
    severity: 'medium',
    regex: /Linking\s*\.\s*addEventListener\s*\(\s*['"]url['"]/g,
    description:
      'Deep link handler detected. If URLs are not validated, attackers can craft malicious links to trigger unintended actions.',
    fix: 'Validate and sanitize all incoming deep link URLs before acting on them.',
  },
  {
    name: 'Deep Link URL Parsing Without Validation',
    severity: 'medium',
    regex: /Linking\s*\.\s*getInitialURL\s*\(\s*\)/g,
    description:
      'Initial URL is being read without apparent validation. Malicious apps can send crafted URLs.',
    fix: 'Always validate the scheme, host, and parameters of deep link URLs.',
  },

  // ─── Console.log Leaks ───
  {
    name: 'Console Log with Sensitive Data',
    severity: 'medium',
    regex: /console\s*\.\s*log\s*\([^)]*(?:token|password|secret|key|auth|session|jwt|credential|apiKey|api_key)[^)]*\)/gi,
    description:
      'console.log may leak sensitive data in production. On Android, logcat output is readable by other apps.',
    fix: 'Remove console.log statements with sensitive data, or use a logger that is disabled in production.',
  },

  // ─── WebView Issues ───
  {
    name: 'WebView JavaScript Injection Enabled',
    severity: 'high',
    regex: /javaScriptEnabled\s*[=:]\s*{?\s*true\s*}?/g,
    description:
      'WebView with JavaScript enabled. If loading untrusted URLs, this can lead to XSS and data theft.',
    fix: 'Only enable JavaScript for trusted URLs. Consider using `originWhitelist` to restrict allowed origins.',
  },
  {
    name: 'WebView Loading External URL',
    severity: 'medium',
    regex: /source\s*=\s*\{\s*\{\s*uri\s*:\s*[^}]*(?:http|https):\/\//g,
    description:
      'WebView loading an external URL. Ensure the URL is trusted and uses HTTPS.',
    fix: 'Whitelist allowed domains and always use HTTPS URLs in WebView.',
  },

  // ─── Clipboard Sensitive Data ───
  {
    name: 'Sensitive Data Copied to Clipboard',
    severity: 'medium',
    regex: /Clipboard\s*\.\s*setString\s*\([^)]*(?:token|password|secret|key|auth|session|jwt)[^)]*\)/gi,
    description:
      'Copying sensitive data to clipboard. Other apps can read clipboard contents.',
    fix: 'Avoid copying sensitive data to clipboard. If necessary, clear it after a short timeout.',
  },

  // ─── Realm / SQLite Unencrypted ───
  {
    name: 'Unencrypted Realm Database',
    severity: 'high',
    regex: /new\s+Realm\s*\(\s*\{[^}]*(?!encryptionKey)[^}]*\}\s*\)/g,
    description:
      'Realm database opened without encryption. Data is stored in plaintext on the device.',
    fix: 'Use the `encryptionKey` option when opening Realm databases.',
  },
  {
    name: 'SQLite Without Encryption',
    severity: 'high',
    regex: /(?:openDatabase|SQLite\.openDatabase)\s*\([^)]*\)/g,
    description:
      'SQLite database opened without encryption. Consider using SQLCipher for encrypted storage.',
    fix: 'Use `react-native-sqlcipher-storage` or similar encrypted SQLite wrapper.',
  },

  // ─── Disabled SSL Pinning ───
  {
    name: 'SSL Pinning Disabled',
    severity: 'critical',
    regex: /(?:sslPinning|pinning)\s*[:=]\s*(?:false|null|undefined)/gi,
    description:
      'SSL pinning is explicitly disabled. Man-in-the-middle attacks can intercept all network traffic.',
    fix: 'Enable SSL certificate pinning for all API connections.',
  },

  // ─── Biometric Bypass ───
  {
    name: 'Biometric Auth Without Fallback Protection',
    severity: 'medium',
    regex: /(?:TouchID|FaceID|BiometryType)\s*.*\s*(?:fallback|passcode)\s*[:=]\s*true/gi,
    description:
      'Biometric authentication with passcode fallback may weaken security if the device passcode is simple.',
    fix: 'Consider the security implications of fallback authentication methods.',
  },
];

module.exports = { RN_PATTERNS };
