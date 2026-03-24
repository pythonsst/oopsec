/**
 * oopsec — Config Scanner
 *
 * Scans AndroidManifest.xml, Info.plist, and other config files
 * for insecure build settings.
 */

const fs = require('fs');
const path = require('path');

/**
 * Scan Android and iOS config files for security issues
 * @param {string} projectDir - Root directory of the RN project
 * @returns {{ findings: Array, stats: object }}
 */
function scanConfig(projectDir) {
  const findings = [];

  // ─── Android checks ───
  scanAndroidManifest(projectDir, findings);
  scanAndroidGradle(projectDir, findings);
  scanNetworkSecurityConfig(projectDir, findings);

  // ─── iOS checks ───
  scanInfoPlist(projectDir, findings);

  // ─── .env file checks ───
  scanEnvFiles(projectDir, findings);

  const stats = {
    scanned: true,
    totalFindings: findings.length,
    critical: findings.filter((f) => f.severity === 'critical').length,
    high: findings.filter((f) => f.severity === 'high').length,
    medium: findings.filter((f) => f.severity === 'medium').length,
    low: findings.filter((f) => f.severity === 'low').length,
  };

  return { findings, stats };
}

function scanAndroidManifest(projectDir, findings) {
  const manifestPaths = [
    path.join(projectDir, 'android/app/src/main/AndroidManifest.xml'),
    path.join(projectDir, 'android/AndroidManifest.xml'),
  ];

  for (const manifestPath of manifestPaths) {
    if (!fs.existsSync(manifestPath)) continue;

    const content = fs.readFileSync(manifestPath, 'utf-8');

    // allowBackup=true
    if (/android:allowBackup\s*=\s*["']true["']/i.test(content)) {
      findings.push({
        rule: 'Android Backup Enabled',
        severity: 'high',
        source: 'config',
        file: path.relative(projectDir, manifestPath),
        description:
          'android:allowBackup="true" allows anyone with USB access to extract all app data including databases, shared preferences, and files.',
        fix: 'Set android:allowBackup="false" in AndroidManifest.xml.',
      });
    }

    // debuggable=true
    if (/android:debuggable\s*=\s*["']true["']/i.test(content)) {
      findings.push({
        rule: 'Android Debuggable Enabled',
        severity: 'critical',
        source: 'config',
        file: path.relative(projectDir, manifestPath),
        description:
          'android:debuggable="true" allows attaching a debugger to the app, inspecting memory, and bypassing security checks.',
        fix: 'Remove android:debuggable or set to false. This should never be true in release builds.',
      });
    }

    // usesCleartextTraffic=true
    if (/android:usesCleartextTraffic\s*=\s*["']true["']/i.test(content)) {
      findings.push({
        rule: 'Android Cleartext Traffic Allowed',
        severity: 'high',
        source: 'config',
        file: path.relative(projectDir, manifestPath),
        description:
          'usesCleartextTraffic="true" allows unencrypted HTTP traffic. All data can be intercepted on the network.',
        fix: 'Set android:usesCleartextTraffic="false" and use HTTPS for all connections.',
      });
    }

    // Exported activities without permissions
    const exportedPattern = /android:exported\s*=\s*["']true["'][^>]*(?!android:permission)/gi;
    if (exportedPattern.test(content)) {
      findings.push({
        rule: 'Exported Component Without Permission',
        severity: 'medium',
        source: 'config',
        file: path.relative(projectDir, manifestPath),
        description:
          'Exported activities/services without permission requirements can be accessed by other apps.',
        fix: 'Add android:permission to exported components or set android:exported="false".',
      });
    }

    break; // Only scan first found manifest
  }
}

function scanAndroidGradle(projectDir, findings) {
  const gradlePath = path.join(projectDir, 'android/app/build.gradle');
  if (!fs.existsSync(gradlePath)) return;

  const content = fs.readFileSync(gradlePath, 'utf-8');

  // ProGuard/R8 disabled
  if (/minifyEnabled\s+false/i.test(content)) {
    findings.push({
      rule: 'Code Minification Disabled',
      severity: 'medium',
      source: 'config',
      file: 'android/app/build.gradle',
      description:
        'minifyEnabled is false — native code is not obfuscated, making reverse engineering easier.',
      fix: 'Set minifyEnabled true in the release buildType.',
    });
  }

  // Signing config with hardcoded passwords
  if (/storePassword\s+['"][^'"]+['"]/i.test(content)) {
    findings.push({
      rule: 'Hardcoded Keystore Password',
      severity: 'high',
      source: 'config',
      file: 'android/app/build.gradle',
      description: 'Keystore password is hardcoded in build.gradle instead of using environment variables.',
      fix: 'Move keystore passwords to local.properties or environment variables.',
    });
  }
}

function scanNetworkSecurityConfig(projectDir, findings) {
  const configPath = path.join(
    projectDir,
    'android/app/src/main/res/xml/network_security_config.xml'
  );
  if (!fs.existsSync(configPath)) return;

  const content = fs.readFileSync(configPath, 'utf-8');

  if (/cleartextTrafficPermitted\s*=\s*["']true["']/i.test(content)) {
    findings.push({
      rule: 'Network Security Config Allows Cleartext',
      severity: 'high',
      source: 'config',
      file: 'android/app/src/main/res/xml/network_security_config.xml',
      description: 'Network security config explicitly allows cleartext (HTTP) traffic.',
      fix: 'Set cleartextTrafficPermitted="false" or remove the cleartext permission.',
    });
  }

  if (/<trust-anchors>[\s\S]*?<certificates\s+src\s*=\s*["']user["']/i.test(content)) {
    findings.push({
      rule: 'User Certificates Trusted',
      severity: 'high',
      source: 'config',
      file: 'android/app/src/main/res/xml/network_security_config.xml',
      description:
        'App trusts user-installed certificates. This allows easy man-in-the-middle attacks with tools like Burp Suite.',
      fix: 'Remove user certificate trust for production builds.',
    });
  }
}

function scanInfoPlist(projectDir, findings) {
  const plistPaths = [
    path.join(projectDir, 'ios', '*/Info.plist'),
  ];

  // Try to find Info.plist by scanning ios directory
  const iosDir = path.join(projectDir, 'ios');
  if (!fs.existsSync(iosDir)) return;

  let plistPath = null;
  try {
    const iosDirs = fs.readdirSync(iosDir);
    for (const dir of iosDirs) {
      const candidate = path.join(iosDir, dir, 'Info.plist');
      if (fs.existsSync(candidate)) {
        plistPath = candidate;
        break;
      }
    }
  } catch {
    return;
  }

  if (!plistPath) return;

  const content = fs.readFileSync(plistPath, 'utf-8');

  // NSAllowsArbitraryLoads
  if (/NSAllowsArbitraryLoads[\s\S]*?<true\s*\/>/i.test(content)) {
    findings.push({
      rule: 'iOS Allows Arbitrary Loads',
      severity: 'high',
      source: 'config',
      file: path.relative(projectDir, plistPath),
      description:
        'NSAllowsArbitraryLoads is true — disables App Transport Security, allowing insecure HTTP connections.',
      fix: 'Set NSAllowsArbitraryLoads to false and configure specific exceptions if needed.',
    });
  }

  // NSExceptionAllowsInsecureHTTPLoads
  if (/NSExceptionAllowsInsecureHTTPLoads[\s\S]*?<true\s*\/>/i.test(content)) {
    findings.push({
      rule: 'iOS Insecure HTTP Exception',
      severity: 'medium',
      source: 'config',
      file: path.relative(projectDir, plistPath),
      description: 'HTTP exceptions configured in ATS — some domains allow insecure connections.',
      fix: 'Review ATS exceptions and ensure only necessary domains have HTTP exceptions.',
    });
  }
}

function scanEnvFiles(projectDir, findings) {
  const envFiles = ['.env', '.env.production', '.env.staging', '.env.local'];

  for (const envFile of envFiles) {
    const envPath = path.join(projectDir, envFile);
    if (!fs.existsSync(envPath)) continue;

    const content = fs.readFileSync(envPath, 'utf-8');
    const lines = content.split('\n');

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i].trim();
      if (!line || line.startsWith('#')) continue;

      const match = line.match(/^([^=]+)=(.+)$/);
      if (!match) continue;

      const key = match[1].trim();
      const value = match[2].trim();

      // Check if this looks like a sensitive value
      const sensitiveKeys = [
        'SECRET', 'KEY', 'TOKEN', 'PASSWORD', 'AUTH', 'PRIVATE',
        'CREDENTIAL', 'API_KEY', 'ACCESS_KEY', 'CLIENT_SECRET',
      ];

      const isSensitive = sensitiveKeys.some((sk) =>
        key.toUpperCase().includes(sk)
      );

      if (isSensitive && value.length > 0) {
        findings.push({
          rule: 'Sensitive Value in .env File',
          severity: 'high',
          source: 'config',
          file: envFile,
          line: i + 1,
          description: `${key} contains a sensitive value. In React Native, .env values get bundled into the JS bundle and are NOT secret.`,
          fix: 'Move sensitive keys to a backend service. The mobile app should never hold secrets directly.',
        });
      }
    }

    // Check if .env is in .gitignore
    const gitignorePath = path.join(projectDir, '.gitignore');
    if (fs.existsSync(gitignorePath)) {
      const gitignore = fs.readFileSync(gitignorePath, 'utf-8');
      if (!gitignore.includes('.env')) {
        findings.push({
          rule: '.env Not in .gitignore',
          severity: 'critical',
          source: 'config',
          file: '.gitignore',
          description:
            '.env file exists but is not listed in .gitignore. Secrets may be committed to version control.',
          fix: 'Add .env* to your .gitignore file immediately.',
        });
      }
    }
  }
}

module.exports = { scanConfig };
