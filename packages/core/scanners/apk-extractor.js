/**
 * oopsec — APK Extractor
 *
 * The killer feature: treats an APK as what it really is — a ZIP file.
 * Extracts the JS bundle and all assets so we can scan what hackers actually see.
 */

const fs = require('fs');
const path = require('path');
const os = require('os');

let AdmZip;
try {
  AdmZip = require('adm-zip');
} catch {
  // Will be handled at runtime
}

/**
 * Extract JS bundle and assets from an APK file
 * @param {string} apkPath - Path to the .apk file
 * @returns {{ bundlePath: string, assetsDir: string, tempDir: string, metadata: object }}
 */
function extractAPK(apkPath) {
  if (!AdmZip) {
    throw new Error(
      'adm-zip is required for APK scanning. Run: npm install adm-zip'
    );
  }

  if (!fs.existsSync(apkPath)) {
    throw new Error(`APK file not found: ${apkPath}`);
  }

  const stat = fs.statSync(apkPath);
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'oopsec-'));

  let zip;
  try {
    zip = new AdmZip(apkPath);
  } catch (err) {
    throw new Error(`Failed to open APK (is it a valid ZIP/APK file?): ${err.message}`);
  }

  const entries = zip.getEntries();

  const metadata = {
    apkPath,
    apkSizeBytes: stat.size,
    apkSizeMB: (stat.size / (1024 * 1024)).toFixed(2),
    totalEntries: entries.length,
    extractedFiles: [],
  };

  // Files we care about
  const targetFiles = [
    'assets/index.android.bundle',       // React Native JS bundle
    'assets/index.android.bundle.map',   // Source map (should NEVER ship)
    'res/xml/network_security_config.xml',
    'AndroidManifest.xml',
    'resources.arsc',
  ];

  // Also grab any .js, .json, .env files
  const interestingExtensions = ['.js', '.json', '.env', '.pem', '.key', '.crt', '.p12'];

  for (const entry of entries) {
    const entryName = entry.entryName;
    const isTarget = targetFiles.some((t) => entryName.includes(t));
    const hasInterestingExt = interestingExtensions.some((ext) =>
      entryName.toLowerCase().endsWith(ext)
    );

    if (isTarget || hasInterestingExt) {
      const outputPath = path.join(tempDir, entryName);
      const outputDir = path.dirname(outputPath);

      if (!fs.existsSync(outputDir)) {
        fs.mkdirSync(outputDir, { recursive: true });
      }

      fs.writeFileSync(outputPath, entry.getData());
      metadata.extractedFiles.push(entryName);
    }
  }

  // Find the main JS bundle
  const bundlePath = path.join(tempDir, 'assets/index.android.bundle');
  const hasBundle = fs.existsSync(bundlePath);

  // Check for source maps (critical finding!)
  const sourceMapPath = path.join(tempDir, 'assets/index.android.bundle.map');
  const hasSourceMap = fs.existsSync(sourceMapPath);

  if (hasSourceMap) {
    metadata.sourceMapFound = true;
    metadata.sourceMapWarning =
      'SOURCE MAP FOUND IN APK! This exposes your entire source code to anyone who downloads the app.';
  }

  return {
    bundlePath: hasBundle ? bundlePath : null,
    assetsDir: path.join(tempDir, 'assets'),
    tempDir,
    metadata,
    hasBundle,
    hasSourceMap,
  };
}

/**
 * Clean up extracted temp files
 * @param {string} tempDir
 */
function cleanup(tempDir) {
  if (tempDir && fs.existsSync(tempDir)) {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
}

module.exports = { extractAPK, cleanup };
