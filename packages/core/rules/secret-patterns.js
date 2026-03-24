/**
 * oopsec — Secret detection patterns
 *
 * 30+ regex patterns that detect real API keys, tokens, and secrets.
 * Each pattern has a name, severity, regex, and description.
 */

const SECRET_PATTERNS = [
  // ─── Firebase ───
  {
    name: 'Firebase API Key',
    severity: 'critical',
    regex: /AIza[0-9A-Za-z_-]{35}/g,
    description: 'Google Firebase API key — can access Firebase services, databases, and cloud functions',
  },
  {
    name: 'Firebase Auth Domain',
    severity: 'medium',
    regex: /[a-z0-9-]+\.firebaseapp\.com/g,
    description: 'Firebase project identifier — reveals project name',
  },
  {
    name: 'Firebase Database URL',
    severity: 'high',
    regex: /https:\/\/[a-z0-9-]+\.firebaseio\.com/g,
    description: 'Firebase Realtime Database URL — may allow direct read/write if rules are open',
  },

  // ─── AWS ───
  {
    name: 'AWS Access Key ID',
    severity: 'critical',
    regex: /AKIA[0-9A-Z]{16}/g,
    description: 'AWS Access Key — can access S3, EC2, and any AWS service the key has permissions for',
  },
  {
    name: 'AWS Secret Access Key',
    severity: 'critical',
    regex: /(?:aws_secret_access_key|aws_secret|secret_key)\s*[:=]\s*['"]?([A-Za-z0-9/+=]{40})['"]?/gi,
    description: 'AWS Secret Key — full access to AWS resources when paired with Access Key ID',
  },

  // ─── Stripe ───
  {
    name: 'Stripe Secret Key',
    severity: 'critical',
    regex: /sk_live_[0-9a-zA-Z]{24,}/g,
    description: 'Stripe live secret key — can charge credit cards, access customer data, create refunds',
  },
  {
    name: 'Stripe Publishable Key',
    severity: 'low',
    regex: /pk_live_[0-9a-zA-Z]{24,}/g,
    description: 'Stripe publishable key — limited risk but reveals your Stripe account',
  },
  {
    name: 'Stripe Test Key',
    severity: 'low',
    regex: /[sr]k_test_[0-9a-zA-Z]{24,}/g,
    description: 'Stripe test key — not dangerous but should not be in production builds',
  },

  // ─── Google ───
  {
    name: 'Google OAuth Client ID',
    severity: 'medium',
    regex: /[0-9]+-[a-z0-9]+\.apps\.googleusercontent\.com/g,
    description: 'Google OAuth Client ID — can be used for phishing or impersonation',
  },
  {
    name: 'Google API Key',
    severity: 'high',
    regex: /(?:google_api_key|google_key|gcp_key)\s*[:=]\s*['"]?([A-Za-z0-9_-]{39})['"]?/gi,
    description: 'Google API key — may have access to Maps, Translate, or other billed services',
  },

  // ─── GitHub ───
  {
    name: 'GitHub Personal Access Token',
    severity: 'critical',
    regex: /ghp_[A-Za-z0-9]{36}/g,
    description: 'GitHub PAT — can read/write repos, manage issues, and access org data',
  },
  {
    name: 'GitHub OAuth Token',
    severity: 'critical',
    regex: /gho_[A-Za-z0-9]{36}/g,
    description: 'GitHub OAuth token — grants access to user GitHub data',
  },
  {
    name: 'GitHub Fine-Grained Token',
    severity: 'critical',
    regex: /github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59}/g,
    description: 'GitHub fine-grained personal access token',
  },

  // ─── Slack ───
  {
    name: 'Slack Bot Token',
    severity: 'critical',
    regex: /xoxb-[0-9]{11}-[0-9]{11}-[a-zA-Z0-9]{24}/g,
    description: 'Slack bot token — can post messages, read channels, and access workspace data',
  },
  {
    name: 'Slack Webhook URL',
    severity: 'high',
    regex: /https:\/\/hooks\.slack\.com\/services\/T[a-zA-Z0-9_]+\/B[a-zA-Z0-9_]+\/[a-zA-Z0-9_]+/g,
    description: 'Slack webhook — can post messages to a Slack channel',
  },

  // ─── Twilio ───
  {
    name: 'Twilio Account SID',
    severity: 'high',
    regex: /AC[a-f0-9]{32}/g,
    description: 'Twilio Account SID — identifies your Twilio account',
  },
  {
    name: 'Twilio Auth Token',
    severity: 'critical',
    regex: /(?:twilio_auth_token|TWILIO_AUTH)\s*[:=]\s*['"]?([a-f0-9]{32})['"]?/gi,
    description: 'Twilio Auth Token — can send SMS, make calls, and access call logs',
  },

  // ─── SendGrid ───
  {
    name: 'SendGrid API Key',
    severity: 'critical',
    regex: /SG\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9_-]{43}/g,
    description: 'SendGrid API key — can send emails from your account',
  },

  // ─── PubNub ───
  {
    name: 'PubNub Publish Key',
    severity: 'high',
    regex: /pub-c-[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}/g,
    description: 'PubNub publish key — can send real-time messages to your channels',
  },
  {
    name: 'PubNub Subscribe Key',
    severity: 'high',
    regex: /sub-c-[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}/g,
    description: 'PubNub subscribe key — can read all real-time messages in your channels',
  },

  // ─── Supabase ───
  {
    name: 'Supabase URL',
    severity: 'medium',
    regex: /https:\/\/[a-z0-9]+\.supabase\.co/g,
    description: 'Supabase project URL — reveals your project endpoint',
  },
  {
    name: 'Supabase Service Role Key',
    severity: 'critical',
    regex: /(?:supabase_service_role|SUPABASE_SERVICE)\s*[:=]\s*['"]?(eyJ[a-zA-Z0-9_-]+\.eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+)['"]?/gi,
    description: 'Supabase service role key — bypasses Row Level Security, full database access',
  },

  // ─── Generic Secrets ───
  {
    name: 'Private Key',
    severity: 'critical',
    regex: /-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----/g,
    description: 'Private cryptographic key — can decrypt data, sign tokens, impersonate servers',
  },
  {
    name: 'Hardcoded Password',
    severity: 'high',
    regex: /(?:password|passwd|pwd)\s*[:=]\s*['"][^'"]{8,}['"]/gi,
    description: 'Hardcoded password found in source code',
  },
  {
    name: 'Bearer Token',
    severity: 'high',
    regex: /['"]Bearer\s+[a-zA-Z0-9_\-.]{20,}['"]/g,
    description: 'Hardcoded Bearer token — can access authenticated APIs',
  },
  {
    name: 'JWT Token',
    severity: 'high',
    regex: /eyJ[a-zA-Z0-9_-]{10,}\.eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}/g,
    description: 'JSON Web Token found hardcoded — may contain user identity or session data',
  },
  {
    name: 'Generic API Key Assignment',
    severity: 'medium',
    regex: /(?:api_key|apikey|api_secret|apiSecret|API_KEY)\s*[:=]\s*['"][a-zA-Z0-9_\-]{16,}['"]/gi,
    description: 'Generic API key assignment — review to determine sensitivity',
  },
  {
    name: 'Generic Secret Assignment',
    severity: 'medium',
    regex: /(?:secret|token|auth_token|access_token|SECRET_KEY)\s*[:=]\s*['"][a-zA-Z0-9_\-]{16,}['"]/gi,
    description: 'Generic secret/token assignment — review to determine sensitivity',
  },

  // ─── Expo ───
  {
    name: 'Expo Access Token',
    severity: 'critical',
    regex: /expo_[a-zA-Z0-9]{40,}/g,
    description: 'Expo access token — can publish updates and manage your Expo project',
  },

  // ─── Sentry ───
  {
    name: 'Sentry DSN',
    severity: 'medium',
    regex: /https:\/\/[a-f0-9]{32}@[a-z0-9]+\.ingest\.sentry\.io\/[0-9]+/g,
    description: 'Sentry DSN — can send error reports to your Sentry project',
  },

  // ─── Algolia ───
  {
    name: 'Algolia Admin API Key',
    severity: 'critical',
    regex: /(?:algolia_admin|ALGOLIA_ADMIN_KEY)\s*[:=]\s*['"]?([a-f0-9]{32})['"]?/gi,
    description: 'Algolia admin API key — full access to indexes and search configuration',
  },
];

module.exports = { SECRET_PATTERNS };
