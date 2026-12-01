// Package trie implements Tier 1 of the Crenox detection pipeline:
// an Aho-Corasick automaton for ultra-fast, O(n) multi-pattern matching
// of known secret signatures across arbitrary byte streams.
//
// The automaton is built once at startup from the compiled signature set and
// then reused across all scanned files, making it allocation-free during the
// hot scan path.
package trie

import (
	"regexp"
	"strings"

	"github.com/crenoxhq/crenox/v2/internal/config"
)

// ──────────────────────────────────────────────────────────────────────────────
// Signature catalogue
// ──────────────────────────────────────────────────────────────────────────────

// Signature describes a known secret pattern.
type Signature struct {
	// ID is a unique, machine-readable identifier (e.g. "github-pat").
	ID string

	// Description is a human-readable label shown in the report.
	Description string

	// Prefix is the literal byte sequence that triggers a Tier 1 hit.
	Prefix string

	// Severity is one of "CRITICAL", "HIGH", "MEDIUM", "LOW".
	Severity string

	// Validator is an optional regex to strictly validate the extracted token.
	Validator *regexp.Regexp

	// IsAssignmentOrKeyword is pre-calculated to speed up parsing.
	IsAssignmentOrKeyword bool
}

// BuiltinSignatures is the exhaustive catalogue of known secret prefixes that
// Crenox detects via the Aho-Corasick automaton.
var BuiltinSignatures = []Signature{
	// ── GitHub ────────────────────────────────────────────────────────────────
	{ID: "github-pat-classic", Description: "GitHub Personal Access Token (classic)", Prefix: "ghp_", Severity: "CRITICAL", Validator: regexp.MustCompile(`^ghp_[a-zA-Z0-9]{20,40}$`)},
	{ID: "github-oauth", Description: "GitHub OAuth Token", Prefix: "gho_", Severity: "CRITICAL", Validator: regexp.MustCompile(`^gho_[a-zA-Z0-9]{20,40}$`)},
	{ID: "github-user-to-server", Description: "GitHub User-to-Server Token", Prefix: "ghu_", Severity: "CRITICAL", Validator: regexp.MustCompile(`^ghu_[a-zA-Z0-9]{20,40}$`)},
	{ID: "github-app-install", Description: "GitHub App Installation Token", Prefix: "ghs_", Severity: "CRITICAL", Validator: regexp.MustCompile(`^ghs_[a-zA-Z0-9_]{20,600}$`)},
	{ID: "github-refresh", Description: "GitHub Refresh Token", Prefix: "ghr_", Severity: "CRITICAL", Validator: regexp.MustCompile(`^ghr_[a-zA-Z0-9]{20,40}$`)},
	{ID: "github-pat-fine", Description: "GitHub Fine-grained PAT", Prefix: "github_pat_", Severity: "CRITICAL", Validator: regexp.MustCompile(`^github_pat_[a-zA-Z0-9_]{20,120}$`)},

	// ── GitLab ────────────────────────────────────────────────────────────────
	{ID: "gitlab-pat", Description: "GitLab Personal Access Token", Prefix: "glpat-", Severity: "CRITICAL"},
	{ID: "gitlab-pipeline", Description: "GitLab Pipeline Trigger Token", Prefix: "glptt-", Severity: "HIGH"},
	{ID: "gitlab-runner", Description: "GitLab Runner Registration Token", Prefix: "GR1348941", Severity: "HIGH"},

	// ── AWS ───────────────────────────────────────────────────────────────────
	{ID: "aws-access-key", Description: "AWS Access Key ID", Prefix: "AKIA", Severity: "CRITICAL", Validator: regexp.MustCompile(`^AKIA[0-9A-Z]{16}$`)},
	{ID: "aws-mfa-key", Description: "AWS MFA Device Serial", Prefix: "ABIA", Severity: "CRITICAL", Validator: regexp.MustCompile(`^ABIA[0-9A-Z]{16}$`)},
	{ID: "aws-sts", Description: "AWS STS Temporary Access Key", Prefix: "ASIA", Severity: "CRITICAL", Validator: regexp.MustCompile(`^ASIA[0-9A-Z]{16}$`)},

	// ── Google Cloud ──────────────────────────────────────────────────────────
	{ID: "gcp-service-account", Description: "GCP Service Account Key (JSON)", Prefix: "\"type\": \"service_account\"", Severity: "CRITICAL"},
	{ID: "gcp-api-key", Description: "Google API Key", Prefix: "AIzaSy", Severity: "HIGH"},
	{ID: "gcp-oauth-client", Description: "Google OAuth Client ID suffix", Prefix: ".apps.googleusercontent.com", Severity: "MEDIUM"},

	// ── Slack ─────────────────────────────────────────────────────────────────
	{ID: "slack-bot-token", Description: "Slack Bot Token", Prefix: "xoxb-", Severity: "CRITICAL"},
	{ID: "slack-user-token", Description: "Slack User Token", Prefix: "xoxp-", Severity: "CRITICAL"},
	{ID: "slack-workspace-token", Description: "Slack Workspace Access Token", Prefix: "xoxa-", Severity: "HIGH"},
	{ID: "slack-refresh-token", Description: "Slack Refresh Token", Prefix: "xoxr-", Severity: "HIGH"},

	// ── Stripe ────────────────────────────────────────────────────────────────
	{ID: "stripe-live-secret", Description: "Stripe Live Secret Key", Prefix: "sk_live_", Severity: "CRITICAL"},
	{ID: "stripe-live-restricted", Description: "Stripe Live Restricted Key", Prefix: "rk_live_", Severity: "CRITICAL"},
	{ID: "stripe-test-secret", Description: "Stripe Test Secret Key", Prefix: "sk_test_", Severity: "LOW"},

	// ── OpenAI ────────────────────────────────────────────────────────────────
	{ID: "openai-key", Description: "OpenAI API Key", Prefix: "sk-", Severity: "HIGH"},
	{ID: "openai-project-key", Description: "OpenAI Project API Key", Prefix: "sk-proj-", Severity: "CRITICAL"},

	// ── Anthropic ─────────────────────────────────────────────────────────────
	{ID: "anthropic-key", Description: "Anthropic API Key", Prefix: "sk-ant-", Severity: "CRITICAL"},

	// ── Twilio ────────────────────────────────────────────────────────────────
	{ID: "twilio-account-sid", Description: "Twilio Account SID", Prefix: "AC", Severity: "MEDIUM", Validator: regexp.MustCompile(`^AC[a-f0-9]{32}$`)},
	{ID: "twilio-auth-token", Description: "Twilio Auth Token prefix", Prefix: "SK", Severity: "MEDIUM", Validator: regexp.MustCompile(`^SK[a-zA-Z0-9]{32}$`)},

	// ── SendGrid ──────────────────────────────────────────────────────────────
	{ID: "sendgrid-key", Description: "SendGrid API Key", Prefix: "SG.", Severity: "HIGH", Validator: regexp.MustCompile(`^SG\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9_-]{43}$`)},

	{ID: "mailgun-key", Description: "Mailgun API Key", Prefix: "key-", Severity: "MEDIUM", Validator: regexp.MustCompile(`(?i)^key-[0-9a-f]{32}$`)},

	// ── NPM ───────────────────────────────────────────────────────────────────
	// Real npm automation/publish tokens: npm_ followed by 36+ alphanumeric chars.
	// Icon filenames like npm_icon.png, npm_ignored.png are rejected by the short length.
	{ID: "npm-token", Description: "npm Automation/Publish Token", Prefix: "npm_", Severity: "HIGH",
		Validator: regexp.MustCompile(`^npm_[a-zA-Z0-9]{36,}$`)},

	// ── JWT ───────────────────────────────────────────────────────────────────
	// eyJ is the base64url encoding of '{"' — the start of every JWT header.
	// Strict 3-part dot-separated validator prevents false positives.
	{ID: "jwt", Description: "JSON Web Token (JWT)", Prefix: "eyJ", Severity: "HIGH",
		Validator: regexp.MustCompile(`^eyJ[A-Za-z0-9_-]{10,250}\.[A-Za-z0-9_-]{10,500}\.[A-Za-z0-9_-]{10,250}$`)},

	// ── Private Keys ──────────────────────────────────────────────────────────
	{ID: "rsa-private-key", Description: "RSA Private Key (PEM)", Prefix: "-----BEGIN RSA PRIVATE KEY-----", Severity: "CRITICAL"},
	{ID: "ec-private-key", Description: "EC Private Key (PEM)", Prefix: "-----BEGIN EC PRIVATE KEY-----", Severity: "CRITICAL"},
	{ID: "openssh-private-key", Description: "OpenSSH Private Key", Prefix: "-----BEGIN OPENSSH PRIVATE KEY-----", Severity: "CRITICAL"},
	{ID: "pkcs8-private-key", Description: "PKCS#8 Private Key (PEM)", Prefix: "-----BEGIN PRIVATE KEY-----", Severity: "CRITICAL"},
	{ID: "pgp-private-key", Description: "PGP Private Key Block", Prefix: "-----BEGIN PGP PRIVATE KEY BLOCK-----", Severity: "CRITICAL"},
	{ID: "dsa-private-key", Description: "DSA Private Key (PEM)", Prefix: "-----BEGIN DSA PRIVATE KEY-----", Severity: "CRITICAL"},
	{ID: "age-secret-key", Description: "Age Secret Key (age-encryption.org)", Prefix: "AGE-SECRET-KEY-1", Severity: "CRITICAL", Validator: regexp.MustCompile(`(?i)^AGE-SECRET-KEY-1[0-9A-Z]{58}$`)},

	// ── Database Credentials ─────────────────────────────────────────────────
	{ID: "mongodb-dsn", Description: "MongoDB connection string", Prefix: "mongodb+srv://", Severity: "HIGH", Validator: regexp.MustCompile(`(?i)^mongodb\+srv://[^:\s/?#]+:[^@\s/?#]+@`)},
	{ID: "mongodb-dsn-plain", Description: "MongoDB connection string (plain)", Prefix: "mongodb://", Severity: "HIGH", Validator: regexp.MustCompile(`(?i)^mongodb://[^:\s/?#]+:[^@\s/?#]+@`)},

	// ── HashiCorp Vault ───────────────────────────────────────────────────────
	{ID: "vault-token", Description: "HashiCorp Vault Token", Prefix: "hvs.", Severity: "CRITICAL"},
	{ID: "vault-batch-token", Description: "HashiCorp Vault Batch Token", Prefix: "hvb.", Severity: "CRITICAL"},

	// ── Vercel ────────────────────────────────────────────────────────────────
	// Real Vercel API tokens contain lowercase letters.
	// ALL_UPPERCASE variables (e.g. VERCEL_OUTPUT_DIR) are rejected.
	{ID: "vercel-token", Description: "Vercel API Token", Prefix: "vercel_", Severity: "HIGH",
		Validator: regexp.MustCompile(`^vercel_[A-Za-z0-9_-]*[a-z][A-Za-z0-9_-]*$`)},

	// ── Cloudflare ────────────────────────────────────────────────────────────
	// Real Cloudflare API tokens always contain at least one lowercase letter.
	// ALL_UPPERCASE C macros (e.g. IMAGE_GUARD_CF_FUNCTION_TABLE_PRESENT) are rejected.
	{ID: "cloudflare-api-token", Description: "Cloudflare API Token", Prefix: "CF_", Severity: "MEDIUM",
		Validator: regexp.MustCompile(`^CF_[A-Za-z0-9_-]*[a-z][A-Za-z0-9_-]*$`)},

	// ── DigitalOcean ─────────────────────────────────────────────────────────
	{ID: "digitalocean-token", Description: "DigitalOcean Personal Access Token", Prefix: "dop_v1_", Severity: "CRITICAL",
		Validator: regexp.MustCompile(`^dop_v1_[a-fA-F0-9]{64}$`)},

	// ── HuggingFace ──────────────────────────────────────────────────────────
	{ID: "huggingface-token", Description: "HuggingFace API Token", Prefix: "hf_", Severity: "HIGH",
		Validator: regexp.MustCompile(`^hf_[a-zA-Z0-9]{34}$`)},

	// ── Shopify ──────────────────────────────────────────────────────────────
	{ID: "shopify-custom-token", Description: "Shopify Custom App Token", Prefix: "shpca_", Severity: "HIGH",
		Validator: regexp.MustCompile(`^shpca_[a-fA-F0-9]{32}$`)},
	{ID: "shopify-private-token", Description: "Shopify Private App Token", Prefix: "shppa_", Severity: "HIGH",
		Validator: regexp.MustCompile(`^shppa_[a-fA-F0-9]{32}$`)},
	{ID: "shopify-access-token", Description: "Shopify App Access Token", Prefix: "shpat_", Severity: "CRITICAL",
		Validator: regexp.MustCompile(`^shpat_[a-fA-F0-9]{32}$`)},

	// ── WooCommerce ───────────────────────────────────────────────────────────
	{ID: "woocommerce-consumer-key", Description: "WooCommerce REST API Consumer Key", Prefix: "ck_", Severity: "HIGH",
		Validator: regexp.MustCompile(`(?i)^ck_[a-f0-9]{40}$`)},
	{ID: "woocommerce-consumer-secret", Description: "WooCommerce REST API Consumer Secret", Prefix: "cs_", Severity: "CRITICAL",
		Validator: regexp.MustCompile(`(?i)^cs_[a-f0-9]{40}$`)},

	// ── Generic indicators ────────────────────────────────────────────────────
	{ID: "generic-password-key", Description: "Hardcoded password assignment", Prefix: "password", Severity: "MEDIUM"},
	{ID: "generic-pass-key", Description: "Hardcoded password assignment", Prefix: "pass", Severity: "MEDIUM"},
	{ID: "generic-pwd-key", Description: "Hardcoded password assignment", Prefix: "pwd", Severity: "MEDIUM"},
	{ID: "generic-pass-key-snake", Description: "Hardcoded password assignment (snake_case suffix)", Prefix: "_pass", Severity: "MEDIUM"},
	{ID: "generic-pwd-key-snake", Description: "Hardcoded password assignment (snake_case suffix)", Prefix: "_pwd", Severity: "MEDIUM"},
	{ID: "generic-secret-key", Description: "Hardcoded secret assignment", Prefix: "secret", Severity: "MEDIUM"},
	{ID: "generic-api-key", Description: "Hardcoded api_key assignment", Prefix: "api_key", Severity: "MEDIUM"},
	{ID: "generic-token-key", Description: "Hardcoded token assignment", Prefix: "token", Severity: "MEDIUM"},
	{ID: "generic-auth-key", Description: "Hardcoded auth credential assignment", Prefix: "auth", Severity: "MEDIUM"},
	{ID: "bearer-token", Description: "Bearer Authentication Token", Prefix: "Bearer ", Severity: "HIGH"},
	{ID: "npm-auth-token", Description: "npm registry authentication token", Prefix: "_authToken", Severity: "CRITICAL",
		Validator: regexp.MustCompile(`^[A-Za-z0-9+/=_-]{20,}$`)},
	// npm-auth-key matches "_auth" in .npmrc files. Real npm _auth values are
	// pure base64 strings (letters, digits, +, /, =) with NO underscores.
	// Variable names like _AUTH_HIER_FENCE_RE contain underscores and uppercase,
	// so we reject tokens that have underscores OR are all-uppercase identifiers.
	{ID: "npm-auth-key", Description: "npm registry authentication credential", Prefix: "_auth", Severity: "HIGH",
		Validator: regexp.MustCompile(`^[A-Za-z0-9+/=]{8,}={0,2}$`)},

	// ── Heroku ────────────────────────────────────────────────────────────────
	{ID: "heroku-api-key", Description: "Heroku API Key", Prefix: "HEROKU_API_KEY", Severity: "HIGH",
		Validator: regexp.MustCompile(`(?i)^(?:[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}|[a-f0-9]{32})$`)},
	{ID: "heroku-oauth-token", Description: "Heroku OAuth Token", Prefix: "heroku_oauth_token", Severity: "HIGH",
		Validator: regexp.MustCompile(`(?i)^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)},

	// ── GitHub environment tokens ─────────────────────────────────────────────
	// GITHUB_TOKEN matches standalone: export GITHUB_TOKEN="..."
	// _GITHUB_TOKEN matches as a suffix: JEKYLL_GITHUB_TOKEN, CI_GITHUB_TOKEN, etc.
	{ID: "github-env-token", Description: "GitHub Token (via environment variable)", Prefix: "GITHUB_TOKEN", Severity: "CRITICAL",
		Validator: regexp.MustCompile(`(?i)^(?:(?:ghp_|gho_|ghu_|ghs_|ghr_|github_pat_)[a-zA-Z0-9_]{20,}|[a-f0-9]{40})$`)},
	{ID: "github-env-token-suffix", Description: "GitHub Token (env var suffix, e.g. JEKYLL_GITHUB_TOKEN)", Prefix: "_GITHUB_TOKEN", Severity: "HIGH",
		Validator: regexp.MustCompile(`(?i)^(?:(?:ghp_|gho_|ghu_|ghs_|ghr_|github_pat_)[a-zA-Z0-9_]{20,}|[a-f0-9]{40})$`)},

	// ── Framework / Ruby / Rails secret keys ─────────────────────────────────
	{ID: "rails-secret-key-base", Description: "Rails secret_key_base", Prefix: "secret_key_base", Severity: "HIGH",
		Validator: regexp.MustCompile(`(?i)^[a-f0-9]{60,}$`)},
	{ID: "rails-secret-key-base-colon", Description: "Rails secret_key_base (colon assignment)", Prefix: "secret_key_base:", Severity: "HIGH",
		Validator: regexp.MustCompile(`(?i)^[a-f0-9]{60,}$`)},

	// ── Framework specific secret keys ────────────────────────────────────────
	{ID: "django-secret-key", Description: "Django SECRET_KEY assignment", Prefix: "SECRET_KEY =", Severity: "HIGH"},
	{ID: "wordpress-auth-key", Description: "WordPress AUTH_KEY definition", Prefix: "AUTH_KEY", Severity: "HIGH"},
	{ID: "wordpress-secure-auth-key", Description: "WordPress SECURE_AUTH_KEY definition", Prefix: "SECURE_AUTH_KEY", Severity: "HIGH"},
	{ID: "wordpress-logged-in-key", Description: "WordPress LOGGED_IN_KEY definition", Prefix: "LOGGED_IN_KEY", Severity: "HIGH"},
	{ID: "wordpress-nonce-key", Description: "WordPress NONCE_KEY definition", Prefix: "NONCE_KEY", Severity: "HIGH"},
	{ID: "wordpress-auth-salt", Description: "WordPress AUTH_SALT definition", Prefix: "AUTH_SALT", Severity: "HIGH"},
	{ID: "wordpress-secure-auth-salt", Description: "WordPress SECURE_AUTH_SALT definition", Prefix: "SECURE_AUTH_SALT", Severity: "HIGH"},
	{ID: "wordpress-logged-in-salt", Description: "WordPress LOGGED_IN_SALT definition", Prefix: "LOGGED_IN_SALT", Severity: "HIGH"},
	{ID: "wordpress-nonce-salt", Description: "WordPress NONCE_SALT definition", Prefix: "NONCE_SALT", Severity: "HIGH"},

	// ── Certificates / Private Keys ───────────────────────────────────────────
	{ID: "pem-private-key", Description: "PEM Formatted Private Key", Prefix: "-----BEGIN ", Validator: regexp.MustCompile(`(?i)^-----BEGIN [A-Z ]*PRIVATE KEY-----`), Severity: "CRITICAL"},

	// ── Additional High-Value Signatures ──────────────────────────────────────
	{ID: "pypi-token", Description: "PyPI Upload Token", Prefix: "pypi-", Severity: "CRITICAL", Validator: regexp.MustCompile(`(?i)^pypi-AgEIcHlwaS5vcmc[A-Za-z0-9-_]{50,100}$`)},
	{ID: "google-client-secret", Description: "Google OAuth Client Secret", Prefix: "GOCSPX-", Severity: "CRITICAL", Validator: regexp.MustCompile(`^GOCSPX-[A-Za-z0-9-_]{24,40}$`)},
	{ID: "gitlab-runner-token", Description: "GitLab Runner Token", Prefix: "glrt-", Severity: "HIGH", Validator: regexp.MustCompile(`^glrt-[A-Za-z0-9-_]{20}$`)},
	{ID: "square-access-token", Description: "Square Access Token", Prefix: "sq0atp-", Severity: "CRITICAL", Validator: regexp.MustCompile(`^sq0atp-[A-Za-z0-9-_]{22}$`)},
	{ID: "putty-private-key", Description: "PuTTY Private Key", Prefix: "PuTTY-User-Key-File-", Severity: "CRITICAL"},
	{ID: "postgres-dsn", Description: "Postgres Connection String with Password", Prefix: "postgres://", Severity: "HIGH", Validator: regexp.MustCompile(`(?i)^postgres(?:ql)?://[^:\s/?#]+:[^@\s/?#]+@`)},
	{ID: "postgres-dsn", Description: "Postgres Connection String with Password", Prefix: "postgresql://", Severity: "HIGH", Validator: regexp.MustCompile(`(?i)^postgres(?:ql)?://[^:\s/?#]+:[^@\s/?#]+@`)},
	{ID: "redis-dsn", Description: "Redis Connection String with Password", Prefix: "redis://", Severity: "HIGH", Validator: regexp.MustCompile(`(?i)^redis://[^:\s/?#]*:[^@\s/?#]+@`)},
	{ID: "mysql-dsn", Description: "MySQL Connection String with Password", Prefix: "mysql://", Severity: "HIGH", Validator: regexp.MustCompile(`(?i)^mysql://[^:\s/?#]+:[^@\s/?#]+@`)},
	{ID: "amqp-dsn", Description: "AMQP Connection String with Password", Prefix: "amqp://", Severity: "HIGH", Validator: regexp.MustCompile(`(?i)^amqps?://[^:\s/?#]+:[^@\s/?#]+@`)},
	{ID: "amqps-dsn", Description: "AMQP Connection String with Password", Prefix: "amqps://", Severity: "HIGH", Validator: regexp.MustCompile(`(?i)^amqps?://[^:\s/?#]+:[^@\s/?#]+@`)},
	{ID: "url-basic-auth", Description: "URL with Basic Auth Credentials", Prefix: "https://", Severity: "HIGH", Validator: regexp.MustCompile(`(?i)^https?://[^:\s/?#]+:[^@\s/?#]+@[a-zA-Z0-9.-]+`)},
	{ID: "url-basic-auth-http", Description: "URL with Basic Auth Credentials", Prefix: "http://", Severity: "HIGH", Validator: regexp.MustCompile(`(?i)^https?://[^:\s/?#]+:[^@\s/?#]+@[a-zA-Z0-9.-]+`)},

	// ── Webhooks & Client IDs ─────────────────────────────────────────────────
	{ID: "slack-webhook", Description: "Slack Incoming Webhook", Prefix: "https://hooks.slack.com/services/", Severity: "CRITICAL", Validator: regexp.MustCompile(`(?i)^https://hooks\.slack\.com/services/T[a-zA-Z0-9_]{8,11}/B[a-zA-Z0-9_]{8,11}/[a-zA-Z0-9_]{24}$`)},
	{ID: "discord-webhook", Description: "Discord Webhook URL", Prefix: "https://discord.com/api/webhooks/", Severity: "CRITICAL", Validator: regexp.MustCompile(`^https://discord\.com/api/webhooks/[0-9]{18,20}/[A-Za-z0-9_-]{60,80}$`)},
	{ID: "github-client-id", Description: "GitHub Client ID", Prefix: "Iv1.", Severity: "HIGH", Validator: regexp.MustCompile(`^Iv1\.[0-9a-fA-F]{16}$`)},

	// ── AWS Secret Key Variable Assignments ───────────────────────────────────
	{ID: "aws-secret-key-var", Description: "AWS Secret Access Key assignment", Prefix: "aws_secret", Severity: "CRITICAL"},
	{ID: "aws-secret-key-var-2", Description: "AWS Secret Access Key assignment", Prefix: "aws_key", Severity: "CRITICAL"},

	// ── Modern AI & ML Platforms ──────────────────────────────────────────────
	{ID: "groq-api-key", Description: "Groq API Key", Prefix: "gsk_", Severity: "CRITICAL", Validator: regexp.MustCompile(`^gsk_[a-zA-Z0-9]{48}$`)},
	{ID: "replicate-api-token", Description: "Replicate API Token", Prefix: "r8_", Severity: "CRITICAL", Validator: regexp.MustCompile(`^r8_[a-zA-Z0-9]{32,40}$`)},
	{ID: "resend-api-key", Description: "Resend API Key", Prefix: "re_", Severity: "HIGH", Validator: regexp.MustCompile(`^re_[a-zA-Z0-9]{32,40}$`)},
	{ID: "perplexity-api-key", Description: "Perplexity API Key", Prefix: "pplx-", Severity: "CRITICAL", Validator: regexp.MustCompile(`^pplx-[a-zA-Z0-9]{48,64}$`)},
	{ID: "fireworks-api-key", Description: "Fireworks AI API Key", Prefix: "fw_", Severity: "HIGH", Validator: regexp.MustCompile(`^fw_[a-zA-Z0-9]{32,40}$`)},
	{ID: "langsmith-api-key", Description: "LangSmith Personal Access Token", Prefix: "lsv2_", Severity: "HIGH", Validator: regexp.MustCompile(`^lsv2_[a-zA-Z0-9_]{30,60}$`)},
	{ID: "cohere-api-key", Description: "Cohere API Key", Prefix: "co_", Severity: "CRITICAL", Validator: regexp.MustCompile(`^co_[a-zA-Z0-9]{40}$`)},
	{ID: "together-api-key", Description: "Together AI API Key", Prefix: "tog_", Severity: "HIGH", Validator: regexp.MustCompile(`^tog_[a-zA-Z0-9]{32,64}$`)},
	{ID: "mistral-api-key", Description: "Mistral AI API Key", Prefix: "mis_", Severity: "CRITICAL", Validator: regexp.MustCompile(`^mis_[a-zA-Z0-9]{32}$`)},
	{ID: "datadog-api-key", Description: "Datadog API Key", Prefix: "ddp_", Severity: "HIGH", Validator: regexp.MustCompile(`^ddp_[a-zA-Z0-9]{32,64}$`)},
	{ID: "aws-appsync-api-key", Description: "AWS AppSync API Key", Prefix: "da2-", Severity: "CRITICAL", Validator: regexp.MustCompile(`^da2-[a-z0-9]{26}$`)},

	// ── Modern Cloud & Managed Databases ──────────────────────────────────────
	{ID: "doppler-service-token", Description: "Doppler Service Token", Prefix: "dp.st.", Severity: "CRITICAL", Validator: regexp.MustCompile(`^dp\.st\.[a-zA-Z0-9_-]{32,64}$`)},
	{ID: "doppler-personal-token", Description: "Doppler Personal Token", Prefix: "dp.pt.", Severity: "CRITICAL", Validator: regexp.MustCompile(`^dp\.pt\.[a-zA-Z0-9_-]{32,64}$`)},
	{ID: "doppler-service-account", Description: "Doppler Service Account Token", Prefix: "dp.sa.", Severity: "CRITICAL", Validator: regexp.MustCompile(`^dp\.sa\.[a-zA-Z0-9_-]{32,64}$`)},
	{ID: "supabase-publishable-key", Description: "Supabase Publishable Key", Prefix: "sb_publishable_", Severity: "MEDIUM"},
	{ID: "supabase-secret-key", Description: "Supabase Secret Key", Prefix: "sb_secret_", Severity: "CRITICAL"},
	{ID: "turso-database-token", Description: "Turso Database Token", Prefix: "fn_", Severity: "HIGH", Validator: regexp.MustCompile(`^fn_[a-zA-Z0-9_-]{30,}$`)},
	{ID: "tailscale-auth-key", Description: "Tailscale Auth Key", Prefix: "tskey-auth-", Severity: "CRITICAL", Validator: regexp.MustCompile(`^tskey-auth-[a-zA-Z0-9_-]{30,50}$`)},
	{ID: "tailscale-api-key", Description: "Tailscale API Key", Prefix: "tskey-api-", Severity: "CRITICAL", Validator: regexp.MustCompile(`^tskey-api-[a-zA-Z0-9_-]{30,50}$`)},
	{ID: "clerk-secret-key", Description: "Clerk Secret Key", Prefix: "clerk_", Severity: "CRITICAL", Validator: regexp.MustCompile(`^clerk_[a-zA-Z0-9_]{30,60}$`)},
	{ID: "neon-api-key", Description: "Neon Database API Key", Prefix: "npg_", Severity: "CRITICAL", Validator: regexp.MustCompile(`^npg_[a-zA-Z0-9]{30,60}$`)},
	{ID: "planetscale-password", Description: "PlanetScale Database Password", Prefix: "pscale_pw_", Severity: "CRITICAL"},

	// ── DevSecOps & Observability Platforms ───────────────────────────────────
	{ID: "posthog-personal-key", Description: "PostHog Personal API Key", Prefix: "phx_", Severity: "CRITICAL", Validator: regexp.MustCompile(`^phx_[a-zA-Z0-9]{30,50}$`)},
	{ID: "posthog-project-key", Description: "PostHog Project API Key", Prefix: "phs_", Severity: "HIGH", Validator: regexp.MustCompile(`^phs_[a-zA-Z0-9]{30,50}$`)},
	{ID: "posthog-access-token", Description: "PostHog OAuth Access Token", Prefix: "pha_", Severity: "HIGH", Validator: regexp.MustCompile(`^pha_[a-zA-Z0-9]{30,50}$`)},
	{ID: "linear-api-key", Description: "Linear API Key", Prefix: "lin_api_", Severity: "HIGH", Validator: regexp.MustCompile(`^lin_api_[a-zA-Z0-9]{40,64}$`)},
	{ID: "sentry-auth-token", Description: "Sentry Auth Token", Prefix: "sntry_", Severity: "CRITICAL", Validator: regexp.MustCompile(`^sntry_[a-zA-Z0-9]{30,64}$`)},
	{ID: "sonarqube-token", Description: "SonarQube User Token", Prefix: "squ_", Severity: "HIGH", Validator: regexp.MustCompile(`^squ_[a-f0-9]{40}$`)},
	{ID: "snyk-api-token", Description: "Snyk API Token", Prefix: "snyk_", Severity: "HIGH"},
	{ID: "pulumi-access-token", Description: "Pulumi Access Token", Prefix: "pul-", Severity: "CRITICAL", Validator: regexp.MustCompile(`^pul-[a-f0-9]{40}$`)},
	{ID: "databricks-token", Description: "Databricks Personal Access Token", Prefix: "dapi", Severity: "CRITICAL", Validator: regexp.MustCompile(`^dapi[a-f0-9]{32}$`)},
	{ID: "svix-webhook-secret", Description: "Svix Webhook Signing Secret", Prefix: "whsec_", Severity: "HIGH", Validator: regexp.MustCompile(`^whsec_[a-zA-Z0-9+/=]{32,64}$`)},

	// ── Social & Communications ───────────────────────────────────────────────
	{ID: "telegram-bot-token", Description: "Telegram Bot API Token", Prefix: "bot", Severity: "CRITICAL", Validator: regexp.MustCompile(`^bot[0-9]{8,10}:[a-zA-Z0-9_-]{35}$`)},

	// ── Additional Modern Cloud & AI Signatures ───────────────────────────────
	{ID: "alibaba-access-key", Description: "Alibaba Cloud / Aliyun AccessKey ID", Prefix: "LTAI", Severity: "CRITICAL", Validator: regexp.MustCompile(`^LTAI[A-Za-z0-9]{16,24}$`)},
	{ID: "azure-storage-key", Description: "Azure Storage Account Key", Prefix: "AccountKey=", Severity: "CRITICAL", Validator: regexp.MustCompile(`^(AccountKey=)?[A-Za-z0-9+/=]{40,100}$`)},
	{ID: "grafana-cloud-token", Description: "Grafana Cloud API Token", Prefix: "glc_", Severity: "HIGH", Validator: regexp.MustCompile(`^glc_[A-Za-z0-9+/=_-]{30,80}$`)},
	{ID: "terraform-cloud-token", Description: "Terraform Cloud User Token", Prefix: "atlasv1.", Severity: "CRITICAL", Validator: regexp.MustCompile(`^atlasv1\.[A-Za-z0-9_-]{50,90}$`)},
	{ID: "infracost-api-key", Description: "Infracost API Key", Prefix: "ico_", Severity: "HIGH", Validator: regexp.MustCompile(`^ico_[a-zA-Z0-9]{30,50}$`)},
	{ID: "deepseek-api-key", Description: "DeepSeek API Key", Prefix: "sk-", Severity: "CRITICAL", Validator: regexp.MustCompile(`^sk-[a-fA-F0-9]{32}$`)},

	// ── OpenRouter ──────────────────────────────────────────────────────────
	// OpenRouter API keys (openrouter.ai) grant access to 300+ LLM APIs with
	// billing attached. Documented format: sk-or-v1- + 64 alphanumeric chars.
	// Distinct from the generic "sk-" rules (openai-key, deepseek-api-key):
	// the longer prefix gives a precise CRITICAL match instead of a generic one.
	{ID: "openrouter-api-key", Description: "OpenRouter API Key", Prefix: "sk-or-v1-", Severity: "CRITICAL", Validator: regexp.MustCompile(`^sk-or-v1-[a-zA-Z0-9]{64}$`)},
	// ── Postman ───────────────────────────────────────────────
	{ID: "postman-api-key", Description: "Postman API Key", Prefix: "PMAK-", Severity: "CRITICAL", Validator: regexp.MustCompile(`(?i)^PMAK-[a-f0-9]{24}-[a-f0-9]{32,36}$`)},
}

// ──────────────────────────────────────────────────────────────────────────────
// Aho-Corasick Automaton
// ──────────────────────────────────────────────────────────────────────────────

const alphabetSize = 128

// acNode is a single state in the Aho-Corasick automaton.
type acNode struct {
	children [alphabetSize]uint16
	fail     uint16
	output   []*Signature // signatures that end at this state
}

// Automaton is the compiled, immutable Aho-Corasick search machine.
type Automaton struct {
	nodes []acNode
}

// Match records a single pattern hit found during a scan.
type Match struct {
	// Sig is the Signature that triggered.
	Sig *Signature

	// Offset is the byte position of the end of the match within the scanned
	// slice.
	Offset int

	// Line is the 1-indexed line number of the match within the scanned content.
	Line int

	// LineContent is the full text of the matching line (up to 512 bytes).
	LineContent []byte
}

// Build constructs an Aho-Corasick automaton from the given signatures.
// It lowercases prefixes so that matching is case-insensitive, and copies the
// input slice so callers' slices (such as BuiltinSignatures) are never mutated.
func Build(sigs []Signature) *Automaton {
	localSigs := make([]Signature, len(sigs))
	copy(localSigs, sigs)

	// Pre-allocate capacity to the maximum possible nodes (sum of prefix lengths + 1)
	// capped at 65536 to avoid expensive slice growth and re-allocations.
	maxNodes := 1
	for i := range localSigs {
		maxNodes += len(localSigs[i].Prefix)
	}
	if maxNodes > 65536 {
		maxNodes = 65536
	}
	nodes := make([]acNode, 1, maxNodes) // Index 0 is root

	// Phase 1: insert all prefixes into the trie.
	for i := range localSigs {
		sig := &localSigs[i]
		lowerPrefix := strings.ToLower(sig.Prefix)
		if len(lowerPrefix) == 0 {
			continue
		}
		hasNonASCII := false
		for j := 0; j < len(lowerPrefix); j++ {
			if lowerPrefix[j] >= alphabetSize {
				hasNonASCII = true
				break
			}
		}
		if hasNonASCII {
			continue // Reject non-ASCII prefixes cleanly instead of inserting partial/root matches
		}

		sig.IsAssignmentOrKeyword = isAssignmentOrKeyword(sig)
		cur := uint16(0)
		for j := 0; j < len(lowerPrefix); j++ {
			b := lowerPrefix[j]
			if nodes[cur].children[b] == 0 {
				if len(nodes) >= 65535 {
					panic("trie: state space limit (65535 nodes) exceeded. migrate node pointers to uint32")
				}
				nodes = append(nodes, acNode{})
				nodes[cur].children[b] = uint16(len(nodes) - 1)
			}
			cur = nodes[cur].children[b]
		}
		nodes[cur].output = append(nodes[cur].output, sig)
	}

	// Phase 2: BFS to compute failure links (classic Aho-Corasick construction).
	queue := make([]uint16, 0, alphabetSize)
	for c := 0; c < alphabetSize; c++ {
		if child := nodes[0].children[c]; child != 0 {
			nodes[child].fail = 0
			queue = append(queue, child)
		} else {
			nodes[0].children[c] = 0 // loop back to root for mismatches
		}
	}

	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for c := 0; c < alphabetSize; c++ {
			child := nodes[cur].children[c]
			if child == 0 {
				// Shortcut: redirect miss to the failure-link's child.
				nodes[cur].children[c] = nodes[nodes[cur].fail].children[c]
				continue
			}
			nodes[child].fail = nodes[nodes[cur].fail].children[c]
			// Merge output of failure link into child.
			nodes[child].output = append(nodes[child].output, nodes[nodes[child].fail].output...)
			queue = append(queue, child)
		}
	}

	return &Automaton{nodes: nodes}
}

// BuildWithCustom compiles the Aho-Corasick automaton with all builtin signatures
// along with any custom signatures specified in user configuration.
func BuildWithCustom(customSigs []config.CustomSignature) *Automaton {
	sigs := make([]Signature, len(BuiltinSignatures), len(BuiltinSignatures)+len(customSigs))
	copy(sigs, BuiltinSignatures)
	for _, cs := range customSigs {
		var val *regexp.Regexp
		if cs.Regex != "" {
			var err error
			val, err = regexp.Compile(cs.Regex)
			if err != nil {
				val = nil
			}
		}
		sev := cs.Severity
		if sev == "" {
			sev = "HIGH"
		}
		sigs = append(sigs, Signature{
			ID:          cs.ID,
			Description: cs.Description,
			Prefix:      cs.Prefix,
			Severity:    sev,
			Validator:   val,
		})
	}
	return Build(sigs)
}

// Search scans content and returns all Signature matches found.
// It operates in O(n) time. The returned Match values contain Sig and Offset
// only — the caller is responsible for line-number tracking.
func (a *Automaton) Search(content []byte, matches []Match) []Match {
	matches = matches[:0]
	cur := uint16(0)
	for i := 0; i < len(content); i++ {
		c := toLower(content[i])
		if c >= alphabetSize {
			cur = 0 // reset on non-ASCII characters
			continue
		}
		cur = a.nodes[cur].children[c]
		if len(a.nodes[cur].output) > 0 {
			for _, sig := range a.nodes[cur].output {
				matches = append(matches, Match{
					Sig:    sig,
					Offset: i,
				})
			}
		}
	}
	return matches
}

var toLowerTable [256]byte

func init() {
	for i := 0; i < 256; i++ {
		b := byte(i)
		if b >= 'A' && b <= 'Z' {
			toLowerTable[i] = b | 0x20
		} else {
			toLowerTable[i] = b
		}
	}
}

// toLower converts an ASCII byte to lowercase using a branchless lookup table.
func toLower(b byte) byte {
	return toLowerTable[b]
}

// isAssignmentOrKeyword checks case-insensitively if prefix contains '=' or ':',
// or matches common credential variable keywords or WordPress salt configurations.
func isAssignmentOrKeyword(sig *Signature) bool {
	// Guard: Tokens with validators that start matching at the prefix are token prefix rules, NOT variable assignments.
	if sig.Validator != nil {
		vStr := sig.Validator.String()
		cleanV := strings.ReplaceAll(strings.TrimPrefix(strings.TrimPrefix(vStr, "(?i)"), "^"), "\\", "")
		if strings.HasPrefix(strings.ToLower(cleanV), strings.ToLower(sig.Prefix)) {
			return false
		}
	}
	s := sig.Prefix
	upper := strings.ToUpper(s)
	// Guard: Age secret keys literally contain "SECRET", but are token prefixes, not variable names.
	if strings.HasPrefix(upper, "AGE-SECRET-KEY-1") {
		return false
	}
	if strings.Contains(upper, "PASSWORD") || strings.Contains(upper, "SECRET") ||
		strings.Contains(upper, "TOKEN") || strings.Contains(upper, "AUTH") ||
		strings.Contains(upper, "HEROKU") || strings.Contains(upper, "GITHUB") ||
		strings.Contains(upper, "PASS") || strings.Contains(upper, "PWD") ||
		strings.Contains(upper, "API_KEY") {
		return true
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b == '=' || b == ':' {
			// Skip if it is part of a URL scheme separator (://)
			if b == ':' && i+2 < len(s) && s[i+1] == '/' && s[i+2] == '/' {
				continue
			}
			return true
		}
	}
	// Check for WordPress config salt/key keywords
	return strings.Contains(upper, "LOGGED_IN_KEY") ||
		strings.Contains(upper, "NONCE_KEY") ||
		strings.Contains(upper, "LOGGED_IN_SALT") ||
		strings.Contains(upper, "NONCE_SALT")
}
