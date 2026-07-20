// patterns.js
// Shared detection engine: provider signatures + confidence scoring.
// Designed to be merge-compatible with the Secrets Validator provider map —
// each entry's `id` should line up with a validator provider key where one exists,
// so a found match can be handed straight to validator logic for a live check.

(function (global) {
  "use strict";

  // Each provider: { id, name, category, regex, minEntropy, docs }
  // regex should have no global flag captured here; we clone with 'g' at scan time.
  const PROVIDERS = [
    // --- Cloud / Infra ---
    { id: "aws_access_key", name: "AWS Access Key ID", category: "cloud",
      regex: /\bAKIA[0-9A-Z]{16}\b/, minEntropy: 3.0 },
    { id: "aws_secret_key", name: "AWS Secret Access Key", category: "cloud",
      regex: /\b(?:aws_secret_access_key|aws_secret_key)["'\s:=]{1,5}["']?[A-Za-z0-9\/+=]{40}["']?/i, minEntropy: 4.0 },
    // An AIza prefix does not identify which Google service accepts the key.
    // Keep one candidate instead of claiming GCP, Maps, Gemini and Firebase.
    { id: "gcp_api_key", name: "Google API Key (service unknown)", category: "cloud",
      regex: /\bAIza[0-9A-Za-z\-_]{35}\b/, minEntropy: 3.2 },
    { id: "gcp_service_account", name: "GCP Service Account Key (JSON)", category: "cloud",
      regex: /"type":\s*"service_account"/, minEntropy: 0 },
    { id: "azure_conn_string", name: "Azure Storage Connection String", category: "cloud",
      regex: /DefaultEndpointsProtocol=https?;AccountName=[a-z0-9]{1,128};AccountKey=[A-Za-z0-9+/=]{20,512}/i, minEntropy: 3.5 },
    { id: "digitalocean_token", name: "DigitalOcean Personal Access Token", category: "cloud",
      regex: /\bdop_v1_[a-f0-9]{64}\b/, minEntropy: 3.0 },
    { id: "heroku_api_key", name: "Heroku API Key", category: "cloud",
      regex: /\bheroku[a-z0-9_\-]{0,20}["'\s:=]{1,5}["']?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}["']?/i, minEntropy: 3.0 },

    // --- Payments ---
    { id: "stripe_live_secret", name: "Stripe Live Secret Key", category: "payments",
      regex: /\bsk_live_[0-9a-zA-Z]{24,255}\b/, minEntropy: 3.2 },
    { id: "stripe_live_publishable", name: "Stripe Live Publishable Key", category: "payments",
      regex: /\bpk_live_[0-9a-zA-Z]{24,255}\b/, minEntropy: 3.0 },
    { id: "stripe_restricted", name: "Stripe Restricted Key", category: "payments",
      regex: /\brk_live_[0-9a-zA-Z]{24,255}\b/, minEntropy: 3.2 },
    { id: "paypal_client_id", name: "PayPal Client ID", category: "payments",
      regex: /\b(?:paypal[_-]?client[_-]?id)["'\s:=]{1,5}["']?A[0-9A-Za-z_-]{60,80}["']?/i, minEntropy: 3.0 },
    { id: "square_access_token", name: "Square Access Token", category: "payments",
      regex: /\bsq0atp-[0-9A-Za-z\-_]{22}\b/, minEntropy: 3.0 },
    { id: "razorpay_key", name: "Razorpay API Key", category: "payments",
      regex: /\brzp_live_[0-9A-Za-z]{14,255}\b/, minEntropy: 2.8 },

    // --- Communications ---
    { id: "twilio_sid", name: "Twilio Account SID", category: "communications",
      regex: /\bAC[a-f0-9]{32}\b/, minEntropy: 3.0 },
    { id: "twilio_auth_token", name: "Twilio Auth Token", category: "communications",
      regex: /\b(?:twilio[a-z0-9_\-]{0,20})["'\s:=]{1,5}["']?[a-f0-9]{32}["']?/i, minEntropy: 3.2 },
    { id: "sendgrid_key", name: "SendGrid API Key", category: "communications",
      regex: /\bSG\.[0-9A-Za-z\-_]{22}\.[0-9A-Za-z\-_]{43}\b/, minEntropy: 3.5 },
    { id: "mailgun_key", name: "Mailgun API Key", category: "communications",
      regex: /\bkey-[0-9a-f]{32}\b/, minEntropy: 3.0 },
    { id: "slack_token", name: "Slack Token", category: "communications",
      regex: /\bxox[baprs]-[0-9A-Za-z-]{10,72}\b/, minEntropy: 3.0 },
    { id: "slack_webhook", name: "Slack Webhook URL", category: "communications",
      regex: /https:\/\/hooks\.slack\.com\/services\/T[0-9A-Za-z]{8,64}\/B[0-9A-Za-z]{8,64}\/[0-9A-Za-z]{20,256}/, minEntropy: 0 },

    // --- Dev tools / VCS ---
    { id: "github_pat", name: "GitHub Personal Access Token", category: "devtools",
      regex: /\bgh[pousr]_[0-9A-Za-z]{36,255}\b/, minEntropy: 3.5 },
    { id: "gitlab_pat", name: "GitLab Personal Access Token", category: "devtools",
      regex: /\bglpat-[0-9A-Za-z\-_]{20}\b/, minEntropy: 3.2 },
    { id: "npm_token", name: "NPM Access Token", category: "devtools",
      regex: /\bnpm_[0-9A-Za-z]{36}\b/, minEntropy: 3.5 },
    { id: "docker_auth", name: "Docker Hub / Registry Token", category: "devtools",
      regex: /\bdckr_pat_[0-9A-Za-z\-_]{27}\b/, minEntropy: 3.2 },

    // --- Maps / Location ---
    { id: "mapbox_token", name: "Mapbox Access Token", category: "maps",
      regex: /\bpk\.eyJ[0-9A-Za-z_\-]{50,2048}\.[0-9A-Za-z_\-]{20,1024}\b/, minEntropy: 3.5 },
    // --- AI / LLM providers ---
    { id: "openai_key", name: "OpenAI API Key", category: "ai",
      regex: /\bsk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}\b|\bsk-proj-[A-Za-z0-9_\-]{20,512}\b/, minEntropy: 3.5 },
    { id: "anthropic_key", name: "Anthropic API Key", category: "ai",
      regex: /\bsk-ant-[A-Za-z0-9_\-]{90,512}\b/, minEntropy: 3.5 },
    { id: "huggingface_token", name: "Hugging Face Token", category: "ai",
      regex: /\bhf_[0-9A-Za-z]{34,40}\b/, minEntropy: 3.2 },
    { id: "cohere_key", name: "Cohere API Key", category: "ai",
      regex: /\b(?:cohere[a-z0-9_\-]{0,15})["'\s:=]{1,5}["']?[0-9A-Za-z]{40}["']?/i, minEntropy: 3.5 },

    // --- Databases / Backend-as-a-service ---
    { id: "supabase_key", name: "Supabase Service Role Key (JWT)", category: "database",
      regex: /\beyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9\.[A-Za-z0-9_-]{10,2048}\.[A-Za-z0-9_-]{10,2048}\b/, minEntropy: 3.0 },
    { id: "mongodb_uri", name: "MongoDB Connection String w/ credentials", category: "database",
      regex: /mongodb(?:\+srv)?:\/\/[^:\s"'<>]{1,512}:[^@\s"'<>]{1,2048}@[^\s"'<>]{1,2048}/i, minEntropy: 2.5 },
    { id: "postgres_uri", name: "Postgres Connection String w/ credentials", category: "database",
      regex: /postgres(?:ql)?:\/\/[^:\s"'<>]{1,512}:[^@\s"'<>]{1,2048}@[^\s"'<>]{1,2048}/i, minEntropy: 2.5 },
    { id: "redis_uri", name: "Redis Connection String w/ credentials", category: "database",
      regex: /redis:\/\/[^:\s"'<>]{1,512}:[^@\s"'<>]{1,2048}@[^\s"'<>]{1,2048}/i, minEntropy: 2.5 },

    // --- Generic catch-alls (lower confidence, entropy-gated) ---
    { id: "generic_bearer", name: "Generic Bearer Token", category: "generic",
      regex: /\bBearer\s+[A-Za-z0-9\-._~+/]{20,4096}={0,2}/, minEntropy: 4.0 },
    { id: "generic_api_key_assignment", name: "Generic hardcoded API key assignment", category: "generic",
      regex: /(?:api[_-]?key|apikey|secret[_-]?key|access[_-]?token|client[_-]?secret)["'\s]{0,3}[:=]\s*["'][A-Za-z0-9_\-]{16,64}["']/i, minEntropy: 3.6 },
    { id: "generic_private_key", name: "PEM Private Key Block", category: "generic",
      regex: /-----BEGIN\s?(?:RSA|EC|DSA|OPENSSH|PGP)?\s?PRIVATE KEY-----/, minEntropy: 0 },
  ];

  // Shannon entropy, used to cut down false positives on generic patterns
  function entropy(str) {
    if (!str) return 0;
    const freq = {};
    for (const ch of str) freq[ch] = (freq[ch] || 0) + 1;
    const len = str.length;
    return Object.values(freq).reduce((sum, c) => {
      const p = c / len;
      return sum - p * Math.log2(p);
    }, 0);
  }

  // Context words near a match that raise confidence
  const POSITIVE_CONTEXT = [
    "key", "secret", "token", "auth", "password", "credential",
    "apikey", "api_key", "client_secret", "private", "bearer"
  ];
  // Context that suggests a placeholder/example, lowering confidence
  const NEGATIVE_CONTEXT = [
    "example", "your_api_key", "xxxxxxxx", "placeholder", "sample",
    "test_key", "dummy", "fake", "changeme", "insert_key_here", "0000000"
  ];

  function scoreMatch(providerDef, matchedText, surroundingText) {
    let score = 0.5; // base confidence for a structural regex hit

    const ent = entropy(matchedText.replace(/[^A-Za-z0-9]/g, ""));
    if (ent >= providerDef.minEntropy) score += 0.25;
    else score -= 0.2;

    const lowerSurround = surroundingText.toLowerCase();
    if (POSITIVE_CONTEXT.some(w => lowerSurround.includes(w))) score += 0.15;
    if (NEGATIVE_CONTEXT.some(w => lowerSurround.includes(w) || matchedText.toLowerCase().includes(w))) score -= 0.5;

    // Repetition of the same character (e.g. AAAAAAAA...) suggests placeholder
    if (/(.)\1{6,}/.test(matchedText)) score -= 0.4;

    return Math.max(0, Math.min(1, score));
  }

  function maskSecret(value) {
    if (value.length <= 8) return value[0] + "***";
    // Ten leading characters are normally enough to search a minified bundle,
    // while the middle remains unavailable from notifications and default storage.
    const prefixLength = Math.min(10, Math.max(4, value.length - 8));
    return value.slice(0, prefixLength) + "…" + value.slice(-4);
  }

  // Scan a block of text, return array of findings
  function scanText(text, sourceUrl) {
    if (!text || typeof text !== "string") return [];
    const boundedText = text.slice(0, 1_000_000);
    const findings = [];
    const CONTEXT_RADIUS = 60;
    const MAX_FINDINGS_PER_SCAN = 150;

    providerLoop: for (const provider of PROVIDERS) {
      const re = new RegExp(provider.regex.source, provider.regex.flags.replace("g", "") + "g");
      let m;
      let count = 0;
      while ((m = re.exec(boundedText)) !== null && count < 25) {
        count++;
        const matched = m[0];
        if (matched.length > 4096) {
          if (re.lastIndex === m.index) re.lastIndex++;
          continue;
        }
        const start = Math.max(0, m.index - CONTEXT_RADIUS);
        const end = Math.min(boundedText.length, m.index + matched.length + CONTEXT_RADIUS);
        const surrounding = boundedText.slice(start, end);
        const confidence = scoreMatch(provider, matched, surrounding);

        if (confidence < 0.35) continue; // drop low-confidence noise

        findings.push({
          providerId: provider.id,
          providerName: provider.name,
          category: provider.category,
          masked: maskSecret(matched),
          raw: matched, // transient only: fingerprinted by the service worker, never persisted or sent off-device
          confidence: Math.round(confidence * 100),
          source: sourceUrl || "unknown",
          foundAt: Date.now(),
          _start: m.index,
          _end: m.index + matched.length,
        });

        if (findings.length >= MAX_FINDINGS_PER_SCAN) break providerLoop;

        if (re.lastIndex === m.index) re.lastIndex++; // avoid zero-width infinite loop
      }
    }
    // A provider-shaped token inside a generic assignment is one occurrence,
    // not two findings. Prefer the provider-shaped candidate.
    return findings
      .filter((finding) => finding.providerId !== "generic_api_key_assignment" || !findings.some((other) =>
        other.providerId !== "generic_api_key_assignment" &&
        other._start >= finding._start &&
        other._end <= finding._end
      ))
      .map(({ _start, _end, ...finding }) => finding);
  }

  // Large minified bundles are scanned as overlapping bounded windows. This
  // keeps every regex invocation under the 1 MB work limit while still finding
  // credentials located later in a bundle or split across a window boundary.
  function scanTextChunks(text, sourceUrl) {
    if (!text || typeof text !== "string") return [];
    const MAX_CHUNKED_INPUT_CHARACTERS = 8_000_000;
    const CHUNK_CHARACTERS = 900_000;
    const CHUNK_OVERLAP_CHARACTERS = 4_096;
    const MAX_CHUNKED_FINDINGS = 150;
    const boundedText = text.slice(0, MAX_CHUNKED_INPUT_CHARACTERS);
    const findings = [];
    const seenMatches = new Set();

    for (let offset = 0; offset < boundedText.length; offset += CHUNK_CHARACTERS - CHUNK_OVERLAP_CHARACTERS) {
      const chunk = boundedText.slice(offset, offset + CHUNK_CHARACTERS);
      for (const finding of scanText(chunk, sourceUrl)) {
        const key = `${finding.providerId}:${finding.raw}`;
        if (seenMatches.has(key)) continue;
        seenMatches.add(key);
        findings.push(finding);
        if (findings.length >= MAX_CHUNKED_FINDINGS) return findings;
      }
      if (offset + CHUNK_CHARACTERS >= boundedText.length) break;
    }
    return findings;
  }

  global.SecretsHunter = { PROVIDERS, scanText, scanTextChunks, entropy, maskSecret };
})(typeof window !== "undefined" ? window : globalThis);
