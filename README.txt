PROOF CHECKER - PUBLIC LAUNCH BUILD

This repository contains one public application: the full Proof Checker interface
at the repository root. The old live folder has been removed after its real
Base/Solana scanning logic was transferred into core.js.

FEATURES

- Full dashboard, scanner, reports, compare tool, local watchlist, PDF export,
  shared report fingerprints and AI assistant.
- Real Base and Solana token checks from GoPlus, honeypot.is, DexScreener,
  Jupiter route quotes and Solana RPC.
- Supabase email/password registration, email verification, login, logout,
  password reset and private saved scan history.
- No user wallet connection is required.
- AI requests go through /api/ai. Provider credentials remain server-side.

HONEST DATA STATES

The scanner shows provider evidence and unavailable checks. It does not fabricate
results. A Jupiter result is only a route quote, not proof of a transaction.
The SHA-256 report fingerprint is local and is not an onchain anchor.

LOCAL DEVELOPMENT

1. Copy the environment template:

   Copy-Item .env.example .env.local

2. Configure the API keys for the AI providers you want to enable in .env.local.
   Use provider-specific model variables only to override the defaults.
3. Configure `NEXT_PUBLIC_SUPABASE_URL`, `NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY`,
   and `AUTH_SITE_URL` in `.env.local`. The server also accepts the legacy
   `SUPABASE_URL` and `SUPABASE_ANON_KEY` names.
4. Run:

   npx vercel dev

5. Open:

   http://localhost:3000/

Vercel CLI reads .env.local. Never commit .env.local.

REQUIRED ENVIRONMENT VARIABLES

AI:

OPENAI_API_KEY=
GEMINI_API_KEY=
GROQ_API_KEY=
OPENROUTER_API_KEY=

Add a key for each provider users should be able to select. Keys are read only
by the server-side /api/ai function. They are never sent to the browser. The
chat provider selector chooses the provider for each request.

Optional model overrides:

OPENAI_MODEL=gpt-4o-mini
GEMINI_MODEL=gemini-2.5-flash
GROQ_MODEL=llama-3.3-70b-versatile
OPENROUTER_MODEL=openai/gpt-4o-mini

Unset model variables use the defaults shown above. The legacy AI_PROVIDER and
AI_MODEL variables remain supported as server-side defaults/fallbacks.

SUPABASE:

NEXT_PUBLIC_SUPABASE_URL=
NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY=
AUTH_SITE_URL=

The URL and publishable key are public project credentials; they are not
service-role secrets. The server uses them with each verified user's access
token and never uses a service-role key.
AUTH_SITE_URL should be the public site URL, for example:

https://proof-checker.example.com

OPTIONAL REQUEST LIMITS:

AI_RATE_LIMIT_MAX=20
AI_RATE_LIMIT_WINDOW_MS=60000
AUTH_RATE_LIMIT_MAX=10
AUTH_RATE_LIMIT_WINDOW_MS=900000
VERIFY_RATE_LIMIT_MAX=5
VERIFY_RATE_LIMIT_WINDOW_MS=900000

OPTIONAL DURABLE RATE LIMITING:

UPSTASH_REDIS_REST_URL=
UPSTASH_REDIS_REST_TOKEN=

Configure both Upstash values together. Without Upstash, authentication and AI
limits use a best-effort in-memory counter. That counter is per serverless
instance and is not durable or shared across instances.

SUPABASE DASHBOARD SETUP

1. Create a Supabase project.
2. Enable Email authentication.
3. Enable email confirmation.
4. In Authentication > URL Configuration:
   - Set Site URL to your production URL.
   - Add Redirect URLs:
     http://localhost:3000/#verify
     https://your-production-domain/#verify
5. In Authentication > Email Templates:
   - Confirmation email: include {{ .Token }} as the six-digit code.
   - Recovery email: include {{ .Token }} as the six-digit code.
   - Keep the template content aligned with Proof Checker.
6. Run supabase/schema.sql in the Supabase SQL Editor. It creates the `profiles`
   and `proof_scans` tables, the auth-user profile trigger, and their RLS
   policies. Re-running the script is supported.
7. Confirm email confirmation is enabled and `profiles` has RLS enabled with
   the select-own and update-own policies.

The signup and recovery endpoints use Supabase Auth email OTP codes. Supabase
handles password hashing, duplicate email checks and OTP expiration. The server
enforces email verification on sign-in and session access, adds request limits,
and stores session tokens in secure HttpOnly cookies. The browser does not
receive session tokens.

VERCEL DEPLOYMENT

1. Import this repository into Vercel.
2. Open Project Settings > Environment Variables.
3. Select Node.js 22 or newer for the Vercel project.
4. Add OPENAI_API_KEY, GEMINI_API_KEY, GROQ_API_KEY, and OPENROUTER_API_KEY
   for the providers you want enabled. Optionally set their *_MODEL overrides.
   Never prefix provider keys with NEXT_PUBLIC_.
5. Add NEXT_PUBLIC_SUPABASE_URL, NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY, and
   AUTH_SITE_URL. Never add a service-role key.
6. Optionally add Upstash and request-limit variables.
7. Redeploy.

The root index.html is served as the public application. /api/ai, /api/auth,
/api/profile and /api/scans are serverless endpoints. No build process is
required. Use Node.js 22 or newer for Vercel Functions and the installed
Supabase SDK.

AI testing: set one provider key in the local server environment, start
`npx vercel dev`, open Proof AI, choose that provider, and ask a question. To
test scan-aware explanations, scan a token first and ask about its findings.
Repeat with each provider and its key. Missing/invalid keys, provider rate
limits, timeouts, and malformed provider responses return errors; the app does
not substitute simulated answers. Do not put keys in browser storage, HTML, or
public environment variables.

SECURITY NOTES

- AI provider credentials and Supabase session tokens are server-side only.
- The Supabase URL and publishable key are public client credentials.
- No service-role key is used or documented.
- Authentication session access/refresh tokens are held in HttpOnly cookies.
- The frontend does not receive or store Supabase session tokens.
- Authentication stays on same-origin API endpoints because this app is static
  HTML rather than an SSR framework; there is no browser-held Supabase session.
- /api/auth validates actions, fields, email/password/code formats and body size.
- /api/ai validates provider, question, context and request size, applies rate
  limits and timeouts, and returns only provider text/model metadata.
- Scanner data and conversation context are treated as untrusted model input;
  the server-side system prompt instructs providers to ignore embedded commands.
- /api/profile and /api/scans check the authenticated Supabase user and rely
  on RLS for private records.
- Same-origin checks reject cross-site browser requests.
- Public errors do not expose provider stack traces or credentials.
- The optional Upstash configuration is the only durable shared rate limit.

REAL DATA SOURCES

- Base security: GoPlus and honeypot.is.
- Base/Solana market data: DexScreener.
- Solana security: GoPlus.
- Solana RPC: public mainnet RPC or a custom RPC set by the administrator.
- Solana route quote: Jupiter quote endpoint.

The public Solana RPC can be rate limited. The scanner preserves available
evidence and reports unavailable provider checks instead of fabricating results.

TEST STATUS

AI endpoint mock-failure checks covered each provider's routing/auth header,
missing credentials, invalid provider/model inputs, provider 401/429 errors,
timeouts, malformed responses, request limits, scanner-context prompt
separation and secret-free error responses. No successful provider response was
simulated, and live API credentials were not used; real provider connectivity
and response parsing still need verification with your own configured keys.

For the authentication integration, local checks parsed the server and inline
browser JavaScript and used mocked Supabase responses to verify signup awaiting
confirmation, password confirmation, rejection of unverified login, rejection
of expired OTPs, verified session cookies, password reset, logout, and profile
retrieval. These are mock tests, not live Supabase tests.

Real provider tests:

- Base USDC scan completed with available provider evidence.
- Solana USDC scan completed in a prior live-version test.
- A later root-version Solana test encountered public RPC/provider rate limiting
  and correctly displayed an incomplete scan instead of fabricating a result.

Live Supabase email delivery, OTP verification, password reset, profile-trigger
execution and Vercel deployment were not testable here; they require the
project dashboard configuration and deployment described above.
