---
name: website-security
description: Security hardening for Next.js + Supabase apps deployed on Vercel with Cloudflare. Use this skill whenever the user asks to secure their Next.js app, run a security audit, harden their codebase, implement security best practices, check for vulnerabilities, set up authentication security, add rate limiting, prevent SQL injection, implement CSP or CSRF protection, scan for hardcoded secrets, or follow OWASP guidelines. Also triggers when the user mentions cookie security, form validation, input sanitization, or HttpOnly cookies in a Next.js or Supabase context. Always use this skill when the user says "secure my app", "run a security check", or "implement security".
---

# Website Security Hardening

**Stack**: Next.js (App Router or Pages Router) · Supabase · Vercel · Cloudflare (free plan)

**Already handled by Cloudflare/Vercel** (do not re-implement):
SSL/TLS, DDoS mitigation, CDN, DNS-over-HTTPS, DNS security, IP rotation, bot blocking, malware scanning, WAF, origin IP protection, SSL certificate management, SHA-256 encryption, HSTS, cipher suite management.

**This skill covers** the remaining 12 steps plus secret scanning and input sanitization:
1. MFA + strong password policy
2. Role-based permissions (Supabase RLS)
8. Rate limiting (all endpoints; 5 attempts/15min for auth)
9. Third-party script and cookie audit
13. OWASP Top 10 patterns
17. Obscure server headers
19. Secure HttpOnly cookies
20. Form validation (client + server)
21. SQL injection prevention
22. DoS / oversized payload protection
25. Content Security Policy (CSP)
26. CSRF protection
+ Hardcoded secret scanning and cleanup
+ Input sanitization

---

## Workflow

Always follow these phases in order. Never skip ahead to implementation without completing the scan and getting approval.

---

## Phase 1: Discover & Scan

### 1a. Detect Router Type
Check whether `app/` directory exists -> **App Router**.
Check whether `pages/` directory exists -> **Pages Router**.
A project can have both (migration in progress) - note this and handle each file appropriately.

### 1b. Scan for Hardcoded Secrets
Search all source files (exclude `node_modules/`, `.git/`, `.next/`, `out/`) for:
- Variable names: `API_KEY`, `SECRET`, `TOKEN`, `PASSWORD`, `PRIVATE_KEY`, `SUPABASE_KEY`, `SUPABASE_URL`, `ANON_KEY`, `SERVICE_ROLE`
- Raw value patterns: strings starting with `eyJ` (JWTs), `sk_`, `pk_`, `sbp_`, sequences of 30+ alphanumeric characters assigned to a variable
- `NEXT_PUBLIC_` env vars - flag any that contain secrets (NEXT_PUBLIC_ values are bundled into the client)
- Check that `.env`, `.env.local`, `.env*.local` are listed in `.gitignore`
- Check `next.config.js` for any hardcoded credentials passed as `env:` config

### 1c. Check Each Security Step
For each of the 12 steps, determine: **already implemented**, **partially implemented**, or **missing**.

| Step | What to look for |
|------|-----------------|
| 1 - MFA & password | `supabase.auth.mfa.enroll` call; `validatePassword` or similar function |
| 2 - RLS policies | SQL files with `CREATE POLICY`; server-side role checks before protected routes |
| 8 - Rate limiting | `middleware.ts` with rate limit logic; per-route limiters on auth endpoints |
| 9 - Script audit | Third-party `<Script>` tags or imports; cookie consent guard |
| 13 - OWASP | Server-side session/role checks; generic error messages in catch blocks |
| 17 - Headers | `next.config.js` headers array with `X-Content-Type-Options`, `X-Frame-Options` |
| 19 - Secure cookies | `httpOnly: true`, `secure: true`, `sameSite: strict` on session cookies |
| 20 - Form validation | Client-side validation + matching server-side validation on same fields |
| 21 - SQL injection | All DB calls use Supabase SDK methods; no string concatenation |
| 22 - DoS protection | Payload size checks; `bodyParser.sizeLimit` in config |
| 25 - CSP | `Content-Security-Policy` header in `next.config.js` |
| 26 - CSRF | Origin validation (App Router) or csrf token (Pages Router) |

### 1d. Scan for Input Sanitization Gaps
Check all API routes and Server Actions for:
- Missing `typeof` checks on request body fields
- Missing length limits on string inputs
- Missing HTML sanitization on fields that accept rich text
- Any `req.body` fields passed directly to Supabase without validation

---

## Phase 2: Report & Get Approval

Present findings in this exact format before doing anything else:

```
## Security Scan Results

### Hardcoded Secrets Found
[File path + line number for each, or "None found"]

### Not Yet Implemented
[Step number + name + one line describing what is missing]

### Partially Implemented
[Step number + name + what exists vs what is missing]

### Already Implemented
[Step number + name]

### Input Sanitization Gaps
[File + field name for each gap, or "None found"]

---

## Implementation Plan

I will make the following changes. Reply "go ahead" to proceed.

Files to create or modify:
- [list each file with a one-line description of the change]

Packages to install (if any):
- [package name + reason]

Manual steps required in dashboards (I cannot do these automatically):
- [e.g., "Apply supabase/policies.sql in Supabase SQL editor"]
- [e.g., "Enable MFA in Supabase dashboard: Authentication -> MFA"]
```

Wait for explicit confirmation ("go ahead", "yes", "do it", or similar) before Phase 3.

---

## Phase 3: Implement

Work through the steps below in order. After completing each one, print:

> Implemented Step [N] - [Name]: [One sentence: what was changed and in which file(s).]

If a step is already implemented, print:

> Step [N] - [Name]: Already implemented - no changes needed.

If a step cannot be safely auto-implemented, print:

> Step [N] - [Name]: [Reason] - see Manual Steps section.

---

### Secret Scanning & .env Cleanup (do this first)

For each hardcoded secret found:
1. Add the variable to `.env.local` with a descriptive name
2. Replace the hardcoded value in source code with `process.env.VARIABLE_NAME`

Verify `.gitignore` contains `.env`, `.env.local`, `.env*.local`. Add if missing.

Flag any `NEXT_PUBLIC_` variable that contains a secret - move to server-only env vars.

---

### Step 1 - MFA & Password Policy

Create or update `lib/auth.ts`:

```typescript
export function validatePassword(password: string): { valid: boolean; errors: string[] } {
  const errors: string[] = [];
  if (password.length < 12) errors.push('Must be at least 12 characters');
  if (!/[A-Z]/.test(password)) errors.push('Must contain an uppercase letter');
  if (!/[0-9]/.test(password)) errors.push('Must contain a number');
  if (!/[!@#$%^&*]/.test(password)) errors.push('Must contain a special character (!@#$%^&*)');
  return { valid: errors.length === 0, errors };
}
```

For MFA enrollment, add to the user settings page:
```typescript
const { data, error } = await supabase.auth.mfa.enroll({ factorType: 'totp' });
```

Manual step: Enable MFA in Supabase Dashboard -> Authentication -> Multi-factor Auth.

---

### Step 2 - Role-Based Permissions (Supabase RLS)

Create `supabase/policies.sql` with RLS policies for all tables found in the codebase.
Also add server-side role guards on all protected routes.

Manual step: Run `supabase/policies.sql` in Supabase SQL Editor. Enable RLS on each table.

---

### Step 8 - Rate Limiting

Create or update `middleware.ts`:

```typescript
import { NextRequest, NextResponse } from 'next/server';

const rateLimitMap = new Map<string, number[]>();

function isRateLimited(key: string, limit: number, windowMs = 15 * 60 * 1000): boolean {
  const now = Date.now();
  const windowStart = now - windowMs;
  const hits = (rateLimitMap.get(key) ?? []).filter((t) => t > windowStart);
  if (hits.length >= limit) return true;
  rateLimitMap.set(key, [...hits, now]);
  return false;
}

export function middleware(request: NextRequest) {
  const ip = request.headers.get('x-forwarded-for')?.split(',')[0].trim() ?? 'unknown';
  const isAuthRoute = /\/(api\/admin\/login|api\/admin\/logout)/.test(request.nextUrl.pathname);
  const limit = isAuthRoute ? 5 : 100;
  if (isRateLimited(`${ip}:${isAuthRoute ? 'auth' : 'api'}`, limit)) {
    return NextResponse.json({ error: 'Too many requests. Please try again later.' }, { status: 429 });
  }
  return NextResponse.next();
}

export const config = { matcher: ['/api/:path*'] };
```

Note: resets on cold starts. For persistence across Vercel instances use Upstash Redis.

---

### Step 9 - Third-Party Script & Cookie Audit

Wrap analytics and tracking scripts behind a consent gate component that checks localStorage for user consent before loading them.

---

### Step 13 - OWASP Top 10 Patterns

Create `lib/api-error.ts`:
```typescript
export function safeErrorMessage(error: unknown): string {
  console.error('[Internal Error]:', error);
  return 'Something went wrong. Please try again.';
}
```

Apply to all try/catch blocks. Check all protected routes for server-side session validation.

---

### Step 17 - Obscure Server Headers

Update `next.config.js`:
```javascript
const nextConfig = {
  poweredByHeader: false,
  async headers() {
    return [{
      source: '/(.*)',
      headers: [
        { key: 'X-Content-Type-Options', value: 'nosniff' },
        { key: 'X-Frame-Options', value: 'DENY' },
        { key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' },
        { key: 'Permissions-Policy', value: 'camera=(), microphone=(), geolocation=()' },
      ],
    }];
  },
};
```

---

### Step 19 - Secure HttpOnly Cookies

Ensure all session cookies have: `httpOnly: true`, `secure: process.env.NODE_ENV === 'production'`, `sameSite: 'strict'`.

---

### Step 20 - Form Validation (Client + Server)

Create `lib/validators.ts` with shared validation functions. Apply both client-side and server-side - never trust client-only validation.

---

### Step 21 - SQL Injection Prevention

Scan for unsafe patterns (template literals in queries, string concatenation). Replace with Supabase SDK parameterized methods.

---

### Step 22 - DoS / Oversized Payload Protection

Add payload size checks to every Route Handler:
```typescript
const contentLength = request.headers.get('content-length');
if (contentLength && parseInt(contentLength) > 1_000_000) {
  return Response.json({ error: 'Payload too large' }, { status: 413 });
}
```

---

### Step 25 - Content Security Policy (CSP)

Add CSP to the headers array in `next.config.js`, scoped to only the external services actually used in the project.

---

### Step 26 - CSRF Protection

**App Router** - create `lib/csrf.ts`:
```typescript
export function validateOrigin(request: Request): boolean {
  const origin = request.headers.get('origin');
  const host = request.headers.get('host');
  if (!origin || !host) return false;
  try { return new URL(origin).host === host; } catch { return false; }
}
```
Apply to all POST/PUT/PATCH/DELETE Route Handlers.

**Pages Router** - use token-based CSRF with the `csrf` package.

---

### Input Sanitization

Create `lib/sanitize.ts`:
```typescript
export function stripHtml(input: string): string {
  return input.replace(/<[^>]*>/g, '').trim();
}
export function sanitizeHtml(input: string): string {
  return input
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, '')
    .replace(/<iframe\b[^>]*>[\s\S]*?<\/iframe>/gi, '')
    .replace(/on\w+\s*=\s*["'][^"']*["']/gi, '')
    .replace(/javascript:/gi, '')
    .trim();
}
```

Apply `stripHtml()` to plain text fields, `sanitizeHtml()` to rich text content fields.

---

## Phase 3b: Manual Steps

After completing all code changes, present this checklist to the user before running the final audit:

```
## Manual Steps Required

These cannot be automated - you need to complete them yourself.

### Critical (do these now)

1. Update your admin password
   Log into your admin panel, go to Settings, and set a strong password:
   - 12+ characters
   - One uppercase letter
   - One number
   - One special character (!@#$%^&*)

2. Rotate your JWT secret
   Run in terminal:
     node -e "console.log(require('crypto').randomBytes(32).toString('base64'))"
   Then:
   a) Update JWT_SECRET in .env.local
   b) Update JWT_SECRET in Vercel: Project -> Settings -> Environment Variables -> Edit -> Save
   c) Redeploy on Vercel: Deployments -> three dots -> Redeploy
      (This invalidates all existing sessions - you will need to log in again)

3. Apply RLS policies in Supabase
   Supabase Dashboard -> SQL Editor -> paste supabase/policies.sql -> Run

4. Push to GitHub
   git add .
   git commit -m "Apply security hardening"
   git push origin main
   Vercel will detect the push and redeploy automatically.

### Optional (recommended when ready)

5. Enable MFA
   Supabase Dashboard -> Authentication -> Multi-factor Auth -> Enable TOTP

6. Set up persistent rate limiting
   Sign up at https://upstash.com (free tier), create a Redis database,
   then replace the in-memory rate limiter in middleware.ts with @upstash/ratelimit.
   This makes the login limit hold across all Vercel serverless instances.

7. Run npm audit
   npm audit
   Review and fix any high or critical severity issues.
```

---

## Phase 4: Final Security Audit

After the user confirms they have completed the manual steps, produce this report:

```
## Final Security Audit - [Project Name]
Date: [today's date]

### Implemented This Session
[Each step with the file(s) changed]

### Covered by Cloudflare & Vercel (no action needed)
SSL/TLS, HSTS, DDoS mitigation, WAF, bot blocking, malware scanning,
IP rotation, DNS security, CDN, SHA-256, cipher suite management

### Manual Steps Completed
[Confirm which manual steps the user has done]

### Remaining Vulnerabilities
[Any issues that could not be auto-fixed, with recommended next steps]

### Packages Added
[Each package and why]

### Known Limitations
- Rate limiter resets on cold starts. For persistence use Upstash Redis.
- unsafe-inline in CSP weakens script protection. Consider nonce-based CSP.
- RLS policies must be applied manually in Supabase dashboard.
- MFA must be enabled in Supabase dashboard before enrollment code takes effect.
```
