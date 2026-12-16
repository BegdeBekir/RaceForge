<div align="center">

# RaceForge

**Finds race-condition candidates in your traffic and confirms a race by reading the application state back, including attempt-limit (lockout / OTP) races.**

[![build](https://github.com/BegdeBekir/RaceForge/actions/workflows/build.yml/badge.svg)](https://github.com/BegdeBekir/RaceForge/actions/workflows/build.yml)
[![release](https://img.shields.io/github/v/release/BegdeBekir/RaceForge?label=release&color=orange)](https://github.com/BegdeBekir/RaceForge/releases/latest)
![Burp Suite](https://img.shields.io/badge/Burp%20Suite-Montoya%20API-FF6633)
![Java](https://img.shields.io/badge/Java-17%2B-007396)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

[Features](#features) · [How it works](#how-it-works) · [Installation](#installation) · [Usage](#usage) · [Reported issues](#reported-issues) · [Build](#building-from-source)

</div>

---

**RaceForge – Race Condition Finder & Verifier** finds and confirms **race conditions** in limit-bound actions — coupon and gift-card redemption, votes and
likes, transfers and withdrawals, invites, OTP / 2FA verification and login attempts. It does three things that a
hand-built parallel request does not:

1. It **discovers** race candidates passively while you browse: state-changing, limit-bound requests are listed with the
   reasons (keywords, a readable counter or balance in the response). Discovery runs in Burp's passive scanner and on live
   Proxy traffic, and sends nothing.
2. It **confirms** a race by **reading the state back**: it reads a counter / balance twice before the burst (to prove it is
   stable), fires the request N times in one burst, reads it again and compares the effect with what one application is
   allowed to do. Similar-looking responses cannot fool it, and it says **UNVERIFIABLE** instead of guessing.
3. It tests **attempt-limit races**: more wrong attempts than the lockout allows are sent in one burst, and RaceForge counts
   how many the server actually evaluated before the lockout took hold.

## Features

- **Candidate discovery** (passive: a passive scan check for the traffic Burp audits, live Proxy traffic, and an on-demand **Scan Proxy history**): coupon / voucher, vote / like, transfer / withdrawal, invite / claim, OTP / 2FA and login requests, scored by path and parameter keywords and by a readable counter in the response; listed with reasons and the suggested test. No request is sent.
- **State-verified race**: the state is read twice before the burst (unreadable or unstable state → **UNVERIFIABLE**, and the burst is not sent), the request is sent N times in one burst, the state is read again. **RACE CONFIRMED** when the action took effect more times than allowed, **NO RACE** otherwise.
- **Read-back as in WriteProof**: a URL, a path (sent as GET with the tested request's cookies) or a full raw request; right-click any request → *use this as the read-back*. The value is a JSON path, a field name or a regex; left blank, RaceForge picks the counter-like field (balance, uses, count, remaining…) automatically.
- **Effect per application**: taken from the request's `amount` / `qty` parameter or set by you, so balances and points are judged correctly; a large change with an unknown unit is reported as UNVERIFIABLE, not as a race.
- **Attempt-limit race**: L + k deliberately wrong values (yours, cycled) in the OTP / code / PIN / password parameter in one burst, plus one follow-up attempt alone to capture the lockout answer; **LIMIT BYPASSED BY RACE** when more than L attempts were evaluated, **LIMIT ENFORCED** otherwise. An optional server-side attempt counter is read before and after as supporting evidence.
- **Single-packet bursts** through Burp (HTTP/2 single-packet attack, HTTP/1.1 last-byte sync) or a thread barrier; burst size capped at 30.
- **Settings checked as you type**: a malformed read-back URL or request, state expression, change per application or attempt parameter is shown in red; a test started with an invalid setting is listed as UNVERIFIABLE with the reason and sends nothing.
- Results table with full evidence (read-backs before / after, every burst request, the follow-up), Burp scanner issues for confirmed races, HTML / Markdown report export, results and candidates saved in the project; failed requests are logged with their context and counted in the tab.

## Compared with similar extensions

RaceForge 2 does three things no other race-condition extension does:

- It **finds the candidates** for you: limit-bound, state-changing requests in your traffic (coupons, votes, transfers, invites, OTP / login attempts), with the reasons, without sending anything.
- It **confirms a race by reading the state back**: the counter or balance is read twice before the burst (a stability check) and once after, so identical-looking responses do not hide a race and different-looking ones do not invent one; it reports **UNVERIFIABLE** and does not spend the action when the state cannot prove it.
- It has a dedicated **attempt-limit race** for lockouts, OTP / 2FA, PIN and login limits: it counts how many attempts were evaluated before the lockout and reports **LIMIT BYPASSED BY RACE**.

Turbo Intruder and Repeater's "send group in parallel" are sending engines: you find the request, build the race by hand and judge the responses yourself. They do not discover candidates, read the state before and after, or count evaluated attempts against a lockout. RaceForge uses Burp's own parallel / single-packet sending for its bursts and adds the discovery and the verdict around it.

## How it works

1. While you browse, RaceForge scores Proxy requests (and, in Burp Suite Professional, the traffic its passive scanner audits) and lists the limit-bound, state-changing ones in **Candidates**.
2. **State-verified race**: read state S0 twice → burst of N copies → read S1. Applications = |S1 − S0| ÷ (change per application).
3. **Attempt-limit race**: burst of L + k wrong attempts → one follow-up attempt alone → count the attempts that were evaluated (not answered with the lockout).

| Verdict | Meaning |
|---|---|
| **RACE CONFIRMED** | The state shows the action was applied more times than allowed (e.g. a single-use coupon used 10 times). |
| **LIMIT BYPASSED BY RACE** | More attempts were evaluated than the lockout limit allows. |
| **NO RACE** | The state changed exactly as one (allowed) application would. |
| **LIMIT ENFORCED** | No more than the limit was evaluated; the rest got the lockout answer. |
| **UNVERIFIABLE** | The state was not readable, was unstable, did not change at all, or no lockout was observed — RaceForge does not guess. |

## Installation

### Prebuilt JAR (recommended)

1. Download **`RaceForge.jar`** from the [latest release](https://github.com/BegdeBekir/RaceForge/releases/latest).
2. In Burp Suite open **Extensions → Installed → Add**.
3. Set **Extension type** to **Java**, select the downloaded JAR and click **Next**.
4. The extension loads without errors and a **RaceForge** tab appears in Burp's main window.

### Requirements

- Burp Suite **Professional** or **Community Edition**, a recent release with the Montoya API (2025.x or newer recommended).
- No extra libraries — the JAR is self-contained. Burp's bundled Java runtime is used.

## Usage

1. Browse the application through Burp. Open **RaceForge → Candidates** to see the limit-bound requests it found (or press **Scan Proxy history**).
2. Find the request that **shows the state** (a cart, a wallet, a profile with a counter), right-click it → **RaceForge: use this as the read-back**. Optionally enter a **State expression** (`$.cart.discountUses`, `balance`, or `regex:Uses: (\d+)`); blank = automatic.
3. Make sure the action is **fresh** (an unused coupon, a test account with a balance), then right-click the action → **RaceForge: state-verified race**.
4. For OTP / PIN / login: set the **Attempt limit** and some **wrong test values** for a lab / test account, then right-click the attempt request → **RaceForge: attempt-limit race**.
5. Red rows are confirmed races; open the evidence tabs to see the state before and after and every burst request.

## Settings

- **Read-back request** — URL, path or full raw request that shows the state; **State expression** — JSON path, field name or `regex:`; blank = automatic.
- **Change per application** — how much one application changes the state (blank = the request's amount / qty parameter, else 1); **Allowed applications** — normally 1.
- **Burst size** (default 10, max 30), **Burst engine** (Burp parallel / single packet, forced HTTP/2, forced HTTP/1.1, thread barrier), **Settle (ms)** before the read-back.
- **Attempt limit**, **Attempt parameter** (blank = detect otp / code / pin / password), **Wrong test values** (one per line, cycled).
- **Discover race candidates in Proxy traffic** (passive, on by default), **In-scope targets only** (on by default), **Report confirmed races as Burp issues**.

Malformed settings are shown in red next to the settings as you type. The race tests spend real actions (a coupon, a vote, a lockout), so they run only on an explicit right-click action and never from the active scanner. Scanner issues and passive-scanner discovery need Burp Suite Professional; live Proxy discovery, the history scan and both race tests work in Community.

Settings are stored with Burp's extension preferences and survive restarts.

## Reported issues

- Race condition: limit overrun confirmed by state read-back (High) — a single-use or limited action applied more times than allowed, proven by the state before and after the burst.
- Race condition: attempt limit bypassed (High) — more OTP / PIN / password attempts evaluated than the lockout allows.

Every issue includes a full description, remediation advice and highlighted request/response evidence.

## Burp Professional vs Community

| Capability | Professional | Community |
|---|:---:|:---:|
| RaceForge tab and context-menu actions | ✅ | ✅ |
| Issues in the Dashboard / Target tab | ✅ | — |

Every results table has **Export report…** (an HTML or Markdown report with the request/response evidence of each finding) and *Export CSV*. Results are also saved in the Burp project file and restored when Burp or the extension restarts (Community edition only has temporary projects, so export a report to keep them).

## Security and performance

- **Burp networking only**: every request goes through Burp (upstream proxies, session handling rules and scope apply).
- **No work on Burp's UI or HTTP threads**: network activity runs in background workers that stop when the extension is unloaded.
- **Large projects**: evidence is kept in Burp temporary files, site-map walks are limited to the target scope.
- **Hostile targets**: values from HTTP traffic are never rendered as HTML in the extension's UI, issues or reports.
- **Offline**: no online service is needed; everything ships in the JAR.

## Building from source

Requires a JDK **17 or newer** (`javac`, `jar` on `PATH`). Nothing else: the build script downloads the Montoya API from Maven Central,
compiles, runs the self-tests and writes `build/RaceForge.jar`.

```bash
git clone https://github.com/BegdeBekir/RaceForge.git
cd RaceForge
./build.sh          # Linux, macOS, Git Bash
```

```powershell
.\build.ps1         # Windows PowerShell
```

### Maven / IntelliJ IDEA

The repository is a standard Maven project (`pom.xml`), so it opens directly in **IntelliJ IDEA**, Eclipse or VS Code:
*File → Open →* select the cloned folder. The Montoya API is a `provided` dependency — compiled against, never bundled.

```bash
mvn package         # compiles, runs the self-tests, writes target/RaceForge.jar
mvn package -DskipTests
```

The Java package is `io.github.begdebekir.burp.raceforge` (reverse-DNS of the author's GitHub Pages domain), so it never clashes with
other extensions loaded in the same Burp instance.

The detection logic lives in plain Java classes that are covered by `src/test/java/.../SelfTest.java`; the same tests run in
[GitHub Actions](https://github.com/BegdeBekir/RaceForge/actions) on every push.

### Project layout

```
src/main/java/io/github/begdebekir/burp/raceforge/    extension + detection logic
src/main/java/io/github/begdebekir/burp/common/   shared helpers (results table, issues, HTTP, similarity, JSON)
src/test/java/                               dependency-free self-tests
pom.xml                                      Maven build (IDE import, `mvn package`)
build.sh / build.ps1                         one-command build without Maven
```

## Part of the Burp extension arsenal

| Extension | What it does |
|---|---|
| [WriteProof](https://github.com/BegdeBekir/WriteProof) | Verify broken access control on writes (POST/PUT/PATCH/DELETE) by reading the resource back |
| [SessionLifecycle](https://github.com/BegdeBekir/SessionLifecycle) | Verify sessions/tokens die on logout, password change, expiry, fixation and refresh reuse |
| [ScopeMatrix](https://github.com/BegdeBekir/ScopeMatrix) | Test if an API enforces OAuth token scope, audience, client and expiry (token × endpoint) |
| [ForbiddenMapper](https://github.com/BegdeBekir/ForbiddenMapper) | Map what exists behind a 401/403 and find children where access control is missing |
| [InputTrail](https://github.com/BegdeBekir/InputTrail) | Second-order sink mapper: where stored input resurfaces, for stored XSS and CSV injection |
| [TemplateTrap](https://github.com/BegdeBekir/TemplateTrap) | SSTI detection and template-engine fingerprinting |
| [SSRF-Pivot](https://github.com/BegdeBekir/SSRF-Pivot) | Map what a confirmed SSRF can reach and test whether its URL filter is consistent |
| [PropertyScope](https://github.com/BegdeBekir/PropertyScope) | Mass assignment proven by read-back; data exposure judged against the app's client code |
| [ResetPoison](https://github.com/BegdeBekir/ResetPoison) | Prove password-reset link poisoning with Burp Collaborator, one host input at a time |
| [CacheKey-Mapper](https://github.com/BegdeBekir/CacheKey-Mapper) | Map what a web cache keys on: params, query, path case, slash, Host port, headers, TTL |
| **RaceForge** (this one) | Find race candidates, confirm races by state read-back, test attempt-limit bypass races |
| [GraphQL-AccessMatrix](https://github.com/BegdeBekir/GraphQL-AccessMatrix) | Role-based access-control matrix for GraphQL operations, fields and Relay objects |
| [ChunkHunter](https://github.com/BegdeBekir/ChunkHunter) | Find and read the SPA JavaScript chunks your browser never loaded (webpack, Vite, Next.js) |
| [TakeoverWatch](https://github.com/BegdeBekir/TakeoverWatch) | Subdomain takeover detection (CNAME + fingerprints) |
| [UploadExposure](https://github.com/BegdeBekir/UploadExposure) | Audit the stored upload: who can read it, guessable names, serving headers, signed URLs |

## Legal disclaimer

This tool is intended **only for authorised security testing** — penetration tests, bug bounty programmes within their scope, CTFs and
your own applications. Sending attack traffic to systems you do not have explicit permission to test is illegal in most countries.
The author accepts no liability for misuse or damage caused by this software.

## License

[MIT](LICENSE) © Bekir Begde
