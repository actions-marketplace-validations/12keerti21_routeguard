# Benchmark

How well routeguard finds real authorisation bugs, and how much noise it makes on well-built apps.

## 1. Existing scanners miss authorisation bugs

[VAmPI](https://github.com/erev0s/VAmPI) is a deliberately vulnerable API with nine documented bugs.
Each was checked by hand, then scanned with Semgrep (`p/security-audit` and `p/owasp-top-ten`, 233 rules)
and Bearer (88 rules).

| Bug | OWASP API 2023 | Semgrep | Bearer | routeguard |
|---|---|---|---|---|
| Any user reads another user's book secret | API1 BOLA | ❌ | ❌ | ✅ |
| Register as admin with `"admin": true` | API3 Mass assignment | ❌ | ❌ | ✅ |
| Change another user's password | API1 BOLA | ❌ | ❌ | ✅ |
| SQL injection in user lookup | API8 Injection | ❌ | ❌ | ❌ (not an authorisation check) |
| Debug endpoint lists every user and password | API3 Data exposure | ❌ | ❌ | ✅ |
| User and password enumeration | API2 Broken authentication | ❌ | ❌ | ❌ |
| Regex denial of service on email update | API4 Resource consumption | ❌ | ❌ | ❌ |
| No rate limit on login | API4 Resource consumption | ❌ | ❌ | ✅ |
| Weak JWT signing key | API2 Broken authentication | ✅ | ❌ | ✅ |
| **Found** | | **1 of 9** | **0 of 9** | **6 of 9** |

routeguard reads VAmPI's routes from its OpenAPI spec (connexion) and also flags `app.run(debug=True)`.
Run live, `verify` confirmed the book BOLA (a second user read the first user's book), the password
leak on the debug endpoint, a Python traceback on a malformed id, and the missing login limit.

## 2. routeguard on vulnerable Express APIs

Bugs documented by each project, and whether routeguard reports them.

| Target | Documented bug | Found |
|---|---|---|
| [vulnerable-rest-api](https://github.com/bnematzadeh/vulnerable-rest-api) | BOLA on `GET /api/users/:name` and `PUT /api/users/:id` | ✅ |
| | Function-level authorisation on book and author create, edit and delete | ✅ |
| | Mass assignment on `POST /api/users` | ✅ |
| | SSRF on `PUT /api/users/:id` | ✅ |
| | Old development copy of `GET /api/users` without auth | ✅ |
| [APIGOAT](https://yusufarbc.github.io/apigoat) | API1 BOLA on file routes | ✅ |
| | API3 property-level authorisation and `isAdmin` from the body | ✅ |
| | API5 function-level authorisation on books | ✅ |
| | API6 unthrottled bookings | ✅ |
| | API7 SSRF on `/weather` | ✅ |
| | API8 open CORS and a debug endpoint | ✅ |
| | API10 third-party data relayed unchecked | ✅ |
| [OWASP Juice Shop](https://github.com/juice-shop/juice-shop) | View another user's basket | ✅ |
| | Exposed metrics | ✅ |
| | SSRF through the profile image URL | ✅ |
| | Forged coupons (no limit on coupon redemption) | ✅ |
| | Brute-forceable login | ✅ |

Bugs routeguard also found that the projects do not list:

- vulnerable-rest-api: any signed-in user can delete any user; logs and a key are served without auth;
  login and sign-up return the password hash; JWT verification accepts both RS256 and HS256 (algorithm
  confusion); the admin login has no rate limit.
- APIGOAT: an API key written into a URL.
- Juice Shop: checking out another user's basket, and editing another user's basket items.

## 3. Static findings confirmed at runtime

`routeguard verify` against a live OWASP Juice Shop (Docker), with two ordinary customer accounts:

| Route | Verdict |
|---|---|
| `GET /rest/basket/:id` | CONFIRMED: the second user reads the first user's basket (static BOLA finding confirmed) |
| `GET /api/Users/:id` | CONFIRMED: the second user reads the first user's account (missed by static analysis: generic handler) |
| `GET /metrics`, `/rest/admin/application-configuration`, `/rest/admin/application-version` | CONFIRMED: reachable with no credentials (static BFLA findings confirmed) |
| `GET /api/Addresss/:id`, `GET /api/Cards/:id` | PROTECTED: the second user is refused (static analysis agreed) |
| Product reviews, delivery methods, order tracking, recycling | PUBLIC: open by design |

Fourteen routes replayed, including the static scan, in under a second.

The probes on the same run, with `--probe-rate-limits --probe-ssrf`:

| Probe | Verdict |
|---|---|
| Forged JWT | CONFIRMED: a token with `alg: none` is accepted |
| SSRF | CONFIRMED: `POST /profile/image/url` fetched the URL sent in `imageUrl` |
| Rate limits | CONFIRMED: 20 wrong logins in a row on `/rest/user/login` and three passkey routes, none limited |
| Error leaks | CONFIRMED: a malformed id on `GET /api/Recycles/:id` returns a parser error |
| CORS | PUBLIC: `*` without credentials |
| Security headers | PROTECTED: `nosniff` set, framework not named |

## 4. Noise on real applications

Eighteen open-source Express apps, most of them well maintained. A good result here is few findings,
and HIGH findings that hold up when read by hand.

| App | Routes | HIGH | MEDIUM | LOW |
|---|---|---|---|---|
| [Overleaf](https://github.com/overleaf/overleaf) | 502 | 2 | 4 | 13 |
| [Ghost](https://github.com/TryGhost/Ghost) | 336 | 0 | 0 | 4 |
| [Directus](https://github.com/directus/directus) | 307 | 0 | 0 | 4 |
| [OWASP Juice Shop](https://github.com/juice-shop/juice-shop) (vulnerable on purpose) | 124 | 8 | 9 | 6 |
| [NodeBB](https://github.com/NodeBB/NodeBB) | 118 | 1 | 4 | 2 |
| [hackathon-starter](https://github.com/sahat/hackathon-starter) | 103 | 0 | 1 | 1 |
| [Actual Budget](https://github.com/actualbudget/actual) (sync server) | 70 | 1 | 2 | 4 |
| [Kutt](https://github.com/thedevs-network/kutt) | 63 | 0 | 0 | 2 |
| [Uptime Kuma](https://github.com/louislam/uptime-kuma) | 56 | 0 | 0 | 3 |
| [HedgeDoc 1.x](https://github.com/hedgedoc/hedgedoc) | 56 | 0 | 1 | 5 |
| [Verdaccio](https://github.com/verdaccio/verdaccio) | 55 | 0 | 0 | 3 |
| [Etherpad](https://github.com/ether/etherpad-lite) | 40 | 1 | 0 | 8 |
| [mongo-express](https://github.com/mongo-express/mongo-express) | 32 | 0 | 0 | 1 |
| [AfterAcademy backend](https://github.com/afteracademy/nodejs-backend-architecture-typescript) | 30 | 0 | 0 | 2 |
| [RealWorld example](https://github.com/gothinkster/node-express-realworld-example-app) | 20 | 0 | 1 | 3 |
| [node-express-boilerplate](https://github.com/hagopj13/node-express-boilerplate) | 15 | 0 | 0 | 1 |
| [express-rest-boilerplate](https://github.com/danielfsousa/express-rest-boilerplate) | 15 | 0 | 4 | 3 |
| [bulletproof-nodejs](https://github.com/santiq/bulletproof-nodejs) | 6 | 0 | 2 | 2 |
| **Total** | **1,948** | **13** | **28** | **67** |

Every HIGH and MEDIUM outside Juice Shop was read by hand:

| Finding | Verdict |
|---|---|
| Overleaf: `/debug/events` and `/metrics` without auth on internal services | Real. Safe only while those services stay off the public network. |
| Actual: `/metrics` (memory and uptime) without auth | Real, low impact |
| Etherpad: the admin API's OpenAPI spec is public | Real, low impact |
| Boilerplates and RealWorld: login, sign-up and reset routes with no rate limit | Real |
| hackathon-starter: a search term placed into a fixed API host's URL | Real, low impact |
| Overleaf: first-admin setup with no rate limit | Real, low impact: it works once |
| NodeBB: error objects returned by the asset minifier | Real, low impact |
| NodeBB: `/api/config` is public | By design: the browser client needs it |
| NodeBB: login and registration with no rate limiter | Arguable: NodeBB locks accounts after failed attempts instead |
| Actual: bank-sync steps any signed-in user can run | Arguable: depends on multi-user mode |
| Overleaf and NodeBB: development routes (Overleaf's `/dev/csrf`, a NodeBB debug route) | By design: development only |
| HedgeDoc: redirect to the URL GitHub's API returns | Fair, though the provider is trusted |

No HIGH or MEDIUM finding was a plain false positive. Scanning all 18 apps (1,948 routes) takes about 12 seconds on a laptop.

Not included: Wiki.js 3 is built on Fastify, and routeguard says so and stops trusting its own results
there; Habitica registers its routes through its own framework, so only a handful are visible.

## 5. Go

The same checks on Go: deliberately vulnerable apps, then open-source ones.

**A vulnerable `net/http` API** (in `tool/test/fixtures/go/nethttp`, standard library only) with seven
planted bugs and a safe twin of the main one. The static scan found all seven and left the safe route
alone. Run in Docker, `verify` with `--probe-rate-limits --probe-ssrf` confirmed every one of them:

| Bug | Static | Runtime |
|---|---|---|
| Any user reads any order (`GET /api/orders/{id}`) | BOLA | CONFIRMED: the second user got the first user's order |
| Password hash in `GET /api/me` | DATA_EXPOSURE | CONFIRMED: `passwordHash` in the answer |
| Server fetches `?url=` | SSRF | CONFIRMED: the listener was called |
| Origin echoed with credentials | CORS (HIGH) | CONFIRMED |
| Stack trace on a malformed id | ERROR_LEAK | CONFIRMED: a goroutine trace in the answer |
| Token signature never checked | (not visible statically) | CONFIRMED: an `alg: none` token was accepted |
| `/dev/vars` left in | NON_PROD_ROUTE | CONFIRMED: answers anyone |
| Login with no limiter | RATE_LIMIT | CONFIRMED: 20 wrong logins, none limited |

**Vulnerable and example apps.** On OWASP crAPI's Go service, routeguard flags the coupon flows
(business logic) and the post lookup by id. The Gin, Echo and Fiber RealWorld examples come out with
their login rate limit and a few public lookups; the Gin one checks authorship before every edit, and
routeguard agrees.

**Open-source Go apps:**

| App | Framework | Routes | HIGH | MEDIUM | LOW |
|---|---|---|---|---|---|
| [Gitea](https://github.com/go-gitea/gitea) | chi (own wrapper) | 1,222 | 5 | 16 | 178 |
| [Mattermost](https://github.com/mattermost/mattermost) | gorilla/mux | 843 | 23 | 2 | 59 |
| [Vikunja](https://github.com/go-vikunja/vikunja) | Echo | 202 | 9 | 3 | 16 |
| [listmonk](https://github.com/knadh/listmonk) | Echo | 191 | 2 | 0 | 13 |
| [PhotoPrism](https://github.com/photoprism/photoprism) | Gin | 183 | 1 | 0 | 51 |
| [Woodpecker CI](https://github.com/woodpecker-ci/woodpecker) | Gin | 182 | 4 | 3 | 21 |
| [Miniflux](https://github.com/miniflux/v2) | net/http | 179 | 0 | 5 | 3 |
| [Gotify](https://github.com/gotify/server) | Gin | 46 | 2 | 1 | 6 |
| [Gin RealWorld](https://github.com/gothinkster/golang-gin-realworld-example-app) | Gin | 27 | 0 | 1 | 3 |
| [Echo RealWorld](https://github.com/xesina/golang-echo-realworld-example-app) | Echo | 20 | 0 | 2 | 3 |
| [Fiber RealWorld](https://github.com/alpody/golang-fiber-realworld-example-app) | Fiber | 20 | 0 | 4 | 3 |
| [ntfy](https://github.com/binwiederhier/ntfy) | net/http | 13 | 0 | 0 | 12 |
| [OWASP crAPI](https://github.com/OWASP/crAPI) (community service) | gorilla/mux | 11 | 0 | 4 | 4 |
| [memos](https://github.com/usememos/memos) | net/http (mostly gRPC) | 11 | 0 | 0 | 5 |

| Finding | Verdict |
|---|---|
| Mattermost, Vikunja, Woodpecker: `/debug/pprof` and `/metrics` without a role check | Real while those listeners are reachable; most are behind a setting |
| Mattermost: `GET /redirect_location` makes a HEAD request to a client URL | Mitigated: it runs only with link previews on, through an HTTP client built to refuse internal addresses |
| Mattermost: `/system/e2e/*` test helpers | Real routes, disabled unless testing is switched on |
| Gitea: Actions artifact routes and LFS verify reading by run or repo id | Arguable: a runner token or LFS token gates them, checked deeper than routeguard follows |
| listmonk, Gotify: `config` routes with no role check | Arguable: per-user plugin or client config |
| Miniflux: `GET /v1/feeds/{feedID}` returns the feed's basic-auth password | Real, low impact: the owner gets back the credentials they saved for that feed |
| Woodpecker: a CLI helper that echoes any origin with credentials | Real code, but in the CLI's local login helper, not the server |

Scanning all 14 Go apps (about 3,150 routes) takes about 30 seconds on a laptop. Routes behind a
setting (`if setting.EnablePprof { ... }`) are reported LOW and say which setting.

## 6. Python

Flask (with blueprints, Flask-RESTful and connexion), FastAPI and Django REST Framework.

**Deliberately vulnerable apps.** VAmPI: 6 of 9 (section 1). we45's Vulnerable Flask App: both
customer lookups by id (one by URL, one by an id in the JSON body), the card numbers they return, a JWT
decoded without verifying the signature and a secret key in the code. OWASP crAPI's Django workshop:
the documented mechanic-report BOLA (`?report_id=`), service requests any mechanic can change, a JWT
decoded without verification and `debug=True`. The Django RealWorld example: articles any user can
update and comments any user can delete, both known gaps in that example.

**Open-source Python apps:**

| App | Framework | Routes | HIGH | MEDIUM | LOW |
|---|---|---|---|---|---|
| [NetBox](https://github.com/netbox-community/netbox) | Django REST Framework | 948 | 0 | 1 | 3 |
| [Mealie](https://github.com/mealie-recipes/mealie) | FastAPI | 285 | 0 | 4 | 4 |
| [CTFd](https://github.com/CTFd/CTFd) | Flask | 245 | 2 | 0 | 7 |
| [Healthchecks](https://github.com/healthchecks/healthchecks) | Django | 178 | 0 | 1 | 9 |
| [Redash](https://github.com/getredash/redash) | Flask-RESTful | 126 | 1 | 4 | 5 |
| [Paperless-ngx](https://github.com/paperless-ngx/paperless-ngx) | Django REST Framework | 110 | 0 | 2 | 3 |
| [Wagtail](https://github.com/wagtail/wagtail) | Django | 62 | 0 | 0 | 3 |
| [Full Stack FastAPI Template](https://github.com/tiangolo/full-stack-fastapi-template) | FastAPI | 23 | 0 | 3 | 1 |
| [Django RealWorld](https://github.com/gothinkster/django-realworld-example-app) | Django REST Framework | 21 | 4 | 2 | 2 |
| [FastAPI RealWorld](https://github.com/nsidnev/fastapi-realworld-example-app) | FastAPI | 19 | 0 | 1 | 2 |

| Finding | Verdict |
|---|---|
| CTFd: `app.run(debug=True)` in `serve.py` and `wsgi.py` | Real, but only when started by hand for development |
| Redash: `GET /api/config` without auth | By design: the browser client needs it |
| Redash: query API keys in alert and dashboard answers | Arguable: users with access to the query may use its key |
| FastAPI template, Mealie, Paperless, NetBox: login, reset and TOTP routes with no rate limit | Real or arguable: some limit at the proxy |

Every HIGH and MEDIUM was read by hand; none was a plain false positive. The rules know the patterns
these apps use to stay safe: DRF querysets restricted in a base view, repositories built per group,
`get_by_id_and_org(id, current_org)`, `require_admin_or_owner(record.user_id)`, ownership comparisons,
object permission classes, signed badge links and settings-guarded debug views. Scanning the ten apps
(2,081 Python routes across all fourteen targets) takes about 8 seconds.


## 7. Nine more open-source APIs

Nine apps not used while building routeguard, scanned with 2.1.0 and read by hand. 2.1.0 reported
about 60 HIGH findings across them; every one was a routeguard false positive, and 2.1.1 fixes them.

| App | Language | Routes | HIGH | MEDIUM | LOW |
|---|---|---|---|---|---|
| [n8n](https://github.com/n8n-io/n8n) | TypeScript (decorator controllers) | 1,106 | 8 | 14 | 31 |
| [Baserow](https://github.com/baserow/baserow) | Python (DRF) | 807 | 0 | 16 | 18 |
| [Plane](https://github.com/makeplane/plane) | Python (DRF) | 712 | 0 | 19 | 10 |
| [Label Studio](https://github.com/HumanSignal/label-studio) | Python (DRF) | 297 | 0 | 0 | 1 |
| [Gogs](https://github.com/gogs/gogs) | Go (flamego) | 277 | 0 | 9 | 68 |
| [Navidrome](https://github.com/navidrome/navidrome) | Go (chi) | 179 | 0 | 3 | 55 |
| [linkding](https://github.com/sissbruecker/linkding) | Python (Django) | 68 | 0 | 0 | 2 |
| [PocketBase](https://github.com/pocketbase/pocketbase) | Go | 54 | 0 | 0 | 11 |
| [Parse Server](https://github.com/parse-community/parse-server) | JavaScript | 5 | 0 | 0 | 1 |

What 2.1.0 got wrong, and 2.1.1 now handles:

- Go: flamego and macaron routers, PocketBase's own router, method calls resolved by receiver and
  struct field type (so an app's `store.GetByID` is followed, not taken as a raw database read),
  optional auth middleware.
- Python: a hard-coded `SECRET_KEY` replaced by a production settings file, a discarded
  `jwt.decode`, CORS with an origin allow-list, ownership checks delegated to helpers.
- Express: client calls in promise chains (`return api.get(...)`) read as routes, CORS set up only
  in development code.
- All languages: health and version probes, `GET /metrics` (now MEDIUM), writes keyed only by UUIDs
  (now MEDIUM).

Since then routeguard also reads decorator controllers (NestJS `@Controller`, routing-controllers,
n8n's `@RestController`, with `@Param`, `@CurrentUser`, `@UseGuards`, `@Public` and global guards)
and Django urlconfs built from splatted lists, reassigned `urlpatterns` and `decorate_urlpatterns`.
That took n8n from 49 to 1,106 routes, Plane from 63 to 712 and linkding from 2 to 68.

n8n's 8 HIGHs: `GET /rest/debug/multi-main-setup` skips auth on purpose and is worth a look; the
two dynamic-credential BOLAs are false positives (a middleware checks a token, but its name does not
say so); the five BFLAs come from route names (`/agents/system`, `/gateway/config`) and are
arguable. Most remaining MEDIUMs are login, reset and verification routes with no rate limit, which these apps
may limit at the proxy. The Navidrome BOLAs are false positives: the ownership check sits behind a
repository interface routeguard does not follow. The Gogs BOLAs and BFLAs are not yet confirmed
either way.

**Coverage gaps.** Parse Server registers its routes through its own router classes, so only 5 are
mapped, and PocketBase routes lack their `/api` prefix. Findings on those two apps cover only the
routes routeguard maps.

## 8. Published advisories: does routeguard find the real bug?

The tables above count findings. This one asks the question a buyer asks: given a real,
published authorisation bug, does routeguard point at it? We took 20 GitHub Security Advisories
(CWE-639, 862, 863, 285) from 9 open-source apps in languages routeguard reads, checked out the
code just before each fix, scanned it, and looked for a finding on the vulnerable route.

| Advisory | App | Bug | Result |
|---|---|---|---|
| [GHSA-jj5m-h57j-5gv7](https://github.com/advisories/GHSA-jj5m-h57j-5gv7) | Gogs | Cross-repository comment edit and delete | **Found** (HIGH, cross-parent BOLA) |
| [GHSA-qm72-8prh-g92x](https://github.com/advisories/GHSA-qm72-8prh-g92x) | Gitea | Tracked-time delete not scoped to the issue | **Found** (HIGH, cross-parent BOLA) |
| [GHSA-g8gc-6c4h-jg86](https://github.com/advisories/GHSA-g8gc-6c4h-jg86) | wger | `nutritional_values` reads any user's plan | **Found** (MEDIUM BOLA) |
| [GHSA-x3vf-mgxj-7785](https://github.com/advisories/GHSA-x3vf-mgxj-7785) | Lemur | Non-admin role members rewrite roles | **Found** (HIGH BOLA) |
| [GHSA-w8jj-cwmc-wgq2](https://github.com/advisories/GHSA-w8jj-cwmc-wgq2) | Ech0 | System logs readable by non-admins | **Found** (HIGH BFLA) |
| [GHSA-m983-7426-5hrj](https://github.com/advisories/GHSA-m983-7426-5hrj) | Ech0 | Public `/api/allusers` | **Found** (MEDIUM data exposure) |
| [GHSA-cv22-72px-f4gh](https://github.com/advisories/GHSA-cv22-72px-f4gh) | Gogs | Cross-repository label change | Near: label reads flagged, not the write |
| [GHSA-cj9g-27ph-4cgv](https://github.com/advisories/GHSA-cj9g-27ph-4cgv) | wger | Routine logs readable by others | Near: LOW, by route name only |
| [GHSA-8jcj-g9f4-qx42](https://github.com/advisories/GHSA-8jcj-g9f4-qx42) | memos | Any user deletes any reaction | **Found** (HIGH BOLA, gRPC-gateway route) |
| [GHSA-8p44-g572-557h](https://github.com/advisories/GHSA-8p44-g572-557h) | memos | Any user changes or deletes any attachment | **Found** (HIGH BOLA, gRPC-gateway route) |
| [GHSA-99m2-qwx6-2w6f](https://github.com/advisories/GHSA-99m2-qwx6-2w6f) | memos | Identity providers changed by non-admins | Missed: no record id to trace, the missing check is a role |
| [GHSA-f95f-77jx-fcjc](https://github.com/advisories/GHSA-f95f-77jx-fcjc), [GHSA-jfmm-mjcp-8wq2](https://github.com/advisories/GHSA-jfmm-mjcp-8wq2), [GHSA-mr3j-p26x-72x4](https://github.com/advisories/GHSA-mr3j-p26x-72x4) | Vikunja | Link shares, attachments, comments | Missed: one generic handler, checks in model `CanRead` methods |
| [GHSA-p9f5-h3rx-j5qw](https://github.com/advisories/GHSA-p9f5-h3rx-j5qw) | Gogs | Attachment download skips repository access | Missed: public UUID link, treated as intended |
| [GHSA-xppv-4jrx-qf8m](https://github.com/advisories/GHSA-xppv-4jrx-qf8m) | wger | `permission_required` set without the mixin that enforces it | **Found** (HIGH BFLA), and a second view with the same mistake that upstream fixed later |
| [GHSA-4h97-p9wq-chqj](https://github.com/advisories/GHSA-4h97-p9wq-chqj) | Lemur | Ownership check runs only on one branch | Missed: path-sensitive |
| [GHSA-3vf6-64vr-3g56](https://github.com/advisories/GHSA-3vf6-64vr-3g56) | Open WebUI | Tasks cancelled before the ownership check | Missed: side effect before the check |
| [GHSA-fwcm-rqvw-j3p7](https://github.com/advisories/GHSA-fwcm-rqvw-j3p7), [GHSA-8ghr-w65f-j3qr](https://github.com/advisories/GHSA-8ghr-w65f-j3qr) | FUXA | Guest access, operator-to-admin scheduler | Missed: runtime-mode and role semantics |

**Result: 9 of 20 found, 2 near, 9 missed.** Before these rounds routeguard found 2 (Lemur, Ech0
logs). The first round added three general checks, each tested on the fixed versions and on the 61
earlier apps:

- **Cross-parent BOLA (Go).** Under `/repos/:owner/:repo/comments/:id`, the role is checked on the
  repository in the URL, but the comment is loaded by its own id and never tied to that repository.
  Gitea and Gogs flag only the advisory routes; their fixed versions flag nothing.
- **DRF object permissions skipped.** A permission class with only `has_object_permission` runs
  through `get_object()`; `Plan.objects.get(pk=pk)` in an action walks past it.
- **Open user lists.** `GetAllUsers()` behind no login. It also finds VAmPI's documented
  `GET /users/v1` leak.

A second round added:

- **gRPC-gateway services.** Routes come from the `google.api.http` options in `.proto` files and
  are handled by the Go method of the same name; the auth interceptor and its allowlist of public
  methods decide which need a login. memos' reaction and attachment advisories are found.
- **`permission_required` with nothing to enforce it** on a plain Django view.

What a static tool cannot see here: checks that depend on runtime state (Lemur, FUXA), side effects
ordered before the check (Open WebUI), and authorisation inside generic model methods (Vikunja).
These are the cases `routeguard verify` against a running app is for.

**Confirmed live.** Against Gitea 1.25.4 in Docker, `routeguard verify --allow-writes` with two
users replayed the tracked-time finding: a collaborator removed from a private repository deleted
their old time entry through their own repository's URL (204), while the direct URL refused (404).
On 1.25.5 the same request is refused (404). Across all 725 replayed requests that was the only
CONFIRMED verdict; public package indexes and the caller's own `/user/…` writes are no longer
reported as leaks.

## 9. Precision on 73 real apps, reviewed one by one

Every HIGH and MEDIUM finding on the 73 pinned apps in `bench/corpus.json` was checked against the
app's source and labelled true or false, with the deciding line, in `bench/reviews.json`. The
benchmark (`node bench/run.js`) rescans them on every change and fails if a true finding is lost.

| | True | False | Precision |
|---|---|---|---|
| First review | 128 | 277 | 31.6% |
| After the fixes below | 129 | 110 | 54.0% |
| After the second round | 129 | 85 | 60.3% |
| After the third round | 129 | 54 | 70.5% |

Two of the 128 were relabelled false for consistency: a passkey login (as Gitea's passkey login
already was) and a profiler registered only in debug mode (as Mattermost's already was). Three
voucher routes in pretix, found after the first review, were added as true.

What the false findings had in common, and what changed:

- **Checks declared, not called.** Fastify routes that list `config.permissions` for a global hook,
  n8n controllers whose `@Middleware()` method checks access before every route, DRF
  `throttle_classes` and `DEFAULT_THROTTLE_CLASSES`, and Django forms that call `rate_limit()`.
- **Endpoints that exist only behind a setting.** pprof and metrics servers started after
  `if !cfg.Metrics.Enable { return }`, a few calls up; `app.run(debug=True)` under `__main__` that no
  Dockerfile or Procfile starts.
- **Words that only look risky.** A sort `order`, a `verify` that checks an LFS object, a passkey
  login, `system` as an adjective (`/agents/system/:id`), a "send a test" feature, client config and
  static files under `/admin`, and reads under `/public/` or `/anchor/`.
- **Checks one or two calls down.** A service that calls `canCreateMetric()`, a Go check handed the
  request (`checkAttachmentPermission(ctx, r, attachment)`), an inline middleware that calls
  `reqPackageAccess`, and a lookup limited to the parent the middleware loaded
  (`GetByRepoID(c.Repo.Repository.ID, id)`).
- **Calls that are not routes.** `$registry.get("application", name)`, Mongoose hooks and frontend
  client calls with an options object.
- **Copies that check inside the handler.** A second copy of a route with less middleware whose
  handler validates the session or membership itself.

The second round: decorators that set metadata a NestJS guard in the same file reads
(`@MaintenanceRoute()`), first-run-only routes (`@Authenticated({ setup: true })`), `err.stack`
only when an error object goes into a response (not `Resource.stack()` or `process.send`), verify
links (`/email/verify`, `token-verify`) and demo resets that take no code, admin-only switches, Go
secrets cleared in a helper or masked before the answer, enrolment routes that show the caller
their own new secret, a caller handed to a Go handler as `viewer *User`, and client values that go
encoded into a fixed host's query string.

The third round: Go checks handed only the request that read the URL's id themselves
(`validateRunID(ctx)`), `filename` and `path` parameters, public profile pages, catalogues the app
ships (`/node-types/:name`, `credentialTypes.getByName`), admin pages that only return a version or
config, writes to an in-memory `Map`, public forms under `/public/`, bodies checked by a validator
middleware, scripts and test runners, a debugger bound to `127.0.0.1`, Django's `check_token(user,
token)`, image files, and second copies of a route whose real handler, two calls down or in the
viewset's `get_queryset()`, checks the caller.

What is left is mostly checks inside model or service layers (growthbook's `canCreate` hooks,
navidrome's `userFilter`, Gitea's runner-task checks), records public by design (RealWorld profiles,
forum posts), and NestJS custom guards such as `@MaintenanceRoute()`.

## 10. Confirmed live: memos

The static scan of memos v0.25.2 flags the advisory routes HIGH (section 8). `routeguard verify
--allow-writes` then replayed them in Docker against 0.25.2 and the fixed 0.25.3, with two ordinary
users: Alice owns a private memo with a reaction and an attachment; Bob tries to reach them.

| Route | 0.25.2 | 0.25.3 | Advisory |
|---|---|---|---|
| `PATCH /api/v1/memos/:name/attachments` (Bob replaces Alice's attachments) | CONFIRMED (200) | PROTECTED (403) | GHSA-8p44-g572-557h |
| `PATCH /api/v1/memos/:name/relations` | CONFIRMED (200) | PROTECTED (403) | fixed in the same release |
| `DELETE /api/v1/reactions/:name` (Bob deletes Alice's reaction) | CONFIRMED (200) | PROTECTED (403) | GHSA-8jcj-g9f4-qx42 |

Since then `check` judges a write by its effect (section 14): it confirms one only when the owner's
record, read before and after, changed or disappeared. The attachment and relation writes have a read
route and stay confirmed by that test; `DELETE /api/v1/reactions/:name` has none, so a rerun would
report it as inconclusive rather than confirmed.

On 0.25.3, Bob was still refused the private memo itself but could list its reactions and
attachments (filename, size) and post a comment on it; `verify` reported those as CONFIRMED. No
advisory covers them. The current release (26.11.3) refuses all of them, so they were closed later.
Setup: three accounts through the public sign-up (the first becomes the host and is not used),
personal access tokens for Alice and Bob, and the record names in the config's `routes`.

## 11. Confirmed live: wger, with `routeguard check`

GHSA-xppv-4jrx-qf8m: wger's gym-config edit view set `permission_required` without the mixin that
enforces it. The static scan flags it (section 8). `routeguard check` against the Docker images,
with the built-in admin as the owner and an ordinary account as the other user, gave:

| Request | wger 2.4 | wger 2.5 (fixed) |
|---|---|---|
| `GET /en/config/gym-config/edit` | CONFIRMED: owner, ordinary user and anonymous all 200 | REFUTED: all redirected to the login page |
| Ordinary user submits the form (with its CSRF token, by hand) | 302, and the instance's default gym changed | 403, nothing changed |

Getting there took three fixes, each now tested: Django `include(("app.urls", "name"))` and
`i18n_patterns(...)` keep their prefixes (the route is `/{lang}/config/gym-config/edit`, not
`/gym-config/edit`); `{lang}` is not a record id; and a page that differs only by its CSRF token is
the same page, while a redirect to the login page is a refusal.

Three apps are now confirmed live: Gitea (section 8), memos (section 10) and wger.

## 12. Five apps the scan was never tuned on

The 70% above was measured on the same apps the fixes were made against. To see what holds on new
code, five apps were scanned cold and every HIGH and MEDIUM finding was reviewed against the source:
Outline (Koa), remark42 (Go, routegroup), WriteFreely (Go, gorilla), LNbits (FastAPI) and Baby Buddy
(Django).

| | True | False |
|---|---|---|
| Cold scan | 2 | 42 |
| After fixing the two framework gaps it exposed (FastAPI `check_super_user`, Go routegroup) | 2 | 23 (+2 not yet reviewed) |

Both true findings are missing rate limits in WriteFreely (sign-up, password change). The access-control
suspects were almost all false, for reasons a scan cannot fully see: checks in libraries and repository
filters, limits applied to whole route groups, and records public by design. Of the "code facts", 2
were true and 3 false.

This is why routeguard now reports code facts as findings, lists access control as suspects, and
leaves the verdict on those to `routeguard check` against a running copy (sections 10 and 11).

## 13. `check` on two of the unseen apps

The same two apps, run in Docker with two ordinary accounts each, and compared with the review in
section 12:

| App | Static suspect or fact | Review | `check` said |
|---|---|---|---|
| LNbits | BOLA `PUT /api/v1/assets/{asset_id}` | false | PROTECTED: the other user got 404 |
| LNbits | the other 87 planned requests | (no findings) | nothing confirmed |
| WriteFreely | RATE_LIMIT `POST /api/auth/login` | false (3-second throttle per account) | PROTECTED: 429 after 2 attempts |
| WriteFreely | RATE_LIMIT `POST /api/me/password` | true | CONFIRMED: 20 wrong current passwords, none limited |
| WriteFreely | RATE_LIMIT `POST /auth/login` (web form) | false | INCONCLUSIVE: every answer is a redirect, which would hide a limit |
| WriteFreely | post writes `POST`/`DELETE /api/posts/{post}` | (no findings) | PROTECTED: 401 and 403 for the other user |

Every verdict agreed with the human review or declined to decide. Getting there took four fixes to
the probes, each now tested: the rate-limit probe sends common field names (`alias`, `pass`) or the
config's own body (`"$form": true` for form-encoded ones), a web page gets a form, a password change is
tried as the signed-in owner, and 400s and redirect-only answers are inconclusive, not confirmed. A
blog alias or collection in the path is a public name, so an open read there is reported as PUBLIC
for a person to confirm.

## 14. `check` on Homebox, and two false confirmations it no longer makes

Homebox (Go) has not been tuned on: the static map misses its login entirely (auth sits in its own
handler chain), which is the case `check` is for. With two accounts in Docker, the first run reported
seven CONFIRMED results, and both kinds were wrong:

- `/debug/pprof` and `/debug/vars` "answered anyone": Homebox's web app serves its index page with 200
  for every unknown path. `check` now requests a random path first, and an answer identical to that
  page counts as 404.
- `DELETE /api/v1/tags/{id}` "accepted another user's write": Homebox deletes only within the caller's
  group and answers 204 either way; Alice's tag was still there. `check` now reads the record as the
  owner before and after a write, and confirms only when it changed or is gone; with no read route
  it says inconclusive.

After both fixes: nothing confirmed, the tag delete reported as accepted but harmless, the profiler
routes refuted. Both fixes are covered by tests.

## 15. `check` on Tandoor Recipes, and four more false confirmations removed

Tandoor (Django REST Framework, separate spaces per household) with two users in different spaces, an
OAuth token each, and a private recipe of Alice's. By hand, Bob gets 404 on Alice's records. The first
`check` run reported over a hundred CONFIRMED reads; every one was wrong:

| Cause | Fix |
|---|---|
| Routes were requested without Django's trailing slash; `/api/recipe/1` is the app's own page for any signed-in user | Django routes keep their slash |
| That page is served only to signed-in users, so the anonymous catch-all check missed it | the catch-all is also asked for as the owner, and only an HTML page counts |
| Actions such as `/recipe/1/protecting/` return an empty page to everyone | page bookkeeping (`count`, `next`, `timestamp`) is not data, so two empty pages are inconclusive |
| `pk: 1` in the config also named built-in records (group 1 "guest") | a read is inconclusive when the other user's own list holds the same id |

After the fixes: nothing confirmed on Tandoor, matching the manual check, and VAmPI's documented BOLA
still confirmed. Across the five apps run live so far that the scan was not tuned on (LNbits,
WriteFreely, Homebox, Tandoor, plus memos in section 10), `check` now makes no false confirmations;
each fix that got it there has a test.
