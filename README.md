# routeguard

**Find broken authorisation in Express, Koa, Fastify, Go and Python APIs, and prove it on a running copy.**

Authorisation bugs, one user reaching another user's data or an ordinary user reaching an admin
action, are a missing check, and whether a check is missing often depends on code a scanner cannot
fully read: a guard in another package, a filter in a repository, a role set in configuration.
routeguard therefore splits the job:

1. **Scan the code.** It maps every route to the checks in front of it and reports what the code
   alone settles: missing rate limits on logins, JWT keys in the code or unchecked, keys in URLs, the
   server fetching a client's URL, open CORS. Access-control gaps are listed as **suspects**, not
   reported as bugs.
2. **Plan the tests.** `routeguard plan` turns the route map and the suspects into the requests to
   replay, and writes a starting config.
3. **Prove them.** `routeguard check` replays those requests against a running test copy as two
   ordinary users and anonymously, and reports only what the app confirms.

```
$ routeguard ./my-api
FINDINGS (2): what the code alone settles
[MEDIUM] RATE_LIMIT  POST /api/login  (routes/auth.js:12)
...
TO TEST ON A RUNNING COPY (9 suspects: 8 BOLA, 1 BFLA)

$ routeguard plan ./my-api --write        # the requests, and a verify.json to fill in
$ routeguard check ./my-api --base-url http://localhost:3000 --config verify.json --allow-writes
CONFIRMED BUGS (1)
[CONFIRMED] GET /api/orders/:id
  owner 200 · other user 200 · anonymous 401
  another user got the owner's data
```

Why the split: on 73 open-source apps the scan was tuned on, 70% of its findings were real; on five
apps it had never seen, 2 of 44 were, and even its code facts were right only 2 times in 5. Against
running copies of seven apps, `check` confirmed the known bugs and made no false confirmations on the
latest runs. See [benchmark.md](https://github.com/12keerti21/routeguard/blob/main/benchmark.md).
`--all` still lists every suspect as a finding.

## Why

Tools like Semgrep and Bearer are good at injection and secrets. Authorisation bugs are different:
the code looks fine line by line, and the flaw is a check that is *missing*. On VAmPI, a deliberately
vulnerable API with 9 documented bugs, Semgrep found 1 and Bearer none; routeguard's scan flags 6
(`--all`), and `routeguard check` against a running copy confirms 3 of them (the book BOLA, the debug
endpoint that returns passwords, the unlimited login) plus two weaknesses the list does not count
([benchmark](https://github.com/12keerti21/routeguard/blob/main/benchmark.md)).

## What it checks

| OWASP API 2023 | Check |
|---|---|
| API1 Broken Object Level Authorization | A record is loaded or changed by a URL id, and nothing on the way checks it belongs to the caller. Follows the id into service functions. |
| API2 Broken Authentication | JWT algorithm confusion, `alg: none`, ignored expiry, signing keys in the code |
| API3 Broken Object Property Level Authorization | Whole request bodies written to records (`new User(req.body)`), `isAdmin` taken from the client, whole user records sent back |
| API4 Unrestricted Resource Consumption | Login, OTP, reset and sign-up routes with no rate limit |
| API5 Broken Function Level Authorization | Admin, debug, metrics and log routes with no role check; shared data any user can change |
| API6 Unrestricted Access to Sensitive Business Flows | Checkout, coupon, booking and review flows with nothing against bots |
| API7 Server Side Request Forgery | The server fetches a URL the client chose |
| API8 Security Misconfiguration | CORS open to any origin with credentials, stack traces in responses, missing security headers |
| API9 Improper Inventory Management | Old or development copies of an endpoint with weaker checks, routes missing from the OpenAPI spec |
| API10 Unsafe Consumption of APIs | Third-party responses stored, run or redirected to without validation; plain-http calls; API keys in URLs |

## Use it

```bash
npx routeguard-cli <path-to-your-api>
```

Or install it with `npm install -g routeguard-cli` and run `routeguard`. From a clone of this repo:

```bash
cd tool && npm install
node bin/cli.js <path-to-your-api>                 # table and findings
node bin/cli.js <path-to-your-api> --json          # machine-readable
node bin/cli.js <path-to-your-api> --sarif         # for GitHub code scanning
node bin/cli.js <path-to-your-api> --fail-on HIGH  # exit 2 only on HIGH findings
```

Requires Node 20 or later, and no Go toolchain. It reads:

- **Express**: JavaScript and TypeScript, `require` and `import`, monorepos and package.json `#imports`.
- **Koa** (koa-router and @koa/router: `router.routes()` mounts, prefixes, `ctx.state.user`, optional
  `koa-jwt`) and **Fastify** (`fastify.route({...})`, `onRequest`/`preHandler` hooks in route options
  and `addHook` on a plugin).
- **Decorator controllers**: NestJS `@Controller` (with `@UseGuards`, `@Public`, `APP_GUARD` and
  `setGlobalPrefix`), routing-controllers and n8n's `@RestController`.
- **Go**: Gin, Echo, Fiber, chi, gorilla/mux, httprouter and `net/http` (including Go 1.22 patterns such
  as `"GET /items/{id}"`). Routers are followed through groups, sub-routers, mounts, routers kept in
  struct fields and routers passed to other packages; middleware is read from `Use`, group arguments,
  wrapped handlers (`auth(h)`) and wrapped muxes (`auth(mux)`), and auth checks made first thing in a
  handler count too. gRPC services exposed through grpc-gateway or Connect are read from the
  `google.api.http` options in `.proto` files, with the auth interceptor and its list of public methods.
- **Python**: Flask (blueprints, `add_url_rule`, Flask-RESTful and RESTX resources, MethodView, and
  connexion's OpenAPI `operationId` routes), FastAPI (`include_router` prefixes, router and route
  dependencies, `Depends` and `Annotated` parameters, class-based controllers) and Django with Django REST
  Framework (`ROOT_URLCONF`, `include`, routers and ViewSets, `@action`, generic views, permission
  classes and `DEFAULT_PERMISSION_CLASSES`, login and permission decorators and mixins).

Go and Python are parsed with tree-sitter, so no Go or Python install is needed, and a repository with
several languages gets all of them.

### Teach it your project

Every codebase names its checks differently. `learn` shows what the scan made of yours:

```bash
npx routeguard-cli learn ./my-api          # checks it read, checks it could not, open routes
npx routeguard-cli learn ./my-api --write  # also saves a starting .routeguard.json
```

Correct anything it got wrong in `.routeguard.json` at the project root (or pass `--rules <file>`):

```json
{
  "auth": ["gatekeeper"],
  "role": ["hasCapability"],
  "public": ["/status", "/api/v1/ping"],
  "capabilityParams": ["slug"],
  "ignorePaths": ["packages/ui/**", "scripts/**"]
}
```

- `auth` and `role`: middleware, decorator or dependency names that are a login or a role check.
- `public`: path prefixes that are open on purpose; missing-login findings on them are dropped.
- `capabilityParams`: URL parameters that are unguessable keys, such as share links.
- `ignorePaths`: files to leave out, such as a frontend's API client.

### A final verdict: `check`

Static findings are suspects. `check` runs the scan, replays it against a running test copy as two
users, and reports in three groups: **confirmed bugs** (the app let in someone it should not have),
**refuted** findings (the app refused them), and findings it **could not test**, with what would test
them. It exits 2 only when a bug is confirmed, so a pipeline can fail on proof rather than suspicion.

```bash
npx routeguard-cli check ./my-api --base-url http://localhost:3000 --config verify.json --allow-writes
```

It takes the same config and options as `verify`, below.

### No config yet: `setup`

`setup` writes `verify.json` for you. It signs up two test accounts through the app's own sign-up
route, logs both in, and creates a few records as the first through its create routes, filling the
fields each handler reads. Run it against a disposable copy only, since it writes to the database.

```bash
npx routeguard-cli setup ./my-api --base-url http://localhost:3000
npx routeguard-cli check ./my-api --base-url http://localhost:3000 --config verify.json --allow-writes
```

It refuses to overwrite an existing `verify.json` without `--force`, and lists what it could not do
(no sign-up route, a login it could not pass) so you can fill those in by hand. On OWASP Juice Shop,
`setup` then `check` with no hand-written config confirmed an address takeover: another user's
update moved the owner's address into their own list.

### Confirm findings against a running app

Static analysis says where a check *looks* missing. `verify` proves it: it replays routes against a
running test instance as two real users and compares the answers.

```bash
npx routeguard-cli verify ./my-api --base-url http://localhost:3000 --config verify.json
```

```json
{
  "users": {
    "owner": { "login": { "path": "/api/login", "body": { "email": "alice@test.local", "password": "${ALICE_PASSWORD}" }, "token": "token" } },
    "other": { "headers": { "Authorization": "Bearer ${BOB_TOKEN}" } }
  },
  "routes": { "/api/cards/:id": { "id": "7" } }
}
```

- **Ids are found for you.** For a route like `/notes/:id`, routeguard reads `GET /notes` as both users
  and picks an id only the owner sees, so the test uses a record that is really the owner's. Nested
  routes are filled one level at a time. Ids in `params` (by name) or `routes` (per route) win, and
  `"discover": false` turns this off. When the only id is one both users can list, a matching answer is
  reported as inconclusive, since reading a shared record may be allowed.
- `owner` owns the ids in `params`; `other` is a second ordinary user. `${NAME}` reads environment
  variables, so passwords stay out of the file.
- Every route that takes an id, and every operator route a static finding flagged, is requested as the
  owner, as the other user and with no credentials.
- Verdicts: **CONFIRMED** (someone got in who should not), **PUBLIC** (open to anyone and the code asks
  for no login), **PROTECTED** (the other user was refused), **INCONCLUSIVE**, **SKIPPED** (no id given).
- Reads only by default. `--allow-writes` also replays PUT, PATCH, DELETE and POST: use a disposable
  test environment.
- **Cross-parent findings.** For a route like `/repos/:owner/:repo/comments/:id`, give the other user
  parents of their own: `"other": { …, "params": { "owner": "bob", "repo": "bobs-repo" } }`. The other
  user then requests the owner's comment id under their own repository, where their role holds, and a
  success is confirmed.
- **Keep what the app answered.** `--save-observed` writes `.routeguard-observed.json` in the project.
  Later scans read it: a route that refused anonymous requests counts as signed-in, a static finding
  the other user was refused on drops to LOW, and a confirmed one says so.
- **Frameworks the scan cannot read.** `--openapi <spec>` adds the routes an OpenAPI or Swagger file
  lists, so Fastify, Koa or any other app can still be replayed.
- **No code at all.** Record a session in the browser as the owner (DevTools → Network → Save all as
  HAR) and pass `--har session.har` with no project folder. The API calls in it become the routes, and
  the ids in it become the owner's ids: `routeguard verify --har session.har --base-url … --config …`.

**Logins with several steps, one-time codes and DPoP.** A user's `login` can be a list of steps: each
can `save` values from its answer for the next step (`{{name}}`), and `{{prompt:label}}` asks for a
value such as an emailed code when the run reaches it. Set `"dpop": true` for apps that bind tokens to a
client key (RFC 9449): routeguard keeps a key per user and signs a fresh proof for every request.
`dpopOrigin` is the origin the app expects in the proof, when it differs from `--base-url`.

```json
{
  "dpopOrigin": "http://localhost:5173",
  "users": {
    "owner": {
      "dpop": true,
      "login": [
        { "path": "/api/v1/auth/login", "body": { "email": "alice@test.local", "password": "${ALICE_PASSWORD}" }, "save": { "lt": "login_token" } },
        { "path": "/api/v1/auth/login/verify", "body": { "login_token": "{{lt}}", "otp": "{{prompt:Code emailed to Alice}}" }, "token": "access_token" }
      ]
    }
  }
}
```

Prompts read from the terminal, or one answer per line from standard input when another program runs
the check. Two users getting the same *empty* answer is reported as inconclusive, not as a leak.
Set `"cookie": "token"` on a user when the app also reads the token from a cookie of that name.

**Probes beyond access control.** After the replay, `verify` checks the rest of the list on the running
app. These only read, and always run:

| Probe | OWASP | What it does |
|---|---|---|
| CORS | API8 | Sends a foreign `Origin`. Confirmed when the app echoes it with `Allow-Credentials: true`. |
| Security headers | API8 | Looks for `X-Powered-By`, a missing `nosniff`, and missing HSTS on https. |
| Data exposure | API3 | Looks for secret fields (`password`, `passwordHash`, `apiKey`, `resetToken`…) in the real answers. Reports the field names, never the values. |
| Error leaks | API8 | Requests id routes with a malformed id and looks for stack traces and database driver errors. |
| Forged JWT | API2 | Sends the owner's token with `alg: none`, and with a changed claim and the old signature. Confirmed when either is accepted. |
| Development routes | API9 | Requests the routes the scan flagged as development-only, without credentials. |

Two probes send requests that can have effects, so they run only when asked:

- `--probe-rate-limits` (API4): sends 20 wrong attempts to each login, OTP, reset and password-change
  route the scan flagged. Protected when the app answers 429, 423 or `Retry-After`. The attempts use
  common field names (`email`, `username`, `alias`, `password`, `pass`, `otp`), or the route's body from
  the config's `bodies` with its password fields made wrong; add `"$form": true` to a body the app reads
  as a form. A password change is tried as the signed-in owner. Answers of 400, or only redirects, are
  inconclusive rather than confirmed.
- `--probe-ssrf` (API7): starts a listener on this machine and sends its URL, as the owner, in the
  field the scan found the server fetching (as JSON, then as a form). Confirmed when the app calls it.
  When the app runs in Docker, add `--canary-host host.docker.internal` (or `canaryHost` in the config).

### In GitHub Actions

```yaml
name: routeguard
on: [pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: actions/setup-node@949feb2413d6458794dcd2491c4babbbce0c15c1 # v7.1.0
        with:
          node-version: 20
      - id: routeguard
        uses: 12keerti21/routeguard@v2
        with:
          path: .
          fail-on: HIGH
      - uses: github/codeql-action/upload-sarif@915412ff23e8b7659517e607487dbeae018f2934 # v4.39.5
        if: always()
        with:
          sarif_file: ${{ steps.routeguard.outputs.sarif-file }}
```

Findings appear on the pull request and under **Security → Code scanning**.

### Silence a reviewed finding

Put a comment in the three lines above the route:

```js
// the share id is unguessable and is the key
// routeguard-ignore BOLA
router.get("/shared/:shareId", getSharedNote)
```

Leave out the rule name to silence every rule for that route.

## How it works

1. **Map the routes.** Parses every source file and follows `app.use` and `router.use` mounts, so each
   route gets its full path and every middleware in front of it, including middleware applied to a
   whole path or router.
2. **Read the handlers.** Finds each route's handler, even in another file, a controller object or a
   wrapper like `catchAsync(...)`.
3. **Judge checks by what they do.** A middleware that refuses with 401 is a login and one that refuses
   with 403 on a role test is a role check, whatever it is called. Whatever a login stores on the
   request (`req.member`, `c.Set("mbr", m)`, `g.account`) is taken as the caller from then on.
4. **Follow the data.** For object-level checks, traces the URL id from the handler into the
   services it calls. It looks for the caller (`req.user`, `c.Get("userID")`, `ctx.Value(userKey)`)
   limiting that id along the way: in the query, in a comparison, or in a check such as
   `canEdit(user, course)`.
5. **Report.** Each finding has a severity, the OWASP category, the file and line, and a fix.

## Limits

- `check` needs a running test copy, two ordinary accounts and some data owned by one of them.
- `check` confirms a write only when it can read the record back and see it changed; a password
  change or any write with no read route is reported as inconclusive, even when it is a real bug.
- Static analysis trusts what a check returns. If `canEdit()` itself has a logic bug, only `verify` against a running app will show it.
- Probes only see what the sampled routes return: a clean result means none of those leaked, not that no route does.
- Static analysis cannot know an id is unguessable. Capability links need a `routeguard-ignore` comment.
- Express, Koa, Fastify, decorator controllers, Go and Python only for now. hapi and others get a warning instead of results; `verify --openapi` or `--har` still tests them.
- Python routes registered through a project's own routing layer, or added dynamically, may be missed.
- Go routes registered from data at runtime, or through a project's own routing layer, may be missed or left with an unresolved `<prefix>`.

## Results

- **Scan:** every finding on 73 pinned open-source apps (JavaScript, Go, Python) reviewed by hand:
  70.5% true. On five apps it had never seen: 2 of 44 true.
- **Published advisories:** 9 of 20 found by the scan.
- **Live (`check`):** Gitea, memos and wger advisories confirmed on the vulnerable version and refused
  on the fixed one; LNbits, WriteFreely, Homebox and Tandoor checked with two accounts each, with no
  false confirmations on the latest runs.

Details, with every label and its reason: [benchmark.md](https://github.com/12keerti21/routeguard/blob/main/benchmark.md).

## Development

```bash
cd tool && npm test
node bench/run.js            # from the repo root: the pinned open-source apps in bench/corpus.json
```

The benchmark clones each app at a fixed commit, scans it and compares with `bench/expected.json`,
where findings are labelled `tp`, `fp` or `unreviewed`. It fails when a labelled true positive is no
longer found; `--update` records the current findings and keeps the labels.

Tests run every check against a small fixture app that has a vulnerable and a safe version of each
pattern.
