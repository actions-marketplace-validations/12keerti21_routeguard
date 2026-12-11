import { walk, isCallNode } from "../mapper.js"
import { calleeName } from "./handler.js"

// endpoints worth brute-forcing, judged on the last path segment: /auth/login, /forgot-password, /otp
const GUESSABLE = new Set(["login", "signin", "otp", "2fa", "mfa", "totp", "verify", "forgot", "password", "register", "signup"])
// /auth and /adminAuth are logins; /start-auth and /poll-auth are steps of someone else's OAuth flow,
// and /reset-user-file is not a password
const FLOW_VERB = /^(start|poll|complete|callback|refresh|begin|finish|init|link|unlink|revoke|status|o)$/
// /verify-condition-single-rule verifies a rule, not a code
// verify-email and token-verify check a link or a signed token, not a short code
const VERIFIED = /^(verify|otp|code|phone|account|mfa|2fa|totp|login|signin|user|signup|registration|reset|password|pin|device|identity|auth|mobile|sms)$/
const guessable = segment => {
	const w = words(segment)
	if (w.includes("verify") && !w.some(x => x !== "verify" && GUESSABLE.has(x)) && !w.every(x => VERIFIED.test(x))) return false
	if (w.some(x => GUESSABLE.has(x))) return true
	if (segment.toLowerCase() === "auth" || segment.toLowerCase() === "reset") return true
	if (w.at(-1) === "auth" && !w.slice(0, -1).some(x => FLOW_VERB.test(x))) return true
	return w.includes("reset") && w.some(x => /^(pass|password|pin|pw)$/.test(x))
}
// "flushProjectToTpds" has "otp" in it, "loginLimit" has "login": split into words first
const words = segment =>
	segment
		.replace(/([a-z0-9])([A-Z])/g, "$1 $2")
		.split(/[\s_.-]+/)
		.map(w => w.toLowerCase())
		.flatMap((w, i, all) => (all[i + 1] && ["log", "sign"].includes(w) && ["in", "up"].includes(all[i + 1]) ? [w + all[i + 1]] : [w]))
// /cancel_2fa and /disable-mfa switch a factor off; they check no code
const CODE_CHECK = { test: segment => words(segment).some(w => ["otp", "2fa", "mfa", "totp", "verify", "code"].includes(w)) && !words(segment).some(w => /^(cancel|disable|delete|remove|reset|enable|setup|generate)$/.test(w)) }
const LIMITER = /limit|throttle|slow.?down|brute|pace|lockout/i
// throttling done in code: signInPace.check(...), recordFailedAttempt(user)
const LIMITER_CALL = /rate.?limit|throttle|pace|lockout|attempts?|brute|penalt|cooldown|^consume$/i
// NodeBB: login → authenticate → logAttempt
const DEPTH = 3

function throttlesInCode(route, fn, file, depth = 0, seen = new Set()) {
	if (!fn || depth > DEPTH || seen.has(fn)) return false
	seen.add(fn)
	let found = false
	walk(fn.body, n => {
		if (found || !isCallNode(n)) return
		if (LIMITER_CALL.test(calleeName(n))) found = true
		else {
			const target = route.resolve?.(file, n.callee)
			if (target && throttlesInCode(route, target.fn, target.file, depth + 1, seen)) found = true
		}
	})
	return found
}

// API4 and API2: a credential or code can be guessed as fast as the client can send requests
export function rateLimit(route) {
	if (route.method !== "POST") return null
	const segment = route.path.split("/").filter(s => s && !/^[:{]/.test(s)).at(-1) ?? ""
	if (!guessable(segment)) return null
	// /lfs/objects/basic/verify checks an object; a lone "verify" needs a sign-in, code or account around it
	// /users/email/verify: an emailed link's token, not a code
	const parts = route.path.split("/").filter(s => s && !/^[:{<]/.test(s))
	if (words(segment).every(w => w === "verify") && /^e?-?mail$/i.test(parts.at(-2) ?? "")) return null
	// path parameters do not count: {username} in /{username}/{repo}/info/lfs/verify names a repository owner
	if (words(segment).every(w => w === "verify") && !/auth|log_?in|sign_?in|otp|mfa|2fa|totp|code|account|user|password|pin/i.test(route.path.split("/").slice(0, -1).filter(s => !/^[:{<]/.test(s)).join("/"))) return null
	if (route.middleware.includes("setupOnly")) return null
	// an admin's switch (@GlobalScope("user:enforceMfa")) is not a guessing target
	if (route.role) return null
	// a bare /reset resets a password only next to one: /auth/reset, /password/reset, not /demo-datasource/reset
	if (segment.toLowerCase() === "reset" && !/auth|pass|pwd|account|user|login|credential/i.test(route.path.split("/").slice(0, -1).filter(s => !/^[:{<]/.test(s)).join("/"))) return null
	// passkeys sign a challenge; one-time setup closes once an admin exists; e2e helpers are not in production
	if (/passkey|webauthn|launchpad|admin[-_]?sign[-_]?up|register[-_]?admin|bootstrap|\/e2e\/|\/test\//i.test(route.path)) return null
	// a limiter inside the handler: rate_limit("pwreset", …), limitAuthAttempts(…), rateLimits.consume(ip)
	const own = route.py?.fn?.node?.text ?? route.go?.fn?.node?.text ?? ""
	if (/rate_?limit|ratelimit|throttl|limitAuth\w*|verify_is_allowed|\.consume\(|limiter\.|Limiter\(|lockout|log_?attempt/i.test(own)) return null
	// /oauth/register is client registration (RFC 7591), not an account
	if (segment === "register" && /\/oauth2?\/register$/i.test(route.path)) return null
	// /auth/oidc/{provider}/login hands the browser to the identity provider; no password comes here
	if (/\/(oidc|oauth2?|saml|sso)\//i.test(route.path)) return null
	// a signed-in caller setting a password is not guessing one; a code check behind a session still is
	if (route.auth && !CODE_CHECK.test(segment)) return null
	if (route.middleware.some(m => LIMITER.test(m))) return null
	if (throttlesInCode(route, route.fn, route.fnPath)) return null

	return {
		rule: "RATE_LIMIT",
		owasp: "API4:2023 Unrestricted Resource Consumption / API2:2023 Broken Authentication",
		severity: "MEDIUM",
		route: `${route.method} ${route.path}`,
		where: `${route.file}:${route.line}`,
		message: `"${segment}" takes a password or code, and neither its middleware nor its handler limits how often it can be tried.`,
		fix: "Add a limiter keyed on the caller and the account, e.g. express-rate-limit: router.post(path, rateLimit({ windowMs: 15 * 60 * 1000, max: 10 }), handler)."
	}
}
