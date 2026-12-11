// grpc-gateway services: rpc GetMemo(GetMemoRequest) { option (google.api.http) = { get: "/api/v1/{name=memos/*}" } },
// implemented by func (s *APIV1Service) GetMemo(ctx context.Context, request *v1pb.GetMemoRequest)
import { readdirSync, readFileSync, statSync } from "node:fs"
import path from "node:path"

const SKIP = new Set(["node_modules", ".git", "vendor", "third_party", "dist", "build"])
const VERB = /\b(get|post|put|patch|delete)\s*:\s*"([^"]+)"/

function protoFiles(dir, out = []) {
	for (const entry of readdirSync(dir, { withFileTypes: true })) {
		if (SKIP.has(entry.name) || entry.name.startsWith(".")) continue
		const full = path.join(dir, entry.name)
		if (entry.isDirectory()) protoFiles(full, out)
		else if (entry.name.endsWith(".proto") && statSync(full).size < 2_000_000) out.push(full)
	}
	return out
}

// /api/v1/{name=memos/*}/attachments -> /api/v1/memos/:name/attachments; {memo.name=memos/*} -> memos/:name
export function gatewayPath(template) {
	return template.replace(/\{([\w.]+)(?:=([^}]*))?\}/g, (_, fieldPath, pattern) => {
		const name = fieldPath.split(".").at(-1)
		if (!pattern) return `:${name}`
		let n = 0
		return pattern.replace(/\*\*?/g, () => `:${name}${n++ ? n : ""}`)
	})
}

// every rpc with an HTTP binding: { service, rpc, request, method, path, line, file }
export function gatewayRpcs(root) {
	const out = []
	for (const file of protoFiles(root)) {
		const text = readFileSync(file, "utf8")
		const pkg = text.match(/^\s*package\s+([\w.]+)\s*;/m)?.[1] ?? ""
		for (const service of text.matchAll(/\bservice\s+(\w+)\s*\{/g)) {
			const start = service.index
			const end = text.indexOf("\nservice ", start + 1)
			const body = text.slice(start, end === -1 ? undefined : end)
			const chunks = body.split(/\brpc\s+/).slice(1)
			for (const chunk of chunks) {
				const head = chunk.match(/^(\w+)\s*\(\s*(?:stream\s+)?([\w.]+)\s*\)/)
				const verb = chunk.match(VERB)
				if (!head || !verb) continue
				const line = text.slice(0, text.indexOf(`rpc ${head[1]}`, start)).split("\n").length
				out.push({ full: `/${pkg ? `${pkg}.` : ""}${service[1]}/${head[1]}`, rpc: head[1], request: head[2].split(".").at(-1), method: verb[1].toUpperCase(), path: gatewayPath(verb[2]), file, line })
			}
		}
	}
	return out
}

// "/memos.api.v1.AuthService/SignIn" listed in a var or func named publicMethods, authenticationAllowlist, skipAuth…
// is open; one in allowedMethodsOnlyForAdmin needs a role
export function listedRpcs(goFiles) {
	const open = new Set()
	const admin = new Set()
	for (const file of goFiles) {
		const text = readFileSync(file, "utf8")
		if (!/"\/[\w.]+\/\w+"/.test(text)) continue
		for (const block of text.split(/\n(?=(?:var|func|const)\b)/)) {
			const head = block.split("\n")[0]
			const into = /admin|staff|superuser|privileged/i.test(head) ? admin : /public|allow|anonym|unauthori[sz]|unauthenticated|skip|exempt|whitelist|no_?auth/i.test(head) ? open : null
			if (into) for (const m of block.matchAll(/"(\/[\w.]+\/\w+)"/g)) into.add(m[1])
		}
	}
	return { open, admin }
}
