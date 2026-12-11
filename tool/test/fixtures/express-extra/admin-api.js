// an admin frontend's API client: a method table, not routes
export const adminApi = {
	addConfig: config => restApi.post("/onboarding/config", config),
	status: () => restApi.get("/onboarding/status")
}
