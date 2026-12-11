import { Get, Middleware, RestController } from "@n8n/decorators"

@RestController("/workflow-stats")
export class StatsController {
	constructor(private readonly finder: WorkflowFinder, private readonly stats: StatsRepository) {}

	// runs before every route of this controller
	@Middleware()
	async hasWorkflowAccess(req: Request, res: Response, next: NextFunction) {
		const workflow = await this.finder.findWorkflowForUser(req.params.id, req.user, ["workflow:read"])
		if (!workflow) return res.status(403).end()
		next()
	}

	@Get("/:id/counts")
	async counts(req: Request) {
		return await this.stats.findOneBy({ workflowId: req.params.id })
	}
}
