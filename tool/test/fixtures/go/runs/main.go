package main

import "github.com/gin-gonic/gin"

func main() {
	r := gin.Default()
	api := r.Group("/_apis", AuthRequired())
	api.GET("/runs/:run_id/artifacts/:artifact_id", downloadArtifact)
	r.Run()
}

// the check reads run_id from the request and ties it to the runner's task
func downloadArtifact(ctx *Context) {
	runID, ok := validateRunID(ctx)
	if !ok {
		return
	}
	var a Artifact
	db.Where("id = ?", ctx.Param("artifact_id")).First(&a)
	if a.RunID != runID {
		return
	}
	ctx.JSON(200, a)
}

func validateRunID(ctx *Context) (int64, bool) {
	task := ctx.MustGet("task").(*Task)
	runID := ctx.ParamInt64("run_id")
	return runID, task.Job.RunID == runID
}
