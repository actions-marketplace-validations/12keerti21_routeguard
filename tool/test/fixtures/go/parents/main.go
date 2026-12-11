package main

import "github.com/gin-gonic/gin"

func main() {
	r := gin.Default()
	api := r.Group("/api", AuthRequired())
	api.DELETE("/repos/:owner/:repo/comments/:id", DeleteComment)
	api.DELETE("/repos/:owner/:repo/checked/:id", DeleteCheckedComment)
	api.DELETE("/repos/:owner/:repo/issues/:index/times/:id", DeleteTime)
	api.GET("/repos/:owner/:repo/hooks/:id/deliveries", ListDeliveries)
	r.Run()
}

// a repository admin anywhere can delete a comment of any repository
func DeleteComment(c *Context) {
	comment, err := db.GetCommentByID(c.ParamsInt64(":id"))
	if err != nil {
		return
	}
	if c.User.ID != comment.PosterID && !c.Repo.IsAdmin() {
		return
	}
	db.DeleteCommentByID(comment.ID)
}

// the comment's issue is compared with the repository in the URL
func DeleteCheckedComment(c *Context) {
	comment, err := db.GetCommentByID(c.ParamsInt64(":id"))
	if err != nil {
		return
	}
	issue, err := db.GetIssueByID(comment.IssueID)
	if err != nil || issue.RepoID != c.Repo.Repository.ID {
		return
	}
	if c.User.ID != comment.PosterID && !c.Repo.IsAdmin() {
		return
	}
	db.DeleteCommentByID(comment.ID)
}

func DeleteTime(c *Context) {
	issue, err := db.GetIssueByIndex(c.Repo.Repository.ID, c.ParamsInt64(":index"))
	if err != nil {
		return
	}
	if !c.Repo.CanUseTimetracker(issue, c.User) {
		return
	}
	time, err := db.GetTrackedTimeByID(c.ParamsInt64(":id"))
	if err != nil {
		return
	}
	if !c.IsUserRepoAdmin() && time.UserID != c.User.ID {
		return
	}
	db.DeleteTime(time)
}

// the hook was looked up within the repository once; later reads by its id are fine
func ListDeliveries(c *Context) {
	hookID := c.ParamsInt64(":id")
	if _, err := db.GetRepoHook(c.Repo.Repository.ID, hookID); err != nil {
		return
	}
	tasks, _ := db.FindHookTasks(hookID)
	c.JSON(200, tasks)
}
