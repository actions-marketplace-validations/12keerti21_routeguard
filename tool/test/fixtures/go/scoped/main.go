package main

import "github.com/gin-gonic/gin"

func main() {
	r := gin.Default()
	api := r.Group("/api", AuthRequired())
	api.GET("/repos/:owner/:repo/milestones/:id", GetMilestone)
	api.GET("/repos/:owner/:repo/loose/:id", GetLoose)
	api.GET("/attachments/:id", GetAttachment)
	api.GET("/packages/:owner/:name/archive", func(c *Context) {
		if !HasValidArchiveSignature(c) {
			reqPackageAccess(AccessModeRead)(c)
		}
	}, DownloadArchive)
	r.GET("/setup", InstanceProfile)
	r.GET("/everyone", Everyone)
	r.Run()
}

// limited to the repository the middleware loaded and checked
func GetMilestone(c *Context) {
	m, _ := GetMilestoneByRepoID(c.Repo.Repository.ID, c.ParamsInt64(":id"))
	c.JSON(200, m)
}

func GetMilestoneByRepoID(repoID, id int64) (*Milestone, error) {
	var m Milestone
	err := db.Where("repo_id = ? AND id = ?", repoID, id).First(&m).Error
	return &m, err
}

func GetLoose(c *Context) {
	var m Milestone
	db.Where("id = ?", c.ParamsInt64(":id")).First(&m)
	c.JSON(200, m)
}

// the check reads the caller from the request it is handed
func GetAttachment(c *Context) {
	var a Attachment
	db.Where("id = ?", c.Param("id")).First(&a)
	if err := checkAttachmentPermission(c, &a); err != nil {
		return
	}
	c.JSON(200, a)
}

func DownloadArchive(c *Context) {
	var p Package
	db.Where("name = ?", c.Param("name")).First(&p)
	c.JSON(200, p)
}

// asks whether any user exists, returns none
func InstanceProfile(c *Context) {
	limitOne := 1
	users, _ := s.Store.ListUsers(c, &FindUser{Limit: &limitOne})
	c.JSON(200, gin.H{"needsSetup": len(users) == 0})
}

func Everyone(c *Context) {
	users, _ := s.Store.ListUsers(c, &FindUser{})
	c.JSON(200, users)
}
