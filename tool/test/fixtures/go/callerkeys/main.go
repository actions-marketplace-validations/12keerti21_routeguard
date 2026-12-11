package main

import "github.com/gin-gonic/gin"

func main() {
	r := gin.Default()
	api := r.Group("/api", Gatekeeper())
	api.GET("/notes/:id", GetNote)
	api.GET("/loose/:id", GetLoose)
	r.Run()
}

// a login under a name that says nothing, storing the caller under a key that says nothing
func Gatekeeper() gin.HandlerFunc {
	return func(c *gin.Context) {
		member, err := members.FromToken(c.GetHeader("Authorization"))
		if err != nil {
			c.AbortWithStatus(401)
			return
		}
		c.Set("mbr", member)
		c.Header("X-Frame-Options", "DENY")
		c.Next()
	}
}

func GetNote(c *gin.Context) {
	m := c.MustGet("mbr").(*Member)
	var note Note
	db.Where("id = ? AND owner_id = ?", c.Param("id"), m.ID).First(&note)
	c.JSON(200, note)
}

func GetLoose(c *gin.Context) {
	var note Note
	db.Where("id = ?", c.Param("id")).First(&note)
	c.JSON(200, note)
}
