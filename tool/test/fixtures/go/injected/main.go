package main

import "github.com/flamego/flamego"

func main() {
	f := flamego.New()
	f.Group("/api", func() {
		f.Post("/tokens", postToken)
		f.Post("/catalogue", postCatalogue)
		f.Post("/shares/{share}/auth", authShare)
		f.Post("/totp/enroll", enrollTOTP)
	}, reqSignIn)
	f.Run()
}

// the framework hands in the caller
func postToken(c flamego.Context, viewer *User, req tokenRequest) {
	db.Create(&Token{UserID: viewer.ID, Name: req.Name})
}

func postCatalogue(c flamego.Context, req itemRequest) {
	db.Create(&Item{Name: req.Name})
}

// the helper clears the secret before the answer goes out
func authShare(c flamego.Context) {
	var share Share
	db.Where("hash = ?", c.Param("share")).First(&share)
	clearShare(&share)
	c.JSON(200, share)
}

func clearShare(s *Share) {
	s.Password = ""
}

// the caller is shown their own new secret once
func enrollTOTP(c flamego.Context) {
	totp := TOTP{Secret: newSecret()}
	c.JSON(200, totp)
}

type Share struct {
	Hash     string
	Password string
}

type TOTP struct {
	Secret string
}
