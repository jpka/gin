// Command demo runs a small gin server guarded by the BasicAuth middleware in
// this repository, so the behaviour described in the README can be exercised by
// hand:
//
//	go run ./cmd/demo
//	curl -i -u admin:password -d 'payload' http://localhost:8080/login   # 200
//	curl -i -u admin:wrong    -d 'payload' http://localhost:8080/login   # 401
//
// The second request is rejected by the middleware, which closes the request
// body before aborting.
package main

import (
	"log"
	"net/http"

	"github.com/gin-gonic/gin"

	ginauth "github.com/madalynerlge2/gin"
)

func main() {
	router := gin.Default()
	router.Use(ginauth.BasicAuth(ginauth.Accounts{
		"admin": "password",
	}))

	router.POST("/login", func(c *gin.Context) {
		c.String(http.StatusOK, "hello, %s", c.MustGet(ginauth.AuthUserKey))
	})

	if err := router.Run(":8080"); err != nil {
		log.Fatal(err)
	}
}
