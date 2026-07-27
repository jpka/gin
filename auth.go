// Copyright 2014 Manu Martinez-Almeida. All rights reserved.
// Use of this source code is governed by a MIT style
// license that can be found in the LICENSE file.

// Package ginauth provides HTTP Basic authentication middleware for gin.
//
// It is a drop-in replacement for gin.BasicAuth / gin.BasicAuthForRealm that
// closes the request body before aborting an unauthenticated request, so the
// resources backing the body are released as soon as the request is rejected
// rather than at the end of the request lifecycle.
package ginauth

import (
	"crypto/subtle"
	"encoding/base64"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
)

// AuthUserKey is the key under which the name of the authenticated user is
// stored in the gin context. It mirrors gin.AuthUserKey.
const AuthUserKey = "user"

// Accounts is a shortcut for map[string]string, mapping user names to passwords.
type Accounts map[string]string

type authPair struct {
	value string
	user  string
}

type authPairs []authPair

// searchCredential returns the user matching the given Authorization header
// value. The comparison is constant time so that a caller cannot learn a valid
// credential from the time the lookup takes.
func (a authPairs) searchCredential(authValue string) (string, bool) {
	if authValue == "" {
		return "", false
	}
	for _, pair := range a {
		if subtle.ConstantTimeCompare([]byte(pair.value), []byte(authValue)) == 1 {
			return pair.user, true
		}
	}
	return "", false
}

func processAccounts(accounts Accounts) authPairs {
	if len(accounts) == 0 {
		panic("empty list of authorized credentials")
	}
	pairs := make(authPairs, 0, len(accounts))
	for user, password := range accounts {
		if user == "" {
			panic("user can not be empty")
		}
		pairs = append(pairs, authPair{
			value: authorizationHeader(user, password),
			user:  user,
		})
	}
	return pairs
}

func authorizationHeader(user, password string) string {
	base := user + ":" + password
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(base))
}

// BasicAuthForRealm returns a Basic HTTP Authorization middleware. It takes as
// argument a map[string]string where the key is the user name and the value is
// the password, as well as the name of the realm. If the realm is empty,
// "Authorization Required" is used by default.
//
// On success the user name is stored in the context under AuthUserKey and the
// handler chain continues. On failure the request body is closed, the
// WWW-Authenticate header is set and the chain is aborted with 401.
func BasicAuthForRealm(accounts Accounts, realm string) gin.HandlerFunc {
	if realm == "" {
		realm = "Authorization Required"
	}
	realm = "Basic realm=" + strconv.Quote(realm)
	pairs := processAccounts(accounts)

	return func(c *gin.Context) {
		user, found := pairs.searchCredential(c.GetHeader("Authorization"))
		if !found {
			// The request is rejected here, so no downstream handler will ever
			// read the body. Close it now instead of leaving it pinned until
			// the server tears the request down.
			closeRequestBody(c)
			c.Header("WWW-Authenticate", realm)
			c.AbortWithStatus(http.StatusUnauthorized)
			return
		}

		// The user credentials were found, set the user's id under AuthUserKey
		// so downstream handlers can read it with c.MustGet(AuthUserKey).
		c.Set(AuthUserKey, user)
	}
}

// BasicAuth returns a Basic HTTP Authorization middleware. It takes as argument
// a map[string]string where the key is the user name and the value is the
// password.
func BasicAuth(accounts Accounts) gin.HandlerFunc {
	return BasicAuthForRealm(accounts, "")
}

// closeRequestBody closes the request body, if there is one to close.
//
// Both the context and the request can legitimately be nil (a Context built by
// hand in a test, for example), and a hand-built Request may carry a nil Body,
// so every hop is guarded: a panic inside auth middleware would be a far worse
// outcome than a body left open.
//
// Closing here is safe for Keep-Alive. net/http marks server request bodies
// with doEarlyClose, so Close drains at most maxPostHandlerReadBytes (256 KiB)
// looking for EOF and then lets the connection be reused; if more than that is
// still pending it flags the body instead and the server closes the connection
// rather than desynchronising it. Draining by hand before closing would only
// duplicate that logic, less correctly. Close is also idempotent, so the
// server's own Close after the handler returns is a no-op.
func closeRequestBody(c *gin.Context) {
	if c == nil || c.Request == nil {
		return
	}
	body := c.Request.Body
	if body == nil || body == http.NoBody {
		return
	}
	// The error is deliberately dropped: the request is already being rejected,
	// and failing to drain a body we are discarding changes nothing.
	_ = body.Close()
}
