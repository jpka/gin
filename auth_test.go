// Copyright 2014 Manu Martinez-Almeida. All rights reserved.
// Use of this source code is governed by a MIT style
// license that can be found in the LICENSE file.

package ginauth

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func init() {
	gin.SetMode(gin.TestMode)
}

// closeTrackingBody is a request body that records whether Close was called and
// how many times, so tests can assert on the middleware's handling of it.
type closeTrackingBody struct {
	reader     *bytes.Reader
	closeCount int32
	closeErr   error
}

func newTrackingBody(data string) *closeTrackingBody {
	return &closeTrackingBody{reader: bytes.NewReader([]byte(data))}
}

func (b *closeTrackingBody) Read(p []byte) (int, error) {
	return b.reader.Read(p)
}

func (b *closeTrackingBody) Close() error {
	atomic.AddInt32(&b.closeCount, 1)
	return b.closeErr
}

func (b *closeTrackingBody) closed() bool {
	return atomic.LoadInt32(&b.closeCount) > 0
}

func (b *closeTrackingBody) closes() int {
	return int(atomic.LoadInt32(&b.closeCount))
}

// newRouter builds a router guarded by BasicAuth. The final handler records
// whether it ran and echoes back the authenticated user.
func newRouter(t *testing.T, reached *bool) *gin.Engine {
	t.Helper()

	handler := func(c *gin.Context) {
		if reached != nil {
			*reached = true
		}
		c.String(http.StatusOK, c.MustGet(AuthUserKey).(string))
	}

	router := gin.New()
	router.Use(BasicAuth(Accounts{
		"admin": "password",
		"foo":   "bar",
	}))
	router.GET("/login", handler)
	router.POST("/login", handler)
	return router
}

func TestAuthorizationHeader(t *testing.T) {
	// "admin:password", base64-encoded.
	assert.Equal(t, "Basic YWRtaW46cGFzc3dvcmQ=", authorizationHeader("admin", "password"))
}

func TestProcessAccounts(t *testing.T) {
	assert.Panics(t, func() { processAccounts(nil) })
	assert.Panics(t, func() { processAccounts(Accounts{}) })
	assert.Panics(t, func() { processAccounts(Accounts{"": "password"}) })

	pairs := processAccounts(Accounts{"admin": "password"})
	require.Len(t, pairs, 1)
	assert.Equal(t, authorizationHeader("admin", "password"), pairs[0].value)
	assert.Equal(t, "admin", pairs[0].user)
}

func TestSearchCredential(t *testing.T) {
	pairs := processAccounts(Accounts{"admin": "password", "foo": "bar"})

	user, found := pairs.searchCredential(authorizationHeader("foo", "bar"))
	assert.True(t, found)
	assert.Equal(t, "foo", user)

	user, found = pairs.searchCredential(authorizationHeader("foo", "wrong"))
	assert.False(t, found)
	assert.Empty(t, user)

	user, found = pairs.searchCredential("")
	assert.False(t, found)
	assert.Empty(t, user)
}

func TestBasicAuthSucceeds(t *testing.T) {
	for _, tc := range []struct{ user, password string }{
		{"admin", "password"},
		{"foo", "bar"},
	} {
		reached := false
		router := newRouter(t, &reached)

		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/login", nil)
		req.Header.Set("Authorization", authorizationHeader(tc.user, tc.password))
		router.ServeHTTP(w, req)

		assert.True(t, reached, "handler should run for %s", tc.user)
		assert.Equal(t, http.StatusOK, w.Code)
		assert.Equal(t, tc.user, w.Body.String())
		assert.Empty(t, w.Header().Get("WWW-Authenticate"))
	}
}

func TestBasicAuthRejects(t *testing.T) {
	for name, header := range map[string]string{
		"wrong password": authorizationHeader("admin", "wrong"),
		"unknown user":   authorizationHeader("nobody", "password"),
		"missing header": "",
		"malformed":      "Basic not-base64",
		"wrong scheme":   "Bearer abcdefgh",
	} {
		t.Run(name, func(t *testing.T) {
			reached := false
			router := newRouter(t, &reached)

			w := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "/login", nil)
			if header != "" {
				req.Header.Set("Authorization", header)
			}
			router.ServeHTTP(w, req)

			assert.False(t, reached, "handler must not run")
			assert.Equal(t, http.StatusUnauthorized, w.Code)
			assert.Equal(t, `Basic realm="Authorization Required"`, w.Header().Get("WWW-Authenticate"))
		})
	}
}

func TestBasicAuthForRealmUsesCustomRealm(t *testing.T) {
	router := gin.New()
	router.Use(BasicAuthForRealm(Accounts{"admin": "password"}, `My "Site"`))
	router.GET("/login", func(c *gin.Context) { c.String(http.StatusOK, "ok") })

	w := httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/login", nil))

	assert.Equal(t, http.StatusUnauthorized, w.Code)
	// The realm is quoted, so an embedded quote is escaped rather than closing
	// the header value early.
	assert.Equal(t, `Basic realm="My \"Site\""`, w.Header().Get("WWW-Authenticate"))
}

// TestBasicAuthClosesBodyOnFailure is the regression test for the reported
// leak: an aborted request must not leave its body open.
func TestBasicAuthClosesBodyOnFailure(t *testing.T) {
	router := newRouter(t, nil)

	body := newTrackingBody("a request body that is never consumed")
	req := httptest.NewRequest(http.MethodPost, "/login", body)
	req.Header.Set("Authorization", authorizationHeader("admin", "wrong"))

	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusUnauthorized, w.Code)
	assert.True(t, body.closed(), "request body must be closed when auth fails")
	assert.Equal(t, 1, body.closes(), "request body must be closed exactly once")
}

// TestBasicAuthClosesBodyWithoutAuthorizationHeader covers the most common
// unauthenticated case: a client that sends a payload but no credentials.
func TestBasicAuthClosesBodyWithoutAuthorizationHeader(t *testing.T) {
	router := newRouter(t, nil)

	body := newTrackingBody("payload")
	req := httptest.NewRequest(http.MethodPost, "/login", body)

	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusUnauthorized, w.Code)
	assert.True(t, body.closed())
}

// TestBasicAuthCloseErrorIsIgnored makes sure a body whose Close fails still
// produces a clean 401 rather than a panic or a 500.
func TestBasicAuthCloseErrorIsIgnored(t *testing.T) {
	router := newRouter(t, nil)

	body := newTrackingBody("payload")
	body.closeErr = errors.New("close failed")
	req := httptest.NewRequest(http.MethodPost, "/login", body)

	w := httptest.NewRecorder()
	assert.NotPanics(t, func() { router.ServeHTTP(w, req) })
	assert.Equal(t, http.StatusUnauthorized, w.Code)
	assert.True(t, body.closed())
}

// TestBasicAuthDoesNotCloseBodyOnSuccess guards against the obvious regression:
// closing the body of an authenticated request would break every handler that
// reads it.
func TestBasicAuthDoesNotCloseBodyOnSuccess(t *testing.T) {
	var got string

	router := gin.New()
	router.Use(BasicAuth(Accounts{"admin": "password"}))
	router.POST("/login", func(c *gin.Context) {
		data, err := io.ReadAll(c.Request.Body)
		require.NoError(t, err)
		got = string(data)
		c.String(http.StatusOK, "ok")
	})

	body := newTrackingBody("the handler must still be able to read this")
	req := httptest.NewRequest(http.MethodPost, "/login", body)
	req.Header.Set("Authorization", authorizationHeader("admin", "password"))

	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, "the handler must still be able to read this", got)
	assert.False(t, body.closed(), "the body of an authenticated request must stay open")
}

// TestCloseRequestBodyIsNilSafe covers the guards in closeRequestBody directly.
// None of these shapes occur on a served request, but middleware is also driven
// by hand-built contexts in tests and must not panic.
func TestCloseRequestBodyIsNilSafe(t *testing.T) {
	assert.NotPanics(t, func() { closeRequestBody(nil) })
	assert.NotPanics(t, func() { closeRequestBody(&gin.Context{}) })
	assert.NotPanics(t, func() {
		closeRequestBody(&gin.Context{Request: &http.Request{}})
	})
	assert.NotPanics(t, func() {
		closeRequestBody(&gin.Context{Request: &http.Request{Body: http.NoBody}})
	})
}

// TestBasicAuthNilRequestBody exercises the same guard through the middleware,
// via a request whose Body was cleared by an earlier handler.
func TestBasicAuthNilRequestBody(t *testing.T) {
	router := gin.New()
	router.Use(func(c *gin.Context) { c.Request.Body = nil })
	router.Use(BasicAuth(Accounts{"admin": "password"}))
	router.POST("/login", func(c *gin.Context) { c.String(http.StatusOK, "ok") })

	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("payload"))
	w := httptest.NewRecorder()

	assert.NotPanics(t, func() { router.ServeHTTP(w, req) })
	assert.Equal(t, http.StatusUnauthorized, w.Code)
}

// TestBasicAuthKeepAlive is the acceptance test for the connection-reuse
// requirement. It runs a real server over a real socket and asserts that
// consecutive rejected requests, each carrying a body, share one connection —
// i.e. closing the body early does not desynchronise the connection or force
// the server to hang up.
func TestBasicAuthKeepAlive(t *testing.T) {
	router := gin.New()
	router.Use(BasicAuth(Accounts{"admin": "password"}))
	router.POST("/login", func(c *gin.Context) { c.String(http.StatusOK, "ok") })

	server := httptest.NewServer(router)
	defer server.Close()

	transport := &http.Transport{}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport}

	var reused []bool
	for i := 0; i < 3; i++ {
		var connReused bool
		trace := &httptrace.ClientTrace{
			GotConn: func(info httptrace.GotConnInfo) { connReused = info.Reused },
		}

		req, err := http.NewRequest(http.MethodPost, server.URL+"/login", strings.NewReader("payload"))
		require.NoError(t, err)
		req = req.WithContext(httptrace.WithClientTrace(req.Context(), trace))

		resp, err := client.Do(req)
		require.NoError(t, err)
		_, err = io.Copy(io.Discard, resp.Body)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())

		assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
		reused = append(reused, connReused)
	}

	assert.Equal(t, []bool{false, true, true}, reused,
		"rejected requests must keep the connection alive for reuse")
}

// TestBasicAuthKeepAliveLargeBody covers the other side of that contract. When
// more than maxPostHandlerReadBytes (256 KiB) is still pending, net/http gives
// up on draining and closes the connection rather than reusing a desynchronised
// one. The request must still be answered correctly.
func TestBasicAuthKeepAliveLargeBody(t *testing.T) {
	router := gin.New()
	router.Use(BasicAuth(Accounts{"admin": "password"}))
	router.POST("/login", func(c *gin.Context) { c.String(http.StatusOK, "ok") })

	server := httptest.NewServer(router)
	defer server.Close()

	transport := &http.Transport{}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport}

	large := strings.Repeat("x", 1<<20) // 1 MiB, well over the 256 KiB drain limit.
	for i := 0; i < 2; i++ {
		resp, err := client.Post(server.URL+"/login", "text/plain", strings.NewReader(large))
		require.NoError(t, err)
		_, err = io.Copy(io.Discard, resp.Body)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())

		assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	}
}

// TestBasicAuthConcurrent runs the rejection path under load to shake out data
// races on the shared credential table and on the body handling.
func TestBasicAuthConcurrent(t *testing.T) {
	router := newRouter(t, nil)

	done := make(chan *closeTrackingBody, 64)
	for i := 0; i < 64; i++ {
		go func() {
			body := newTrackingBody("payload")
			req := httptest.NewRequest(http.MethodPost, "/login", body)
			req.Header.Set("Authorization", authorizationHeader("admin", "wrong"))
			router.ServeHTTP(httptest.NewRecorder(), req)
			done <- body
		}()
	}

	for i := 0; i < 64; i++ {
		body := <-done
		assert.True(t, body.closed())
	}
}
