# gin

HTTP Basic authentication middleware for [gin](https://github.com/gin-gonic/gin)
that closes the request body when it rejects a request.

This addresses
[issue #1](https://github.com/madalynerlge2/gin/issues/1): when `BasicAuth`
aborts an unauthenticated request, `c.Request.Body` is left open, so whatever
backs it stays held until the request is torn down.

## Usage

```go
import (
	"github.com/gin-gonic/gin"
	ginauth "github.com/madalynerlge2/gin"
)

router := gin.Default()
router.Use(ginauth.BasicAuth(ginauth.Accounts{
	"admin": "password",
}))
```

`BasicAuth`, `BasicAuthForRealm`, `Accounts` and `AuthUserKey` mirror gin's own
API, so an existing `gin.BasicAuth(...)` call can be swapped for
`ginauth.BasicAuth(...)` unchanged.

`go run ./cmd/demo` starts a server on `:8080` to try it against:

```
curl -i -u admin:password -d 'payload' http://localhost:8080/login   # 200
curl -i -u admin:wrong    -d 'payload' http://localhost:8080/login   # 401
```

## The change

On the rejection path the body is closed before the chain is aborted:

```go
if !found {
	closeRequestBody(c)
	c.Header("WWW-Authenticate", realm)
	c.AbortWithStatus(http.StatusUnauthorized)
	return
}
```

`closeRequestBody` guards a nil context, a nil `Request` and a nil or `NoBody`
`Body` before calling `Close`, and drops the returned error — the request is
already being rejected, so failing to drain a body that is being discarded
changes nothing. On the success path the body is untouched, so downstream
handlers still read it normally.

Applied to gin's own `auth.go`, the equivalent patch is:

```diff
 	return func(c *Context) {
 		user, found := pairs.searchCredential(c.requestHeader("Authorization"))
 		if !found {
+			// The request is rejected here, so no downstream handler will ever
+			// read the body. Close it now rather than leaving it pinned until
+			// the server tears the request down.
+			if c.Request != nil && c.Request.Body != nil {
+				_ = c.Request.Body.Close()
+			}
 			c.Header("WWW-Authenticate", realm)
 			c.AbortWithStatus(http.StatusUnauthorized)
 			return
 		}
```

### Keep-Alive

Closing the body in the handler is safe for connection reuse, and no manual
drain belongs in front of it. `net/http` sets `doEarlyClose` on server request
bodies (`server.go`, in `conn.readRequest`), which makes `Body.Close` drain at
most `maxPostHandlerReadBytes` (256 KiB) looking for EOF and then leave the
connection reusable. If more than that is still pending it flags the body
instead, and the server closes the connection rather than reusing a
desynchronised one. `Close` is idempotent, so the server's own `Close` after the
handler returns is a no-op.

`TestBasicAuthKeepAlive` asserts the reuse behaviour against a real server over
a real socket; `TestBasicAuthKeepAliveLargeBody` covers the over-limit case.

### Scope

Worth being straight about what this does and does not fix. Under a plain
`net/http` server the leak in the report is bounded: the server closes the
request body itself once the handler returns, so an unclosed body is held for
the rest of the request, not forever, and the `CLOSE_WAIT` growth described in
the issue is more likely to come from clients or proxies that do not read the
401 response. What closing early does buy is a shorter hold time under load, and
correct behaviour for bodies that wrap a resource of their own — a decompressor,
a temp file, a metered reader — where `Close` is the only thing that releases it.

## Tests

```
go test -race ./...
```

Covering the rejection path (body closed exactly once, for wrong passwords,
unknown users, missing and malformed headers), the success path (body left open
and readable by the handler), nil-safety, a failing `Close`, Keep-Alive reuse
under and over the drain limit, and the rejection path under concurrency.
