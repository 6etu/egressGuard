module github.com/egressguard/egressguard

// 1.27.5 is the minimum patch release: govulncheck flags four reachable
// stdlib vulnerabilities in 1.27.4 (net/http, httputil, encoding/json,
// mime/multipart). `go` is a minimum, so a 1.27.4 toolchain refuses to
// build rather than silently shipping known-vulnerable code.
go 1.27.5

require github.com/fsnotify/fsnotify v1.10.1

require golang.org/x/sys v0.44.0 // indirect
