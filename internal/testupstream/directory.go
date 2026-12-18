package testupstream

import (
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
)

// Directory serves synthetic directory responses over loopback TLS. The
// handler may block, redirect, or reject a request without involving DNS.
type Directory struct {
	*httptest.Server
	Received atomic.Int64
}

func NewDirectory(handler http.HandlerFunc) *Directory {
	d := new(Directory)
	d.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d.Received.Add(1)
		handler(w, r)
	}))
	d.Config.ErrorLog = log.New(io.Discard, "", 0)
	d.StartTLS()
	return d
}
