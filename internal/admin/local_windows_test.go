package admin

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/Microsoft/go-winio"
)

func TestPrivatePipe(t *testing.T) {
	if _, err := Listen(`\\remote\pipe\gather`); err == nil {
		t.Fatal("remote pipe allowed")
	}
	path := `\\.\pipe\gather-` + randomID()
	for range 2 {
		ln, err := Listen(path)
		if err != nil {
			t.Fatal(err)
		}
		if duplicate, err := Listen(path); err == nil {
			duplicate.Close()
			t.Fatal("pipe name reused")
		}
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		accepted := make(chan net.Conn, 1)
		go func() {
			conn, _ := ln.Accept()
			accepted <- conn
		}()
		client, err := winio.DialPipeContext(ctx, path)
		if err != nil {
			cancel()
			ln.Close()
			t.Fatal(err)
		}
		select {
		case server := <-accepted:
			if server == nil {
				t.Error("pipe accept failed")
			} else {
				server.Close()
			}
		case <-ctx.Done():
			t.Error(ctx.Err())
		}
		cancel()
		client.Close()
		ln.Close()
	}
}
