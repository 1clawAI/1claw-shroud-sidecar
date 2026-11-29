package main

import (
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

// A request that arrives before the user app listens is held until it does,
// instead of being answered 502.
func TestUserAppTransportWaitsForTheAppToListen(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close() // nothing listens yet

	go func() {
		time.Sleep(600 * time.Millisecond)
		l2, err := net.Listen("tcp", addr)
		if err != nil {
			return
		}
		http.Serve(l2, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }))
	}()

	c := &http.Client{Transport: newUserAppTransport(5*time.Second, 100*time.Millisecond)}
	start := time.Now()
	resp, err := c.Get("http://" + addr + "/")
	if err != nil {
		t.Fatalf("request failed instead of waiting: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "ok" || time.Since(start) < 500*time.Millisecond {
		t.Fatalf("body=%q after %v", body, time.Since(start))
	}
}

// Once the app has accepted, a refused port fails within the short wait.
func TestUserAppTransportFailsFastAfterTheAppWasUp(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := l.Addr().String()
	go http.Serve(l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	tr := newUserAppTransport(5*time.Second, 300*time.Millisecond)
	tr.DisableKeepAlives = true
	c := &http.Client{Transport: tr}
	if _, err := c.Get("http://" + addr + "/"); err != nil {
		t.Fatal(err)
	}
	l.Close()
	start := time.Now()
	if _, err := c.Get("http://" + addr + "/"); err == nil {
		t.Fatal("expected an error with the app down")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("took %v; should fail within the warm wait", d)
	}
}
