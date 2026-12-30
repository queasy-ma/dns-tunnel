package tunnel

import (
	"net"
	"testing"
	"time"
)

// Regression test for stream ID reuse after server-side stream close.
//
// Stream IDs are 1..254 and the client wraps back to low IDs. The old
// openStream implementation returned success whenever the ID existed in
// session.streams, even if that stream was already closed. It therefore never
// dialed a new TCP connection for the reused ID, and the client's next request
// hung forever. This happens after 254 stream allocations of a long-lived DNS
// tunnel session.
func TestOpenStreamReplacesClosedStreamOnIDReuse(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	accepted := make(chan net.Conn, 4)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- conn
		}
	}()

	srv := &DNSServer{tcpDest: ln.Addr().String()}
	session := &Session{
		streams: make(map[uint8]*Stream),
		window:  defaultWindow,
		server:  srv,
	}
	defer session.Close()

	const sid = uint8(7)
	if err := srv.openStream(session, sid); err != nil {
		t.Fatalf("first openStream: %v", err)
	}
	var firstConn net.Conn
	select {
	case firstConn = <-accepted:
	case <-time.After(3 * time.Second):
		t.Fatal("first openStream did not dial target")
	}

	session.mu.Lock()
	firstStream := session.streams[sid]
	session.mu.Unlock()
	if firstStream == nil || firstStream.closed {
		t.Fatalf("first stream missing or closed: %+v", firstStream)
	}

	// Simulate the remote TCP peer closing the connection, as the main HTTPS
	// server does after finishing an HTTP response. The reader should mark the
	// stream closed while the stale entry may still be present in the map.
	firstConn.Close()
	deadline := time.Now().Add(3 * time.Second)
	for {
		session.mu.Lock()
		closed := session.streams[sid] != nil && session.streams[sid].closed
		session.mu.Unlock()
		if closed {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("first stream was not marked closed after remote EOF")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Reuse the same stream ID (this happens after 254 allocations). A new TCP
	// connection must be dialed instead of returning nil for the stale stream.
	if err := srv.openStream(session, sid); err != nil {
		t.Fatalf("reused-ID openStream: %v", err)
	}
	var secondConn net.Conn
	select {
	case secondConn = <-accepted:
	case <-time.After(3 * time.Second):
		t.Fatal("reused stream ID returned OK without dialing a new TCP connection")
	}
	defer secondConn.Close()

	session.mu.Lock()
	secondStream := session.streams[sid]
	session.mu.Unlock()
	if secondStream == nil || secondStream == firstStream || secondStream.closed {
		t.Fatalf("reused stream was not replaced with a fresh active stream: %+v", secondStream)
	}
}

func TestOpenStreamRejectsInvalidStreamIDs(t *testing.T) {
	srv := &DNSServer{tcpDest: "127.0.0.1:1"}
	session := &Session{
		streams: make(map[uint8]*Stream),
		window:  defaultWindow,
		server:  srv,
	}
	for _, sid := range []uint8{0, 255} {
		if err := srv.openStream(session, sid); err == nil {
			t.Fatalf("openStream(%d) succeeded for invalid stream ID", sid)
		}
	}
	session.mu.Lock()
	defer session.mu.Unlock()
	if len(session.streams) != 0 {
		t.Fatalf("invalid openStream calls created streams: %v", session.streams)
	}
}
