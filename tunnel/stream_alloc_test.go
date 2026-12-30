package tunnel

import "testing"

func TestAllocStreamIDWrapsAtMaxStreams(t *testing.T) {
	c := &DNSClient{streams: make(map[uint8]*clientStream), nextSID: 1}
	c.mu.Lock()
	defer c.mu.Unlock()

	got := make([]uint8, 0, maxStreams+2)
	for i := 0; i < maxStreams+2; i++ {
		sid, ok := c.allocStreamIDLocked()
		if !ok {
			t.Fatalf("allocation %d failed unexpectedly", i+1)
		}
		if !validStreamID(sid) {
			t.Fatalf("allocation %d returned invalid stream ID %d", i+1, sid)
		}
		got = append(got, sid)
		// Simulate the local connection closing immediately so the next call
		// is free to reuse the slot after the ID sequence wraps.
		c.streams[sid] = &clientStream{id: sid}
		delete(c.streams, sid)
	}
	for i := 0; i < maxStreams; i++ {
		if want := uint8(i + 1); got[i] != want {
			t.Fatalf("allocation %d = %d, want %d", i+1, got[i], want)
		}
	}
	if got[maxStreams] != 1 {
		t.Fatalf("first allocation after wrap = %d, want 1", got[maxStreams])
	}
	if got[maxStreams+1] != 2 {
		t.Fatalf("second allocation after wrap = %d, want 2", got[maxStreams+1])
	}
}

func TestAllocStreamIDSkipsActiveAndNormalizesNextSID(t *testing.T) {
	c := &DNSClient{
		streams: map[uint8]*clientStream{
			1:   {id: 1},
			2:   {id: 2},
			254: {id: 254},
		},
		nextSID: 254,
	}
	c.mu.Lock()
	sid, ok := c.allocStreamIDLocked()
	c.mu.Unlock()
	if !ok || sid != 3 {
		t.Fatalf("alloc = (%d, %v), want (3, true) after skipping active IDs", sid, ok)
	}
	c.streams[3] = &clientStream{id: 3}

	// A persisted/synthetic out-of-range nextSID must normalize instead of
	// ever producing stream ID 255 or 0.
	c.nextSID = 255
	c.mu.Lock()
	sid, ok = c.allocStreamIDLocked()
	c.mu.Unlock()
	if !ok || sid != 4 {
		t.Fatalf("alloc with nextSID=255 = (%d, %v), want (4, true)", sid, ok)
	}
}
