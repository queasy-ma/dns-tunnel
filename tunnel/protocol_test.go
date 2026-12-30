package tunnel

import "testing"

func TestSeqDistanceUses255SlotSpace(t *testing.T) {
	tests := []struct {
		name string
		a    uint8
		b    uint8
		want int
	}{
		{name: "same", a: 7, b: 7, want: 0},
		{name: "forward", a: 9, b: 7, want: 2},
		{name: "wrap from zero", a: 0, b: maxSeqNo, want: 1},
		{name: "reverse wraps across 254", a: maxSeqNo, b: 0, want: 254},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := seqDistance(tt.a, tt.b); got != tt.want {
				t.Fatalf("seqDistance(%d, %d) = %d, want %d", tt.a, tt.b, got, tt.want)
			}
		})
	}
}

func TestNextSeqWrapsFrom254To0AndSkipsControlValue(t *testing.T) {
	tests := []struct {
		in   uint8
		want uint8
	}{
		{in: 0, want: 1},
		{in: 253, want: 254},
		{in: maxSeqNo, want: 0},
	}
	for _, tt := range tests {
		if got := nextSeq(tt.in); got != tt.want {
			t.Fatalf("nextSeq(%d) = %d, want %d", tt.in, got, tt.want)
		}
	}
	// 255 is the control-frame sentinel and must never be produced by data seq advancement.
	seen := uint8(250)
	for i := 0; i < 20; i++ {
		seen = nextSeq(seen)
		if seen == seqControl {
			t.Fatalf("nextSeq produced control sentinel 0xFF after %d steps", i+1)
		}
	}
}

func TestSeqInWindowWraparound(t *testing.T) {
	tests := []struct {
		name   string
		seq    uint8
		start  uint8
		window int
		want   bool
	}{
		{name: "start included", seq: 10, start: 10, window: 2, want: true},
		{name: "next included", seq: 11, start: 10, window: 2, want: true},
		{name: "end excluded", seq: 12, start: 10, window: 2, want: false},
		{name: "wrap start included", seq: maxSeqNo, start: maxSeqNo, window: 2, want: true},
		{name: "wrap zero included", seq: 0, start: maxSeqNo, window: 2, want: true},
		{name: "wrap one excluded", seq: 1, start: maxSeqNo, window: 2, want: false},
		{name: "bad zero window", seq: 0, start: 0, window: 0, want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := seqInWindow(tt.seq, tt.start, tt.window); got != tt.want {
				t.Fatalf("seqInWindow(%d, %d, %d) = %v, want %v", tt.seq, tt.start, tt.window, got, tt.want)
			}
		})
	}
}

func TestAckCoversUsesMaxWindowForDownshift(t *testing.T) {
	if !ackCovers(30, 10) {
		t.Fatalf("ack should cover an old in-flight seq even after runtime downshift")
	}
	if ackCovers(10, 30) {
		t.Fatalf("ack should not cover a future seq")
	}
	if !ackCovers(0, 254) {
		t.Fatalf("ack should cover wrapped seq")
	}
}

func TestWindowProbeCandidates(t *testing.T) {
	tests := []struct {
		requested int
		want      []int
	}{
		{requested: 0, want: []int{1}},
		{requested: 1, want: []int{1}},
		{requested: 8, want: []int{8, 4, 2, 1}},
		{requested: 12, want: []int{12, 6, 3, 2, 1}},
		{requested: 64, want: []int{64, 32, 16, 8, 4, 2, 1}},
		{requested: 1024, want: []int{127, 64, 32, 16, 8, 4, 2, 1}},
	}

	for _, tt := range tests {
		got := windowProbeCandidates(tt.requested)
		if len(got) != len(tt.want) {
			t.Fatalf("windowProbeCandidates(%d) len=%d want %d (%v)", tt.requested, len(got), len(tt.want), got)
		}
		for i := range tt.want {
			if got[i] != tt.want[i] {
				t.Fatalf("windowProbeCandidates(%d)[%d]=%d want %d (%v)", tt.requested, i, got[i], tt.want[i], got)
			}
		}
	}
}

func TestWindowProbeFallback(t *testing.T) {
	tests := []struct {
		requested int
		want      int
	}{
		{requested: 0, want: 1},
		{requested: 1, want: 1},
		{requested: 2, want: 2},
		{requested: 4, want: 4},
		{requested: 16, want: 4},
		{requested: 64, want: 4},
	}

	for _, tt := range tests {
		if got := windowProbeFallback(tt.requested); got != tt.want {
			t.Fatalf("windowProbeFallback(%d) = %d, want %d", tt.requested, got, tt.want)
		}
	}
}

func TestWindowIncreaseAckTarget(t *testing.T) {
	tests := []struct {
		window int
		want   int
	}{
		{window: 0, want: 16},
		{window: 1, want: 16},
		{window: 4, want: 16},
		{window: 8, want: 32},
		{window: 16, want: 64},
	}

	for _, tt := range tests {
		if got := windowIncreaseAckTarget(tt.window); got != tt.want {
			t.Fatalf("windowIncreaseAckTarget(%d) = %d, want %d", tt.window, got, tt.want)
		}
	}
}

func TestCanSendUpDataRequiresDataAndDNSCredit(t *testing.T) {
	if !canSendUpData(0, 0, defaultWindow) {
		t.Fatalf("empty windows should accept new data")
	}
	if !canSendUpData(defaultWindow-1, defaultWindow-1, defaultWindow) {
		t.Fatalf("partially used data window should accept new data")
	}
	if canSendUpData(defaultWindow, 0, defaultWindow) {
		t.Fatalf("full data window should reject new data")
	}
	if canSendUpData(0, defaultWindow, defaultWindow) {
		t.Fatalf("full DNS query window should reject new data")
	}
}

func TestPollCreditKeepsIdleSinglePendingAndCapsActiveDown(t *testing.T) {
	if got := pollCredit(false, false, defaultWindow); got != 1 {
		t.Fatalf("idle poll credit = %d, want 1", got)
	}
	if got := pollCredit(true, false, defaultWindow); got != maxActivePolls {
		t.Fatalf("active poll credit = %d, want %d", got, maxActivePolls)
	}
	if got := pollCredit(true, true, defaultWindow); got != 0 {
		t.Fatalf("upstream backlog poll credit = %d, want 0", got)
	}
	if !canSendPoll(maxActivePolls-1, maxActivePolls-1, true, false, defaultWindow) {
		t.Fatalf("active down path should fill poll credit to the active poll cap")
	}
	if canSendPoll(maxActivePolls, maxActivePolls-1, true, false, defaultWindow) {
		t.Fatalf("active down path should stop at the active poll cap")
	}
	if canSendPoll(0, maxActivePolls, true, false, defaultWindow) {
		t.Fatalf("active down path should stop when total DNS query window is full")
	}
	if canSendPoll(0, 0, true, true, defaultWindow) {
		t.Fatalf("upstream backlog should suppress poll sends")
	}
	if canSendPoll(1, 1, false, false, defaultWindow) {
		t.Fatalf("idle path should keep only one poll pending")
	}
}

func TestClampPollInFlight(t *testing.T) {
	if got := clampPollInFlight(3, false, false, defaultWindow); got != 1 {
		t.Fatalf("idle clamp = %d, want 1", got)
	}
	if got := clampPollInFlight(3, true, false, defaultWindow); got != 3 {
		t.Fatalf("active clamp = %d, want 3", got)
	}
	if got := clampPollInFlight(3, true, true, defaultWindow); got != 0 {
		t.Fatalf("upstream backlog clamp = %d, want 0", got)
	}
	if got := clampPollInFlight(defaultWindow+1, true, false, defaultWindow); got != maxActivePolls {
		t.Fatalf("over-window active clamp = %d, want %d", got, maxActivePolls)
	}
	if got := clampPollInFlight(-1, true, false, defaultWindow); got != 0 {
		t.Fatalf("negative clamp = %d, want 0", got)
	}
}

func TestResponseIsPoll(t *testing.T) {
	tests := []struct {
		name  string
		qname string
		want  bool
	}{
		{name: "poll", qname: "abcd.P.ff0001.SESSION.edu.", want: true},
		{name: "case-insensitive", qname: "abcd.p.ff0001.SESSION.edu.", want: true},
		{name: "data", qname: "abcd.payload.ff0001.SESSION.edu.", want: false},
		{name: "control open", qname: "abcd.O.ff0701.SESSION.edu.", want: false},
		{name: "missing cmc", qname: "P.ff0001.SESSION.edu.", want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := responseIsPoll(tt.qname); got != tt.want {
				t.Fatalf("responseIsPoll(%q) = %v, want %v", tt.qname, got, tt.want)
			}
		})
	}
}

func TestReleaseDownAckUsesCumulativeWindow(t *testing.T) {
	session := &Session{window: defaultWindow}
	session.downFlights[0] = downFlight{active: true, seq: 253}
	session.downFlights[1] = downFlight{active: true, seq: 254}
	session.downFlights[2] = downFlight{active: true, seq: 0}
	session.downFlights[3] = downFlight{active: true, seq: 1}

	released := session.releaseDownAck(0)
	if len(released) != 3 {
		t.Fatalf("released %d flights, want 3", len(released))
	}

	for _, idx := range []int{0, 1, 2} {
		if session.downFlights[idx].active {
			t.Fatalf("slot %d should be released by cumulative ack", idx)
		}
	}
	if !session.downFlights[3].active {
		t.Fatalf("future seq should not be released by ack")
	}
}

func TestReleaseDownAckSurvivesRuntimeDownshift(t *testing.T) {
	session := &Session{window: 4}
	session.downFlights[0] = downFlight{active: true, seq: 10}

	released := session.releaseDownAck(30)
	if len(released) != 1 || released[0] != 10 {
		t.Fatalf("released = %v, want [10]", released)
	}
	if session.downFlights[0].active {
		t.Fatalf("flight should release even if current window is smaller than original flight span")
	}
}

func TestStreamClosedFlightStaysUntilAcked(t *testing.T) {
	session := &Session{window: defaultWindow, downNext: 7}

	flight, slot := session.addDownCloseFlight(3)
	if slot < 0 || slot >= maxWindow {
		t.Fatalf("bad slot %d", slot)
	}
	if !flight.streamClosed || flight.sid != 3 || flight.seq != 7 {
		t.Fatalf("close flight = %+v, want sid=3 seq=7 streamClosed", flight)
	}
	if !session.downFlights[slot].active {
		t.Fatalf("close flight should remain active before ack")
	}

	session.releaseDownAck(6)
	if !session.downFlights[slot].active {
		t.Fatalf("close flight should not be released by prior ack")
	}
	session.releaseDownAck(7)
	if session.downFlights[slot].active {
		t.Fatalf("close flight should be released by matching ack")
	}
}

func TestPendingListFIFOHelpers(t *testing.T) {
	first := &pendingQuery{qnameLower: "first.example."}
	second := &pendingQuery{qnameLower: "second.example."}
	session := &Session{pendingList: []*pendingQuery{first, second}}

	if got := session.popOldestPending(); got != first {
		t.Fatalf("popOldestPending() = %p, want first %p", got, first)
	}
	if len(session.pendingList) != 1 || session.pendingList[0] != second {
		t.Fatalf("pendingList should keep second after FIFO pop")
	}
	if !session.removePending(second) {
		t.Fatalf("removePending(second) should succeed")
	}
	if len(session.pendingList) != 0 {
		t.Fatalf("pendingList should be empty after remove")
	}
}

func TestDownPktSessionResetRoundTrip(t *testing.T) {
	encoded := (&DownPkt{Ack: 9, LastFrag: true, SessionReset: true}).Encode()
	pkt, err := DecodeDownPkt(encoded)
	if err != nil {
		t.Fatalf("DecodeDownPkt() error = %v", err)
	}
	if !pkt.SessionReset || pkt.Ack != 9 || !pkt.LastFrag {
		t.Fatalf("decoded packet = %+v, want session reset ack=9 lastfrag", pkt)
	}
}

func TestDecodeResponseSessionResetCleartext(t *testing.T) {
	client := &DNSClient{}
	pkt := client.decodeResponse([]byte(sessionResetText))
	if pkt == nil || !pkt.SessionReset {
		t.Fatalf("decodeResponse(%q) = %+v, want SessionReset", sessionResetText, pkt)
	}
}

func TestProcessDownAcksOrderedStreamClosed(t *testing.T) {
	client := &DNSClient{streams: make(map[uint8]*clientStream)}
	var downAck uint8
	var downInited bool
	var lastDownSeq uint8

	client.processDown(&DownPkt{Seq: 7, StreamID: 1, StreamClosed: true, LastFrag: true}, &downAck, &downInited, &lastDownSeq)

	if !downInited {
		t.Fatalf("StreamClosed should initialize down sequence tracking")
	}
	if downAck != 7 || lastDownSeq != 7 {
		t.Fatalf("StreamClosed ack tracking = ack %d last %d, want 7/7", downAck, lastDownSeq)
	}
}
