package tunnel

import (
	"fmt"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

// Regression test for the CMC collision bug in L2 qmem dedup.
//
// CMC is only 4 hex characters (16-bit random). The old L2 ring stored only the
// CMC, so once the ring was full a new query could collide with an older CMC and
// be dropped as a "late replay" even though its QNAME (data/seq/meta) was
// different. On a large Process/Registry/Services result this creates a missing
// upstream sequence and stalls the transfer.
func TestQmemCMCCollisionDoesNotHideNewQuery(t *testing.T) {
	s := &Session{}
	oldPoll := "6e42.P.ff0008.H4YHGPH.edu."
	// Same CMC ("6e42"), completely different DATA/META (seq=0x59).
	newData := "6e42.KkPo1DZno5rgJnb3KVl_OO0ZLcMTc2EtrMPSFbGLTaAAN8XisucOEUo03VyJ81j.598023.H4YHGPH.edu."

	s.saveToQmem(oldPoll, dns.TypeTXT)
	if !s.qmemContains(strings.ToLower(oldPoll), dns.TypeTXT) {
		t.Fatal("exact replay with different 0x20 case should still hit qmem")
	}
	if s.qmemContains(strings.ToLower(oldPoll), dns.TypeNULL) {
		t.Fatal("same QNAME with a different qtype must not hit qmem")
	}
	if s.qmemContains(newData, dns.TypeTXT) {
		t.Fatal("new query sharing a 4-hex CMC must not be treated as a late replay")
	}
	if s.qmemContains(newData, dns.TypeTXT) {
		t.Fatal("unexpected qmem hit before new query was saved")
	}
	s.saveToQmem(newData, dns.TypeTXT)
	if !s.qmemContains(newData, dns.TypeTXT) {
		t.Fatal("new query should be recorded after first handling")
	}
}

func TestQmemRingEvictsOldestEntry(t *testing.T) {
	s := &Session{}
	first := "a000.P.ff0000.SESSION.edu."
	for i := 0; i < qmemSize; i++ {
		name := fmt.Sprintf("%04x.P.ff0000.SESSION.edu.", i+1)
		if i == 0 {
			name = first
		}
		s.saveToQmem(name, dns.TypeTXT)
	}
	if s.qmemFill != qmemSize {
		t.Fatalf("qmemFill = %d, want %d", s.qmemFill, qmemSize)
	}
	if !s.qmemContains(first, dns.TypeTXT) {
		t.Fatal("first entry should still be present before ring wrap")
	}
	s.saveToQmem("ffff.P.ff0000.SESSION.edu.", dns.TypeTXT)
	if s.qmemContains(first, dns.TypeTXT) {
		t.Fatal("first entry should be evicted after ring wrap")
	}
	if !s.qmemContains("ffff.P.ff0000.SESSION.edu.", dns.TypeTXT) {
		t.Fatal("newest entry should be present after ring wrap")
	}
}

// Simulate the upstream sequence wrap (254 -> 0) while qmem is full.
// A query in the new sequence cycle must not be dropped just because its CMC
// collides with a query from the previous cycle.
func TestQmemFullAcrossSequenceWrap(t *testing.T) {
	s := &Session{}
	for i := 0; i < qmemSize; i++ {
		seq := i % seqSpace
		name := fmt.Sprintf("%04x.Kdata%03d.%02x0000.SESSION.edu.", i, i, seq)
		s.saveToQmem(name, dns.TypeTXT)
	}
	// New-cycle data frame seq=0, with a CMC that was used by entry 0 in the
	// previous cycle, but a different DATA/META portion.
	newSeqZero := "0000.Knewcyclepayload.000000.SESSION.edu."
	if s.qmemContains(newSeqZero, dns.TypeTXT) {
		t.Fatal("new-cycle seq=0 query must not be hidden by an old CMC match")
	}
	if !s.qmemContains("0000.Kdata000.000000.SESSION.edu.", dns.TypeTXT) {
		t.Fatal("old exact query should remain detectable until evicted")
	}
}
