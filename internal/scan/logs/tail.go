package logs

// tail keeps the newest max entries of a source read oldest first; max 0
// keeps them all.
type tail struct {
	max     int
	entries []Entry
	dropped int
}

func (t *tail) add(e Entry) {
	t.entries = append(t.entries, e)
	if t.max > 0 && len(t.entries) >= 2*t.max {
		t.trim()
	}
}

func (t *tail) trim() {
	if n := len(t.entries) - t.max; t.max > 0 && n > 0 {
		t.entries = append(t.entries[:0], t.entries[n:]...)
		t.dropped += n
	}
}

// newest are the entries kept; the first one carries how many older ones
// were dropped.
func (t *tail) newest() []Entry {
	t.trim()
	if t.entries == nil {
		return []Entry{}
	}
	if t.dropped > 0 {
		t.entries[0].older = t.dropped
	}
	return t.entries
}

func olderSkipped(es []Entry) int {
	if len(es) == 0 {
		return 0
	}
	return es[0].older
}
