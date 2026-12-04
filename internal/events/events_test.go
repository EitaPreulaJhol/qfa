package events

import (
	"context"
	"testing"
	"time"
)

func TestFilterAndWait(t *testing.T) {
	l := NewLog(3)
	l.Publish(Event{Class: ClassLifecycle, Type: "stop"})
	l.Publish(Event{Class: ClassCrash, Type: "oops"})

	if got := l.Since(0, []string{"crash"}); len(got) != 1 || got[0].Type != "oops" || got[0].Seq != 2 {
		t.Fatalf("Since(crash) = %+v", got)
	}
	if got := l.Since(0, []string{"stop"}); len(got) != 1 {
		t.Fatalf("Since(stop) = %+v", got)
	}

	go func() {
		time.Sleep(30 * time.Millisecond)
		l.Publish(Event{Class: ClassLifecycle, Type: "resume"})
		l.Publish(Event{Class: ClassCrash, Type: "kernel_panic"})
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	got := l.Wait(ctx, 2, []string{"crash"})
	if len(got) != 1 || got[0].Type != "kernel_panic" || got[0].Seq != 4 {
		t.Fatalf("Wait = %+v", got)
	}
	// Bounded: only the last 3 events are kept.
	if all := l.Since(0, nil); len(all) != 3 || all[0].Seq != 2 {
		t.Fatalf("bounded log = %+v", all)
	}
}

func TestWaitTimeout(t *testing.T) {
	l := NewLog(10)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if got := l.Wait(ctx, 0, nil); got != nil {
		t.Fatalf("Wait = %+v", got)
	}
}

func TestPersist(t *testing.T) {
	path := t.TempDir() + "/events.jsonl"
	l, err := Open(path, 3)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ { // past compactFactor*max: the file is compacted
		l.Publish(Event{Class: ClassInfo, Type: "e", Data: map[string]any{"i": i}})
	}
	l.Close()
	l2, err := Open(path, 3)
	if err != nil {
		t.Fatal(err)
	}
	defer l2.Close()
	all := l2.Since(0, nil)
	if len(all) != 3 || all[0].Seq != 18 || all[2].Seq != 20 || l2.Last() != 20 {
		t.Fatalf("reloaded = %+v", all)
	}
	if e := l2.Publish(Event{Type: "next"}); e.Seq != 21 {
		t.Fatalf("seq after reload = %d", e.Seq)
	}
	if l2.written > compactFactor*3+1 {
		t.Fatalf("file not compacted: %d lines", l2.written)
	}
}
