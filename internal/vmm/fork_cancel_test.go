package vmm

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"
)

// migratingQMP is a QEMU whose migration only ends some time after
// migrate_cancel.
type migratingQMP struct {
	started   func()
	cmds      []string
	cancelled int // polls since migrate_cancel
}

func (q *migratingQMP) Execute(ctx context.Context, cmd string, _ any, out any) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if cmd != "query-migrate" {
		q.cmds = append(q.cmds, cmd)
		if cmd == "migrate" {
			q.started()
		}
		return nil
	}
	status := "active"
	if slices.Contains(q.cmds, "migrate_cancel") {
		if status = "cancelling"; q.cancelled > 2 {
			status = "cancelled"
		}
		q.cancelled++
	}
	b, _ := json.Marshal(map[string]string{"status": status})
	return json.Unmarshal(b, out)
}

// A fork given up while the state is saved must not leave a migration
// running: at its end QEMU would stop the source VM.
func TestMigrateToFileCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	q := &migratingQMP{started: func() { time.AfterFunc(50*time.Millisecond, cancel) }}
	if err := migrateToFile(ctx, q, "x"); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if want := []string{"migrate-set-capabilities", "migrate", "migrate_cancel", "migrate-set-capabilities"}; !slices.Equal(q.cmds, want) || q.cancelled < 4 {
		t.Errorf("%v, %d polls", q.cmds, q.cancelled)
	}
}
