package vmm

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"image/png"
	"strings"
	"time"
	"unicode"
	"unicode/utf16"

	"qfa/internal/debuginfo"
	"qfa/internal/events"
	"qfa/internal/modcmp"
	"qfa/internal/procstack"
)

// The stop code of a Windows guest that shows a blue screen: from the crash
// event where Windows reported it to QEMU, else from nt's KiBugCheckData.

// StopCode returns the stop code behind the blue screen in a screenshot. nil
// and no error: the guest does not show one.
func (m *Manager) StopCode(ctx context.Context, id string, screen []byte) (*Bugcheck, error) {
	vm, err := m.Get(id)
	if err != nil || vm.OS != "windows" {
		return nil, err
	}
	q, err := vm.QMP()
	if err != nil {
		return nil, err
	}
	var st struct {
		Status string `json:"status"`
	}
	if err := q.Execute(ctx, "query-status", nil, &st); err != nil {
		return nil, err
	}
	if st.Status == "guest-panicked" {
		for evs := vm.Events.Since(0, []string{events.ClassCrash}); len(evs) > 0; evs = evs[:len(evs)-1] {
			if bc := eventBugcheck(evs[len(evs)-1]); bc.Code != "" {
				bc.name()
				return bc, nil
			}
		}
	}
	// Reading it from memory takes a moment, so only where it may be: a blue
	// screen is mostly of one colour. Black is more often something else, but
	// then no program answers behind it either.
	mostly, dark := flat(screen)
	if !mostly {
		return nil, nil
	}
	if dark && st.Status == "running" {
		pctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		alive := vm.QGA().Ping(pctx) == nil
		cancel()
		if alive {
			return nil, nil
		}
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute) // the PDB may have to be fetched
	defer cancel()
	bc, err := m.memoryBugcheck(ctx, vm)
	if dark {
		err = nil // rather the firmware, a boot, or a display that is off
	}
	return bc, err
}

// eventBugcheck is the stop code in a crash event; its Code is "" without.
func eventBugcheck(ev events.Event) *Bugcheck {
	bc := &Bugcheck{}
	// pvpanic/Hyper-V: GUEST_PANICKED {"info": {"type": "hyper-v", "arg1": code, "arg2".."arg5": parameters}}
	if info, ok := ev.Data["info"].(map[string]any); ok && info["type"] == "hyper-v" {
		if c, ok := hexArg(info["arg1"]); ok {
			bc.Code = fmt.Sprintf("0x%X", c)
		}
		for i := 2; i <= 5; i++ {
			if p, ok := hexArg(info[fmt.Sprintf("arg%d", i)]); ok {
				bc.Parameters = append(bc.Parameters, fmt.Sprintf("0x%x", p))
			}
		}
	}
	if c, ok := ev.Data["code"].(string); ok && bc.Code == "" {
		if n, ok := hexArg(c); ok {
			bc.Code = fmt.Sprintf("0x%X", n)
		}
	}
	return bc
}

func (b *Bugcheck) name() {
	if n, ok := hexArg(b.Code); ok {
		b.Name = bugcheckNames[n]
	}
}

// String is the stop code in one line.
func (b *Bugcheck) String() string {
	s := strings.TrimSpace(b.Code + " " + b.Name)
	if len(b.Parameters) > 0 {
		s += " (" + strings.Join(b.Parameters, ", ") + ")"
	}
	if b.Module != "" {
		s += " in " + b.Module
	}
	return s
}

// flat reports whether most of a picture has one colour, and whether that is
// (nearly) black.
func flat(pic []byte) (mostly, dark bool) {
	img, err := png.Decode(bytes.NewReader(pic))
	if err != nil {
		return false, false
	}
	b := img.Bounds()
	count, all, most := map[[3]uint32]int{}, 0, [3]uint32{}
	for y := b.Min.Y; y < b.Max.Y; y += 4 {
		for x := b.Min.X; x < b.Max.X; x += 4 {
			r, g, bl, _ := img.At(x, y).RGBA()
			k := [3]uint32{r >> 8, g >> 8, bl >> 8}
			count[k]++
			if all++; count[k] > count[most] {
				most = k
			}
		}
	}
	return count[most]*10 >= all*6, max(most[0], most[1], most[2]) < 0x20
}

// memoryBugcheck reads what KeBugCheckEx was called with.
func (m *Manager) memoryBugcheck(ctx context.Context, vm *VM) (*Bugcheck, error) {
	if m.cfg.SymCache == nil {
		return nil, errors.New("this server has no symbol cache")
	}
	k, nt, err := m.findNT(ctx, vm)
	if err != nil {
		return nil, err
	}
	key, err := k.pdbOf(nt)
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(strings.ToLower(key), "nt") {
		return nil, errors.New("the Windows kernel is not running (its loader is, say)")
	}
	f, done, err := m.openPDB(ctx, key)
	if err != nil {
		return nil, err
	}
	defer done()
	at, _ := f.Find("KiBugCheckData", 1)
	if len(at) == 0 {
		return nil, errors.New("nt's PDB has no KiBugCheckData")
	}
	var b [40]byte
	if err := k.fresh(nt.Base+uint64(at[0].RVA), b[:]); err != nil {
		return nil, fmt.Errorf("nt!KiBugCheckData: %w", err)
	}
	le := binary.LittleEndian
	code := le.Uint64(b[:])
	if code == 0 {
		return nil, nil
	}
	bc := &Bugcheck{Code: fmt.Sprintf("0x%X", uint32(code))}
	for i := 8; i < len(b); i += 8 {
		bc.Parameters = append(bc.Parameters, fmt.Sprintf("0x%x", le.Uint64(b[i:])))
	}
	bc.name()
	if at, _ := f.Find("KiBugCheckDriver", 1); len(at) > 0 {
		bc.Module = k.unicodeAt(nt.Base + uint64(at[0].RVA))
	}
	return bc, nil
}

// unicodeAt reads the file name that a PUNICODE_STRING points to; "" if there
// is none.
func (k *kernelMemory) unicodeAt(at uint64) string {
	p, err := k.u64(at)
	var h [16]byte
	if err != nil || p < 1<<63 || k.fresh(p, h[:]) != nil {
		return ""
	}
	n, buf := int(binary.LittleEndian.Uint16(h[:])), binary.LittleEndian.Uint64(h[8:])
	if n == 0 || n%2 != 0 || n > 512 || buf < 1<<63 {
		return ""
	}
	b := make([]byte, n)
	if k.fresh(buf, b) != nil {
		return ""
	}
	u := make([]uint16, n/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	s := string(utf16.Decode(u))
	if strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) || r == unicode.ReplacementChar }) {
		return ""
	}
	return s[strings.LastIndexByte(s, '\\')+1:]
}

// findNT finds the Windows kernel without the guest's help: the interrupt
// table points into it, and its header is below.
func (m *Manager) findNT(ctx context.Context, vm *VM) (*kernelMemory, *kernelModule, error) {
	k := &kernelMemory{m: m, ctx: ctx, vm: vm, tables: map[uint64][]byte{}, pages: map[uint64][]byte{}}
	var err error
	if k.ram, err = vm.ramRanges(ctx); err != nil {
		return nil, nil, err
	}
	regs, err := registers(ctx, vm)
	if err != nil {
		return nil, nil, err
	}
	for _, cpu := range splitCPUs(regs) {
		idt := hexMatch(hmpIDTRe, cpu)
		k.cr3 = hexMatch(hmpCR3Re, cpu)
		clear(k.tables)
		clear(k.pages)
		gate := make([]byte, 16)
		if idt == 0 || k.cr3 == 0 || k.fresh(idt, gate) != nil {
			continue
		}
		handler, err := debuginfo.IDTHandler(gate)
		if err != nil {
			continue
		}
		if nt := k.imageAround(handler); nt != nil {
			return k, nt, nil
		}
	}
	return nil, nil, errors.Join(ctx.Err(), errors.New("the Windows kernel was not found in memory"))
}

// imageAround finds the PE image that has the address va, no larger than 32
// MiB. Windows puts its kernel at a multiple of 2 MiB where it uses large
// pages, so those are tried first.
func (k *kernelMemory) imageAround(va uint64) *kernelModule {
	const most, large = 32 << 20, 2 << 20
	try := func(base uint64, h []byte) *kernelModule {
		if p, err := modcmp.ParsePE(h); err != nil || va-base >= uint64(p.Size) {
			return nil
		}
		return k.moduleAt([]*kernelModule{{Module: procstack.Module{Base: base}}}, va)
	}
	h := make([]byte, 4096)
	for at := va &^ (large - 1); va-at < most; at -= large {
		if k.fresh(at, h) == nil {
			if x := try(at, h); x != nil {
				return x
			}
		}
	}
	block := make([]byte, 64<<10)
	for at := va &^ (64<<10 - 1); va-at < most && k.ctx.Err() == nil; at -= 64 << 10 {
		whole := k.fresh(at, block) == nil
		for i := len(block) - 4096; i >= 0; i -= 4096 {
			p := block[i : i+4096]
			if at+uint64(i) > va || !whole && k.fresh(at+uint64(i), p) != nil {
				continue
			}
			if x := try(at+uint64(i), p); x != nil {
				return x
			}
		}
	}
	return nil
}
