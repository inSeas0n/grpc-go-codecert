//go:build grpc_go_whitebox

package transport

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"testing"

	"google.golang.org/grpc/mem"
)

type wbH03GoldenFile struct {
	Vectors []wbH03Vec `json:"vectors"`
}

type wbH03Vec struct {
	ID         string         `json:"id"`
	BugID      string         `json:"bug_id"`
	Layer      string         `json:"layer"`
	ExpectedOK bool           `json:"expected_ok"`
	Params     map[string]any `json:"params"`
}

type wbH03ParityRow struct {
	ID      string `json:"id"`
	BugID   string `json:"bug_id"`
	Layer   string `json:"layer"`
	LeanBit int    `json:"lean_bit"`
	GoBit   int    `json:"go_bit"`
	Agreed  bool   `json:"agreed"`
	Detail  string `json:"detail"`
}

func runRecvBufferCompactionProbe(frameCount, payloadLen int) (compacted bool, backlogLen int, totalBytes int) {
	var b recvBuffer
	b.init(mem.DefaultBufferPool())
	// Prime the 1-slot channel so all subsequent DATA frames enter b.backlog.
	prime := []byte{0x00}
	b.put(recvMsg{buffer: mem.SliceBuffer(prime)})

	for i := 0; i < frameCount; i++ {
		chunk := bytes.Repeat([]byte{byte('a' + (i % 26))}, payloadLen)
		b.put(recvMsg{buffer: mem.SliceBuffer(chunk)})
	}
	b.mu.Lock()
	backlogLen = len(b.backlog)
	compacted = backlogLen < frameCount
	for _, m := range b.backlog {
		if m.buffer != nil {
			totalBytes += m.buffer.Len()
			m.buffer.Free()
		}
	}
	b.backlog = nil
	b.mu.Unlock()
	if m := <-b.c; m.buffer != nil {
		m.buffer.Free()
	}
	return compacted, backlogLen, totalBytes
}

// TestWhiteboxH03_Parity drives real (*recvBuffer).put + compactBacklogLocked on all 14 H03 vectors.
func TestWhiteboxH03_Parity(t *testing.T) {
	gp := os.Getenv("GRPC_GO_GOLDEN_JSON")
	if gp == "" {
		t.Fatalf("GRPC_GO_GOLDEN_JSON not set")
	}
	raw, err := os.ReadFile(gp)
	if err != nil {
		t.Fatalf("read golden json: %v", err)
	}
	var gf wbH03GoldenFile
	if err := json.Unmarshal(raw, &gf); err != nil {
		t.Fatalf("unmarshal golden json: %v", err)
	}

	var rows []wbH03ParityRow
	for _, vec := range gf.Vectors {
		if vec.BugID != "H03" {
			continue
		}
		fc := int(vec.Params["frame_count"].(float64))
		pl := int(vec.Params["payload_len"].(float64))
		compacted, blLen, totBytes := runRecvBufferCompactionProbe(fc, pl)
		if totBytes != fc*pl {
			t.Fatalf("H03 payload byte loss on %s: got %d want %d", vec.ID, totBytes, fc*pl)
		}
		leanBit := 0
		if vec.ExpectedOK {
			leanBit = 1
		}
		goBit := 0
		if compacted {
			goBit = 1
		}
		agreed := leanBit == goBit
		detail := fmt.Sprintf("frames=%d payload=%d backlogLen=%d compacted=%v", fc, pl, blLen, compacted)
		rows = append(rows, wbH03ParityRow{
			ID:      vec.ID,
			BugID:   "H03",
			Layer:   "whitebox",
			LeanBit: leanBit,
			GoBit:   goBit,
			Agreed:  agreed,
			Detail:  detail,
		})
		if !agreed {
			t.Errorf("H03 PARITY MISMATCH %s: lean=%d go=%d (%s)", vec.ID, leanBit, goBit, detail)
		}
	}
	if len(rows) != 14 {
		t.Fatalf("expected 14 H03 vectors, got %d", len(rows))
	}
	if outPath := os.Getenv("GRPC_GO_WB_PARITY_OUT"); outPath != "" {
		b, _ := json.MarshalIndent(rows, "", "  ")
		if err := os.WriteFile(outPath, append(b, '\n'), 0o644); err != nil {
			t.Fatalf("write wb parity out: %v", err)
		}
	}
}

// TestWhiteboxH03_DataFragmentCompactionOOM (`CVE-2026-84304`):
// Pushes 1025 one-byte HTTP/2 DATA fragments into a real recvBuffer and asserts coalescing
// collapses the backlog from 1025 recvMsg structs down to 1 pooled buffer.
func TestWhiteboxH03_DataFragmentCompactionOOM(t *testing.T) {
	compacted, blLen, totBytes := runRecvBufferCompactionProbe(1025, 1)
	if totBytes != 1025 {
		t.Fatalf("WITNESS_H03_DATA_FRAGMENT_COMPACTION_OOM: byte count mismatch got=%d want=1025", totBytes)
	}
	if !compacted || blLen != 1 {
		t.Fatalf("WITNESS_H03_DATA_FRAGMENT_COMPACTION_OOM: 1025x1B fragments did not compact (backlogLen=%d, want 1)", blLen)
	}
}
