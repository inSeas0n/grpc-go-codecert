//go:build grpc_go_whitebox

package metadata

import (
	"encoding/json"
	"fmt"
	"os"
	"testing"
)

type wbM02GoldenFile struct {
	Vectors []wbM02Vec `json:"vectors"`
}

type wbM02Vec struct {
	ID         string         `json:"id"`
	BugID      string         `json:"bug_id"`
	Layer      string         `json:"layer"`
	ExpectedOK bool           `json:"expected_ok"`
	Params     map[string]any `json:"params"`
}

type wbM02ParityRow struct {
	ID      string `json:"id"`
	BugID   string `json:"bug_id"`
	Layer   string `json:"layer"`
	LeanBit int    `json:"lean_bit"`
	GoBit   int    `json:"go_bit"`
	Agreed  bool   `json:"agreed"`
	Detail  string `json:"detail"`
}

func bytesFromAny(v any) []byte {
	arr, _ := v.([]any)
	out := make([]byte, len(arr))
	for i, x := range arr {
		out[i] = byte(int(x.(float64)))
	}
	return out
}

// TestWhiteboxM02_Parity runs all 14 M02 vectors live through internal/metadata.ValidatePair.
func TestWhiteboxM02_Parity(t *testing.T) {
	gp := os.Getenv("GRPC_GO_GOLDEN_JSON")
	if gp == "" {
		t.Fatalf("GRPC_GO_GOLDEN_JSON not set")
	}
	raw, err := os.ReadFile(gp)
	if err != nil {
		t.Fatalf("read golden json: %v", err)
	}
	var gf wbM02GoldenFile
	if err := json.Unmarshal(raw, &gf); err != nil {
		t.Fatalf("unmarshal golden json: %v", err)
	}

	var rows []wbM02ParityRow
	for _, vec := range gf.Vectors {
		if vec.BugID != "M02" {
			continue
		}
		key, _ := vec.Params["key"].(string)
		val := string(bytesFromAny(vec.Params["val_bytes"]))
		verr := ValidatePair(key, val)
		goOK := (verr == nil)
		leanBit := 0
		if vec.ExpectedOK {
			leanBit = 1
		}
		goBit := 0
		if goOK {
			goBit = 1
		}
		agreed := leanBit == goBit
		rows = append(rows, wbM02ParityRow{
			ID:      vec.ID,
			BugID:   "M02",
			Layer:   "whitebox",
			LeanBit: leanBit,
			GoBit:   goBit,
			Agreed:  agreed,
			Detail:  fmt.Sprintf("key=%q err=%v", key, verr),
		})
		if !agreed {
			t.Errorf("M02 PARITY MISMATCH %s: lean=%d go=%d key=%q err=%v", vec.ID, leanBit, goBit, key, verr)
		}
	}
	if len(rows) != 14 {
		t.Fatalf("expected 14 M02 vectors, got %d", len(rows))
	}
	if outPath := os.Getenv("GRPC_GO_WB_PARITY_OUT"); outPath != "" {
		b, _ := json.MarshalIndent(rows, "", "  ")
		if err := os.WriteFile(outPath, append(b, '\n'), 0o644); err != nil {
			t.Fatalf("write wb parity out: %v", err)
		}
	}
}

// TestWhiteboxM02_NulCrLfValidationBypass (`M02` Mutant — internal/metadata/metadata.go:93):
// Verifies CRLF, NUL, and TAB control characters in non-binary metadata values are strictly rejected.
func TestWhiteboxM02_NulCrLfValidationBypass(t *testing.T) {
	var violations []string
	if err := ValidatePair("x-trace-id", "ok\r\n"); err == nil {
		violations = append(violations, "CRLF value accepted")
	}
	if err := ValidatePair("x-trace-id", "ok\x00"); err == nil {
		violations = append(violations, "NUL value accepted")
	}
	if err := ValidatePair("x-trace-id", "a\tb"); err == nil {
		violations = append(violations, "TAB control byte accepted")
	}
	if err := ValidatePair("x-trace-id", "req-42"); err != nil {
		violations = append(violations, fmt.Sprintf("valid ASCII value rejected: %v", err))
	}
	if len(violations) > 0 {
		t.Fatalf("WITNESS_M02_METADATA_NUL_CRLF_VALIDATION_BYPASS (%d clauses violated): %v",
			len(violations), violations)
	}
}
