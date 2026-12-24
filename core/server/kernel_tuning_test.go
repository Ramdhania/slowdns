package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDetectKernelProfileAndNormalize(t *testing.T) {
	if got := DetectKernelProfile("cubic", "fq_codel", 212992, 212992, 212992, 212992); got != KernelProfileDefault {
		t.Fatalf("expected default, got %q", got)
	}
	if got := DetectKernelProfile("bbr", "fq", 212992, 8388608, 212992, 8388608); got != KernelProfileIdeal {
		t.Fatalf("expected ideal, got %q", got)
	}
	if got := DetectKernelProfile("bbr", "fq", 4194304, 16777216, 4194304, 16777216); got != KernelProfileHard {
		t.Fatalf("expected hard, got %q", got)
	}
	if got := DetectKernelProfile("reno", "pfifo_fast", 212992, 212992, 212992, 212992); got != "custom" {
		t.Fatalf("expected custom, got %q", got)
	}

	for in, want := range map[string]string{
		"default": KernelProfileDefault,
		"ubuntu":  KernelProfileDefault,
		"ideal":   KernelProfileIdeal,
		"hard":    KernelProfileHard,
		"v5.2":    KernelProfileHard,
	} {
		got, err := NormalizeKernelProfile(in)
		if err != nil || got != want {
			t.Fatalf("NormalizeKernelProfile(%q) = (%q, %v), want %q", in, got, err, want)
		}
	}
	if _, err := NormalizeKernelProfile("invalid-xyz"); err == nil {
		t.Fatal("expected error for invalid kernel profile")
	}
}

func TestAPIKernelProfileEndpointDoesNotTouchHC(t *testing.T) {
	dir := t.TempDir()
	tuningPath := filepath.Join(dir, "tuning.json")
	hcEnvPath := filepath.Join(dir, "hc.env")
	kernelEnvPath := filepath.Join(dir, "kernel.env")

	s := &Server{
		tuning: NewTuningManager(tuningPath, hcEnvPath),
	}
	s.cfg.APIToken = "secret-token"

	// Unauthorized must fail
	reqNoAuth := httptest.NewRequest(http.MethodPost, "/api/system/kernel", bytes.NewBufferString(`{"profile":"ideal"}`))
	rrNoAuth := httptest.NewRecorder()
	s.withAPIAuth(s.handleAPISystemKernel)(rrNoAuth, reqNoAuth)
	if rrNoAuth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rrNoAuth.Code)
	}

	// Switch to ideal -> writes kernel.env, NEVER touches hc.env
	req := httptest.NewRequest(http.MethodPost, "/api/system/kernel", bytes.NewBufferString(`{"profile":"ideal"}`))
	req.Header.Set("X-API-Token", "secret-token")
	rr := httptest.NewRecorder()
	s.withAPIAuth(s.handleAPISystemKernel)(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("POST /api/system/kernel status=%d body=%s", rr.Code, rr.Body.String())
	}
	raw, err := os.ReadFile(kernelEnvPath)
	if err != nil {
		t.Fatalf("kernel.env not written: %v", err)
	}
	if !strings.Contains(string(raw), "KERNEL_PROFILE=ideal") {
		t.Fatalf("unexpected kernel.env: %q", string(raw))
	}
	if _, err := os.Stat(hcEnvPath); !os.IsNotExist(err) {
		t.Fatal("changing kernel profile must NEVER touch hc.env")
	}

	// Switch to hard -> updates kernel.env
	reqHard := httptest.NewRequest(http.MethodPost, "/api/system/kernel", bytes.NewBufferString(`{"profile":"hard"}`))
	reqHard.Header.Set("X-API-Token", "secret-token")
	rrHard := httptest.NewRecorder()
	s.withAPIAuth(s.handleAPISystemKernel)(rrHard, reqHard)
	if rrHard.Code != http.StatusOK {
		t.Fatalf("POST /api/system/kernel hard status=%d body=%s", rrHard.Code, rrHard.Body.String())
	}
	var resp struct {
		Status  string       `json:"status"`
		Profile string       `json:"profile"`
		Kernel  KernelStatus `json:"kernel"`
	}
	if err := json.Unmarshal(rrHard.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Status != "updated" || resp.Profile != KernelProfileHard || resp.Kernel.DesiredProfile != KernelProfileHard {
		t.Fatalf("unexpected hard kernel response: %+v", resp)
	}

	// GET /api/system/kernel returns live kernel status
	reqGet := httptest.NewRequest(http.MethodGet, "/api/system/kernel", nil)
	reqGet.Header.Set("X-API-Token", "secret-token")
	rrGet := httptest.NewRecorder()
	s.withAPIAuth(s.handleAPISystemKernel)(rrGet, reqGet)
	if rrGet.Code != http.StatusOK {
		t.Fatalf("GET /api/system/kernel status=%d", rrGet.Code)
	}

	// Invalid profile returns 400
	reqBad := httptest.NewRequest(http.MethodPost, "/api/system/kernel", bytes.NewBufferString(`{"profile":"turbo999"}`))
	reqBad.Header.Set("X-API-Token", "secret-token")
	rrBad := httptest.NewRecorder()
	s.withAPIAuth(s.handleAPISystemKernel)(rrBad, reqBad)
	if rrBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid profile, got %d", rrBad.Code)
	}
}
