package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestParseVnstatJSONv2DailyWeeklyMonthlyAndAllTime(t *testing.T) {
	sample := []byte(`{
		"vnstatversion": "2.12",
		"jsonversion": "2",
		"interfaces": [
			{
				"name": "eth0",
				"created": {"date": {"year": 2026, "month": 11, "day": 1}},
				"updated": {"date": {"year": 2026, "month": 12, "day": 20}, "time": {"hour": 1, "minute": 5}},
				"traffic": {
					"total": {"rx": 10737418240, "tx": 21474836480},
					"day": [
						{"date": {"year": 2026, "month": 12, "day": 13}, "rx": 100, "tx": 200},
						{"date": {"year": 2026, "month": 12, "day": 14}, "rx": 1000, "tx": 2000},
						{"date": {"year": 2026, "month": 12, "day": 19}, "rx": 3000, "tx": 4000},
						{"date": {"year": 2026, "month": 12, "day": 20}, "rx": 5000, "tx": 6000}
					],
					"month": [
						{"date": {"year": 2026, "month": 11}, "rx": 100000, "tx": 200000},
						{"date": {"year": 2026, "month": 12}, "rx": 500000, "tx": 600000}
					],
					"year": [
						{"date": {"year": 2026}, "rx": 10737418240, "tx": 21474836480}
					]
				}
			}
		]
	}`)

	now := time.Date(2026, 12, 20, 1, 10, 0, 0, time.UTC)
	tr, err := parseVnstatJSON(sample, "eth0", now)
	if err != nil {
		t.Fatal(err)
	}
	if !tr.VnstatAvailable || tr.Interface != "eth0" {
		t.Fatalf("unexpected header: %+v", tr)
	}
	if tr.Today.TotalBytes != 11000 || tr.Today.RXBytes != 5000 || tr.Today.TXBytes != 6000 {
		t.Fatalf("unexpected today: %+v", tr.Today)
	}
	// 7-day window: Dec 14..Dec 20 -> rx=9000, tx=12000, total=21000 (Dec 13 excluded)
	if tr.Week7Days.TotalBytes != 21000 {
		t.Fatalf("unexpected 7-day total: %+v", tr.Week7Days)
	}
	// Weekly ISO grouping: W51 (Dec 14, 19, 20) + W50 (Dec 13)
	if len(tr.Weekly) != 2 || tr.Weekly[0].TotalBytes != 21000 || tr.Weekly[1].TotalBytes != 300 {
		t.Fatalf("unexpected weekly breakdown: %+v", tr.Weekly)
	}
	if tr.ThisMonth.TotalBytes != 1100000 {
		t.Fatalf("unexpected thisMonth: %+v", tr.ThisMonth)
	}
	if tr.AllTime.TotalBytes != 32212254720 || tr.CreatedDate != "01 Nov 2026" {
		t.Fatalf("unexpected allTime: %+v created=%q", tr.AllTime, tr.CreatedDate)
	}
	if len(tr.Yearly) != 1 || tr.Yearly[0].Label != "2026" {
		t.Fatalf("unexpected yearly: %+v", tr.Yearly)
	}
}

func TestParseVnstatJSONv1KiBConversion(t *testing.T) {
	sample := []byte(`{
		"vnstatversion": "1.18",
		"jsonversion": "1",
		"interfaces": [
			{
				"id": "eth0",
				"created": {"date": {"year": 2026, "month": 12, "day": 1}},
				"traffic": {
					"total": {"rx": 100, "tx": 200},
					"days": [
						{"date": {"year": 2026, "month": 12, "day": 20}, "rx": 10, "tx": 20}
					],
					"months": [
						{"date": {"year": 2026, "month": 12}, "rx": 100, "tx": 200}
					]
				}
			}
		]
	}`)
	now := time.Date(2026, 12, 20, 1, 10, 0, 0, time.UTC)
	tr, err := parseVnstatJSON(sample, "eth0", now)
	if err != nil {
		t.Fatal(err)
	}
	if tr.AllTime.TotalBytes != 300*1024 || tr.Today.TotalBytes != 30*1024 {
		t.Fatalf("expected KiB->bytes conversion, got all=%+v today=%+v", tr.AllTime, tr.Today)
	}
}

func TestCollectVPSStatsAndAPIEndpoint(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	st := CollectVPSStats(ctx)
	if st.CPUCores < 1 || st.MemTotalBytes == 0 || st.DiskTotalBytes == 0 {
		t.Fatalf("unexpected live VPS stats: cores=%d mem=%d disk=%d", st.CPUCores, st.MemTotalBytes, st.DiskTotalBytes)
	}
	if len(st.TopProcesses) == 0 {
		t.Fatalf("expected non-empty TopProcesses on Linux")
	}

	s := &Server{}
	s.cfg.APIToken = "secret-token"

	reqNoAuth := httptest.NewRequest(http.MethodGet, "/api/system/vps", nil)
	rrNoAuth := httptest.NewRecorder()
	s.withAPIAuth(s.handleAPISystemVPS)(rrNoAuth, reqNoAuth)
	if rrNoAuth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rrNoAuth.Code)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/system/vps", nil)
	req.Header.Set("X-API-Token", "secret-token")
	rr := httptest.NewRecorder()
	s.withAPIAuth(s.handleAPISystemVPS)(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/system/vps status=%d body=%s", rr.Code, rr.Body.String())
	}
	var got VPSStats
	if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode /api/system/vps: %v", err)
	}
	if got.CPUCores < 1 || got.MemTotalBytes == 0 {
		t.Fatalf("unexpected API VPS stats: %+v", got)
	}
}
