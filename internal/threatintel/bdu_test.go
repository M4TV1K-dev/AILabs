package threatintel

import (
	"strings"
	"testing"

	"host-security-auditor/internal/normalizer"
)

func TestNewEmbeddedStore_LoadAndCVELookup(t *testing.T) {
	store, err := NewEmbeddedStore()
	if err != nil {
		t.Fatalf("Failed to load embedded BDU store: %v", err)
	}
	if len(store.records) < 10000 {
		t.Fatalf("Expected >10000 BDU records, got %d", len(store.records))
	}

	rec, ok := store.LookupCVE("CVE-2017-7494")
	if !ok {
		t.Fatalf("Expected CVE-2017-7494 in embedded BDU store")
	}
	if rec.BDU != "BDU:2017-01262" {
		t.Errorf("Expected BDU:2017-01262, got %s", rec.BDU)
	}
	if !strings.Contains(rec.Title, "Samba") {
		t.Errorf("Expected Russian Samba title, got %s", rec.Title)
	}
}

func TestEnrichManifest_CVEAndOfflineVersionMatch(t *testing.T) {
	store, err := NewEmbeddedStore()
	if err != nil {
		t.Fatalf("Failed to load embedded BDU store: %v", err)
	}

	manifest := &normalizer.IncidentManifest{
		TargetMetadata: normalizer.TargetMetadata{
			IP:         "192.168.56.102",
			OSDetected: "Linux",
			ScanType:   "Standard",
		},
		OpenServices: []normalizer.ServiceItem{
			{
				Port:     22,
				Protocol: "tcp",
				Service:  "ssh",
				Product:  "OpenSSH",
				Version:  "7.2p2 (Ubuntu)",
				ReportedCVEs: []normalizer.CVEItem{
					{ID: "CVE-2023-38408", CVSS: 9.8, Type: "Known Exploit Available"},
				},
			},
			{
				Port:     445,
				Protocol: "tcp",
				Service:  "microsoft-ds",
				Product:  "Samba smbd",
				Version:  "4.3.11 (Ubuntu)",
				// Intentionally empty ReportedCVEs (simulating Standard scan without vulners)
			},
			{
				Port:     21,
				Protocol: "tcp",
				Service:  "ftp",
				Product:  "vsftpd",
				Version:  "2.0.8 or later", // Ambiguous version must NOT false-match
			},
		},
	}

	stats, err := store.EnrichManifest(manifest)
	if err != nil {
		t.Fatalf("EnrichManifest error: %v", err)
	}
	if stats.CVEsEnriched != 1 {
		t.Errorf("Expected 1 CVE enriched, got %d", stats.CVEsEnriched)
	}
	if manifest.OpenServices[0].ReportedCVEs[0].BDUID != "BDU:2023-03950" {
		t.Errorf("Expected OpenSSH CVE enriched with BDU:2023-03950, got %s", manifest.OpenServices[0].ReportedCVEs[0].BDUID)
	}
	if len(manifest.OpenServices[1].ReportedCVEs) == 0 {
		t.Fatalf("Expected Samba 4.3.11 to match BDU vulnerabilities offline without vulners")
	}
	if manifest.OpenServices[1].ReportedCVEs[0].Source != "bdu_version" {
		t.Errorf("Expected Source=bdu_version, got %s", manifest.OpenServices[1].ReportedCVEs[0].Source)
	}
	if len(manifest.OpenServices[2].ReportedCVEs) != 0 {
		t.Errorf("Expected ambiguous '2.0.8 or later' not to produce false CVE matches, got %+v", manifest.OpenServices[2].ReportedCVEs)
	}
}

func TestVersionMatchesSpec(t *testing.T) {
	tests := []struct {
		host string
		spec string
		want bool
	}{
		{"4.3.11", "от 3.5.0 до 4.6.4", true},
		{"4.6.4", "от 3.5.0 до 4.6.4", false},
		{"4.6.4", "от 3.5.0 до 4.6.4 включительно", true},
		{"7.2p2", "до 9.3p2", true},
		{"9.3p2", "до 9.3p2", false},
		{"9.1", "9.1", true},
		{"9.2", "9.1", false},
	}
	for _, tc := range tests {
		got, _ := versionMatchesSpec(tc.host, tc.spec)
		if got != tc.want {
			t.Errorf("versionMatchesSpec(%q, %q) = %v, want %v", tc.host, tc.spec, got, tc.want)
		}
	}
}
