package threatintel

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"host-security-auditor/data"
	"host-security-auditor/internal/normalizer"
)

// ProductEntry mirrors a product and its affected version specs in bdu_mini.json.gz.
type ProductEntry struct {
	Name     string   `json:"name"`
	Versions []string `json:"versions"`
}

// Record represents a single filtered FSTEC BDU vulnerability record.
type Record struct {
	BDU      string         `json:"bdu"`
	CVEs     []string       `json:"cves"`
	CVSS     float64        `json:"cvss"`
	Severity string         `json:"severity"`
	Exploit  bool           `json:"exploit"`
	Products []ProductEntry `json:"products"`
	CWE      string         `json:"cwe"`
	Title    string         `json:"title"`
	Summary  string         `json:"summary"`
	Solution string       `json:"solution"`
}

type datasetPayload struct {
	Records []Record `json:"records"`
}

// Provider enriches IncidentManifest records with Threat Intelligence data.
type Provider interface {
	EnrichManifest(m *normalizer.IncidentManifest) (EnrichStats, error)
}

// EnrichStats summarizes Threat Intel matches applied to a scan.
type EnrichStats struct {
	CVEsEnriched     int
	VersionMatched   int
	RecordsLoaded    int
}

// BDUStore is an in-memory FSTEC BDU lookup engine loaded from gzipped JSON.
type BDUStore struct {
	records   []Record
	byCVE     map[string]*Record
	byProduct map[string][]*Record
}

var (
	versionExtractRe = regexp.MustCompile(`(\d+(?:\.\d+)+(?:p\d+)?)`)
	urlRe            = regexp.MustCompile(`https?://\S+`)
	forProductRe     = regexp.MustCompile(`^(?i)для\s+[^:]{1,40}:\s*`)
	rangeFromToRe    = regexp.MustCompile(`от\s+([0-9]+(?:\.[0-9]+)*(?:p[0-9]+)?)\s+до\s+([0-9]+(?:\.[0-9]+)*(?:p[0-9]+)?)`)
	rangeUpToRe      = regexp.MustCompile(`^до\s+([0-9]+(?:\.[0-9]+)*(?:p[0-9]+)?)`)
	exactVerRe       = regexp.MustCompile(`^([0-9]+(?:\.[0-9]+)*(?:p[0-9]+)?)$`)
)

// productAliases maps common Nmap product banners to canonical FSTEC BDU product names (lowercase).
var productAliases = map[string][]string{
	"apache httpd":     {"http server", "apache http server"},
	"apache":           {"http server", "apache http server"},
	"httpd":            {"http server", "apache http server"},
	"mysql":            {"mysql", "mysql server"},
	"mariadb":          {"mariadb", "mariadb server"},
	"postgresql":       {"postgresql", "postgresql server"},
	"openssh":          {"openssh"},
	"samba":            {"samba"},
	"samba smbd":       {"samba"},
	"wordpress":        {"wordpress"},
	"php":              {"php"},
	"nginx":            {"nginx"},
	"vsftpd":           {"vsftpd"},
	"proftpd":          {"proftpd"},
	"openssl":          {"openssl"},
	"redis":            {"redis"},
	"mongodb":          {"mongodb"},
	"exim":             {"exim"},
	"postfix":          {"postfix"},
	"dovecot":          {"dovecot"},
	"microsoft iis":    {"internet information services", "iis"},
	"docker":           {"docker", "docker engine"},
	"gitlab":           {"gitlab"},
	"jenkins":          {"jenkins"},
	"grafana":          {"grafana"},
	"zabbix":           {"zabbix"},
}

// NewEmbeddedStore loads the embedded FSTEC BDU mini-DB from data.BDUMiniGZ.
func NewEmbeddedStore() (*BDUStore, error) {
	return LoadFromReader(bytes.NewReader(data.BDUMiniGZ))
}

// NewStoreWithOptionalFile loads a custom gzipped BDU JSON if present, falling back to embedded data.
func NewStoreWithOptionalFile(customPath string) (*BDUStore, error) {
	if strings.TrimSpace(customPath) != "" {
		if f, err := os.Open(customPath); err == nil {
			defer f.Close()
			if st, loadErr := LoadFromReader(f); loadErr == nil {
				return st, nil
			}
		}
	}
	return NewEmbeddedStore()
}

// LoadFromReader parses a gzipped JSON BDU dataset and builds O(1) CVE and product indexes.
func LoadFromReader(r io.Reader) (*BDUStore, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return nil, fmt.Errorf("ошибка открытия gzip БДУ: %w", err)
	}
	defer gz.Close()

	var payload datasetPayload
	if err := json.NewDecoder(gz).Decode(&payload); err != nil {
		return nil, fmt.Errorf("ошибка декодирования JSON БДУ: %w", err)
	}

	store := &BDUStore{
		records:   payload.Records,
		byCVE:     make(map[string]*Record, len(payload.Records)),
		byProduct: make(map[string][]*Record, 4096),
	}

	for i := range store.records {
		rec := &store.records[i]
		for _, cve := range rec.CVEs {
			key := strings.ToUpper(strings.TrimSpace(cve))
			if key != "" {
				if existing, ok := store.byCVE[key]; !ok || rec.CVSS > existing.CVSS {
					store.byCVE[key] = rec
				}
			}
		}
		seenProd := make(map[string]struct{}, len(rec.Products))
		for _, p := range rec.Products {
			pkey := strings.ToLower(strings.TrimSpace(p.Name))
			if pkey == "" {
				continue
			}
			if _, ok := seenProd[pkey]; !ok {
				seenProd[pkey] = struct{}{}
				store.byProduct[pkey] = append(store.byProduct[pkey], rec)
			}
		}
	}

	return store, nil
}

// LookupCVE returns the BDU record associated with a CVE ID if present.
func (s *BDUStore) LookupCVE(cveID string) (*Record, bool) {
	if s == nil {
		return nil, false
	}
	rec, ok := s.byCVE[strings.ToUpper(strings.TrimSpace(cveID))]
	return rec, ok
}

// EnrichManifest enriches Nmap-detected CVEs with BDU metadata and, when a service has no CVEs
// (e.g. Fast/Standard Nmap scan without vulners), attempts offline Product+Version matching.
func (s *BDUStore) EnrichManifest(m *normalizer.IncidentManifest) (EnrichStats, error) {
	var stats EnrichStats
	if s == nil || m == nil {
		return stats, nil
	}
	stats.RecordsLoaded = len(s.records)

	for i := range m.OpenServices {
		svc := &m.OpenServices[i]

		if len(svc.ReportedCVEs) > 0 {
			for j := range svc.ReportedCVEs {
				c := &svc.ReportedCVEs[j]
				if c.Source == "" {
					c.Source = "nmap"
				}
				if rec, ok := s.LookupCVE(c.ID); ok {
					c.BDUID = rec.BDU
					c.Exploit = rec.Exploit
					c.Solution = cleanSolutionHint(rec.Solution)
					if c.CVSS == 0 && rec.CVSS > 0 {
						c.CVSS = rec.CVSS
					}
					if shouldReplaceCVEType(c.Type) && rec.Title != "" {
						c.Type = truncateRunes(rec.Title, 110)
					}
					stats.CVEsEnriched++
				}
			}
			continue
		}

		// No CVEs from Nmap: try offline version matching against BDU
		matched := s.matchByServiceVersion(*svc, 3)
		if len(matched) > 0 {
			svc.ReportedCVEs = matched
			stats.VersionMatched += len(matched)
		}
	}

	return stats, nil
}

func (s *BDUStore) matchByServiceVersion(svc normalizer.ServiceItem, limit int) []normalizer.CVEItem {
	hostVer, ok := extractPinnedVersion(svc.Product + " " + svc.Version)
	if !ok {
		return nil
	}

	prodKeys := candidateProductKeys(svc)
	if len(prodKeys) == 0 {
		return nil
	}

	type scoredMatch struct {
		item  normalizer.CVEItem
		exact bool
	}

	seenCVE := make(map[string]struct{})
	var matches []scoredMatch

	for _, pkey := range prodKeys {
		recs := s.byProduct[pkey]
		for _, rec := range recs {
			if len(rec.CVEs) == 0 || rec.CVSS < 5.0 {
				continue
			}
			matchedRange := false
			isRangeBounded := false
			for _, prod := range rec.Products {
				if strings.ToLower(strings.TrimSpace(prod.Name)) != pkey {
					continue
				}
				for _, spec := range prod.Versions {
					okMatch, bounded := versionMatchesSpec(hostVer, spec)
					if okMatch {
						matchedRange = true
						if bounded {
							isRangeBounded = true
						}
						break
					}
				}
				if matchedRange {
					break
				}
			}
			if !matchedRange {
				continue
			}

			cveID := rec.CVEs[0]
			if _, exists := seenCVE[cveID]; exists {
				continue
			}
			seenCVE[cveID] = struct{}{}

			summary := truncateRunes(rec.Title, 95)
			if summary == "" {
				summary = "по версии ПО (БДУ)"
			}
			matches = append(matches, scoredMatch{
				item: normalizer.CVEItem{
					ID:       cveID,
					CVSS:     rec.CVSS,
					Type:     fmt.Sprintf("%s (по версии ПО, БДУ)", summary),
					BDUID:    rec.BDU,
					Exploit:  rec.Exploit,
					Solution: cleanSolutionHint(rec.Solution),
					Source:   "bdu_version",
				},
				exact: isRangeBounded,
			})
		}
	}

	if len(matches) == 0 {
		return nil
	}

	sort.Slice(matches, func(i, j int) bool {
		if matches[i].exact != matches[j].exact {
			return matches[i].exact
		}
		if matches[i].item.CVSS != matches[j].item.CVSS {
			return matches[i].item.CVSS > matches[j].item.CVSS
		}
		return matches[i].item.ID > matches[j].item.ID
	})

	if len(matches) > limit {
		matches = matches[:limit]
	}

	out := make([]normalizer.CVEItem, len(matches))
	for i, m := range matches {
		out[i] = m.item
	}
	return out
}

func candidateProductKeys(svc normalizer.ServiceItem) []string {
	rawCandidates := []string{}
	for _, part := range strings.FieldsFunc(svc.Product, func(r rune) bool {
		return r == '/' || r == ';' || r == ','
	}) {
		p := strings.ToLower(strings.TrimSpace(part))
		if p != "" && p != "unknown" {
			rawCandidates = append(rawCandidates, p)
		}
	}
	if sname := strings.ToLower(strings.TrimSpace(svc.Service)); sname != "" && sname != "unknown" {
		rawCandidates = append(rawCandidates, sname)
	}

	seen := make(map[string]struct{})
	var keys []string
	add := func(k string) {
		k = strings.ToLower(strings.TrimSpace(k))
		if k == "" {
			return
		}
		if _, ok := seen[k]; !ok {
			seen[k] = struct{}{}
			keys = append(keys, k)
		}
	}

	for _, c := range rawCandidates {
		add(c)
		// Strip trailing daemon tokens like "smbd", "httpd", "sshd", "cli server"
		trimmed := c
		for _, suffix := range []string{" smbd", " httpd", " sshd", " smtpd", " cli server", " db", " server"} {
			trimmed = strings.TrimSuffix(trimmed, suffix)
		}
		trimmed = strings.TrimSpace(trimmed)
		add(trimmed)

		for aliasKey, mapped := range productAliases {
			if c == aliasKey || trimmed == aliasKey || strings.Contains(c, aliasKey) {
				for _, m := range mapped {
					add(m)
				}
			}
		}
	}

	return keys
}

func extractPinnedVersion(raw string) (string, bool) {
	low := strings.ToLower(raw)
	if strings.Contains(low, "or later") || strings.Contains(low, ".x") {
		return "", false
	}
	m := versionExtractRe.FindStringSubmatch(low)
	if len(m) < 2 {
		return "", false
	}
	return m[1], true
}

// parseVerSegments converts "7.2p2" or "4.6.4" into comparable integer slices.
func parseVerSegments(v string) []int {
	clean := strings.ToLower(strings.TrimSpace(v))
	clean = strings.ReplaceAll(clean, "p", ".")
	parts := strings.Split(clean, ".")
	segs := make([]int, 0, len(parts))
	for _, p := range parts {
		if p == "" {
			continue
		}
		n, err := strconv.Atoi(p)
		if err != nil {
			break
		}
		segs = append(segs, n)
	}
	return segs
}

func compareVersions(a, b string) int {
	sa := parseVerSegments(a)
	sb := parseVerSegments(b)
	maxLen := len(sa)
	if len(sb) > maxLen {
		maxLen = len(sb)
	}
	for i := 0; i < maxLen; i++ {
		va, vb := 0, 0
		if i < len(sa) {
			va = sa[i]
		}
		if i < len(sb) {
			vb = sb[i]
		}
		if va < vb {
			return -1
		}
		if va > vb {
			return 1
		}
	}
	return 0
}

// versionMatchesSpec evaluates Russian BDU version strings:
//   - "от 3.5.0 до 4.6.4" / "от 3.5.10 до 3.5.22 включительно"
//   - "до 9.3p2" / "до 4.22.10 включительно"
//   - "9.1"
// Returns (matched, isBoundedOrExact).
func versionMatchesSpec(hostVer, spec string) (bool, bool) {
	s := strings.ToLower(strings.TrimSpace(spec))
	if s == "" || s == "-" {
		return false, false
	}
	inclusive := strings.Contains(s, "включительно")

	if m := rangeFromToRe.FindStringSubmatch(s); len(m) == 3 {
		minV, maxV := m[1], m[2]
		if compareVersions(hostVer, minV) < 0 {
			return false, false
		}
		cmpMax := compareVersions(hostVer, maxV)
		if inclusive {
			return cmpMax <= 0, true
		}
		return cmpMax < 0, true
	}

	if m := rangeUpToRe.FindStringSubmatch(s); len(m) == 2 {
		maxV := m[1]
		hostSegs := parseVerSegments(hostVer)
		maxSegs := parseVerSegments(maxV)
		if len(hostSegs) == 0 || len(maxSegs) == 0 {
			return false, false
		}
		// Guard against matching wildly older branches on open-ended "до X" entries
		if hostSegs[0] > maxSegs[0] || (maxSegs[0]-hostSegs[0]) > 2 {
			return false, false
		}
		cmpMax := compareVersions(hostVer, maxV)
		if inclusive {
			return cmpMax <= 0, false
		}
		return cmpMax < 0, false
	}

	if m := exactVerRe.FindStringSubmatch(s); len(m) == 2 {
		targetV := m[1]
		return compareVersions(hostVer, targetV) == 0, true
	}

	return false, false
}

func cleanSolutionHint(sol string) string {
	s := urlRe.ReplaceAllString(sol, "")
	s = strings.TrimSpace(strings.TrimPrefix(s, "Использование рекомендаций:"))
	s = forProductRe.ReplaceAllString(s, "")
	s = strings.Join(strings.Fields(s), " ")
	if idx := strings.Index(s, " Для "); idx > 15 {
		s = s[:idx]
	}
	s = strings.TrimRight(s, " ,;:")
	if utf8.RuneCountInString(s) < 16 || strings.HasPrefix(strings.ToLower(s), "для ") {
		return ""
	}
	return truncateRunes(s, 140)
}

func shouldReplaceCVEType(t string) bool {
	low := strings.ToLower(strings.TrimSpace(t))
	return low == "" ||
		low == "vulnerability" ||
		low == "security vulnerability" ||
		low == "known exploit available" ||
		strings.HasPrefix(low, "http://") ||
		strings.HasPrefix(low, "https://")
}

func truncateRunes(s string, max int) string {
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	runes := []rune(s)
	return strings.TrimRight(string(runes[:max]), " ,;:") + "..."
}
