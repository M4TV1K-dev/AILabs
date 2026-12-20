package normalizer

import (
	"fmt"
	"sort"
	"strings"
)

// CVEItem represents a single identified CVE entry with CVSS and description
type CVEItem struct {
	ID       string  `json:"id"`
	CVSS     float64 `json:"cvss"`
	Type     string  `json:"type"`               // e.g. "Remote Code Execution", "Privilege Escalation", "DoS", etc.
	BDUID    string  `json:"bdu_id,omitempty"`   // Enriched FSTEC BDU identifier (e.g. "BDU:2017-01262")
	Exploit  bool    `json:"exploit,omitempty"`  // Public exploit availability from Threat Intel
	Solution string  `json:"solution,omitempty"` // Concise Russian remediation hint from BDU
	Source   string  `json:"source,omitempty"`   // "nmap" or "bdu_version"
}

// ServiceItem represents an open port and detected service
type ServiceItem struct {
	Port         int       `json:"port"`
	Protocol     string    `json:"protocol"`
	Service      string    `json:"service"`
	Product      string    `json:"product"`
	Version      string    `json:"version"`
	ReportedCVEs []CVEItem `json:"reported_cves"`
}

// TargetMetadata contains host-level audit info
type TargetMetadata struct {
	IP         string `json:"ip"`
	Hostnames  string `json:"hostnames,omitempty"`
	OSDetected string `json:"os_detected"`
	ScanType   string `json:"scan_type"`
}

// IncidentManifest is the strict, noise-free context object sent to LLM
// Formatted exactly as defined in system design PDF (Page 2 & 3).
type IncidentManifest struct {
	TargetMetadata TargetMetadata `json:"target_metadata"`
	OpenServices   []ServiceItem  `json:"open_services"`
}

// LLMHostSummary contains pre-computed deterministic host risk metrics so the LLM
// does not burn reasoning tokens re-calculating thresholds.
type LLMHostSummary struct {
	IP             string  `json:"ip"`
	Hostnames      string  `json:"hostnames,omitempty"`
	OSDetected     string  `json:"os_detected"`
	ScanType       string  `json:"scan_type"`
	OpenPortsCount int     `json:"open_ports_count"`
	TotalCVEsCount int     `json:"total_cves_count"`
	MaxCVSS        float64 `json:"max_cvss"`
	OverallRisk    string  `json:"overall_risk"`
	IncidentValue  string  `json:"incident_value"`
}

// LLMServiceEntry is a compact pre-classified service record for LLM consumption.
type LLMServiceEntry struct {
	Port            int       `json:"port"`
	Protocol        string    `json:"protocol"`
	Service         string    `json:"service"`
	ProductVersion  string    `json:"product_version"`
	MaxCVSS         float64   `json:"max_cvss,omitempty"`
	TopCVEs         []CVEItem `json:"top_cves,omitempty"`
	ExtraCVEsCount  int       `json:"extra_cves_count,omitempty"`
	RiskNote        string    `json:"risk_note,omitempty"`
	DetectionSource string    `json:"detection_source,omitempty"`
	FixHint         string    `json:"fix_hint,omitempty"`
}

// LLMDataset is the compact, pre-triaged dataset passed to the LLM.
// Critical/warning/normal grouping and top-3 CVE capping happen deterministically in Go.
type LLMDataset struct {
	Host             LLMHostSummary    `json:"host"`
	CriticalServices []LLMServiceEntry `json:"critical_services,omitempty"`
	WarningServices  []LLMServiceEntry `json:"warning_services,omitempty"`
	NormalServices   []string          `json:"normal_services,omitempty"`
}

// TranslateCVEType converts common English NSE/vulners CVE labels into concise Russian descriptions
// so small local 4B-8B models do not leak English fragments into Russian reports.
func TranslateCVEType(rawType string) string {
	t := strings.ToLower(strings.TrimSpace(rawType))
	if t == "" || strings.HasPrefix(t, "http://") || strings.HasPrefix(t, "https://") {
		return "уязвимость безопасности"
	}
	switch {
	case strings.Contains(t, "rce") || strings.Contains(t, "remote code execution") || strings.Contains(t, "code execution"):
		return "удаленное выполнение кода (RCE)"
	case strings.Contains(t, "exploit"):
		return "доступен публичный эксплойт"
	case strings.Contains(t, "privilege escalation") || strings.Contains(t, "escalation"):
		return "повышение привилегий"
	case strings.Contains(t, "path traversal") || strings.Contains(t, "directory traversal"):
		return "обход каталогов (Path Traversal)"
	case strings.Contains(t, "sql injection") || strings.Contains(t, "sqli"):
		return "SQL-инъекция"
	case strings.Contains(t, "xss") || strings.Contains(t, "cross-site scripting"):
		return "межсайтовый скриптинг (XSS)"
	case strings.Contains(t, "dos") || strings.Contains(t, "denial of service"):
		return "отказ в обслуживании (DoS)"
	case strings.Contains(t, "auth") && strings.Contains(t, "bypass"):
		return "обход аутентификации"
	case strings.Contains(t, "buffer overflow") || strings.Contains(t, "overflow"):
		return "переполнение буфера"
	case strings.Contains(t, "information disclosure") || strings.Contains(t, "info leak"):
		return "утечка конфиденциальной информации"
	case t == "vulnerability" || t == "security vulnerability" || t == "cve":
		return "подтвержденная уязвимость ПО"
	default:
		if containsCyrillic(rawType) {
			return strings.TrimSpace(rawType)
		}
		return "уязвимость безопасности"
	}
}

// ClassifyServiceRisk returns ("critical" | "warning" | "normal", maxCVSS, riskNote)
// using deterministic SOC rules shared between the LLM dataset and fallback reports.
func ClassifyServiceRisk(s ServiceItem) (string, float64, string) {
	maxCVSS := 0.0
	for _, c := range s.ReportedCVEs {
		if c.CVSS > maxCVSS {
			maxCVSS = c.CVSS
		}
	}

	if maxCVSS >= 7.0 {
		return "critical", maxCVSS, "подтвержденные критические CVE (CVSS >= 7.0)"
	}
	if len(s.ReportedCVEs) > 0 {
		return "warning", maxCVSS, "подтвержденные CVE умеренного риска (CVSS < 7.0)"
	}

	switch s.Port {
	case 2375:
		return "critical", 0, "открытый незащищенный Docker API без шифрования (риск полного захвата хоста)"
	case 21, 23:
		return "warning", 0, "нешифрованный протокол удаленного доступа (риск перехвата учетных данных)"
	case 22, 3389, 5900:
		return "warning", 0, "служба удаленного управления (риск перебора паролей)"
	case 139, 445:
		return "warning", 0, "сетевой доступ к файлам SMB/NetBIOS (риск распространения по сети)"
	case 3306, 5432, 1433, 6379, 27017, 9200, 11211:
		return "warning", 0, "открытый порт базы данных/кэша без сетевой изоляции"
	case 25, 110, 143:
		return "warning", 0, "почтовый протокол без принудительного шифрования"
	case 666:
		return "warning", 0, "нестандартный/устаревший сетевой сервис на периметре"
	}

	banner := strings.ToLower(s.Product + " " + s.Version)
	if strings.Contains(banner, "php cli server") ||
		strings.Contains(banner, "php 5.") ||
		strings.Contains(banner, "openssh 7.") ||
		strings.Contains(banner, "mysql 5.") ||
		strings.Contains(banner, "vsftpd 2.") ||
		strings.Contains(banner, "samba smbd 3.") ||
		strings.Contains(banner, "wordpress 5.0") {
		return "warning", 0, "устаревшее ПО без явных CVE в скане (требует плановой проверки/обновления)"
	}

	if s.Port == 80 || s.Port == 8080 || s.Port == 8000 {
		return "warning", 0, "нешифрованный веб-сервис HTTP без явных CVE (рекомендуется перевод на HTTPS)"
	}

	return "normal", 0, "штатный сервис без зафиксированных CVE"
}

// FormatProductVersion builds a clean human-readable software label.
func FormatProductVersion(s ServiceItem) string {
	parts := []string{}
	p := strings.TrimSpace(s.Product)
	v := strings.TrimSpace(s.Version)
	if p != "" && !strings.EqualFold(p, "unknown") {
		parts = append(parts, p)
	}
	if v != "" && !strings.EqualFold(v, "unknown") {
		if len(parts) == 0 || !strings.Contains(strings.ToLower(p), strings.ToLower(v)) {
			parts = append(parts, v)
		}
	}
	if len(parts) == 0 {
		if s.Service != "" {
			return s.Service
		}
		return "не определено"
	}
	return strings.Join(parts, " ")
}

// BuildLLMDataset transforms the full IncidentManifest into a compact, pre-triaged dataset for the LLM.
// It caps CVEs to top-3 per service (+ extra count) so local 7B/8B models do not exhaust token limits.
func BuildLLMDataset(m *IncidentManifest) LLMDataset {
	const maxCVEsPerServiceForLLM = 3

	ds := LLMDataset{
		Host: LLMHostSummary{
			IP:             m.TargetMetadata.IP,
			Hostnames:      m.TargetMetadata.Hostnames,
			OSDetected:     m.TargetMetadata.OSDetected,
			ScanType:       m.TargetMetadata.ScanType,
			OpenPortsCount: len(m.OpenServices),
			OverallRisk:    "НИЗКИЙ",
			IncidentValue:  "Низкая",
		},
	}

	for _, s := range m.OpenServices {
		ds.Host.TotalCVEsCount += len(s.ReportedCVEs)
		tier, svcMaxCVSS, note := ClassifyServiceRisk(s)
		if svcMaxCVSS > ds.Host.MaxCVSS {
			ds.Host.MaxCVSS = svcMaxCVSS
		}

		pv := FormatProductVersion(s)
		if tier == "normal" {
			ds.NormalServices = append(ds.NormalServices, fmt.Sprintf("%d/%s %s (%s)", s.Port, s.Protocol, s.Service, pv))
			continue
		}

		entry := LLMServiceEntry{
			Port:           s.Port,
			Protocol:       s.Protocol,
			Service:        s.Service,
			ProductVersion: pv,
			MaxCVSS:        svcMaxCVSS,
			RiskNote:       note,
		}

		if len(s.ReportedCVEs) > 0 {
			sortedCVEs := make([]CVEItem, len(s.ReportedCVEs))
			copy(sortedCVEs, s.ReportedCVEs)
			sort.Slice(sortedCVEs, func(i, j int) bool {
				return sortedCVEs[i].CVSS > sortedCVEs[j].CVSS
			})

			limit := len(sortedCVEs)
			if limit > maxCVEsPerServiceForLLM {
				entry.ExtraCVEsCount = limit - maxCVEsPerServiceForLLM
				limit = maxCVEsPerServiceForLLM
			}
			entry.TopCVEs = make([]CVEItem, limit)
			hasVersionMatch := false
			hasBDU := false
			for i := 0; i < limit; i++ {
				src := sortedCVEs[i]
				if src.Source == "bdu_version" {
					hasVersionMatch = true
				}
				if src.BDUID != "" {
					hasBDU = true
				}
				if entry.FixHint == "" && src.Solution != "" {
					entry.FixHint = src.Solution
				}
				entry.TopCVEs[i] = CVEItem{
					ID:      src.ID,
					CVSS:    src.CVSS,
					Type:    TranslateCVEType(src.Type),
					BDUID:   src.BDUID,
					Exploit: src.Exploit,
				}
			}
			if hasVersionMatch {
				entry.DetectionSource = "Версия ПО+БДУ (требует проверки обновлений)"
				if entry.RiskNote != "" {
					entry.RiskNote += "; выявлено по версии ПО из БДУ ФСТЭК"
				}
			} else if hasBDU {
				entry.DetectionSource = "Nmap+БДУ ФСТЭК"
			} else {
				entry.DetectionSource = "Nmap"
			}
		}

		if tier == "critical" {
			ds.CriticalServices = append(ds.CriticalServices, entry)
		} else {
			ds.WarningServices = append(ds.WarningServices, entry)
		}
	}

	if len(ds.CriticalServices) > 0 {
		ds.Host.OverallRisk = "КРИТИЧЕСКИЙ"
		ds.Host.IncidentValue = "Критическая (Высокая)"
	} else if len(ds.WarningServices) > 0 {
		ds.Host.OverallRisk = "СРЕДНИЙ"
		ds.Host.IncidentValue = "Средняя"
	}

	return ds
}
