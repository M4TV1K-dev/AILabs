package normalizer

import (
	"strings"
	"testing"
)

func TestCleanAIOutput(t *testing.T) {
	raw := `Thinking Process:

1.  Analyze the Request:
    *   Role: SOC Lead Analyst.
    *   Task: Create a concise conclusion.
2.  Drafting the Sections:
    *   Threat Assessment: Critical.

Let's assemble the text.

**Оценка угрозы для бизнеса:**
На хосте 192.168.10.15 обнаружены критические уязвимости.

**Сценарий атаки:**
Злоумышленник может получить удаленный доступ.

**Ключевой вывод:**
Требуется немедленная изоляция.`

	cleaned := CleanAIOutput(raw)

	if strings.Contains(cleaned, "Thinking Process:") {
		t.Errorf("CleanAIOutput failed to strip 'Thinking Process:'\nResult: %s", cleaned)
	}

	if strings.Contains(cleaned, "Role: SOC Lead Analyst") {
		t.Errorf("CleanAIOutput failed to strip English planning\nResult: %s", cleaned)
	}

	if !strings.Contains(cleaned, "**Оценка угрозы для бизнеса:**") {
		t.Errorf("CleanAIOutput missing Russian section header\nResult: %s", cleaned)
	}

	if !strings.Contains(cleaned, "На хосте 192.168.10.15") {
		t.Errorf("CleanAIOutput missing Russian content body\nResult: %s", cleaned)
	}
}

func TestBuildExecutiveReport(t *testing.T) {
	manifest := &IncidentManifest{
		TargetMetadata: TargetMetadata{
			IP:         "192.168.10.15",
			Hostnames:  "vuln-test.local",
			OSDetected: "Ubuntu 5.4",
			ScanType:   "Aggressive",
		},
		OpenServices: []ServiceItem{
			{
				Port:     80,
				Protocol: "tcp",
				Service:  "http",
				Product:  "WordPress",
				Version:  "5.0.3",
				ReportedCVEs: []CVEItem{
					{ID: "CVE-2019-8942", CVSS: 8.8, Type: "RCE"},
				},
			},
			{
				Port:     22,
				Protocol: "tcp",
				Service:  "ssh",
				Product:  "OpenSSH",
				Version:  "8.2",
			},
		},
	}

	report := BuildExecutiveReport(manifest, "**Оценка угрозы для бизнеса:**\nКритический риск.", "Thinking Process: dummy reasoning")

	if !strings.Contains(report, "🛡️ Отчет по результатам аудита") {
		t.Errorf("Report missing title")
	}

	if !strings.Contains(report, "🔴 КРАСНЫЙ УРОВЕНЬ") {
		t.Errorf("Report missing RED level")
	}

	if !strings.Contains(report, "🟡 ЖЕЛТЫЙ УРОВЕНЬ") {
		t.Errorf("Report missing YELLOW level")
	}

	if !strings.Contains(report, "CVE-2019-8942") {
		t.Errorf("Report missing CVE")
	}

	if !strings.Contains(report, "Критический риск.") {
		t.Errorf("Report missing clean AI summary")
	}
}

func TestExtractBestAIAnalysis(t *testing.T) {
	// Scenario: mainContent cut off mid-sentence, reasoning contains full draft
	mainContent := `**Оценка угрозы для бизнеса:**
На сервере найдены уязвимости.
**Сценарий атаки:**
Атакующий подключается к порту 80, где CVE-2`

	reasoning := `Thinking Process:
1. Analyze request...
    *Revised Draft:*
    **Оценка угрозы для бизнеса:**
    На сервере найдены уязвимости.

    **Сценарий атаки:**
    Атакующий подключается к порту 80 и загружает эксплойт.

    **Ключевой вывод:**
    Требуется немедленное исправление.

    *Final check on constraints:*
    - Russian only? Yes.`

	result := ExtractBestAIAnalysis(mainContent, reasoning, "length")

	if strings.Contains(result, "где CVE-2") {
		t.Errorf("Expected truncated content to be replaced by full draft, got: %s", result)
	}

	if !strings.Contains(result, "Ключевой вывод:") {
		t.Errorf("Expected full draft with 'Ключевой вывод:', got: %s", result)
	}

	if strings.Contains(result, "Thinking Process:") || strings.Contains(result, "Final check") {
		t.Errorf("Expected reasoning scaffolding stripped, got: %s", result)
	}
}

func TestBuildTechnicalReport(t *testing.T) {
	manifest := &IncidentManifest{
		TargetMetadata: TargetMetadata{
			IP:         "192.168.1.50",
			OSDetected: "Linux 4.15",
			ScanType:   "Standard",
		},
		OpenServices: []ServiceItem{
			{
				Port:     22,
				Protocol: "tcp",
				Service:  "ssh",
				Product:  "OpenSSH",
				Version:  "7.6",
			},
			{
				Port:     80,
				Protocol: "tcp",
				Service:  "http",
				Product:  "Apache",
				Version:  "2.4.29",
				ReportedCVEs: []CVEItem{
					{ID: "CVE-2021-41773", CVSS: 7.5, Type: "Path Traversal / RCE"},
				},
			},
		},
	}

	techReport := BuildTechnicalReport(manifest)
	if !strings.Contains(techReport, "Технический отчет аудита сетевого хоста (Сверка фактов)") {
		t.Errorf("Expected technical report header, got: %s", techReport)
	}
	if !strings.Contains(techReport, "CVE-2021-41773") {
		t.Errorf("Expected CVE in technical report, got: %s", techReport)
	}
	if !strings.Contains(techReport, "Паспорт проверяемого сетевого узла") {
		t.Errorf("Expected passport table in technical report, got: %s", techReport)
	}
}

func TestBuildDeterministicExecutiveReport(t *testing.T) {
	manifest := &IncidentManifest{
		TargetMetadata: TargetMetadata{
			IP:         "192.168.1.50",
			OSDetected: "Linux 4.15",
		},
		OpenServices: []ServiceItem{
			{
				Port:     80,
				Protocol: "tcp",
				Service:  "http",
				Product:  "Apache",
				Version:  "2.4.29",
				ReportedCVEs: []CVEItem{
					{ID: "CVE-2021-41773", CVSS: 7.5, Type: "RCE"},
				},
			},
		},
	}

	execReport := BuildDeterministicExecutiveReport(manifest)
	if !strings.Contains(execReport, "# Отчет безопасности хоста: 192.168.1.50") {
		t.Errorf("Expected title, got: %s", execReport)
	}
	if !strings.Contains(execReport, "## Резюме и уровень риска") {
		t.Errorf("Expected summary section, got: %s", execReport)
	}
	if !strings.Contains(execReport, "🔴 Критический") {
		t.Errorf("Expected critical badge, got: %s", execReport)
	}
	if !strings.Contains(execReport, "## Обнаруженные проблемы") {
		t.Errorf("Expected problems section, got: %s", execReport)
	}
	if !strings.Contains(execReport, "CVE-2021-41773 (CVSS 7.5)") {
		t.Errorf("Expected inline CVE summary, got: %s", execReport)
	}
	if !strings.Contains(execReport, "## Сценарий атаки") || !strings.Contains(execReport, "## План устранения") {
		t.Errorf("Expected attack path and remediation sections, got: %s", execReport)
	}
}

func TestBuildLLMDataset_RussianTranslationAndSorting(t *testing.T) {
	manifest := &IncidentManifest{
		TargetMetadata: TargetMetadata{
			IP:         "192.168.56.102",
			OSDetected: "Linux 4.9",
			ScanType:   "Aggressive",
		},
		OpenServices: []ServiceItem{
			{
				Port:     22,
				Protocol: "tcp",
				Service:  "ssh",
				Product:  "OpenSSH",
				Version:  "7.2p2",
				ReportedCVEs: []CVEItem{
					{ID: "CVE-2016-6515", CVSS: 7.8, Type: "Denial of Service"},
					{ID: "CVE-2023-38408", CVSS: 9.8, Type: "Known Exploit Available"},
					{ID: "CVE-2016-8858", CVSS: 7.8, Type: "DoS"},
					{ID: "CVE-2016-10012", CVSS: 7.8, Type: "Privilege Escalation"},
				},
			},
			{
				Port:     53,
				Protocol: "tcp",
				Service:  "domain",
				Product:  "tcpwrapped",
			},
		},
	}

	ds := BuildLLMDataset(manifest)
	if ds.Host.OverallRisk != "КРИТИЧЕСКИЙ" {
		t.Errorf("Expected КРИТИЧЕСКИЙ, got: %s", ds.Host.OverallRisk)
	}
	if ds.Host.IncidentValue != "Критическая (Высокая)" {
		t.Errorf("Expected Критическая (Высокая), got: %s", ds.Host.IncidentValue)
	}
	if len(ds.CriticalServices) != 1 {
		t.Fatalf("Expected 1 critical service, got: %d", len(ds.CriticalServices))
	}
	svc := ds.CriticalServices[0]
	if svc.TopCVEs[0].ID != "CVE-2023-38408" {
		t.Errorf("Expected highest CVSS CVE first, got: %s", svc.TopCVEs[0].ID)
	}
	if svc.TopCVEs[0].Type != "доступен публичный эксплойт" {
		t.Errorf("Expected Russian translated CVE type, got: %s", svc.TopCVEs[0].Type)
	}
	if svc.ExtraCVEsCount != 1 {
		t.Errorf("Expected ExtraCVEsCount=1, got: %d", svc.ExtraCVEsCount)
	}
	if len(ds.NormalServices) != 1 {
		t.Errorf("Expected 1 normal service, got: %d", len(ds.NormalServices))
	}
}

func TestNormalizeReportMarkdown_PromotesBoldHeadings(t *testing.T) {
	raw := `# Отчет безопасности хоста: 10.0.0.1
**Резюме и уровень риска**
- **Уровень риска:** 🟡 Средний
**План устранения**
1. **Изоляция:** Закрыть порты.`

	norm := NormalizeReportMarkdown(raw)
	if !strings.Contains(norm, "## Резюме и уровень риска") {
		t.Errorf("Expected bold heading promoted to H2, got:\n%s", norm)
	}
	if !strings.Contains(norm, "## План устранения") {
		t.Errorf("Expected bold heading promoted to H2, got:\n%s", norm)
	}
}

func TestCleanAIOutput_ThinkTagsAndMarkdownFence(t *testing.T) {
	raw := `<think>
Let me analyze this host in English first.
</think>
Конечно, вот ваш отчет:
` + "```markdown\n" + `# 🛡️ Аналитический отчет безопасности хоста: 192.168.10.15

## 🔍 Детальный анализ сетевого периметра и уязвимостей

### 🔴 Порт 80/tcp — http (WordPress 5.0.3)
- **Обнаруженные CVE:**
  - **CVE-2019-8942** (` + "`CVSS 8.8`" + `) — удаленное выполнение кода.
  - **CVE-2019-8943** (` + "`CVSS 5.0`" + `) — обход каталогов.
` + "```"

	cleaned := CleanAIOutput(raw)

	if strings.Contains(cleaned, "<think>") || strings.Contains(cleaned, "analyze this host") {
		t.Errorf("Expected <think> block to be removed, got:\n%s", cleaned)
	}
	if strings.Contains(cleaned, "Конечно, вот ваш отчет") {
		t.Errorf("Expected conversational preamble to be removed, got:\n%s", cleaned)
	}
	if strings.HasPrefix(cleaned, "```") || strings.HasSuffix(cleaned, "```") {
		t.Errorf("Expected outer markdown fence to be unwrapped, got:\n%s", cleaned)
	}
	if !strings.HasPrefix(cleaned, "# 🛡️ Аналитический отчет безопасности хоста: 192.168.10.15") {
		t.Errorf("Expected clean Markdown H1 start, got:\n%s", cleaned)
	}
	if !strings.Contains(cleaned, "\n  - **CVE-2019-8942**") {
		t.Errorf("Expected nested CVE indentation to be preserved, got:\n%s", cleaned)
	}
}
