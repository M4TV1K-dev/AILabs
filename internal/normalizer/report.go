package normalizer

import (
	"fmt"
	"regexp"
	"strings"
	"time"
)

var (
	// Regex to strip thinking process artifacts if they leak
	thinkingBlockRegex = regexp.MustCompile(`(?s)Thinking Process:.*?(?:Let's assemble the text\.?|Ready to generate\.?|\n\n###|\n\n\*\*)`)
	thinkTagRegex      = regexp.MustCompile(`(?is)<think>.*?</think>`)
	h1LineRegex        = regexp.MustCompile(`(?m)^#\s+.*$`)
	h2LineRegex        = regexp.MustCompile(`(?m)^##\s+\S.*$`)
	doubleColonBoldRe  = regexp.MustCompile(`\*\*([^*]+?):\*\*:\s*`)
	doubleColonInRe    = regexp.MustCompile(`\*\*([^*]+?)::\*\*`)
	multiBlankLinesRe  = regexp.MustCompile(`\n{3,}`)
)

// LooksLikeReasoningMonologue detects leaked chain-of-thought (English or Russian)
// so internal reasoning is never mistakenly rendered as a final security report.
func LooksLikeReasoningMonologue(s string) bool {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return false
	}
	lower := strings.ToLower(trimmed)

	strongCoTMarkers := []string{
		"thinking process:",
		"сначала проанализирую",
		"давайте проанализируем входные данные",
		"подождите, правило",
		"нужно краткое описание на русском",
		"analyze the request:",
		"self-correction on",
		"let's assemble the text",
	}
	for _, m := range strongCoTMarkers {
		if strings.Contains(lower, m) {
			return true
		}
	}

	// Planning outline without actual Markdown H2 sections (e.g. "Структура отчета:" + "План:")
	if CountMarkdownH2(trimmed) < 2 {
		planningHits := 0
		for _, m := range []string{"структура отчета:", "правила:", "план:", "оценка критичности:", "целевой узел:"} {
			if strings.Contains(lower, m) {
				planningHits++
			}
		}
		if planningHits >= 2 {
			return true
		}
	}

	return false
}

// CountMarkdownH2 counts real line-initial Markdown H2 headings (`## Title`) outside code fences.
func CountMarkdownH2(s string) int {
	count := 0
	inCode := false
	for _, line := range strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "```") {
			inCode = !inCode
			continue
		}
		if inCode {
			continue
		}
		if strings.HasPrefix(t, "## ") && len(strings.TrimSpace(strings.TrimPrefix(t, "## "))) > 0 {
			count++
		}
	}
	return count
}

// NormalizeReportMarkdown polishes Markdown spacing, headings, and punctuation
// so both downloaded `.md` files and rendered HTML are clean and consistent.
func NormalizeReportMarkdown(md string) string {
	s := strings.ReplaceAll(strings.TrimSpace(md), "\r\n", "\n")
	if s == "" {
		return ""
	}

	// Fix double colons like "**Порт 21:** : текст" or "**Порт 21::**"
	s = doubleColonBoldRe.ReplaceAllString(s, "**$1:** ")
	s = doubleColonInRe.ReplaceAllString(s, "**$1:**")

	lines := strings.Split(s, "\n")
	var out []string
	inCode := false

	knownH2Titles := []string{
		"резюме и уровень риска",
		"обнаруженные проблемы",
		"сценарий атаки",
		"план устранения",
		"экспертное резюме",
		"первоочередные меры",
	}

	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "```") {
			inCode = !inCode
			out = append(out, line)
			continue
		}
		if inCode {
			out = append(out, line)
			continue
		}

		// Promote standalone bold section headings (e.g. "**Резюме и уровень риска**") emitted by small 4B models
		if strings.HasPrefix(trimmed, "**") && strings.HasSuffix(trimmed, "**") && len(trimmed) > 4 {
			inner := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(trimmed, "**"), "**"))
			innerClean := strings.TrimSuffix(strings.ToLower(inner), ":")
			for _, kt := range knownH2Titles {
				if innerClean == kt || strings.HasPrefix(innerClean, kt) {
					line = "## " + strings.TrimSuffix(inner, ":")
					trimmed = line
					break
				}
			}
		}

		// Ensure a blank line before ## or ### headings (unless it's the first line or already blank)
		if (strings.HasPrefix(trimmed, "## ") || strings.HasPrefix(trimmed, "### ")) &&
			i > 0 && len(out) > 0 && strings.TrimSpace(out[len(out)-1]) != "" {
			out = append(out, "")
		}

		out = append(out, strings.TrimRight(line, " \t"))
	}

	s = strings.Join(out, "\n")
	s = multiBlankLinesRe.ReplaceAllString(s, "\n\n")
	return strings.TrimSpace(s)
}

// findLineInitialReportStart locates the start of a real Markdown report (`# ...` or `## ...` at line start).
func findLineInitialReportStart(s string) int {
	lines := strings.Split(s, "\n")
	offset := 0
	for _, line := range lines {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "# Отчет") ||
			strings.HasPrefix(t, "# 🛡️") ||
			strings.HasPrefix(t, "# Аналитический") ||
			strings.HasPrefix(t, "## Резюме") ||
			strings.HasPrefix(t, "## 🚨") ||
			strings.HasPrefix(t, "## 💼") {
			return offset
		}
		offset += len(line) + 1
	}
	return -1
}

// CleanAIOutput extracts clean Russian Markdown text and strips reasoning boilerplate
func CleanAIOutput(raw string) string {
	cleaned := strings.ReplaceAll(strings.TrimSpace(raw), "\r\n", "\n")
	if cleaned == "" {
		return ""
	}

	// 0. Strip <think>...</think> blocks if leaked by reasoning models (Qwen3, DeepSeek-R1)
	cleaned = strings.TrimSpace(thinkTagRegex.ReplaceAllString(cleaned, ""))
	if openIdx := strings.Index(strings.ToLower(cleaned), "<think>"); openIdx != -1 {
		cleaned = strings.TrimSpace(cleaned[:openIdx])
	}

	// 1. If contains English or Russian internal monologue, extract only the real report section
	hasThinkingProcess := strings.Contains(cleaned, "Thinking Process:") ||
		strings.Contains(cleaned, "Thinking Process") ||
		LooksLikeReasoningMonologue(cleaned)

	if hasThinkingProcess {
		// Prefer the final revised draft if present
		draftMarkers := []string{"*Revised Draft:*", "Revised Draft:", "*Draft:*", "Draft:"}
		foundDraft := false
		for _, dm := range draftMarkers {
			if pos := strings.LastIndex(cleaned, dm); pos != -1 {
				cleaned = strings.TrimSpace(cleaned[pos+len(dm):])
				foundDraft = true
				break
			}
		}

		if !foundDraft {
			// Prefer a real line-initial Markdown H1/H2 report start
			if startPos := findLineInitialReportStart(cleaned); startPos != -1 {
				cleaned = strings.TrimSpace(cleaned[startPos:])
			} else {
				// Legacy fallback for prose-only English Thinking Process drafts
				legacyMarkers := []string{
					"**Оценка угрозы",
					"### 💼",
					"### Экспертное",
					"**Сценарий атаки",
				}
				firstIdx := -1
				for _, m := range legacyMarkers {
					if pos := strings.Index(cleaned, m); pos != -1 {
						if firstIdx == -1 || pos < firstIdx {
							firstIdx = pos
						}
					}
				}
				if firstIdx != -1 {
					cleaned = strings.TrimSpace(cleaned[firstIdx:])
				} else {
					// Pure reasoning monologue with no actual report body
					return ""
				}
			}
		}

		// Cut off any trailing English checks or internal checklist
		endMarkers := []string{
			"*Final check",
			"Final check",
			"Ready to output",
			"Ready to generate",
		}
		for _, em := range endMarkers {
			if pos := strings.Index(cleaned, em); pos != -1 {
				cleaned = strings.TrimSpace(cleaned[:pos])
			}
		}

		// Dedent common leading spaces from draft blocks while preserving nested list indentation
		cleaned = dedentCommonSpaces(cleaned)
	}

	// 2. Strip leading conversational preamble before line-initial H1 report title if present
	if titleIdx := findLineInitialReportStart(cleaned); titleIdx > 0 && titleIdx < 400 {
		prefix := strings.TrimSpace(cleaned[:titleIdx])
		if !strings.Contains(prefix, "\n#") {
			openedFence := false
			for _, line := range strings.Split(prefix, "\n") {
				t := strings.ToLower(strings.TrimSpace(line))
				if t == "```" || t == "```markdown" || t == "```md" {
					openedFence = true
				}
			}
			cleaned = strings.TrimSpace(cleaned[titleIdx:])
			if openedFence && strings.HasSuffix(cleaned, "```") {
				if strings.Count(cleaned, "```")%2 == 1 {
					cleaned = strings.TrimSpace(strings.TrimSuffix(cleaned, "```"))
				}
			}
		}
	}

	// 3. Unwrap outer ```markdown ... ``` or ``` ... ``` wrapper if the whole report was fenced
	cleaned = unwrapMarkdownFence(cleaned)

	cleaned = strings.TrimPrefix(cleaned, "Let's assemble the text.")
	cleaned = strings.TrimSpace(cleaned)

	// Final safety check: if reasoning monologue still dominates, reject it
	if LooksLikeReasoningMonologue(cleaned) {
		return ""
	}

	return NormalizeReportMarkdown(cleaned)
}

func unwrapMarkdownFence(s string) string {
	trimmed := strings.TrimSpace(s)
	if !strings.HasPrefix(trimmed, "```") {
		return trimmed
	}
	firstNL := strings.Index(trimmed, "\n")
	if firstNL == -1 {
		return trimmed
	}
	lang := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(trimmed[:firstNL], "```")))
	if lang != "" && lang != "markdown" && lang != "md" {
		return trimmed
	}
	body := trimmed[firstNL+1:]
	if strings.HasSuffix(strings.TrimSpace(body), "```") {
		lastFence := strings.LastIndex(body, "```")
		if lastFence != -1 {
			body = body[:lastFence]
		}
	}
	return strings.TrimSpace(body)
}

func dedentCommonSpaces(s string) string {
	lines := strings.Split(s, "\n")
	minIndent := -1
	for _, l := range lines {
		if strings.TrimSpace(l) == "" {
			continue
		}
		indent := 0
		for indent < len(l) && (l[indent] == ' ' || l[indent] == '\t') {
			indent++
		}
		if minIndent == -1 || indent < minIndent {
			minIndent = indent
		}
	}
	if minIndent <= 0 {
		return s
	}
	for i, l := range lines {
		if len(l) >= minIndent {
			lines[i] = l[minIndent:]
		} else {
			lines[i] = strings.TrimLeft(l, " \t")
		}
	}
	return strings.Join(lines, "\n")
}

// ExtractBestAIAnalysis selects the most complete and high-quality Russian analysis.
func ExtractBestAIAnalysis(mainContent, reasoning string, finishReason string) string {
	cleanedMain := CleanAIOutput(mainContent)
	cleanedReasoning := CleanAIOutput(reasoning)

	isTruncated := finishReason == "length" || isAbruptlyCut(cleanedMain)

	isComplete := func(s string) bool {
		return strings.Contains(s, "План устранения") ||
			strings.Contains(s, "меры защиты") ||
			strings.Contains(s, "Меры защиты") ||
			strings.Contains(s, "Action Plan") ||
			strings.Contains(s, "Ключевой вывод") ||
			strings.Contains(s, "Рекомендации")
	}

	// If main content has complete sections and isn't truncated, use it
	if cleanedMain != "" && !isTruncated && isComplete(cleanedMain) {
		return trimAbruptEnding(cleanedMain)
	}

	// If reasoning contains a full draft with completion markers, prefer it!
	if isComplete(cleanedReasoning) {
		return trimAbruptEnding(cleanedReasoning)
	}

	// If main content has substance and isn't empty, use it cleanly trimmed
	if cleanedMain != "" {
		return trimAbruptEnding(cleanedMain)
	}

	if cleanedReasoning != "" {
		return trimAbruptEnding(cleanedReasoning)
	}

	return ""
}

func isAbruptlyCut(s string) bool {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return false
	}
	lastChar := trimmed[len(trimmed)-1]
	// If it doesn't end with standard punctuation or Markdown terminator, it's likely cut off
	if lastChar != '.' && lastChar != '!' && lastChar != '?' && lastChar != ':' && lastChar != ')' && lastChar != '»' && lastChar != '`' && lastChar != '*' && lastChar != '|' {
		return true
	}
	return false
}

func trimAbruptEnding(s string) string {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" || !isAbruptlyCut(trimmed) {
		return trimmed
	}
	// Find last valid sentence terminator (. ! ?)
	lastDot := strings.LastIndexAny(trimmed, ".!?")
	if lastDot != -1 && lastDot > len(trimmed)/3 {
		return strings.TrimSpace(trimmed[:lastDot+1])
	}
	return trimmed
}

func containsCyrillic(s string) bool {
	for _, r := range s {
		if (r >= 'а' && r <= 'я') || (r >= 'А' && r <= 'Я') || r == 'ё' || r == 'Ё' {
			return true
		}
	}
	return false
}

// BuildExecutiveReport creates a stunning, client-ready presentation report.
// It combines deterministic facts from Nmap/Go with AI executive insights.
func BuildExecutiveReport(m *IncidentManifest, aiAnalysis string, reasoningLog string) string {
	var sb strings.Builder
	now := time.Now().Format("02.01.2006 15:04")

	// Calculate overall risk and stats
	maxCVSS := 0.0
	cveCount := 0
	hasRemoteAccess := false
	var vulnerableServices []string
	var remoteAccessServices []string

	for _, s := range m.OpenServices {
		if len(s.ReportedCVEs) > 0 {
			vulnerableServices = append(vulnerableServices, fmt.Sprintf("%s (порт %d)", s.Product, s.Port))
			for _, c := range s.ReportedCVEs {
				cveCount++
				if c.CVSS > maxCVSS {
					maxCVSS = c.CVSS
				}
			}
		}
		if s.Port == 22 || s.Port == 3389 || s.Port == 445 || s.Port == 21 || s.Port == 23 {
			hasRemoteAccess = true
			remoteAccessServices = append(remoteAccessServices, fmt.Sprintf("%s (порт %d)", s.Product, s.Port))
		}
	}

	riskBadge := "🟢 **НИЗКИЙ (Штатное состояние)**"
	if maxCVSS >= 7.0 {
		riskBadge = fmt.Sprintf("🔴 **КРИТИЧЕСКИЙ (CVSS %.1f / Высокая угроза взлома)**", maxCVSS)
	} else if maxCVSS > 0.0 || hasRemoteAccess {
		riskBadge = "🟡 **СРЕДНИЙ / ПОВЫШЕННЫЙ (Требует внимания ИТ-службы)**"
	}

	// --- 1. HEADER ---
	sb.WriteString("# 🛡️ Отчет по результатам аудита информационной безопасности\n\n")
	sb.WriteString(fmt.Sprintf("> **Объект аудита:** `%s` | **Дата:** `%s` | **Профиль:** `%s` | **Статус:** `Завершен`\n\n",
		m.TargetMetadata.IP, now, m.TargetMetadata.ScanType))

	// --- 2. PASSPORT TABLE ---
	sb.WriteString("### 📊 Паспорт проверяемого сетевого узла\n\n")
	sb.WriteString("| Параметр аудита | Значение |\n")
	sb.WriteString("| :--- | :--- |\n")
	sb.WriteString(fmt.Sprintf("| **Целевой адрес / Домен** | `%s` |\n", m.TargetMetadata.IP))
	if m.TargetMetadata.Hostnames != "" {
		sb.WriteString(fmt.Sprintf("| **Сетевое имя (Hostname)** | `%s` |\n", m.TargetMetadata.Hostnames))
	}
	sb.WriteString(fmt.Sprintf("| **Операционная система** | `%s` |\n", m.TargetMetadata.OSDetected))
	sb.WriteString(fmt.Sprintf("| **Открытых сетевых портов** | `%d` |\n", len(m.OpenServices)))
	sb.WriteString(fmt.Sprintf("| **Обнаружено уязвимостей (CVE)** | `%d` |\n", cveCount))
	sb.WriteString(fmt.Sprintf("| **Итоговый уровень риска для бизнеса** | %s |\n\n", riskBadge))

	// --- 3. AI EXECUTIVE SUMMARY ---
	sb.WriteString("### 💼 Экспертное заключение для руководства компании\n\n")
	cleanedAI := CleanAIOutput(aiAnalysis)
	if cleanedAI != "" {
		sb.WriteString("> 🤖 **Аналитическая оценка инцидента (AI SOC Analyst):**\n>\n")
		// Indent lines for blockquote
		lines := strings.Split(cleanedAI, "\n")
		for _, l := range lines {
			sb.WriteString("> " + l + "\n")
		}
		sb.WriteString("\n")
	} else {
		// High quality deterministic executive summary if LLM was brief
		if maxCVSS >= 7.0 {
			sb.WriteString("> ⚠️ **Внимание руководства:** На целевом узле обнаружены критические уязвимости наивысшего приоритета. Имеющиеся дефекты безопасности позволяют удаленному злоумышленнику обойти механизмы авторизации и получить полный контроль над сервером без ввода учетных данных. Рекомендуется безотлагательное принятие защитных мер.\n\n")
		} else if hasRemoteAccess {
			sb.WriteString("> ℹ️ **Сводка:** Критических уязвимостей с готовыми эксплойтами не зафиксировано, однако открыты сервисы удаленного доступа. Требуется проверка политик аутентификации и ограничение доступа по белому списку IP.\n\n")
		} else {
			sb.WriteString("> ✅ **Сводка:** Сетевой узел находится в штатном состоянии, известных уязвимостей не выявлено.\n\n")
		}
	}

	// --- 4. RED TIER ---
	var redItems, yellowItems, greenItems []string
	for _, s := range m.OpenServices {
		if len(s.ReportedCVEs) > 0 {
			serviceMaxCVSS := 0.0
			for _, c := range s.ReportedCVEs {
				if c.CVSS > serviceMaxCVSS {
					serviceMaxCVSS = c.CVSS
				}
			}

			var cveLines []string
			for _, c := range s.ReportedCVEs {
				cveLines = append(cveLines, fmt.Sprintf("    - 🚨 **%s** (Рейтинг CVSS: `%.1f`) — *%s*", c.ID, c.CVSS, c.Type))
			}

			if serviceMaxCVSS >= 7.0 {
				redItems = append(redItems, fmt.Sprintf(
					"#### ⛔ Порт %d/%s — Служба `%s` (Версия: %s %s)\n"+
						"  - **Обнаруженные CVE:**\n%s\n"+
						"  - **Бизнес-риск:** Позволяет удаленному атакующему выполнить произвольный код (RCE) и перехватить управление сервером.\n"+
						"  - 👉 **Действие:** Срочно изолировать порт правилом в файрволе и обновить ПО до актуальной безопасной версии.",
					s.Port, s.Protocol, s.Service, s.Product, s.Version, strings.Join(cveLines, "\n"),
				))
			} else {
				yellowItems = append(yellowItems, fmt.Sprintf(
					"#### ⚠️ Порт %d/%s — Служба `%s` (Версия: %s %s)\n"+
						"  - **Уязвимости умеренного риска:**\n%s\n"+
						"  - 👉 **Действие:** Запланировать обновление компонента в ближайшее техническое окно.",
					s.Port, s.Protocol, s.Service, s.Product, s.Version, strings.Join(cveLines, "\n"),
				))
			}
		} else if s.Port == 22 || s.Port == 3389 || s.Port == 445 || s.Port == 21 || s.Port == 23 {
			yellowItems = append(yellowItems, fmt.Sprintf(
				"#### ⚠️ Порт %d/%s — Служба удаленного управления `%s` (%s %s)\n"+
					"  - **Фактор риска:** Прямой доступ к панели/консоли управления, потенциальная мишень для перебора паролей (брутфорса).\n"+
					"  - 👉 **Действие:** Запретить прямой вход по паролю, настроить вход исключительно по ключам/сертификатам или скрыть за VPN.",
				s.Port, s.Protocol, s.Service, s.Product, s.Version,
			))
		} else {
			greenItems = append(greenItems, fmt.Sprintf(
				"- **Порт %d/%s (`%s` %s %s)**: Штатная служба без зафиксированных проблем безопасности.",
				s.Port, s.Protocol, s.Service, s.Product, s.Version,
			))
		}
	}

	sb.WriteString("### 🔴 КРАСНЫЙ УРОВЕНЬ: Критические угрозы (Немедленная реакция)\n\n")
	if len(redItems) > 0 {
		for _, item := range redItems {
			sb.WriteString(item + "\n\n")
		}
	} else {
		sb.WriteString("✅ *Критических уязвимостей с высоким рейтингом опасности не выявлено.*\n\n")
	}

	sb.WriteString("### 🟡 ЖЕЛТЫЙ УРОВЕНЬ: Предупреждения и точки удаленного входа\n\n")
	if len(yellowItems) > 0 {
		for _, item := range yellowItems {
			sb.WriteString(item + "\n\n")
		}
	} else {
		sb.WriteString("✅ *Потенциально опасных точек входа без защиты не обнаружено.*\n\n")
	}

	sb.WriteString("### 🟢 ЗЕЛЕНЫЙ УРОВЕНЬ: Штатные сервисы без замечаний\n\n")
	if len(greenItems) > 0 {
		for _, item := range greenItems {
			sb.WriteString(item + "\n\n")
		}
	} else {
		sb.WriteString("*Штатных вспомогательных служб не зафиксировано.*\n\n")
	}

	// --- 5. TOP-3 PRIORITY ACTION PLAN ---
	sb.WriteString("### 🎯 ТОП-3 первоочередных шага для ИТ-отдела на сегодня:\n\n")
	if len(redItems) > 0 {
		sb.WriteString("1. **Сетевая изоляция периметра:** Настроить правила межсетевого экрана (файрвола), закрыв публичный доступ к критическим портам.\n")
		sb.WriteString("2. **Установка патчей безопасности:** Произвести внеплановое обновление скомпрометированных пакетов программного обеспечения до стабильных версий.\n")
		sb.WriteString("3. **Аудит журналов доступа (SIEM/Logs):** Проверить системные логи на предмет следов возможной эксплуатации обнаруженных уязвимостей в прошлом.\n\n")
	} else {
		sb.WriteString("1. **Контроль учетных записей:** Включить обязательную двухфакторную аутентификацию (2FA) для всех административных интерфейсов.\n")
		sb.WriteString("2. **Регламент обновлений:** Настроить регулярную установку обновлений операционной системы по расписанию.\n")
		sb.WriteString("3. **Периодический аудит:** Проводить повторное сканирование сетевого периметра не реже одного раза в месяц.\n\n")
	}

	// --- 6. OPTIONAL EXPANDABLE REASONING SPOILER ---
	if reasoningLog != "" && strings.TrimSpace(reasoningLog) != "" {
		sb.WriteString("\n---\n")
		sb.WriteString("<details>\n")
		sb.WriteString("<summary>🧠 Технический лог рассуждений модели (Для специалистов ИБ)</summary>\n\n")
		sb.WriteString("```\n")
		sb.WriteString(strings.TrimSpace(reasoningLog) + "\n")
		sb.WriteString("```\n")
		sb.WriteString("</details>\n")
	}

	return sb.String()
}

// BuildTechnicalReport creates a deterministic, factual technical report.
// Used by security engineers for verification and fact-checking against AI conclusions.
func BuildTechnicalReport(m *IncidentManifest) string {
	var sb strings.Builder
	now := time.Now().Format("02.01.2006 15:04")

	maxCVSS := 0.0
	cveCount := 0
	hasRemoteAccess := false

	for _, s := range m.OpenServices {
		for _, c := range s.ReportedCVEs {
			cveCount++
			if c.CVSS > maxCVSS {
				maxCVSS = c.CVSS
			}
		}
		if s.Port == 22 || s.Port == 3389 || s.Port == 445 || s.Port == 21 || s.Port == 23 {
			hasRemoteAccess = true
		}
	}

	riskBadge := "🟢 **НИЗКИЙ (Штатное состояние)**"
	if maxCVSS >= 7.0 {
		riskBadge = fmt.Sprintf("🔴 **КРИТИЧЕСКИЙ (CVSS %.1f / Высокая угроза взлома)**", maxCVSS)
	} else if maxCVSS > 0.0 || hasRemoteAccess {
		riskBadge = "🟡 **СРЕДНИЙ / ПОВЫШЕННЫЙ (Требует внимания ИТ-службы)**"
	}

	// --- 1. HEADER ---
	sb.WriteString("# 🔍 Технический отчет аудита сетевого хоста (Сверка фактов)\n\n")
	sb.WriteString(fmt.Sprintf("> **Объект аудита:** `%s` | **Дата:** `%s` | **Профиль:** `%s` | **Статус:** `Завершен`\n\n",
		m.TargetMetadata.IP, now, m.TargetMetadata.ScanType))
	sb.WriteString("> ℹ️ *Данный раздел содержит строгую техническую сводку фактов, извлеченных из Nmap-сканирования, и предназначен для верификации и перекрестной сверки выводов языковой модели.*\n\n")

	// --- 2. PASSPORT TABLE ---
	sb.WriteString("### 📊 Паспорт проверяемого сетевого узла\n\n")
	sb.WriteString("| Параметр аудита | Значение |\n")
	sb.WriteString("| :--- | :--- |\n")
	sb.WriteString(fmt.Sprintf("| **Целевой адрес / Домен** | `%s` |\n", m.TargetMetadata.IP))
	if m.TargetMetadata.Hostnames != "" {
		sb.WriteString(fmt.Sprintf("| **Сетевое имя (Hostname)** | `%s` |\n", m.TargetMetadata.Hostnames))
	}
	sb.WriteString(fmt.Sprintf("| **Операционная система** | `%s` |\n", m.TargetMetadata.OSDetected))
	sb.WriteString(fmt.Sprintf("| **Открытых сетевых портов** | `%d` |\n", len(m.OpenServices)))
	sb.WriteString(fmt.Sprintf("| **Обнаружено уязвимостей (CVE)** | `%d` |\n", cveCount))
	sb.WriteString(fmt.Sprintf("| **Детерминированный уровень риска** | %s |\n\n", riskBadge))

	// --- 3. TIERS ---
	var redItems, yellowItems, greenItems []string
	for _, s := range m.OpenServices {
		if len(s.ReportedCVEs) > 0 {
			serviceMaxCVSS := 0.0
			for _, c := range s.ReportedCVEs {
				if c.CVSS > serviceMaxCVSS {
					serviceMaxCVSS = c.CVSS
				}
			}

			var cveLines []string
			for _, c := range s.ReportedCVEs {
				cveLines = append(cveLines, fmt.Sprintf("    - 🚨 **%s** (Рейтинг CVSS: `%.1f`) — *%s*", c.ID, c.CVSS, c.Type))
			}

			if serviceMaxCVSS >= 7.0 {
				redItems = append(redItems, fmt.Sprintf(
					"#### ⛔ Порт %d/%s — Служба `%s` (Версия: %s %s)\n"+
						"  - **Обнаруженные CVE:**\n%s\n"+
						"  - **Бизнес-риск:** Позволяет удаленному атакующему выполнить произвольный код (RCE) и перехватить управление сервером.\n"+
						"  - 👉 **Действие:** Срочно изолировать порт правилом в файрволе и обновить ПО до актуальной безопасной версии.",
					s.Port, s.Protocol, s.Service, s.Product, s.Version, strings.Join(cveLines, "\n"),
				))
			} else {
				yellowItems = append(yellowItems, fmt.Sprintf(
					"#### ⚠️ Порт %d/%s — Служба `%s` (Версия: %s %s)\n"+
						"  - **Уязвимости умеренного риска:**\n%s\n"+
						"  - 👉 **Действие:** Запланировать обновление компонента в ближайшее техническое окно.",
					s.Port, s.Protocol, s.Service, s.Product, s.Version, strings.Join(cveLines, "\n"),
				))
			}
		} else if s.Port == 22 || s.Port == 3389 || s.Port == 445 || s.Port == 21 || s.Port == 23 {
			yellowItems = append(yellowItems, fmt.Sprintf(
				"#### ⚠️ Порт %d/%s — Служба удаленного управления `%s` (%s %s)\n"+
					"  - **Фактор риска:** Прямой доступ к панели/консоли управления, потенциальная мишень для перебора паролей (брутфорса).\n"+
					"  - 👉 **Действие:** Запретить прямой вход по паролю, настроить вход исключительно по ключам/сертификатам или скрыть за VPN.",
				s.Port, s.Protocol, s.Service, s.Product, s.Version,
			))
		} else {
			greenItems = append(greenItems, fmt.Sprintf(
				"- **Порт %d/%s (`%s` %s %s)**: Штатная служба без зафиксированных проблем безопасности.",
				s.Port, s.Protocol, s.Service, s.Product, s.Version,
			))
		}
	}

	sb.WriteString("### 🔴 КРАСНЫЙ УРОВЕНЬ: Критические угрозы (Немедленная реакция)\n\n")
	if len(redItems) > 0 {
		for _, item := range redItems {
			sb.WriteString(item + "\n\n")
		}
	} else {
		sb.WriteString("✅ *Критических уязвимостей с высоким рейтингом опасности не выявлено.*\n\n")
	}

	sb.WriteString("### 🟡 ЖЕЛТЫЙ УРОВЕНЬ: Предупреждения и точки удаленного входа\n\n")
	if len(yellowItems) > 0 {
		for _, item := range yellowItems {
			sb.WriteString(item + "\n\n")
		}
	} else {
		sb.WriteString("✅ *Потенциально опасных точек входа без защиты не обнаружено.*\n\n")
	}

	sb.WriteString("### 🟢 ЗЕЛЕНЫЙ УРОВЕНЬ: Штатные сервисы без замечаний\n\n")
	if len(greenItems) > 0 {
		for _, item := range greenItems {
			sb.WriteString(item + "\n\n")
		}
	} else {
		sb.WriteString("*Штатных вспомогательных служб не зафиксировано.*\n\n")
	}

	// --- 4. TOP-3 PRIORITY ACTION PLAN ---
	sb.WriteString("### 🎯 ТОП-3 первоочередных шага для ИТ-отдела:\n\n")
	if len(redItems) > 0 {
		sb.WriteString("1. **Сетевая изоляция периметра:** Настроить правила межсетевого экрана (файрвола), закрыв публичный доступ к критическим портам.\n")
		sb.WriteString("2. **Установка патчей безопасности:** Произвести внеплановое обновление скомпрометированных пакетов программного обеспечения до стабильных версий.\n")
		sb.WriteString("3. **Аудит журналов доступа (SIEM/Logs):** Проверить системные логи на предмет следов возможной эксплуатации обнаруженных уязвимостей в прошлом.\n\n")
	} else {
		sb.WriteString("1. **Контроль учетных записей:** Включить обязательную двухфакторную аутентификацию (2FA) для всех административных интерфейсов.\n")
		sb.WriteString("2. **Регламент обновлений:** Настроить регулярную установку обновлений операционной системы по расписанию.\n")
		sb.WriteString("3. **Периодический аудит:** Проводить повторное сканирование сетевого периметра не реже одного раза в месяц.\n\n")
	}

	return sb.String()
}

// BuildDeterministicExecutiveReport produces a standalone executive report formatted strictly according to the unified 4-section Russian Markdown schema.
// Used when the audit is run in express mode (no LLM) or if LLM encounters an offline error.
func BuildDeterministicExecutiveReport(m *IncidentManifest) string {
	ds := BuildLLMDataset(m)
	var sb strings.Builder

	riskLabel := "🟢 Низкий"
	valueReason := "узел работает в штатном режиме, критических дефектов не выявлено."
	execSummary := "Сетевой узел функционирует в штатном режиме. Критических уязвимостей или опасных незащищенных служб на периметре не зафиксировано, достаточно планового мониторинга."

	if ds.Host.OverallRisk == "КРИТИЧЕСКИЙ" {
		riskLabel = "🔴 Критический"
		valueReason = "компрометация данного узла создает непосредственную угрозу всему сетевому периметру."
		execSummary = "На хосте выявлены критические уязвимости высшего приоритета, позволяющие внешнему злоумышленнику получить удаленный контроль над сервером. Для бизнеса это означает прямой риск утечки конфиденциальных данных, простоя ключевых сервисов и запуска программ-вымогателей. Требуется немедленная изоляция и патчинг."
	} else if ds.Host.OverallRisk == "СРЕДНИЙ" {
		riskLabel = "🟡 Средний"
		valueReason = "открытые административные и сетевые службы расширяют поверхность атаки и требуют усиления защиты."
		execSummary = "Критических эксплойтов с высоким рейтингом CVSS не зафиксировано, однако открытые службы удаленного доступа, нешифрованные протоколы или устаревшее ПО создают риск перебора паролей и несанкционированного входа. Рекомендуется ограничить сетевую видимость и запланировать обновление."
	}

	sb.WriteString(fmt.Sprintf("# Отчет безопасности хоста: %s\n\n", ds.Host.IP))

	sb.WriteString("## Резюме и уровень риска\n")
	sb.WriteString(fmt.Sprintf("- **Уровень риска:** %s\n", riskLabel))
	sb.WriteString(fmt.Sprintf("- **Ценность инцидента:** %s — %s\n", ds.Host.IncidentValue, valueReason))
	sb.WriteString(fmt.Sprintf("- **Ключевые метрики:** Макс. CVSS %.1f · Открытых портов: %d · Найдено CVE: %d\n", ds.Host.MaxCVSS, ds.Host.OpenPortsCount, ds.Host.TotalCVEsCount))
	sb.WriteString(fmt.Sprintf("- **Вывод для руководства:** %s\n\n", execSummary))

	sb.WriteString("## Обнаруженные проблемы\n")
	formatCVESummary := func(svc LLMServiceEntry) string {
		cveParts := make([]string, 0, len(svc.TopCVEs))
		for _, c := range svc.TopCVEs {
			if c.BDUID != "" {
				cveParts = append(cveParts, fmt.Sprintf("%s / %s (CVSS %.1f)", c.ID, c.BDUID, c.CVSS))
			} else {
				cveParts = append(cveParts, fmt.Sprintf("%s (CVSS %.1f)", c.ID, c.CVSS))
			}
		}
		res := strings.Join(cveParts, ", ")
		if svc.ExtraCVEsCount > 0 {
			res += fmt.Sprintf(" и еще %d CVE", svc.ExtraCVEsCount)
		}
		return res
	}

	for _, svc := range ds.CriticalServices {
		cveSummary := formatCVESummary(svc)
		actionText := "Немедленно изолировать порт файрволом и обновить ПО до актуальной безопасной версии."
		if svc.FixHint != "" {
			actionText = svc.FixHint
		}
		if cveSummary != "" {
			sb.WriteString(fmt.Sprintf("- **🔴 Порт %d/%s — %s:** %s | **CVE:** %s | **Действие:** %s\n",
				svc.Port, svc.Protocol, svc.ProductVersion, svc.RiskNote, cveSummary, actionText))
		} else {
			sb.WriteString(fmt.Sprintf("- **🔴 Порт %d/%s — %s:** %s | **Действие:** Немедленно закрыть внешний доступ к порту и усилить аутентификацию.\n",
				svc.Port, svc.Protocol, svc.ProductVersion, svc.RiskNote))
		}
	}

	for _, svc := range ds.WarningServices {
		if len(svc.TopCVEs) > 0 {
			cveSummary := formatCVESummary(svc)
			actionText := "Запланировать обновление компонента в ближайшее техническое окно."
			if svc.FixHint != "" {
				actionText = svc.FixHint
			}
			sb.WriteString(fmt.Sprintf("- **🟡 Порт %d/%s — %s:** %s | **CVE:** %s | **Действие:** %s\n",
				svc.Port, svc.Protocol, svc.ProductVersion, svc.RiskNote, cveSummary, actionText))
		} else {
			sb.WriteString(fmt.Sprintf("- **🟡 Порт %d/%s — %s:** %s; явных CVE не зафиксировано, требует плановой проверки/обновления | **Действие:** Ограничить доступ по VPN/белому списку IP и перевести на защищенный протокол.\n",
				svc.Port, svc.Protocol, svc.ProductVersion, svc.RiskNote))
		}
	}

	if len(ds.NormalServices) > 0 {
		sb.WriteString(fmt.Sprintf("- **🟢 Штатные порты:** %s — работают в штатном режиме без выявленных CVE.\n\n", strings.Join(ds.NormalServices, ", ")))
	} else {
		sb.WriteString("- **🟢 Штатные порты:** Штатных сервисов без замечаний не зафиксировано.\n\n")
	}

	sb.WriteString("## Сценарий атаки\n")
	if ds.Host.OverallRisk == "КРИТИЧЕСКИЙ" {
		sb.WriteString("1. **Разведка:** Злоумышленник сканирует периметр и определяет открытые порты с уязвимыми версиями сервисов.\n")
		sb.WriteString("2. **Проникновение:** Выполняется эксплуатация критической CVE для удаленного запуска кода или обхода авторизации.\n")
		sb.WriteString("3. **Последствия:** Захват привилегий на узле, кража корпоративных данных, развертывание шифровальщика или атака на соседние серверы.\n\n")
	} else if ds.Host.OverallRisk == "СРЕДНИЙ" {
		sb.WriteString("1. **Разведка:** Обнаружение открытых портов удаленного доступа, нешифрованных служб или баз данных.\n")
		sb.WriteString("2. **Проникновение:** Автоматизированный подбор паролей (брутфорс) или перехват открытого сетевого трафика.\n")
		sb.WriteString("3. **Последствия:** Несанкционированный вход в систему, чтение чувствительных данных и закрепление на сервере.\n\n")
	} else {
		sb.WriteString("1. **Разведка:** Внешнее сканирование выявляет только штатные сервисы без известных уязвимостей.\n")
		sb.WriteString("2. **Проникновение:** Прямых векторов эксплуатации на уровне сетевых служб не обнаружено.\n")
		sb.WriteString("3. **Последствия:** Риск компрометации минимален при сохранении регламента обновлений.\n\n")
	}

	sb.WriteString("## План устранения\n")
	if ds.Host.OverallRisk == "КРИТИЧЕСКИЙ" {
		sb.WriteString("1. **Сетевая изоляция:** Срочно ограничить доступ к критическим портам правилами межсетевого экрана (файрвола).\n")
		sb.WriteString("2. **Обновление ПО:** Установить официальные патчи безопасности и обновить уязвимые службы до актуальных версий.\n")
		sb.WriteString("3. **Контроль доступа и аудит:** Проверить системные логи на следы вторжения, перевести вход на ключи и 2FA.\n")
	} else {
		sb.WriteString("1. **Сетевая изоляция:** Закрыть лишние порты и настроить фильтрацию по белому списку доверенных IP/VPN.\n")
		sb.WriteString("2. **Обновление ПО:** Провести плановую ревизию и обновление устаревших пакетов и библиотек.\n")
		sb.WriteString("3. **Контроль доступа и аудит:** Включить двухфакторную аутентификацию (2FA) и регулярный ежемесячный аудит периметра.\n")
	}

	return NormalizeReportMarkdown(sb.String())
}
