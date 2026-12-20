package llm

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"host-security-auditor/internal/config"
	"host-security-auditor/internal/normalizer"
)

func TestCallOpenAICompatible_DisablesThinkingWithFallback(t *testing.T) {
	attempts := 0
	var lastSawEnableThinking bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/models" {
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"data": []map[string]string{{"id": "qwen3-8b"}},
			})
			return
		}
		attempts++
		var body map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatalf("failed to decode body: %v", err)
		}
		_, hasDirect := body["enable_thinking"]
		_, hasKwargs := body["chat_template_kwargs"]
		lastSawEnableThinking = hasDirect || hasKwargs

		// First attempt rejects thinking kwargs to verify fallback works
		if attempts == 1 && lastSawEnableThinking {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":{"message":"unknown field"}}`))
			return
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"choices": []map[string]interface{}{
				{
					"index": 0,
					"message": map[string]string{
						"role":    "assistant",
						"content": "# Отчет безопасности хоста: 192.168.1.10\n\n## Резюме и уровень риска\n- **Уровень риска:** 🟢 Низкий\n\n## План устранения\n1. **Мониторинг:** Продолжать наблюдение.",
					},
					"finish_reason": "stop",
				},
			},
		})
	}))
	defer srv.Close()

	client := NewClient(config.LLMConfig{
		Provider:    "openai",
		Endpoint:    srv.URL + "/v1",
		Model:       "qwen3-8b",
		Temperature: 0.2,
		MaxTokens:   4096,
	})

	manifest := &normalizer.IncidentManifest{
		TargetMetadata: normalizer.TargetMetadata{IP: "192.168.1.10", OSDetected: "Linux"},
	}
	res, err := client.GenerateAnalysis(context.Background(), manifest)
	if err != nil {
		t.Fatalf("GenerateAnalysis failed: %v", err)
	}
	if attempts != 2 {
		t.Errorf("Expected 2 attempts (initial + fallback), got %d", attempts)
	}
	if lastSawEnableThinking {
		t.Errorf("Expected fallback request to strip thinking fields")
	}
	if res.Analysis == "" {
		t.Errorf("Expected non-empty analysis")
	}
}
