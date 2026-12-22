package notify

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/fzihak/defyntra/internal/config"
)

func TestSend(t *testing.T) {
	const token = "123:test-only-not-a-real-token"
	file := t.TempDir() + "/token"
	os.WriteFile(file, []byte(token+"\n"), 0o600)
	cfg := config.Telegram{TokenFile: file, ChatID: "42"}
	var got string
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = r.URL.Path + " " + string(b)
		w.WriteHeader(status)
	}))
	old := api
	defer func() { api = old }()
	api = srv.URL
	if err := Send(context.Background(), cfg, strings.Repeat("অ", 5000)); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(got, "/bot"+token+"/sendMessage") || !strings.Contains(got, "shortened") || !strings.Contains(got, `"42"`) {
		t.Fatalf("unexpected request: %.200s", got)
	}
	status = http.StatusUnauthorized
	if err := Send(context.Background(), cfg, "x"); err == nil || strings.Contains(err.Error(), token) {
		t.Fatalf("bad error: %v", err)
	}
	srv.Close()
	if err := Send(context.Background(), cfg, "x"); err == nil || strings.Contains(err.Error(), token) {
		t.Fatalf("error is missing or leaks the token: %v", err)
	}
	os.Chmod(file, 0o644)
	if err := Send(context.Background(), cfg, "x"); err == nil {
		t.Fatal("accepted a token file that others can read")
	}
}
