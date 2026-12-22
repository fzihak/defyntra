// Package notify sends alerts to Telegram.
package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/fzihak/defyntra/internal/config"
)

var (
	api         = "https://api.telegram.org"
	tokenFormat = regexp.MustCompile(`^[0-9]+:[A-Za-z0-9_-]+$`)
)

const maxText = 3500 // Telegram allows 4096

// Enabled reports whether alerts are configured.
func Enabled(t config.Telegram) bool { return t.TokenFile != "" }

// Send delivers text as plain text. The bot token never appears in an error.
func Send(ctx context.Context, t config.Telegram, text string) error {
	fi, err := os.Stat(t.TokenFile)
	if err != nil {
		return err
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s must be readable only by root (chmod 600)", t.TokenFile)
	}
	b, err := os.ReadFile(t.TokenFile)
	if err != nil {
		return err
	}
	token := strings.TrimSpace(string(b))
	if !tokenFormat.MatchString(token) {
		return fmt.Errorf("%s does not hold a Telegram bot token", t.TokenFile)
	}
	if r := []rune(text); len(r) > maxText {
		text = string(r[:maxText]) + "\n[shortened]"
	}
	body, err := json.Marshal(map[string]any{"chat_id": t.ChatID, "text": text, "link_preview_options": map[string]bool{"is_disabled": true}})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, api+"/bot"+token+"/sendMessage", bytes.NewReader(body))
	if err != nil {
		return errors.New("could not build the Telegram request")
	}
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		var u *url.Error
		if errors.As(err, &u) {
			err = u.Err // url.Error prints the address, which contains the token
		}
		return fmt.Errorf("telegram: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("telegram answered %s", resp.Status)
	}
	return nil
}
