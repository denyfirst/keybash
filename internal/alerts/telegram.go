package alerts

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"time"
)

// telegramHost is the one host a Telegram message goes to.
const telegramHost = "api.telegram.org"

// maxTelegramAnswer bounds what is read of Telegram's answer; only "ok" is
// looked at.
const maxTelegramAnswer = 64 << 10

type telegramMessage struct {
	ChatID  any    `json:"chat_id"`
	Text    string `json:"text"`
	Preview struct {
		Disabled bool `json:"is_disabled"`
	} `json:"link_preview_options"`
}

// telegram sends r's text to its chat with sendMessage. The token goes in
// the address, as Telegram's API wants, so neither the address nor
// Telegram's answer is kept: the status alone says how it ended. Link
// previews are off, so Telegram does not fetch the page the link names.
func (s *sender) telegram(ctx context.Context, r Request, words string) Status {
	message := telegramMessage{ChatID: r.Chat, Text: words}
	if r.Chat[0] != '@' {
		message.ChatID = json.Number(r.Chat)
	}
	message.Preview.Disabled = true
	body, err := json.Marshal(message)
	if err != nil {
		return Invalid
	}
	transport := &http.Transport{
		// Whatever the address says, only api.telegram.org on 443.
		DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
			if address != telegramHost+":443" {
				return nil, errNotPublic
			}
			return s.connect(ctx, telegramHost, 443)
		},
		Proxy:                  nil,
		TLSClientConfig:        s.tlsConfig(telegramHost),
		TLSHandshakeTimeout:    10 * time.Second,
		ResponseHeaderTimeout:  15 * time.Second,
		MaxResponseHeaderBytes: 16 << 10,
		DisableKeepAlives:      true,
		ForceAttemptHTTP2:      true,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport: transport,
		Timeout:   deliverTimeout,
		// No redirect is followed: the answer to the one request decides.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+telegramHost+"/bot"+r.Token+"/sendMessage", bytes.NewReader(body))
	if err != nil {
		return Invalid
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "keybash")
	resp, err := client.Do(req)
	if err != nil {
		return connectStatus(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxTelegramAnswer+1))
	switch code := resp.StatusCode; {
	case code == http.StatusOK:
		var answer struct {
			OK bool `json:"ok"`
		}
		if err != nil || len(data) > maxTelegramAnswer || json.Unmarshal(data, &answer) != nil || !answer.OK {
			return Unreachable
		}
		return Sent
	case code == http.StatusUnauthorized || code == http.StatusNotFound:
		// Telegram's answer to a token it does not know.
		return SignInRefused
	case code == http.StatusBadRequest || code == http.StatusForbidden:
		// No such chat, or the bot is not in it.
		return RecipientRefused
	case code == http.StatusTooManyRequests || code >= 500:
		return Busy
	}
	return Refused
}
