// Package notify sends alerts to Microsoft Teams, Slack, generic webhooks
// and email.
package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/THeuker/securetunnel/internal/api"
	"github.com/THeuker/securetunnel/internal/version"
)

// Events.
const (
	Opened   = "opened"
	Resolved = "resolved"
	Test     = "test"
)

// Message is one notification about an alert.
type Message struct {
	Event string // Opened, Resolved or Test
	Alert api.Alert
	// URL is the console page about the alert, if there is a console.
	URL string
}

// Target is where to send it.
type Target struct {
	Type   string // api.ChannelTeams, ...
	URL    string // webhooks
	To     []string
	Secret string // signing key of a generic webhook
	// Guarded refuses private and local addresses: for channels that
	// organization admins set up.
	Guarded bool
}

// Sender sends messages.
type Sender struct {
	plain, guarded *http.Client
	SMTP           *SMTP // nil: no email
}

// NewSender makes a sender. allowPrivate lifts the guard on organization
// webhooks, for tests.
func NewSender(smtp *SMTP, allowPrivate bool) *Sender {
	s := &Sender{SMTP: smtp, plain: webhookClient(false), guarded: webhookClient(!allowPrivate)}
	return s
}

// Send delivers m to t.
func (s *Sender) Send(ctx context.Context, t Target, m Message) error {
	switch t.Type {
	case api.ChannelEmail:
		if s.SMTP == nil {
			return errors.New("email is not set up on this server: add smtp to its config")
		}
		return s.SMTP.Send(ctx, t.To, Subject(m), Text(m))
	case api.ChannelTeams, api.ChannelSlack, api.ChannelWebhook:
		body, err := payload(t.Type, m)
		if err != nil {
			return err
		}
		c := s.plain
		if t.Guarded {
			c = s.guarded
		}
		return post(ctx, c, t, body)
	}
	return fmt.Errorf("unknown channel type %q", t.Type)
}

var titles = map[string]string{
	api.AlertConnectorOffline:  "Connector offline",
	api.AlertConnectorNoTunnel: "Connector without a tunnel",
	api.AlertEdgeOffline:       "Edge offline",
	api.AlertConfigRejected:    "Config rejected",
	api.AlertCertExpiring:      "Certificate about to expire",
	api.AlertSecretExpiring:    "Sign-in secret expiring",
	api.AlertDomainLapsed:      "Domain no longer verified",
}

// Title names the alert's kind.
func Title(kind string) string {
	if t, ok := titles[kind]; ok {
		return t
	}
	return kind
}

// Headline is the first line of every notification.
func Headline(m Message) string {
	switch m.Event {
	case Test:
		return "Test notification from SecureTunnel"
	case Resolved:
		return "Resolved: " + Title(m.Alert.Kind)
	}
	return Title(m.Alert.Kind)
}

// Subject is an email subject, on one line.
func Subject(m Message) string {
	s := "[SecureTunnel] " + Headline(m)
	if m.Event != Test {
		s += ": " + m.Alert.Label
	}
	return oneLine(s)
}

// Text is a plain-text body.
func Text(m Message) string {
	var b strings.Builder
	b.WriteString(Headline(m) + "\n\n")
	if m.Event == Test {
		b.WriteString("This channel works. Alerts will arrive here.\n")
		return b.String()
	}
	b.WriteString(m.Alert.Label + "\n")
	if m.Alert.Detail != "" {
		b.WriteString(m.Alert.Detail + "\n")
	}
	if m.Alert.Org != "" {
		b.WriteString("Organization: " + m.Alert.Org + "\n")
	}
	b.WriteString("Opened: " + m.Alert.OpenedAt.Format(time.RFC1123) + "\n")
	if m.Alert.ResolvedAt != nil {
		b.WriteString("Resolved: " + m.Alert.ResolvedAt.Format(time.RFC1123) + "\n")
	}
	if m.URL != "" {
		b.WriteString("\n" + m.URL + "\n")
	}
	return b.String()
}

func oneLine(s string) string {
	return strings.Join(strings.Fields(strings.NewReplacer("\r", " ", "\n", " ").Replace(s)), " ")
}

func payload(typ string, m Message) ([]byte, error) {
	switch typ {
	case api.ChannelSlack:
		esc := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace
		t := "*" + esc(Headline(m)) + "*"
		if m.Event == Test {
			t += "\nThis channel works. Alerts will arrive here."
		} else {
			t += "\n" + esc(m.Alert.Label)
			if m.Alert.Detail != "" {
				t += "\n" + esc(m.Alert.Detail)
			}
			if m.URL != "" {
				t += "\n<" + m.URL + "|Open in the console>"
			}
		}
		return marshal(map[string]string{"text": t})
	case api.ChannelTeams:
		// A Teams Workflows webhook takes a message with an Adaptive Card.
		body := []map[string]any{{"type": "TextBlock", "text": Headline(m), "weight": "Bolder", "size": "Medium", "wrap": true}}
		if m.Event == Test {
			body = append(body, map[string]any{"type": "TextBlock", "text": "This channel works. Alerts will arrive here.", "wrap": true})
		} else {
			body = append(body, map[string]any{"type": "TextBlock", "text": m.Alert.Label, "wrap": true})
			if m.Alert.Detail != "" {
				body = append(body, map[string]any{"type": "TextBlock", "text": m.Alert.Detail, "wrap": true, "isSubtle": true})
			}
		}
		card := map[string]any{"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.4", "body": body}
		if m.URL != "" && m.Event != Test {
			card["actions"] = []map[string]any{{"type": "Action.OpenUrl", "title": "Open in the console", "url": m.URL}}
		}
		return marshal(map[string]any{"type": "message", "attachments": []map[string]any{
			{"contentType": "application/vnd.microsoft.card.adaptive", "content": card},
		}})
	default:
		type alert struct {
			api.Alert
			URL string `json:"url,omitempty"`
		}
		return marshal(struct {
			Event string `json:"event"`
			Alert *alert `json:"alert,omitempty"`
		}{Event: "alert." + m.Event, Alert: func() *alert {
			if m.Event == Test {
				return nil
			}
			return &alert{m.Alert, m.URL}
		}()})
	}
}

// Sign is the X-St-Signature of a generic webhook body sent at ts.
func Sign(secret string, ts int64, body []byte) string {
	h := hmac.New(sha256.New, []byte(secret))
	fmt.Fprintf(h, "%d.", ts)
	h.Write(body)
	return "sha256=" + hex.EncodeToString(h.Sum(nil))
}

func post(ctx context.Context, c *http.Client, t Target, body []byte) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "SecureTunnel/"+version.Get())
	if t.Type == api.ChannelWebhook && t.Secret != "" {
		ts := time.Now().Unix()
		req.Header.Set("X-St-Timestamp", strconv.FormatInt(ts, 10))
		req.Header.Set("X-St-Signature", Sign(t.Secret, ts, body))
	}
	resp, err := c.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // the URL may hold a token
		}
		return err
	}
	defer resp.Body.Close()
	msg, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			return fmt.Errorf("answered %d: redirects are not followed", resp.StatusCode)
		}
		return fmt.Errorf("answered %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return nil
}

// Hint shows where a channel sends without giving away the token in a
// webhook URL: its host, or the email addresses.
func Hint(t Target) string {
	if t.Type == api.ChannelEmail {
		return strings.Join(t.To, ", ")
	}
	u, err := url.Parse(t.URL)
	if err != nil {
		return ""
	}
	return u.Host
}

// marshal encodes JSON without escaping <, > and &, which Slack's links
// and readers of the raw payload see as they are.
func marshal(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(b.Bytes(), "\n"), nil
}
