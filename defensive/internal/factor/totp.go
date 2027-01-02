// Package factor makes the codes for an authenticator app. It follows RFC 6238:
// HMAC-SHA1, six digits, thirty-second steps. Passkeys are checked by the webauthn
// library in the httpapi package, not here.
package factor

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const (
	stepSeconds = 30
	digits      = 6
	// skew is how many steps either side of now a code may be, for clocks that drift.
	skew = 1
)

// NewSecret returns a new 160-bit secret for an authenticator app.
func NewSecret() ([]byte, error) {
	secret := make([]byte, 20)
	if _, err := rand.Read(secret); err != nil {
		return nil, err
	}
	return secret, nil
}

// Encode writes a secret the way authenticator apps read it, without padding.
func Encode(secret []byte) string {
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(secret)
}

// URI is the otpauth address an authenticator app reads from a QR code.
func URI(issuer, account string, secret []byte) string {
	label := url.PathEscape(issuer) + ":" + url.PathEscape(account)
	q := url.Values{"secret": {Encode(secret)}, "issuer": {issuer}, "algorithm": {"SHA1"}, "digits": {fmt.Sprint(digits)}, "period": {fmt.Sprint(stepSeconds)}}
	return "otpauth://totp/" + label + "?" + q.Encode()
}

// Step is the time step a moment falls in.
func Step(t time.Time) int64 { return t.Unix() / stepSeconds }

// Code returns the six-digit code for one time step.
func Code(secret []byte, step int64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	mac := hmac.New(sha1.New, secret)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	value := binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", value%1000000)
}

// Verify checks a code typed at a moment. It returns the time step the code
// matched, which the caller must remember so that the same code is not accepted
// twice. The second result is false when no code in the window matches.
func Verify(secret []byte, typed string, now time.Time) (int64, bool) {
	typed = strings.ReplaceAll(strings.TrimSpace(typed), " ", "")
	if len(typed) != digits {
		return 0, false
	}
	current := Step(now)
	matched, found := int64(0), false
	for d := int64(-skew); d <= skew; d++ {
		step := current + d
		if hmac.Equal([]byte(Code(secret, step)), []byte(typed)) {
			matched, found = step, true
		}
	}
	return matched, found
}
