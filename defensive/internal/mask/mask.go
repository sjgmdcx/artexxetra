// Package mask hides secrets in collected text before it is stored.
package mask

import (
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// Masked replaces every secret that is found.
const Masked = "[masked]"

const secretName = `[\w-]*(?:passw|passphrase|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|sess|jwt|credential|csrf|xsrf|otp|auth|cookie)[\w-]*`

var (
	secretParam = regexp.MustCompile(`(?i)` + secretName + `|^(?:pass|key|code|sig|signature|sid|pin)$`)

	// Order matters: the first patterns match more of the text around a secret.
	secretText = []struct {
		pattern *regexp.Regexp
		replace string
	}{
		{regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*`), Masked},
		{regexp.MustCompile(`(?i)\b((?:proxy-)?authorization|(?:set-)?cookie)(\\*["']?\s*[:=]\s*\\*["']?)[^"'\\\r\n]+`), "${1}${2}" + Masked},
		{regexp.MustCompile(`(?i)\b(bearer|basic)\s+[\w.~+/=-]{6,}`), "${1} " + Masked},
		{regexp.MustCompile(`(://)[^/\s"'@]+@`), "${1}" + Masked + "@"},
		// name=value, name: value and "name": "value", where a quoted value may hold spaces.
		{regexp.MustCompile(`(?i)(` + secretName + `|\bpass)(\\*["']?\s*[:=]\s*)(\\*["'][^"'\\]+|[^\s"'\\&,;{}\[]+)`), "${1}${2}" + Masked},
		{regexp.MustCompile(`\beyJ[\w-]{5,}(?:\.[\w-]*)*`), Masked},
		{regexp.MustCompile(`\b(?:AKIA|ASIA)[A-Z0-9]{12,}|\b(?:gh[opsur]_|github_pat_|glpat-|sk-|xox[abprs]-)[\w-]{8,}`), Masked},
	}

	// curl's options for a user name with password, and for cookies.
	secretOption = regexp.MustCompile(`(^|\s)(-u|--user|--proxy-user|-b|--cookie)([\s=]+)(\\*["'][^"'\\]*|[^\s"'\\]+)`)

	longText = regexp.MustCompile(`[\w+=-]{32,}`)
	uuid     = regexp.MustCompile(`^[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$`)
)

// Text hides secrets in free text, such as a command. It goes by names and
// known shapes, so it can miss a secret that looks like an ordinary word.
func Text(s string) string {
	// Other tools, such as ffuf, take an address after -u. That is not a secret,
	// and a user name inside it is masked below.
	s = secretOption.ReplaceAllStringFunc(s, func(found string) string {
		parts := secretOption.FindStringSubmatch(found)
		value := strings.ToLower(strings.TrimLeft(parts[4], `\"'`))
		if strings.HasPrefix(value, "http://") || strings.HasPrefix(value, "https://") {
			return found
		}
		return parts[1] + parts[2] + parts[3] + Masked
	})
	for _, m := range secretText {
		s = m.pattern.ReplaceAllString(s, m.replace)
	}
	return longText.ReplaceAllStringFunc(s, func(text string) string {
		if uuid.MatchString(text) || isPhrase(text) || !strings.ContainsAny(text, "0123456789") || strings.Trim(text, "0123456789-_=+") == "" {
			return text
		}
		return Masked
	})
}

// isPhrase reports whether a long run is words joined by plus signs, as spaces
// are in a query. An attack written that way must still be seen. A secret in
// base64 has plus signs too, but long stretches between them.
func isPhrase(text string) bool {
	words := strings.Split(text, "+")
	return len(words) >= 4 && !slices.ContainsFunc(words, func(w string) bool { return len(w) > 20 })
}

// Query hides the value of each parameter that is named like a secret, or
// that holds something shaped like one. The rest stays as it was sent, because
// attacks are often in the query.
func Query(raw string) string {
	if raw == "" {
		return ""
	}
	params := strings.Split(raw, "&")
	for i, param := range params {
		name, value, hasValue := strings.Cut(param, "=")
		if !hasValue || value == "" {
			params[i] = Text(param)
			continue
		}
		plain := name
		if decoded, err := url.QueryUnescape(name); err == nil {
			plain = decoded
		}
		if secretParam.MatchString(plain) {
			params[i] = name + "=" + Masked
			continue
		}
		params[i] = name + "=" + Text(value)
		// The value may hide the secret behind percent encoding.
		if decoded, err := url.QueryUnescape(value); err == nil && Text(decoded) != decoded {
			params[i] = name + "=" + Masked
		}
	}
	return strings.Join(params, "&")
}
