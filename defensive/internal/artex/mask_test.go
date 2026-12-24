package artex

import (
	"strings"
	"testing"
)

const jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.hunter2sig"

func TestMaskText(t *testing.T) {
	for _, text := range []string{
		`Bash {"command":"curl -H \"Cookie: session=hunter2; theme=dark\" http://shop/"}`,
		`curl -H 'Authorization: Bearer hunter2hunter2' http://shop/`,
		`curl -H "authorization: hunter2" http://shop/`,
		`Set-Cookie: sid=hunter2; Path=/`,
		`curl -u admin:hunter2 http://shop/`,
		`curl --user "admin:hunter2 x" http://shop/`,
		`curl -b id=hunter2 http://shop/`,
		`curl http://admin:hunter2@shop/`,
		`curl -d 'username=admin&password=hunter2' http://shop/`,
		`{"command":"curl -d '{\"password\":\"my hunter2 pass\"}' http://shop/"}`,
		`{"user_password": "hunter2"}`,
		`X-Api-Key: hunter2`,
		`got ` + jwt,
		`got eyJhbGciOiJhunter2`,
		`DB_PASSWORD=hunter2`,
		`key AKIAHUNTER2HUNTER2XX ghp_hunter2hunter2`,
		"-----BEGIN RSA PRIVATE KEY-----\nhunter2\n",
		`value 0123456789abcdefhunter20123456789abcdef`,
	} {
		if got := maskText(text); strings.Contains(strings.ToLower(got), "hunter2") || !strings.Contains(got, Masked) {
			t.Errorf("maskText(%q) = %q", text, got)
		}
	}
	for _, text := range []string{
		`ffuf -w /opt/wordlists/api.txt -u`,
		`Bash {"command":"nmap -p 80,443 shop.example"}`,
		`GET /api/v1/orders/3f2504e0-4f89-11d3-9a0c-0305e82c3301 returned 404`,
		`id=1' OR '1'='1`,
	} {
		if got := maskText(text); got != text {
			t.Errorf("maskText(%q) = %q, want no change", text, got)
		}
	}
}

func TestMaskTextKeepsAddresses(t *testing.T) {
	const command = `ffuf -u http://shop.example/FUZZ -w common.txt`
	if got := maskText(command); got != command {
		t.Errorf("got %q", got)
	}
}

func TestMaskQuery(t *testing.T) {
	for raw, want := range map[string]string{
		"":                             "",
		"id=1%27+OR+1=1&x":             "id=1%27+OR+1=1&x",
		"q=a&access_token=hunter2&p=2": "q=a&access_token=[masked]&p=2",
		"user%5Bpassword%5D=hunter2":   "user%5Bpassword%5D=[masked]",
		"code=hunter2&key=hunter2":     "code=[masked]&key=[masked]",
		"next=" + jwt:                  "next=[masked]",
		"next=%2Fa%3Ftoken%3Dhunter2":  "next=[masked]",
		"token=":                       "token=",
	} {
		if got := maskQuery(raw); got != want {
			t.Errorf("maskQuery(%q) = %q, want %q", raw, got, want)
		}
	}
}
