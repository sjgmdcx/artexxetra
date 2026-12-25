package mask

import (
	"strings"
	"testing"
)

const jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.hunter2sig"

func TestText(t *testing.T) {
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
		if got := Text(text); strings.Contains(strings.ToLower(got), "hunter2") || !strings.Contains(got, Masked) {
			t.Errorf("Text(%q) = %q", text, got)
		}
	}
	for _, text := range []string{
		`ffuf -w /opt/wordlists/api.txt -u`,
		`Bash {"command":"nmap -p 80,443 shop.example"}`,
		`GET /api/v1/orders/3f2504e0-4f89-11d3-9a0c-0305e82c3301 returned 404`,
		`id=1' OR '1'='1`,
	} {
		if got := Text(text); got != text {
			t.Errorf("Text(%q) = %q, want no change", text, got)
		}
	}
}

func TestTextKeepsAddresses(t *testing.T) {
	const command = `ffuf -u http://shop.example/FUZZ -w common.txt`
	if got := Text(command); got != command {
		t.Errorf("got %q", got)
	}
}

func TestQuery(t *testing.T) {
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
		if got := Query(raw); got != want {
			t.Errorf("Query(%q) = %q, want %q", raw, got, want)
		}
	}
}

func TestLongAttacksAreNotMistakenForSecrets(t *testing.T) {
	const attack = "id=1+AND+1234=1234+AND+5678=5678+AND+x"
	if got := Query(attack); got != attack {
		t.Errorf("got %s", got)
	}
	// Base64 keeps long stretches, so it stays hidden.
	if got := Query("v=QmFzZTY0U2VjcmV0VmFsdWUx+MjM0NTY3ODkwYWJjZGVmZ2hp"); got != "v="+Masked {
		t.Errorf("got %s", got)
	}
}
