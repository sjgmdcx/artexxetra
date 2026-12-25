package weblog

import (
	"encoding/json"
	"testing"
)

func TestContentTypeIsKeptWithoutItsBoundary(t *testing.T) {
	for sent, want := range map[string]string{
		"multipart/form-data; boundary=----x8Hf2":                "multipart/form-data; boundary=*",
		`multipart/form-data ; BOUNDARY="a;b c"; charset=ibm037`: `multipart/form-data ; BOUNDARY="*"; charset=ibm037`,
		"-": "",
	} {
		line := `{"time":"2026-12-24T19:13:12Z","source":"192.0.2.1","method":"POST","uri":"/a","status":"200","contentType":` + quote(sent) + `}`
		e, err := Parse(line)
		if err != nil || e.Web.ContentType != want {
			t.Errorf("%q: got %v %v, want %q", sent, e.Web, err, want)
		}
	}
}

func quote(s string) string { b, _ := json.Marshal(s); return string(b) }
