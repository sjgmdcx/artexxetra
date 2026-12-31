package waf

import "testing"

// All of this is made up.

func TestBodyShape(t *testing.T) {
	multipartOdd := "--x\r\nContent-Disposition: form-data; name=\"a\"\r\nContent-Transfer-Encoding: base64\r\n\r\nYQ==\r\n--x--\r\n"
	multipartOrdinary := "--x\r\nContent-Disposition: form-data; name=\"a\"\r\nContent-Type: text/plain\r\n\r\nhi\r\n--x--\r\n"
	cases := []struct {
		name, contentType, body, want string
	}{
		{"ascii escape in json", "application/json", `{"q":"\u0027"}`, "json-escape"},
		{"non-ascii escape is ordinary", "application/json", `{"q":"\u00e9"}`, ""},
		{"plain json", "application/json", `{"q":"x"}`, ""},
		{"escape outside json is not read as json", "text/plain", `\u0027`, ""},
		{"odd multipart part", "multipart/form-data; boundary=x", multipartOdd, "multipart-odd"},
		{"ordinary multipart part", "multipart/form-data; boundary=x", multipartOrdinary, ""},
		{"multipart without boundary", "multipart/form-data", multipartOdd, ""},
	}
	for _, c := range cases {
		if got := bodyShape(c.contentType, []byte(c.body)); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}
