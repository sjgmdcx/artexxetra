package factor

import (
	"testing"
	"time"
)

// RFC 6238 appendix B, SHA1, secret "12345678901234567890", six digits.
func TestCodesMatchRFC6238(t *testing.T) {
	secret := []byte("12345678901234567890")
	cases := map[int64]string{
		59 / 30:         "287082",
		1111111109 / 30: "081804",
		1234567890 / 30: "005924",
	}
	for step, want := range cases {
		if got := Code(secret, step); got != want {
			t.Errorf("step %d: got %s want %s", step, got, want)
		}
	}
}

func TestVerifyAllowsOneStepEitherSideAndReportsIt(t *testing.T) {
	secret := []byte("12345678901234567890")
	now := time.Unix(1234567890, 0)
	nowStep := Step(now)
	for _, d := range []int64{-1, 0, 1} {
		step, ok := Verify(secret, Code(secret, nowStep+d), now)
		if !ok || step != nowStep+d {
			t.Errorf("offset %d: ok=%v step=%d", d, ok, step)
		}
	}
	if _, ok := Verify(secret, Code(secret, nowStep+2), now); ok {
		t.Error("a code two steps away was accepted")
	}
	if _, ok := Verify(secret, "12345", now); ok {
		t.Error("a short code was accepted")
	}
}

func TestURIAndEncoding(t *testing.T) {
	secret := []byte("12345678901234567890")
	if got := Encode(secret); got != "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" {
		t.Errorf("encode: %s", got)
	}
	if u := URI("ARTEXXETRA", "a@example.com", secret); u == "" {
		t.Error("empty URI")
	}
}
