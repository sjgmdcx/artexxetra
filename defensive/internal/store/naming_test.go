package store

import "testing"

func TestNamedInIsWholeName(t *testing.T) {
	for _, c := range []struct {
		text, name string
		want       bool
	}{
		{"/a?u=http://x.example/b", "x.example", true},
		{"/a?u=x.example", "x.example", true},
		{"/a?u=http://ax.example/b", "x.example", false},
		{"/a?u=http://x.example.org/b", "x.example", false},
		{"/a?u=http://a.x.example/b", "x.example", false},
		{"/a?u=HTTP://X.EXAMPLE/B", "x.example", true},
		{"/a?u=http://ax.example/x.example", "x.example", true},
	} {
		if got := namedIn(c.text, c.name); got != c.want {
			t.Errorf("namedIn(%q, %q) = %v, want %v", c.text, c.name, got, c.want)
		}
	}
}
