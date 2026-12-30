package weblog

import "testing"

// All of this is made up.

func TestBodyShapeKeepsOnlyKnownShapes(t *testing.T) {
	cases := map[string]string{
		"json-escape":               "json-escape",
		"json-escape,multipart-odd": "json-escape,multipart-odd",
		"free text; drop table":     "",
		"json-escape,<script>":      "json-escape",
	}
	for in, want := range cases {
		if got := bodyShape(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}
