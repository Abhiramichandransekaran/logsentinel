package canon

import (
	"testing"
	"time"
)

func TestCanonicalIsOrderAndWhitespaceInvariant(t *testing.T) {
	a := `{"b":1,"a":{"y":[1,2,{"k":"v"}],"x":true},"c":null}`
	b := "{ \"c\" : null,\n \"a\": {\"x\":true, \"y\":[1, 2, {\"k\":\"v\"}]}, \"b\": 1.0 }"
	ca, err := JSON([]byte(a))
	if err != nil {
		t.Fatal(err)
	}
	cb, err := JSON([]byte(b))
	if err != nil {
		t.Fatal(err)
	}
	want := `{"a":{"x":true,"y":[1,2,{"k":"v"}]},"b":1,"c":null}`
	if ca != want || cb != want {
		t.Fatalf("got\n%s\n%s", ca, cb)
	}
}

func TestCanonicalRejectsAmbiguity(t *testing.T) {
	for _, bad := range []string{`{"a":1,"a":2}`, `{"a":1} {"b":2}`, `{"a":`, `[1e999]`} {
		if _, err := JSON([]byte(bad)); err == nil {
			t.Errorf("expected error for %s", bad)
		}
	}
}

func TestNoHTMLEscapingAndUnicode(t *testing.T) {
	got, err := JSON([]byte(`{"q":"<script>&é"}`))
	if err != nil {
		t.Fatal(err)
	}
	if got != `{"q":"<script>&é"}` {
		t.Fatalf("got %s", got)
	}
}

func TestTimeIsUTCMicroseconds(t *testing.T) {
	loc := time.FixedZone("IST", 5*3600+1800)
	tm := time.Date(2026, 11, 28, 14, 16, 0, 123456789, loc)
	if got := Time(tm); got != "2026-11-28T08:46:00.123456Z" {
		t.Fatalf("got %s", got)
	}
}
