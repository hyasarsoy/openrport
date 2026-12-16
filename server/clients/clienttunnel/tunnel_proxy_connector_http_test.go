package clienttunnel

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestStripSessionCookies(t *testing.T) {
	testCases := []struct {
		name   string
		header []string
		want   string
	}{
		{name: "no cookies"},
		{name: "only session cookies", header: []string{"token=secret; is_authenticated=true"}},
		{name: "mixed", header: []string{"a=1; token=secret; b=2"}, want: "a=1; b=2"},
		{name: "several headers", header: []string{"token=secret", "sid=abc"}, want: "sid=abc"},
		{name: "similar names are kept", header: []string{"token2=x; csrf_token=y"}, want: "token2=x; csrf_token=y"},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			for _, h := range tc.header {
				r.Header.Add("Cookie", h)
			}

			stripSessionCookies(r)

			assert.Equal(t, tc.want, r.Header.Get("Cookie"))
			assert.LessOrEqual(t, len(r.Header.Values("Cookie")), 1)
		})
	}
}
