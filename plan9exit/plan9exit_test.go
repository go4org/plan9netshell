// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package plan9exit

import "testing"

func TestCode(t *testing.T) {
	tests := []struct {
		msg  string
		want int
	}{
		{"", 0},
		{"''", 0},
		{"rc 1234: ", 0},
		{"rc 1234: 3", 3},
		{"'rc 153: 7'", 7},
		{"rc 1234: 255", 255},
		{"rc 1234: 256", 1},
		{"rc 1234: 0", 1},
		{"rc 1234: false", 1},
		{"'rc 153: it''s bad'", 1},
		{"8.out 77: sys: trap: fault read addr=0x0 pc=0x1020", 1},
		{"no prefix", 1},
		{"7", 7},
	}
	for _, tt := range tests {
		if got := Code(tt.msg); got != tt.want {
			t.Errorf("Code(%q) = %d; want %d", tt.msg, got, tt.want)
		}
	}
}
