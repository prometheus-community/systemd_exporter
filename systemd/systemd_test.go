// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package systemd

import (
	"context"
	"errors"
	"log/slog"
	"regexp"
	"slices"
	"testing"

	"github.com/coreos/go-systemd/v22/dbus"
	godbus "github.com/godbus/dbus/v5"
)

// fakeSliceConn answers Slice property lookups from a static map and records
// the units it was asked about.
type fakeSliceConn struct {
	slices  map[string]any
	queried []string
}

func (f *fakeSliceConn) GetUnitTypePropertyContext(_ context.Context, unit string, unitType string, propertyName string) (*dbus.Property, error) {
	f.queried = append(f.queried, unit+"/"+unitType+"/"+propertyName)
	slice, ok := f.slices[unit]
	if !ok {
		return nil, errors.New("no such unit")
	}
	return &dbus.Property{Name: propertyName, Value: godbus.MakeVariant(slice)}, nil
}

func newTestCollector(t *testing.T, sliceInclude, sliceExclude string) *Collector {
	t.Helper()
	include, err := compileSlicePattern(sliceInclude)
	if err != nil {
		t.Fatal(err)
	}
	exclude, err := compileSlicePattern(sliceExclude)
	if err != nil {
		t.Fatal(err)
	}
	return &Collector{
		ctx:                 context.Background(),
		logger:              slog.New(slog.DiscardHandler),
		sliceIncludePattern: include,
		sliceExcludePattern: exclude,
	}
}

func unitNames(units []dbus.UnitStatus) []string {
	names := make([]string, 0, len(units))
	for _, u := range units {
		names = append(names, u.Name)
	}
	return names
}

func TestFilterUnits(t *testing.T) {
	units := []dbus.UnitStatus{
		{Name: "a.service", LoadState: "loaded"},
		{Name: "b.service", LoadState: "loaded"},
		{Name: "c.service", LoadState: "not-found"},
		{Name: "d.device", LoadState: "loaded"},
	}
	c := newTestCollector(t, "", "")
	got := unitNames(c.filterUnits(units, regexp.MustCompile(`^(?:.+)$`), regexp.MustCompile(`^(?:.+\.device|b\.service)$`)))
	if want := []string{"a.service"}; !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestFilterUnitsBySlice(t *testing.T) {
	units := []dbus.UnitStatus{
		{Name: "ssh.service"},
		{Name: "getty@tty1.service"},
		{Name: "user@1000.service"},
		{Name: "session-1.scope"},
		{Name: "docker.socket"},
		{Name: "myapp.slice"},
		{Name: "backup.timer"},
		{Name: "multi-user.target"},
		{Name: "gone.service"},
		{Name: "odd.service"},
	}
	unitSlices := map[string]any{
		"ssh.service":        "system.slice",
		"getty@tty1.service": "system-getty.slice",
		"user@1000.service":  "user-1000.slice",
		"session-1.scope":    "user-1000.slice",
		"docker.socket":      "system.slice",
		"myapp.slice":        "-.slice",
		"odd.service":        42, // not a string
		// gone.service: lookup fails
	}

	cases := []struct {
		name    string
		include string
		exclude string
		want    []string
	}{
		{
			name: "no filters keeps everything",
			want: unitNames(units),
		},
		{
			name:    "include is anchored and exact",
			include: `system\.slice`,
			want:    []string{"ssh.service", "docker.socket"},
		},
		{
			name:    "include nested slices",
			include: `system(-.+)?\.slice`,
			want:    []string{"ssh.service", "getty@tty1.service", "docker.socket"},
		},
		{
			name:    "include alternation",
			include: `system\.slice|user-1000\.slice`,
			want:    []string{"ssh.service", "user@1000.service", "session-1.scope", "docker.socket"},
		},
		{
			name:    "include with empty alternative keeps units without a slice",
			include: `|-\.slice`,
			want:    []string{"myapp.slice", "backup.timer", "multi-user.target", "gone.service", "odd.service"},
		},
		{
			name:    "exclude keeps units without a slice",
			exclude: `system.*\.slice`,
			want:    []string{"user@1000.service", "session-1.scope", "myapp.slice", "backup.timer", "multi-user.target", "gone.service", "odd.service"},
		},
		{
			name:    "exclude wins over include",
			include: `.+\.slice`,
			exclude: `user-.+\.slice`,
			want:    []string{"ssh.service", "getty@tty1.service", "docker.socket", "myapp.slice"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := newTestCollector(t, tc.include, tc.exclude)
			conn := &fakeSliceConn{slices: unitSlices}
			got := unitNames(c.filterUnitsBySlice(conn, units))
			if !slices.Equal(got, tc.want) {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestFilterUnitsBySliceQueries(t *testing.T) {
	units := []dbus.UnitStatus{
		{Name: "ssh.service"},
		{Name: "backup.timer"},
		{Name: "docker.socket"},
	}
	unitSlices := map[string]any{"ssh.service": "system.slice", "docker.socket": "system.slice"}

	t.Run("no dbus calls when disabled", func(t *testing.T) {
		conn := &fakeSliceConn{slices: unitSlices}
		newTestCollector(t, "", "").filterUnitsBySlice(conn, units)
		if len(conn.queried) != 0 {
			t.Errorf("unexpected queries: %v", conn.queried)
		}
	})

	t.Run("one typed call per unit that can have a slice", func(t *testing.T) {
		conn := &fakeSliceConn{slices: unitSlices}
		newTestCollector(t, `system\.slice`, "").filterUnitsBySlice(conn, units)
		want := []string{"ssh.service/Service/Slice", "docker.socket/Socket/Slice"}
		if !slices.Equal(conn.queried, want) {
			t.Errorf("queried %v, want %v", conn.queried, want)
		}
	})
}

func TestCompileSlicePattern(t *testing.T) {
	if re, err := compileSlicePattern(""); re != nil || err != nil {
		t.Errorf("empty expression: got (%v, %v), want (nil, nil)", re, err)
	}
	if _, err := compileSlicePattern("("); err == nil {
		t.Error("invalid expression: expected error, got nil")
	}
	re, err := compileSlicePattern(`system\.slice`)
	if err != nil {
		t.Fatal(err)
	}
	if re.MatchString("system.slice.d") || !re.MatchString("system.slice") {
		t.Errorf("pattern %v is not anchored", re)
	}
}

func TestParseSystemdVersion(t *testing.T) {
	cases := []struct {
		name        string
		raw         string
		wantNum     float64
		wantVersion string
	}{
		{"plain quoted", `"255"`, 255, "255"},
		{"minor version", `"255.4"`, 255.4, "255.4"},
		{"distro suffix", `"255.4-1ubuntu8.6"`, 255.4, "255.4-1ubuntu8.6"},
		{"parenthesised full string", `"249 (249.11-0ubuntu3.12)"`, 249, "249 (249.11-0ubuntu3.12)"},
		{"unquoted", "252", 252, "252"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			num, version, err := parseSystemdVersion(tc.raw)
			if err != nil {
				t.Fatalf("parseSystemdVersion(%q) unexpected error: %v", tc.raw, err)
			}
			if num != tc.wantNum {
				t.Errorf("num = %v, want %v", num, tc.wantNum)
			}
			if version != tc.wantVersion {
				t.Errorf("version = %q, want %q", version, tc.wantVersion)
			}
		})
	}
}

func TestParseSystemdVersionErrors(t *testing.T) {
	// No 3+ digit version number to parse -> error rather than a bogus 0 metric.
	for _, raw := range []string{`""`, `"unknown"`, "", "v42"} {
		t.Run(raw, func(t *testing.T) {
			if _, _, err := parseSystemdVersion(raw); err == nil {
				t.Errorf("parseSystemdVersion(%q) expected error, got nil", raw)
			}
		})
	}
}
