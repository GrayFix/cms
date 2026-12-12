package repository

import (
	"reflect"
	"testing"
)

func TestNormalizeDomainGroupNames(t *testing.T) {
	got := normalizeDomainGroupNames([]string{
		" Domain Users ",
		"",
		"Domain Users",
		"cms-platform-admin",
		"   ",
	})
	want := []string{"Domain Users", "cms-platform-admin"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("normalizeDomainGroupNames = %v, want %v", got, want)
	}
}
