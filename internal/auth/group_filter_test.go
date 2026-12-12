package auth

import "testing"

func TestGroupFilterPrefix(t *testing.T) {
	filter, err := NewGroupFilter("prefix", "CMS-")
	if err != nil {
		t.Fatalf("NewGroupFilter: %v", err)
	}
	got := filter.Apply([]string{"CMS-Admins", "Other", "CMS-Prod"})
	if len(got) != 2 || got[0] != "CMS-Admins" || got[1] != "CMS-Prod" {
		t.Errorf("Apply = %v", got)
	}
}

func TestGroupFilterRegexp(t *testing.T) {
	filter, err := NewGroupFilter("regexp", `^CMS-(Admins|Prod)$`)
	if err != nil {
		t.Fatalf("NewGroupFilter: %v", err)
	}
	got := filter.Apply([]string{"CMS-Admins", "CMS-Prod", "CMS-Dev", "Other"})
	if len(got) != 2 || got[0] != "CMS-Admins" || got[1] != "CMS-Prod" {
		t.Errorf("Apply = %v", got)
	}
}

func TestGroupFilterValidation(t *testing.T) {
	if _, err := NewGroupFilter("regexp", "["); err == nil {
		t.Error("invalid regexp accepted")
	}
	if _, err := NewGroupFilter("prefix", ""); err == nil {
		t.Error("empty prefix accepted")
	}
	if _, err := NewGroupFilter("unknown", "x"); err == nil {
		t.Error("unknown filter type accepted")
	}
}
