package cache

import (
	"testing"
	"time"
)

func TestCacheRoundTrip(t *testing.T) {
	c, err := New(t.TempDir(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := c.Get("k"); ok {
		t.Fatal("empty cache returned a hit")
	}
	if err := c.Put("k", []byte("body")); err != nil {
		t.Fatal(err)
	}
	got, ok := c.Get("k")
	if !ok || string(got) != "body" {
		t.Fatalf("Get = %q, %v; want body, true", got, ok)
	}
	if err := c.Put("k", []byte("new")); err != nil {
		t.Fatal(err)
	}
	if got, _ := c.Get("k"); string(got) != "new" {
		t.Fatalf("overwrite: got %q", got)
	}
}

func TestCacheExpiry(t *testing.T) {
	c, err := New(t.TempDir(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Put("k", []byte("v")); err != nil {
		t.Fatal(err)
	}
	c.now = func() time.Time { return time.Now().Add(2 * time.Minute) }
	if _, ok := c.Get("k"); ok {
		t.Fatal("expired entry returned a hit")
	}
}
