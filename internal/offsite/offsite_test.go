package offsite

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/fzihak/defyntra/internal/config"
)

// secretDir needs parents that only root can change.
func secretDir(t *testing.T) string {
	t.Helper()
	if os.Getuid() != 0 {
		if os.Getenv("DEFYNTRA_REQUIRE_ROOT") != "" {
			t.Fatal("these tests must run as root here")
		}
		t.Skip("needs root")
	}
	d, err := os.MkdirTemp("/var/lib", "defyntra-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}

func TestCheckAppendOnly(t *testing.T) {
	const pass = "test-only-password"
	config, deletion := 200, 403
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, p, _ := r.BasicAuth(); p != pass {
			w.WriteHeader(401)
		} else if r.Method == http.MethodDelete {
			w.WriteHeader(deletion)
		} else {
			w.WriteHeader(config)
		}
	}))
	defer srv.Close()
	r := Repo{RepositoryFile: secretDir(t) + "/repo"}
	set := func(s string) {
		if err := os.WriteFile(r.RepositoryFile, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	good := "rest:http://u:" + pass + "@" + strings.TrimPrefix(srv.URL, "http://") + "/u"
	check := func(name string, ok bool) {
		t.Helper()
		err := r.CheckAppendOnly(context.Background())
		if (err == nil) != ok {
			t.Fatalf("%s: %v", name, err)
		}
		if err != nil && strings.Contains(err.Error(), pass) {
			t.Fatalf("%s: the error leaks the password: %v", name, err)
		}
	}
	set(good)
	check("append-only", true)
	for _, code := range []int{200, 204, 404, 401, 405, 500} {
		deletion = code
		check("deletion allowed or unclear", false)
	}
	deletion, config = 403, 403
	check("no access at all", false)
	config = 200
	for _, s := range []string{strings.Replace(good, pass, "wrong", 1), strings.Replace(good, "127.0.0.1", "192.0.2.1", 1), "sftp:u:" + pass + "@host:/x", "/srv/local", "rest:https://u:" + pass + "@/x", good + "\nsecond", ""} {
		set(s)
		check(s, false)
	}
	set(good)
	os.Chmod(r.RepositoryFile, 0o644)
	check("readable by others", false)
	os.Chmod(r.RepositoryFile, 0o600)
	srv.Close()
	check("server down", false)
}

func TestOverdue(t *testing.T) {
	c := &config.Config{StateDir: t.TempDir()}
	now := time.Now()
	if Overdue(c, now) != "" {
		t.Fatal("complains although backups are not set up")
	}
	c.Backup.Confirmed = true
	if Overdue(c, now) == "" {
		t.Fatal("silent although there never was a backup")
	}
	put := func(age time.Duration) {
		s := `{"last_success":"` + now.Add(-age).Format(time.RFC3339) + `"}`
		if err := os.WriteFile(resultPath(c), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for age, want := range map[time.Duration]bool{time.Hour: false, 23 * time.Hour: false, 25 * time.Hour: true, -48 * time.Hour: true} {
		put(age)
		if got := Overdue(c, now) != ""; got != want {
			t.Fatalf("age %v: overdue %v", age, got)
		}
	}
	os.WriteFile(resultPath(c), []byte("{"), 0o600)
	if Overdue(c, now) == "" {
		t.Fatal("silent about a damaged state file")
	}
}
