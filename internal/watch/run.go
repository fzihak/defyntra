package watch

import (
	"context"
	"errors"
	"fmt"
	"log"
	"path/filepath"
	"strings"
	"time"

	"github.com/fzihak/defyntra/internal/config"
	"github.com/fzihak/defyntra/internal/fsx"
	"github.com/fzihak/defyntra/internal/instant"
	"github.com/fzihak/defyntra/internal/notify"
	"github.com/fzihak/defyntra/internal/offsite"
)

const (
	settle     = time.Second      // lets a burst of changes finish
	programGap = 30 * time.Second // between two incidents about programs
	changeGap  = 15 * time.Second // between an incident and the next early check, against floods of alerts
	maxWaiting = 5000             // caught files kept while checks fail
)

// health is what the running watcher tells "defyntra status".
type health struct {
	Checked  time.Time `json:"checked"`
	Files    string    `json:"files"` // empty means working
	Programs string    `json:"programs"`
}

func healthPath(c *config.Config) string { return filepath.Join(c.StateDir, "watching.json") }

// Health describes the watcher service in one line.
func Health(c *config.Config, now time.Time) string {
	var h health
	if err := fsx.ReadJSON(healthPath(c), &h); err != nil || h.Checked.IsZero() {
		return "NOT RUNNING. Run: systemctl enable --now defyntra"
	}
	if age := now.Sub(h.Checked); age > 5*c.Interval()+2*time.Minute {
		return "NOT RUNNING since " + h.Checked.Format("2006-01-02 15:04:05 MST")
	}
	s := []string{fmt.Sprintf("full check every %v", c.Interval())}
	for _, x := range []struct{ name, problem string }{{"file changes", h.Files}, {"programs", h.Programs}} {
		if x.problem == "" {
			s = append(s, x.name+" at once")
		} else {
			s = append(s, "WARNING: "+x.name+" not at once ("+x.problem+")")
		}
	}
	return strings.Join(s, ", ")
}

// Run checks the site until ctx ends. Problems are reported, never fatal.
func (w *Watcher) Run(ctx context.Context) error {
	defer func() {
		if w.files != nil {
			w.files.Close()
		}
		if w.programs != nil {
			w.programs.Close()
		}
	}()
	regular := time.NewTicker(w.c.Interval())
	defer regular.Stop()
	early := time.NewTimer(time.Hour)
	early.Stop()
	soon := time.NewTimer(time.Hour)
	soon.Stop()
	var checkSet, programSet bool
	var lastPrograms time.Time

	w.connect()
	w.tick(ctx)
	for {
		var changed, started chan struct{}
		if w.files != nil {
			changed = w.files.Changed
		}
		if w.programs != nil {
			started = w.programs.Started
		}
		select {
		case <-ctx.Done():
			return nil
		case <-changed:
			if !checkSet {
				// A flood of changes must not keep the server busy: at most about a tenth of the time.
				early.Reset(max(settle, 10*w.fullTime, changeGap-time.Since(w.lastInc)))
				checkSet = true
			}
			continue
		case <-started:
			if !programSet {
				soon.Reset(max(settle, programGap-time.Since(lastPrograms)))
				programSet = true
			}
			continue
		case <-soon.C:
			programSet, lastPrograms = false, time.Now()
			w.report(ctx)
			w.alerts(ctx)
			continue
		case <-early.C:
			checkSet = false
			w.connect()
		case <-regular.C:
			w.connect()
		}
		if !w.tick(ctx) && !checkSet {
			early.Reset(5 * time.Second) // busy with a deploy or rewind
			checkSet = true
		}
	}
}

// connect starts instant watching, or restarts it when it stopped working.
func (w *Watcher) connect() {
	if w.files != nil && w.files.Stale() {
		w.caught = append(w.caught, w.files.Take()...)
		w.files.Close()
		w.files = nil
	}
	if w.files == nil {
		f, err := instant.WatchFiles(w.c.Site, w.c.ContentDirs, w.st)
		w.files = f
		w.note(&w.health.Files, err)
	}
	if w.programs == nil {
		p, err := instant.WatchPrograms(w.c.FreezeUnits, w.c.AllowedPrograms)
		w.programs = p
		w.note(&w.health.Programs, err)
	}
}

func (w *Watcher) note(field *string, err error) {
	s := ""
	if err != nil {
		s = err.Error()
	}
	if s != *field && s != "" {
		log.Print("instant watching is limited, full checks continue: ", s)
	}
	*field = s
}

// report turns started programs into an incident.
func (w *Watcher) report(ctx context.Context) {
	if w.programs == nil {
		return
	}
	list, missed, err := w.programs.Take()
	if err != nil {
		w.note(&w.health.Programs, err)
		w.programs.Close()
		w.programs = nil // the next regular check connects again
	}
	now := time.Now()
	for k, t := range w.started {
		if now.Sub(t) > time.Hour {
			delete(w.started, k)
		}
	}
	inc := &Incident{Time: now.UTC()}
	repeated := 0
	for _, p := range list {
		if _, ok := w.started[p.Key()]; ok {
			repeated++
			continue
		}
		if len(w.started) < 10_000 {
			w.started[p.Key()] = now
		}
		inc.Findings = append(inc.Findings, Finding{Level: p.Level, Why: p.Why, Program: &p})
	}
	if missed > 0 {
		log.Printf("%d process event(s) were not recorded", missed)
		inc.Note = fmt.Sprintf("%d more process event(s) could not be recorded", missed)
	}
	if len(inc.Findings) == 0 {
		return
	}
	highFirst(inc.Findings)
	if err := add(w.c, inc); err != nil {
		log.Print("incident not saved: ", err)
		// The alert must still go out.
		if notify.Enabled(w.c.Telegram) {
			if err := notify.Send(ctx, w.c.Telegram, inc.Text(10)); err != nil {
				log.Print("alert not sent: ", err)
			}
		}
	}
	if repeated > 0 {
		log.Printf("%d repeated program start(s) not listed again", repeated)
	}
	log.Print(inc.Text(20))
}

// tick does one full check. It returns false when another command is busy.
func (w *Watcher) tick(ctx context.Context) bool {
	unlock, err := w.c.Lock()
	if errors.Is(err, fsx.ErrLocked) {
		return false // a deploy or rewind is running; the next check sees its result
	}
	var inc *Incident
	if err == nil {
		if w.files != nil {
			w.caught = append(w.caught, w.files.Take()...)
		}
		if n := len(w.caught); n > maxWaiting {
			w.caught = w.caught[:maxWaiting] // the first ones tell most
		}
		began := time.Now()
		inc, err = w.Check()
		w.fullTime = time.Since(began)
		// Independent of the site: neither may hide the other.
		if time.Since(w.serverAt) > w.c.Interval()-time.Second {
			w.serverAt = time.Now()
			found, serr := w.CheckServer(false)
			if found != nil {
				log.Print(found.Text(20))
			}
			err = errors.Join(err, serr)
		}
		unlock()
	}
	if err != nil {
		log.Printf("check failed: %v", err)
		// An attacker may try to blind the watcher, so failing is itself an alert.
		if w.fails != err.Error() && notify.Enabled(w.c.Telegram) {
			if serr := notify.Send(ctx, w.c.Telegram, "Defyntra could not check the site: "+err.Error()); serr != nil {
				log.Printf("alert not sent: %v", serr)
				return true
			}
		}
		w.fails = err.Error()
	} else {
		w.fails = ""
		w.health.Checked = time.Now().UTC()
		if err := fsx.WriteJSON(healthPath(w.c), w.health); err != nil {
			log.Print(err)
		}
	}
	if inc != nil {
		w.lastInc = time.Now()
		log.Print(inc.Text(20))
	}
	if s := offsite.Overdue(w.c, time.Now()); s == "" {
		w.late = time.Time{}
	} else if time.Since(w.late) > 24*time.Hour {
		log.Print("BACKUP: ", s)
		var err error
		if notify.Enabled(w.c.Telegram) {
			err = notify.Send(ctx, w.c.Telegram, "Defyntra backup problem: "+s)
		}
		if err != nil {
			log.Printf("alert not sent, will retry: %v", err)
		} else {
			w.late = time.Now()
		}
	}
	w.alerts(ctx)
	return true
}

// alerts sends every incident that has not been sent yet.
func (w *Watcher) alerts(ctx context.Context) {
	if !notify.Enabled(w.c.Telegram) {
		return
	}
	all, err := Incidents(w.c)
	if err != nil {
		log.Print(err)
		return
	}
	for _, i := range all { // includes alerts that failed earlier
		if i.Alerted {
			continue
		}
		if err := notify.Send(ctx, w.c.Telegram, i.Text(10)); err != nil {
			log.Printf("alert not sent, will retry: %v", err)
			return
		}
		i.Alerted = true
		if err := save(w.c, i); err != nil {
			log.Print(err)
			return
		}
	}
}
