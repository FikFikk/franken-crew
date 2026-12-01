package wabridge

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/FikFikk/franken-crew/internal/incident"
	"github.com/FikFikk/franken-crew/internal/reflex"
	"go.mau.fi/whatsmeow/types"
)

// fakeClock adalah jam yang bisa dimajukan manual agar batas waktu poll bisa diuji tanpa menunggu.
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = t
}

// newTextsSince mengembalikan pesan teks yang terkirim setelah indeks `from`.
func newTextsSince(m *mockMessenger, from int) []string {
	var out []string
	for _, r := range m.Texts()[from:] {
		out = append(out, r.Text)
	}
	return out
}

type expiryHarness struct {
	store     *incident.Store
	eng       *reflex.Engine
	messenger *mockMessenger
	bridge    *Bridge
	clock     *fakeClock
	start     time.Time
	adminJID  types.JID
	stopSrv   func()
}

func newExpiryHarness(t *testing.T) *expiryHarness {
	t.Helper()
	store, _, eng, minter, _, ts := setupSentinelHarness(t)
	messenger := newMockMessenger()
	sentinelClient, err := NewSentinelClient(ts.URL, "bridge-test-token")
	if err != nil {
		t.Fatalf("NewSentinelClient: %v", err)
	}
	t.Cleanup(func() { _ = sentinelClient.Close() })

	start := time.Date(2026, 11, 28, 3, 0, 0, 0, time.UTC)
	clock := &fakeClock{now: start}
	adminPhone := "628777888999"
	bridge, err := New(Config{
		NodeName:       "pi-exp",
		AdminAllowlist: []string{adminPhone},
		Minter:         minter,
		Sentinel:       sentinelClient,
		Messenger:      messenger,
		Clock:          clock.Now,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return &expiryHarness{
		store: store, eng: eng, messenger: messenger, bridge: bridge, clock: clock, start: start,
		adminJID: types.NewJID(adminPhone, types.DefaultUserServer), stopSrv: ts.Close,
	}
}

// openPoll membuat insiden dengan plan tervalidasi dan mengirim poll; insiden berpindah ke WAITING_APPROVAL.
func (h *expiryHarness) openPoll(t *testing.T, incID string) *PendingPoll {
	t.Helper()
	ctx := context.Background()
	if err := h.store.CreateIncident(ctx, &incident.Incident{
		ID: incID, Node: "pi-exp", Cgroup: "/franken.slice/haunted-api.service", Severity: "P2", State: incident.StateDetected,
	}); err != nil {
		t.Fatalf("CreateIncident: %v", err)
	}
	planHash := submitTwoOptionTestPlan(t, ctx, h.store, h.bridge.cfg.Sentinel, incID)
	poll, err := h.bridge.SendApprovalPoll(ctx, PollRequest{IncidentID: incID, PlanHash: planHash, Cgroup: "/franken.slice/haunted-api.service"})
	if err != nil {
		t.Fatalf("SendApprovalPoll: %v", err)
	}
	if st := h.state(t, incID); st != incident.StateWaitingApproval {
		t.Fatalf("expected WAITING_APPROVAL after poll, got %s", st)
	}
	return poll
}

func (h *expiryHarness) state(t *testing.T, incID string) incident.State {
	t.Helper()
	inc, err := h.store.GetIncident(context.Background(), incID)
	if err != nil {
		t.Fatalf("GetIncident: %v", err)
	}
	return inc.State
}

func (h *expiryHarness) checkAt(offset time.Duration) {
	h.clock.Set(h.start.Add(offset))
	h.bridge.CheckPollDeadlinesOnce(context.Background())
}

func TestBridge_PollExpiry_RemindsOnceThenMarksIncidentExpired(t *testing.T) {
	h := newExpiryHarness(t)
	ctx := context.Background()
	incID := "INC-EXP-01"

	// Refleks L1 aktif selama poll menunggu: harus tetap utuh setelah poll kedaluwarsa
	poll := h.openPoll(t, incID)
	act, err := h.eng.ApplyAdmissionClose(ctx, reflex.AdmissionRequest{IncidentID: incID, App: "haunted-api", TTLSeconds: 900})
	if err != nil {
		t.Fatalf("ApplyAdmissionClose: %v", err)
	}
	base := len(h.messenger.Texts())

	h.checkAt(4 * time.Minute)
	if got := newTextsSince(h.messenger, base); len(got) != 0 {
		t.Fatalf("no message expected before half the poll window, got %q", got)
	}

	h.checkAt(5 * time.Minute)
	got := newTextsSince(h.messenger, base)
	if len(got) != 1 || !strings.Contains(got[0], "Reminder") || !strings.Contains(got[0], poll.ShortCode) || !strings.Contains(got[0], "03:10 UTC") {
		t.Fatalf("expected one reminder at +5 min naming the poll and its 03:10 deadline, got %q", got)
	}
	h.checkAt(7 * time.Minute)
	if got := newTextsSince(h.messenger, base); len(got) != 1 {
		t.Fatalf("reminder must be sent only once, got %q", got)
	}
	if st := h.state(t, incID); st != incident.StateWaitingApproval {
		t.Fatalf("incident must stay WAITING_APPROVAL before expiry, got %s", st)
	}

	h.checkAt(10 * time.Minute)
	if st := h.state(t, incID); st != incident.StateExpired {
		t.Fatalf("expected EXPIRED at +10 min, got %s", st)
	}
	got = newTextsSince(h.messenger, base)
	if len(got) != 2 || !strings.Contains(got[1], "Incident marked EXPIRED") || !strings.Contains(got[1], "no L2 action was run") || !strings.Contains(got[1], "10 min") {
		t.Fatalf("expected one expiry notice after the reminder, got %q", got)
	}
	if !poll.Resolved || !poll.Expired {
		t.Fatalf("poll must be closed as expired, got resolved=%v expired=%v", poll.Resolved, poll.Expired)
	}

	// Penunggu (wa_await_decision) langsung menerima EXPIRED tanpa token
	dec, err := h.bridge.AwaitDecision(ctx, poll.ApprovalID, 2*time.Second)
	if err != nil || dec.Status != "EXPIRED" || dec.Token != "" || len(dec.StepTokens) != 0 {
		t.Fatalf("expected EXPIRED decision without tokens, got %+v (err=%v)", dec, err)
	}

	// Refleks L1 tidak disentuh oleh kedaluwarsa poll; ia menunggu TTL-nya sendiri
	rfx, err := h.store.GetReflexAction(ctx, act.ID)
	if err != nil {
		t.Fatalf("GetReflexAction: %v", err)
	}
	if rfx.Status != "APPLIED" {
		t.Fatalf("L1 reflex must stay APPLIED until its TTL, got %s", rfx.Status)
	}

	// Pengecekan berikutnya idempoten
	h.checkAt(11 * time.Minute)
	if got := newTextsSince(h.messenger, base); len(got) != 2 {
		t.Fatalf("expiry must be handled once, got %q", got)
	}

	// Suara terlambat ditolak, tidak mencetak token, dan insiden tetap EXPIRED
	polls := h.messenger.Polls()
	sent := polls[len(polls)-1]
	h.messenger.setVoteSelection("VOTE-LATE", sent.Options[0])
	h.bridge.HandleWhatsAppEvent(ctx, makePollVoteEvent("VOTE-LATE", sent.ID, h.adminJID, types.EmptyJID))
	got = newTextsSince(h.messenger, base)
	if len(got) != 3 || !strings.Contains(got[2], "not counted") {
		t.Fatalf("expected a late-vote reply, got %q", got)
	}
	if dec, _ := h.bridge.AwaitDecision(ctx, poll.ApprovalID, time.Second); dec.Status != "EXPIRED" || dec.Token != "" {
		t.Fatalf("late vote must not change the EXPIRED decision, got %+v", dec)
	}
	if st := h.state(t, incID); st != incident.StateExpired {
		t.Fatalf("late vote must not reopen the incident, got %s", st)
	}
}

func TestBridge_PollExpiry_LateVoteClosesPollImmediately(t *testing.T) {
	h := newExpiryHarness(t)
	poll := h.openPoll(t, "INC-EXP-02")
	base := len(h.messenger.Texts())

	// Suara masuk setelah batas waktu sebelum pengecekan berkala berjalan: poll ditutup saat itu juga
	h.clock.Set(h.start.Add(10*time.Minute + time.Second))
	polls := h.messenger.Polls()
	sent := polls[len(polls)-1]
	h.messenger.setVoteSelection("VOTE-LATE-2", sent.Options[1])
	h.bridge.HandleWhatsAppEvent(context.Background(), makePollVoteEvent("VOTE-LATE-2", sent.ID, h.adminJID, types.EmptyJID))

	if st := h.state(t, "INC-EXP-02"); st != incident.StateExpired {
		t.Fatalf("expected EXPIRED after a late vote, got %s", st)
	}
	got := newTextsSince(h.messenger, base)
	if len(got) != 1 || !strings.Contains(got[0], "Incident marked EXPIRED") {
		t.Fatalf("expected exactly one expiry notice, got %q", got)
	}
	if dec, _ := h.bridge.AwaitDecision(context.Background(), poll.ApprovalID, time.Second); dec.Status != "EXPIRED" || dec.Token != "" {
		t.Fatalf("late vote must not mint a token, got %+v", dec)
	}
}

func TestBridge_PollExpiry_LeavesClosedIncidentAlone(t *testing.T) {
	h := newExpiryHarness(t)
	ctx := context.Background()
	poll := h.openPoll(t, "INC-EXP-03")
	if err := h.store.TransitionState(ctx, "INC-EXP-03", incident.StateEscalated, "sentinel", "verification failed"); err != nil {
		t.Fatalf("TransitionState: %v", err)
	}
	base := len(h.messenger.Texts())

	h.checkAt(10 * time.Minute)
	if st := h.state(t, "INC-EXP-03"); st != incident.StateEscalated {
		t.Fatalf("a closed incident must keep its state, got %s", st)
	}
	if got := newTextsSince(h.messenger, base); len(got) != 0 {
		t.Fatalf("no expiry notice expected for a closed incident, got %q", got)
	}
	if !poll.Resolved || !poll.Expired {
		t.Fatalf("poll must still be closed, got resolved=%v expired=%v", poll.Resolved, poll.Expired)
	}
}

func TestBridge_AwaitDecisionTimeoutKeepsLivePollOpen(t *testing.T) {
	h := newExpiryHarness(t)
	ctx := context.Background()
	poll := h.openPoll(t, "INC-EXP-04")

	// Waktu tunggu pemanggil habis jauh sebelum poll kedaluwarsa: PENDING, poll tetap terbuka
	dec, err := h.bridge.AwaitDecision(ctx, poll.ApprovalID, 10*time.Millisecond)
	if err != nil || dec.Status != "PENDING" || dec.Token != "" {
		t.Fatalf("expected PENDING without a token, got %+v (err=%v)", dec, err)
	}
	if poll.Resolved {
		t.Fatalf("a short wait must not close a live poll")
	}

	// Suara yang masuk sesudahnya tetap dihitung
	polls := h.messenger.Polls()
	sent := polls[len(polls)-1]
	h.messenger.setVoteSelection("VOTE-OK", sent.Options[0])
	h.bridge.HandleWhatsAppEvent(ctx, makePollVoteEvent("VOTE-OK", sent.ID, h.adminJID, types.EmptyJID))
	dec, err = h.bridge.AwaitDecision(ctx, poll.ApprovalID, 2*time.Second)
	if err != nil || dec.Status != "GRANTED" || dec.OptionID != "A" || len(dec.StepTokens) != 1 {
		t.Fatalf("expected the later vote to be GRANTED for option A, got %+v (err=%v)", dec, err)
	}

	// Poll yang sudah diputuskan lewat suara tidak pernah ditandai kedaluwarsa
	h.checkAt(10 * time.Minute)
	if poll.Expired {
		t.Fatalf("a voted poll must not be expired")
	}
}

func TestBridge_PollExpiry_RetriesThenGivesUpWhenSentinelIsDown(t *testing.T) {
	h := newExpiryHarness(t)
	poll := h.openPoll(t, "INC-EXP-05")
	base := len(h.messenger.Texts())
	h.stopSrv()

	h.checkAt(10 * time.Minute)
	if !poll.Expired || poll.expiryDone || poll.expiryAttempts != 1 {
		t.Fatalf("expected a pending retry after the first failure, got expired=%v done=%v attempts=%d", poll.Expired, poll.expiryDone, poll.expiryAttempts)
	}
	if got := newTextsSince(h.messenger, base); len(got) != 0 {
		t.Fatalf("no notice expected while retrying, got %q", got)
	}

	// Lompat ke percobaan terakhir agar tes tidak perlu 40 kali panggilan ke Sentinel yang mati
	h.bridge.mu.Lock()
	poll.expiryAttempts = maxPollExpiryAttempts - 1
	h.bridge.mu.Unlock()
	h.checkAt(10*time.Minute + pollDeadlineInterval)
	got := newTextsSince(h.messenger, base)
	if !poll.expiryDone || len(got) != 1 || !strings.Contains(got[0], "Sentinel could not be updated") || !strings.Contains(got[0], "no L2 action was run") {
		t.Fatalf("expected one give-up notice, got done=%v texts=%q", poll.expiryDone, got)
	}
}
