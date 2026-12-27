package db

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"wol/internal/config"
	"wol/internal/model"
)

func newStore(t *testing.T) *Store {
	t.Helper()
	cfg := &config.Config{
		DBPath:          filepath.Join(t.TempDir(), "wol.json"),
		DefaultAdmin:    "admin",
		DefaultPassword: "admin123",
	}
	s, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestDummyHashIsValidBcrypt(t *testing.T) {
	err := bcrypt.CompareHashAndPassword([]byte(DummyHash), []byte("wrong-password"))
	if !errors.Is(err, bcrypt.ErrMismatchedHashAndPassword) {
		t.Fatalf("DummyHash invalid: %v", err)
	}
}

func TestOpenAndTokenVersion(t *testing.T) {
	s := newStore(t)
	if !s.DefaultAdminCreated() {
		t.Fatal("expected default admin to be created")
	}
	admins := s.ListAdmins()
	if len(admins) != 1 || admins[0].Username != "admin" {
		t.Fatalf("unexpected admins: %+v", admins)
	}
	if !s.VerifyAdminToken(admins[0].ID, 1) || s.VerifyAdminToken(admins[0].ID, 2) {
		t.Fatal("expected initial token version 1")
	}
	if _, version, err := s.Authenticate("admin", "admin123"); err != nil || version != 1 {
		t.Fatalf("authenticate failed: version=%d err=%v", version, err)
	}
	if _, _, err := s.Authenticate("nobody", "admin123"); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("expected ErrAuthFailed, got %v", err)
	}

	revoked, err := s.RevokeAdminToken(admins[0].ID, 1)
	if err != nil || !revoked {
		t.Fatalf("RevokeAdminToken(id, 1) = %v, %v; want true, nil", revoked, err)
	}
	if s.VerifyAdminToken(admins[0].ID, 1) || !s.VerifyAdminToken(admins[0].ID, 2) {
		t.Fatal("token version bump did not invalidate old token")
	}
	// 已失效版本再次退出不得继续递增，也不能影响当前会话。
	if revoked, err := s.RevokeAdminToken(admins[0].ID, 1); err != nil || revoked {
		t.Fatalf("stale RevokeAdminToken = %v, %v; want false, nil", revoked, err)
	}
	if !s.VerifyAdminToken(admins[0].ID, 2) {
		t.Fatal("stale revoke changed current token version")
	}
	if revoked, err := s.RevokeAdminToken(9999, 1); err != nil || revoked {
		t.Fatalf("missing admin RevokeAdminToken = %v, %v; want false, nil", revoked, err)
	}
	if err := s.ChangePassword(admins[0].ID, "admin123", "newpass123"); err != nil {
		t.Fatal(err)
	}
	if s.VerifyAdminToken(admins[0].ID, 2) {
		t.Fatal("password change did not invalidate token")
	}
}

func TestDeleteAdminAtomicLastProtection(t *testing.T) {
	s := newStore(t)
	if err := s.DeleteAdmin(1); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("expected ErrLastAdmin, got %v", err)
	}
	for i := 2; i <= 4; i++ {
		if err := s.CreateAdmin("admin"+string(rune('0'+i)), "pass1234"); err != nil {
			t.Fatal(err)
		}
	}
	var wg sync.WaitGroup
	var lastErrCount int
	var mu sync.Mutex
	for i := int64(1); i <= 4; i++ {
		wg.Add(1)
		go func(id int64) {
			defer wg.Done()
			if err := s.DeleteAdmin(id); errors.Is(err, ErrLastAdmin) {
				mu.Lock()
				lastErrCount++
				mu.Unlock()
			}
		}(i)
	}
	wg.Wait()
	admins := s.ListAdmins()
	if len(admins) != 1 {
		t.Fatalf("expected exactly 1 admin to remain, got %d", len(admins))
	}
	if lastErrCount != 1 {
		t.Fatalf("expected 1 ErrLastAdmin, got %d", lastErrCount)
	}
}

func TestDeviceMACNormalizationAndUniqueness(t *testing.T) {
	s := newStore(t)
	d := &model.Device{Name: "PC", MAC: "aa-bb-cc-dd-ee-ff"}
	id, err := s.CreateDevice(d)
	if err != nil {
		t.Fatal(err)
	}
	if d.MAC != "AA:BB:CC:DD:EE:FF" {
		t.Fatalf("MAC not normalized: %s", d.MAC)
	}
	dup := &model.Device{Name: "Dup", MAC: "AA:BB:CC:DD:EE:FF"}
	if _, err := s.CreateDevice(dup); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("expected ErrDuplicate, got %v", err)
	}
	d2 := &model.Device{ID: id, Name: "PC2", MAC: "11:22:33:44:55:66"}
	if err := s.UpdateDevice(d2); err != nil {
		t.Fatal(err)
	}
	if d2.MAC != "11:22:33:44:55:66" {
		t.Fatalf("updated MAC = %s", d2.MAC)
	}
}

func TestBatchCreateDevices(t *testing.T) {
	s := newStore(t)
	items := []model.Device{
		{Name: "A", MAC: "aa-bb-cc-dd-ee-01"},
		{Name: "B", MAC: "AA:BB:CC:DD:EE:01"}, // 重复
		{Name: "C", MAC: "invalid"},           // 非法
		{Name: "D", MAC: "aa:bb:cc:dd:ee:02"},
	}
	created, err := s.CreateDevices(items)
	if err != nil {
		t.Fatal(err)
	}
	if len(created) != 2 {
		t.Fatalf("created %d devices, want 2", len(created))
	}
	devs := s.ListDevices()
	if len(devs) != 2 {
		t.Fatalf("stored %d devices, want 2", len(devs))
	}
}

func TestSaveFailureRollsBackMemory(t *testing.T) {
	s := newStore(t)
	if _, err := s.CreateDevice(&model.Device{Name: "PC", MAC: "AA:BB:CC:DD:EE:FF"}); err != nil {
		t.Fatal(err)
	}
	// 令落盘目标不可达，注入写失败。
	s.path = filepath.Join(t.TempDir(), "missing-dir", "wol.json")
	if err := s.DeleteDevice(1); err == nil {
		t.Fatal("expected save error")
	}
	devs := s.ListDevices()
	if len(devs) != 1 {
		t.Fatalf("memory not rolled back: %d devices", len(devs))
	}
}

func TestOpenRejectsEmptyAdminsInExistingFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "wol.json")
	initial := []byte(`{"devices":[],"admins":[]}`)
	if err := os.WriteFile(p, initial, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{DBPath: p, DefaultAdmin: "admin", DefaultPassword: "admin123"}
	if _, err := Open(cfg); err == nil {
		t.Fatal("expected error when existing data file has no admins")
	}
	raw, _ := os.ReadFile(p)
	if string(raw) != string(initial) {
		t.Fatalf("data file was modified on rejected open: %s", raw)
	}
}

func TestAdminUsernameCaseInsensitive(t *testing.T) {
	s := newStore(t)
	if err := s.CreateAdmin("Admin", "pass1234"); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("expected ErrDuplicate for case-variant username, got %v", err)
	}
	if _, _, err := s.Authenticate("ADMIN", "admin123"); err != nil {
		t.Fatalf("case-insensitive authenticate failed: %v", err)
	}
}

func TestCreateAdminValidatesAndTrimsUsername(t *testing.T) {
	s := newStore(t)
	for _, name := range []string{"", "   ", strings.Repeat("a", model.MaxUsernameBytes+1)} {
		if err := s.CreateAdmin(name, "pass1234"); !errors.Is(err, ErrInvalidUsername) {
			t.Fatalf("CreateAdmin(%q) err = %v, want ErrInvalidUsername", name, err)
		}
	}
	if err := s.CreateAdmin("  bob  ", "pass1234"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Authenticate("bob", "pass1234"); err != nil {
		t.Fatalf("trimmed admin cannot authenticate: %v", err)
	}
}

func TestOpenTrimsDefaultAdmin(t *testing.T) {
	cfg := &config.Config{
		DBPath:          filepath.Join(t.TempDir(), "wol.json"),
		DefaultAdmin:    "  root  ",
		DefaultPassword: "admin123",
	}
	s, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	admins := s.ListAdmins()
	if len(admins) != 1 || admins[0].Username != "root" {
		t.Fatalf("default admin not trimmed: %+v", admins)
	}
	if _, _, err := s.Authenticate("root", "admin123"); err != nil {
		t.Fatalf("trimmed default admin cannot authenticate: %v", err)
	}
}

func TestFailedCreateDeviceDoesNotMutateInput(t *testing.T) {
	s := newStore(t)
	s.path = filepath.Join(t.TempDir(), "missing-dir", "wol.json")
	d := &model.Device{Name: "PC", MAC: "aa-bb-cc-dd-ee-ff"}
	if _, err := s.CreateDevice(d); err == nil {
		t.Fatal("expected save error")
	}
	if d.ID != 0 || d.MAC != "aa-bb-cc-dd-ee-ff" {
		t.Fatalf("failed CreateDevice mutated caller input: %+v", d)
	}
}

func TestStoreRejectsEUI64MAC(t *testing.T) {
	s := newStore(t)
	mac := "aa:bb:cc:dd:ee:ff:00:11"
	if _, err := s.CreateDevice(&model.Device{Name: "PC", MAC: mac}); !errors.Is(err, ErrInvalidMAC) {
		t.Fatalf("expected ErrInvalidMAC on create, got %v", err)
	}
	if err := s.UpdateDevice(&model.Device{ID: 1, Name: "PC", MAC: mac}); !errors.Is(err, ErrInvalidMAC) {
		t.Fatalf("expected ErrInvalidMAC on update, got %v", err)
	}
	created, err := s.CreateDevices([]model.Device{{Name: "PC", MAC: mac}})
	if err != nil || len(created) != 0 {
		t.Fatalf("expected EUI-64 MAC skipped, got created=%d err=%v", len(created), err)
	}
	if _, err := s.CreateDevice(&model.Device{Name: "Zero", MAC: "00:00:00:00:00:00"}); !errors.Is(err, ErrInvalidMAC) {
		t.Fatalf("expected zero MAC rejected on create, got %v", err)
	}
}

func TestStoreEnforcesDeviceFieldLimits(t *testing.T) {
	s := newStore(t)
	longName := strings.Repeat("n", model.MaxNameBytes+1)
	longNotes := strings.Repeat("x", model.MaxNotesBytes+1)
	if _, err := s.CreateDevice(&model.Device{Name: longName, MAC: "AA:BB:CC:DD:EE:01"}); !errors.Is(err, ErrInvalidField) {
		t.Fatalf("long name create err = %v, want ErrInvalidField", err)
	}
	if _, err := s.CreateDevice(&model.Device{Name: "PC", MAC: "AA:BB:CC:DD:EE:01", Notes: longNotes}); !errors.Is(err, ErrInvalidField) {
		t.Fatalf("long notes create err = %v, want ErrInvalidField", err)
	}
	if _, err := s.CreateDevice(&model.Device{Name: "PC", MAC: "AA:BB:CC:DD:EE:01"}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateDevice(&model.Device{ID: 1, Name: longName, MAC: "AA:BB:CC:DD:EE:01"}); !errors.Is(err, ErrInvalidField) {
		t.Fatalf("long name update err = %v, want ErrInvalidField", err)
	}
	created, err := s.CreateDevices([]model.Device{
		{Name: longName, MAC: "AA:BB:CC:DD:EE:02"},
		{Name: "OK", MAC: "AA:BB:CC:DD:EE:03"},
	})
	if err != nil || len(created) != 1 || created[0].MAC != "AA:BB:CC:DD:EE:03" {
		t.Fatalf("batch field limit: created=%+v err=%v", created, err)
	}
}

func TestOpenCleansDuplicatesAndInvalidRecords(t *testing.T) {
	p := filepath.Join(t.TempDir(), "wol.json")
	raw := `{
  "devices": [
    {"id":1,"name":"Zero","mac":"00:00:00:00:00:00"},
    {"id":2,"name":"EUI64","mac":"aa:bb:cc:dd:ee:ff:00:11"},
    {"id":3,"name":"A","mac":"aa-bb-cc-dd-ee-01"},
    {"id":4,"name":"Dup","mac":"AA:BB:CC:DD:EE:01"},
    {"id":5,"name":"` + strings.Repeat("n", model.MaxNameBytes+1) + `","mac":"aa:bb:cc:dd:ee:02"},
    {"id":6,"name":"OK","mac":"aa:bb:cc:dd:ee:03"}
  ],
  "admins": [
    {"id":1,"username":"admin","password_hash":"` + DummyHash + `","token_version":1},
    {"id":2,"username":"ADMIN","password_hash":"` + DummyHash + `","token_version":1},
    {"id":3,"username":" Bob ","password_hash":"` + DummyHash + `","token_version":1}
  ]
}`
	if err := os.WriteFile(p, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Open(&config.Config{DBPath: p, DefaultAdmin: "admin", DefaultPassword: "admin123"})
	if err != nil {
		t.Fatal(err)
	}
	admins := s.ListAdmins()
	if len(admins) != 2 || admins[0].Username != "admin" || admins[1].Username != "Bob" {
		t.Fatalf("admins not cleaned: %+v", admins)
	}
	devs := s.ListDevices()
	if len(devs) != 2 || devs[0].MAC != "AA:BB:CC:DD:EE:01" || devs[1].MAC != "AA:BB:CC:DD:EE:03" {
		t.Fatalf("devices not cleaned: %+v", devs)
	}
	// 清理结果已持久化，重启后数据一致。
	s2, err := Open(&config.Config{DBPath: p, DefaultAdmin: "admin", DefaultPassword: "admin123"})
	if err != nil {
		t.Fatal(err)
	}
	if len(s2.ListAdmins()) != 2 || len(s2.ListDevices()) != 2 {
		t.Fatal("cleaned records were not persisted")
	}
	raw2, _ := os.ReadFile(p)
	if strings.Contains(string(raw2), "00:00:00:00:00:00") || strings.Contains(string(raw2), `"ADMIN"`) {
		t.Fatalf("invalid records remain on disk: %s", raw2)
	}
}

func TestOpenRejectsInvalidAdminRecords(t *testing.T) {
	for name, admins := range map[string]string{
		"empty username": `[{"id":1,"username":"  ","password_hash":"` + DummyHash + `"}]`,
		"empty hash":     `[{"id":1,"username":"admin","password_hash":""}]`,
		"long username":  `[{"id":1,"username":"` + strings.Repeat("a", model.MaxUsernameBytes+1) + `","password_hash":"` + DummyHash + `"}]`,
	} {
		t.Run(name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "wol.json")
			raw := `{"devices":[],"admins":` + admins + `}`
			if err := os.WriteFile(p, []byte(raw), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := Open(&config.Config{DBPath: p, DefaultAdmin: "admin", DefaultPassword: "admin123"}); err == nil {
				t.Fatal("expected error for invalid admin record")
			}
			got, _ := os.ReadFile(p)
			if string(got) != raw {
				t.Fatal("data file was modified on rejected open")
			}
		})
	}
}
