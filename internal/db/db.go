package db

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"wol/internal/config"
	"wol/internal/model"
	"wol/internal/wol"

	"golang.org/x/crypto/bcrypt"
)

// adminRecord 是带密码哈希与令牌版本的内部记录，仅用于数据文件读写。
// TokenVersion 递增会使该管理员此前签发的所有 JWT 立即失效。
type adminRecord struct {
	model.Admin
	PasswordHash string `json:"password_hash"`
	TokenVersion int64  `json:"token_version"`
}

// ServerConfig 是数据文件中可选的服务器配置段。
type ServerConfig struct {
	// Listen 是 HTTP 监听地址，如 ":25352" 或纯端口号 "25352"。
	Listen string `json:"listen"`
	// JWTSecret 是登录令牌的签名密钥；为空时会在启动时自动生成并写回本文件。
	JWTSecret string `json:"jwt_secret,omitempty"`
	// WakeAttempts 是每台设备唤醒魔术包的发送次数；缺省/非法值会在启动时补写为默认值 3。
	WakeAttempts int `json:"wake_attempts"`
	// WakeIntervalMS 是两次唤醒包之间的间隔（毫秒）；缺省/非法值会在启动时补写为默认值 100。
	WakeIntervalMS int `json:"wake_interval_ms"`
}

// fileData 是 JSON 数据文件的顶层结构。
type fileData struct {
	Server  *ServerConfig  `json:"server,omitempty"`
	Devices []model.Device `json:"devices"`
	Admins  []adminRecord  `json:"admins"`
}

// Store 基于单个 JSON 文件的存储层。适用于小数据量、单实例场景：
//   - 全部数据常驻内存，写操作即时落盘（全量重写）；
//   - 落盘采用"唯一临时文件 + fsync + rename 原子替换"，崩溃不会损坏数据；
//   - 每次落盘前把上一版备份为 <path>.bak（同样原子写入）；
//   - 所有方法经互斥锁串行化，规避 HTTP 并发读写竞争；
//   - 写盘失败时自动回滚内存状态，避免内存与磁盘不一致。
type Store struct {
	mu                  sync.Mutex
	path                string
	data                fileData
	createdDefaultAdmin bool
}

// Open 读取（必要时创建）JSON 数据文件，并在没有任何管理员时初始化默认账号。
func Open(cfg *config.Config) (*Store, error) {
	s := &Store{
		path: cfg.DBPath,
		data: fileData{
			Devices: []model.Device{},
			Admins:  []adminRecord{},
		},
	}

	raw, err := os.ReadFile(s.path)
	freshInstall := false
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("读取数据文件 %s: %w", s.path, err)
		}
		// 文件不存在：全新安装，允许创建默认管理员。
		freshInstall = true
	} else if err := json.Unmarshal(raw, &s.data); err != nil {
		return nil, fmt.Errorf("解析数据文件 %s 失败（文件可能被手工改坏，可尝试恢复同目录的 .bak）: %w", s.path, err)
	}
	// 确保切片非 nil，落盘时输出 [] 而不是 null。
	if s.data.Devices == nil {
		s.data.Devices = []model.Device{}
	}
	if s.data.Admins == nil {
		s.data.Admins = []adminRecord{}
	}

	// 校验并清理已有数据文件：绝不自动重建默认弱口令账号，也不加载非法管理员
	// （重复用户名、空哈希）或非法/全零 MAC、超长字段的设备记录。
	needSave := false
	if !freshInstall {
		validAdmins := make([]adminRecord, 0, len(s.data.Admins))
		seenAdmin := make(map[string]bool, len(s.data.Admins))
		for _, a := range s.data.Admins {
			u := strings.TrimSpace(a.Username)
			if u == "" || len(u) > model.MaxUsernameBytes || a.PasswordHash == "" {
				return nil, fmt.Errorf("数据文件 %s 中存在非法管理员记录，拒绝启动；请从同目录 .bak 恢复或手工修复", s.path)
			}
			key := strings.ToLower(u)
			if seenAdmin[key] {
				needSave = true // 大小写重复管理员：保留首次出现的记录
				continue
			}
			seenAdmin[key] = true
			if a.Username != u {
				needSave = true
				a.Username = u
			}
			validAdmins = append(validAdmins, a)
		}
		s.data.Admins = validAdmins
		if len(s.data.Admins) == 0 {
			return nil, fmt.Errorf("数据文件 %s 中没有任何管理员，拒绝重建默认账号；请从同目录 .bak 恢复或手工添加管理员", s.path)
		}

		validDevices := make([]model.Device, 0, len(s.data.Devices))
		seenMAC := make(map[string]bool, len(s.data.Devices))
		for _, d := range s.data.Devices {
			mac := model.NormalizeMAC(d.MAC)
			name := strings.TrimSpace(d.Name)
			notes := strings.TrimSpace(d.Notes)
			if !model.ValidMAC(mac) || seenMAC[mac] || name == "" ||
				len(name) > model.MaxNameBytes || len(notes) > model.MaxNotesBytes {
				needSave = true
				continue
			}
			if d.MAC != mac || d.Name != name || d.Notes != notes {
				needSave = true
				d.MAC, d.Name, d.Notes = mac, name, notes
			}
			seenMAC[mac] = true
			validDevices = append(validDevices, d)
		}
		s.data.Devices = validDevices
	}
	if s.data.Server == nil {
		s.data.Server = &ServerConfig{Listen: config.DefaultListenAddr}
		needSave = true
	}

	// 补写唤醒发包配置，让次数/间隔在数据文件中可见、可手工修改。
	// 0 或负值视为未配置；启动时统一补写为默认值。
	if s.data.Server.WakeAttempts <= 0 {
		s.data.Server.WakeAttempts = wol.DefaultAttempts
		needSave = true
	}
	if s.data.Server.WakeIntervalMS <= 0 {
		s.data.Server.WakeIntervalMS = int(wol.DefaultInterval / time.Millisecond)
		needSave = true
	}

	// 旧数据文件没有 token_version（为 0），统一提升为 1，使旧版本签发的令牌全部失效。
	for i := range s.data.Admins {
		if s.data.Admins[i].TokenVersion < 1 {
			s.data.Admins[i].TokenVersion = 1
			needSave = true
		}
	}

	// JWT 密钥：环境变量未提供且文件中没有时，生成随机密钥并持久化，
	// 保证密钥跨重启稳定（重启后已登录用户无需重新登录）。
	if cfg.JWTSecret == "" && s.data.Server.JWTSecret == "" {
		sec, err := generateSecret()
		if err != nil {
			return nil, fmt.Errorf("生成 JWT 密钥: %w", err)
		}
		s.data.Server.JWTSecret = sec
		needSave = true
	}

	if freshInstall {
		if err := s.CreateAdmin(cfg.DefaultAdmin, cfg.DefaultPassword); err != nil {
			return nil, fmt.Errorf("创建默认管理员: %w", err)
		}
		s.createdDefaultAdmin = true
		// CreateAdmin 内部已落盘（包含本函数中对 Server 段的补写）。
		needSave = false
	}

	if needSave {
		s.mu.Lock()
		if err := s.save(); err != nil {
			s.mu.Unlock()
			return nil, fmt.Errorf("写入数据文件: %w", err)
		}
		s.mu.Unlock()
	}
	return s, nil
}

// DefaultAdminCreated 报告本次启动是否新建了默认管理员账号。
func (s *Store) DefaultAdminCreated() bool { return s.createdDefaultAdmin }

// ListenAddr 返回数据文件中配置的监听地址（server.listen），未配置时返回空串。
func (s *Store) ListenAddr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.data.Server == nil {
		return ""
	}
	return s.data.Server.Listen
}

// JWTSecret 返回数据文件中持久化的 JWT 密钥；为空表示应由环境变量提供。
func (s *Store) JWTSecret() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.data.Server == nil {
		return ""
	}
	return s.data.Server.JWTSecret
}

// WakeConfig 返回唤醒发包配置（发送次数与间隔毫秒）。
// 文件中缺省/非法（<=0）的值回退为默认值；上限防呆由 wol.Options 统一处理。
func (s *Store) WakeConfig() (attempts int, intervalMS int) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.data.Server == nil {
		return wol.DefaultAttempts, int(wol.DefaultInterval / time.Millisecond)
	}
	attempts = s.data.Server.WakeAttempts
	if attempts <= 0 {
		attempts = wol.DefaultAttempts
	}
	intervalMS = s.data.Server.WakeIntervalMS
	if intervalMS <= 0 {
		intervalMS = int(wol.DefaultInterval / time.Millisecond)
	}
	return attempts, intervalMS
}

// generateSecret 生成 64 字符的十六进制随机串，用作 JWT 签名密钥。
func generateSecret() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// mutate 在锁内执行 fn 并原子落盘；落盘失败时从快照恢复内存数据。
// fn 必须只修改 s.data，不得自行调用 save。
func (s *Store) mutate(fn func() error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.mutateLocked(fn)
}

// mutateLocked 与 mutate 相同，但要求调用方已持有 s.mu。
func (s *Store) mutateLocked(fn func() error) error {
	snapshot, err := json.Marshal(s.data)
	if err != nil {
		return fmt.Errorf("备份内存数据: %w", err)
	}
	if err := fn(); err != nil {
		return err
	}
	if err := s.save(); err != nil {
		var restore fileData
		if json.Unmarshal(snapshot, &restore) == nil {
			s.data = restore
		}
		return err
	}
	return nil
}

// save 把内存数据原子写入磁盘。调用方必须已持有 s.mu。
func (s *Store) save() error {
	raw, err := json.MarshalIndent(s.data, "", "  ")
	if err != nil {
		return fmt.Errorf("序列化数据: %w", err)
	}
	raw = append(raw, '\n')

	// 备份上一版数据（尽力而为，失败不影响主流程）。
	if bak, err := os.ReadFile(s.path); err == nil {
		_ = atomicWriteFile(s.path+".bak", bak)
	}
	return atomicWriteFile(s.path, raw)
}

// atomicWriteFile 使用唯一临时文件 + fsync + rename 原子替换目标文件。
func atomicWriteFile(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".wol-tmp-*")
	if err != nil {
		return fmt.Errorf("创建临时文件: %w", err)
	}
	name := tmp.Name()
	defer os.Remove(name)

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("设置临时文件权限: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("写入临时文件: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("同步临时文件: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("关闭临时文件: %w", err)
	}
	if err := os.Rename(name, path); err != nil {
		return fmt.Errorf("原子替换文件 %s: %w", path, err)
	}
	// 目录项持久化；Windows 上目录 fsync 可能失败，忽略即可。
	if dir, err := os.Open(filepath.Dir(path)); err == nil {
		_ = dir.Sync()
		_ = dir.Close()
	}
	return nil
}

// nextAdminID 返回下一个可用的管理员 ID。调用方必须已持有 s.mu。
func (s *Store) nextAdminID() int64 {
	var max int64
	for _, a := range s.data.Admins {
		if a.ID > max {
			max = a.ID
		}
	}
	return max + 1
}

// nextDeviceID 返回下一个可用的设备 ID。调用方必须已持有 s.mu。
func (s *Store) nextDeviceID() int64 {
	var max int64
	for _, d := range s.data.Devices {
		if d.ID > max {
			max = d.ID
		}
	}
	return max + 1
}

// ---------- 管理员 ----------

// CreateAdmin 创建一个新管理员，密码会被 bcrypt 哈希后存储。
// 用户名会去除首尾空白；为空或超长返回 ErrInvalidUsername，重复时返回 ErrDuplicate。
func (s *Store) CreateAdmin(username, password string) error {
	username = strings.TrimSpace(username)
	if username == "" || len(username) > model.MaxUsernameBytes {
		return ErrInvalidUsername
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return fmt.Errorf("hash password: %w", err)
	}
	return s.mutate(func() error {
		for _, a := range s.data.Admins {
			if strings.EqualFold(a.Username, username) {
				return ErrDuplicate
			}
		}
		s.data.Admins = append(s.data.Admins, adminRecord{
			Admin: model.Admin{
				ID:        s.nextAdminID(),
				Username:  username,
				CreatedAt: time.Now().UTC(),
			},
			PasswordHash: string(hash),
			TokenVersion: 1,
		})
		return nil
	})
}

// ListAdmins 返回所有管理员（不含密码）。
func (s *Store) ListAdmins() []model.Admin {
	s.mu.Lock()
	defer s.mu.Unlock()

	out := make([]model.Admin, 0, len(s.data.Admins))
	for _, a := range s.data.Admins {
		out = append(out, a.Admin)
	}
	return out
}

func (s *Store) findAdminByUsernameLocked(username string) (*adminRecord, int, bool) {
	for i, a := range s.data.Admins {
		if strings.EqualFold(a.Username, username) {
			return &s.data.Admins[i], i, true
		}
	}
	return nil, 0, false
}

func (s *Store) findAdminByIDLocked(id int64) (*adminRecord, int, bool) {
	for i, a := range s.data.Admins {
		if a.ID == id {
			return &s.data.Admins[i], i, true
		}
	}
	return nil, 0, false
}

// DummyHash 是供登录防用户名枚举使用的固定 bcrypt 哈希（对应随机密码，不可用于登录）。
var DummyHash = "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"

// Authenticate 校验用户名/密码，成功返回管理员信息及其当前令牌版本。
// 用户名不存在时同样执行一次 bcrypt 对比，避免响应时间差暴露用户名是否存在。
// 校验密码后二次加锁会确认密码哈希未在校验窗口内被并发修改，避免旧密码在改密瞬间登录成功。
func (s *Store) Authenticate(username, password string) (*model.Admin, int64, error) {
	s.mu.Lock()
	r, _, ok := s.findAdminByUsernameLocked(username)
	var hash string
	if ok {
		hash = r.PasswordHash
	} else {
		hash = DummyHash
	}
	s.mu.Unlock()

	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)); err != nil {
		return nil, 0, ErrAuthFailed
	}
	if !ok {
		return nil, 0, ErrAuthFailed
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r, _, ok = s.findAdminByUsernameLocked(username)
	if !ok || r.PasswordHash != hash {
		return nil, 0, ErrAuthFailed
	}
	admin := r.Admin
	return &admin, r.TokenVersion, nil
}

// VerifyAdminToken 校验管理员仍存在且令牌版本匹配（用于每次请求鉴权）。
func (s *Store) VerifyAdminToken(id int64, version int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, _, ok := s.findAdminByIDLocked(id)
	return ok && r.TokenVersion == version
}

// RevokeAdminToken 仅当管理员存在且当前令牌版本等于 version 时，在同一把锁内
// 递增令牌版本并落盘。返回是否发生了递增；版本不匹配或管理员不存在时不做任何写入。
// 这样并发 logout 同一有效令牌最多只会递增一次，已失效的旧令牌也不会踢掉新会话。
func (s *Store) RevokeAdminToken(id, version int64) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, _, ok := s.findAdminByIDLocked(id)
	if !ok || r.TokenVersion != version {
		return false, nil
	}
	if err := s.mutateLocked(func() error {
		r.TokenVersion++
		return nil
	}); err != nil {
		return false, err
	}
	return true, nil
}

// DeleteAdmin 删除指定管理员，并保证至少保留一名管理员（锁内原子检查）。
func (s *Store) DeleteAdmin(id int64) error {
	return s.mutate(func() error {
		_, i, ok := s.findAdminByIDLocked(id)
		if !ok {
			return ErrNotFound
		}
		if len(s.data.Admins) <= 1 {
			return ErrLastAdmin
		}
		s.data.Admins = append(s.data.Admins[:i], s.data.Admins[i+1:]...)
		return nil
	})
}

// SetAdminPassword 直接设置某管理员的密码（无需旧密码），并使旧令牌失效。
func (s *Store) SetAdminPassword(id int64, newPassword string) error {
	hash, err := bcrypt.GenerateFromPassword([]byte(newPassword), bcrypt.DefaultCost)
	if err != nil {
		return fmt.Errorf("hash password: %w", err)
	}
	return s.mutate(func() error {
		r, _, ok := s.findAdminByIDLocked(id)
		if !ok {
			return ErrNotFound
		}
		r.PasswordHash = string(hash)
		r.TokenVersion++
		return nil
	})
}

// ChangePassword 校验旧密码后修改指定管理员的密码，并使旧令牌失效。
func (s *Store) ChangePassword(id int64, oldPassword, newPassword string) error {
	s.mu.Lock()
	r, _, ok := s.findAdminByIDLocked(id)
	var hash string
	if ok {
		hash = r.PasswordHash
	} else {
		hash = DummyHash
	}
	s.mu.Unlock()

	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(oldPassword)); err != nil {
		return ErrAuthFailed
	}
	if !ok {
		return ErrAuthFailed
	}
	newHash, err := bcrypt.GenerateFromPassword([]byte(newPassword), bcrypt.DefaultCost)
	if err != nil {
		return fmt.Errorf("hash password: %w", err)
	}
	return s.mutate(func() error {
		r, _, ok := s.findAdminByIDLocked(id)
		if !ok {
			return ErrNotFound
		}
		if r.PasswordHash != hash {
			// 校验窗口内密码已被并发修改/重置，拒绝用旧密码覆盖。
			return ErrAuthFailed
		}
		r.PasswordHash = string(newHash)
		r.TokenVersion++
		return nil
	})
}

// ---------- 设备 ----------

// CreateDevice 创建一台设备。MAC 规范化后重复时返回 ErrDuplicate。
// 仅在落盘成功后才回填调用方传入的 d，避免写失败时调用方看到未持久化的状态。
func (s *Store) CreateDevice(d *model.Device) (int64, error) {
	if !model.ValidMAC(d.MAC) {
		return 0, ErrInvalidMAC
	}
	if strings.TrimSpace(d.Name) == "" || !model.ValidDeviceFields(d.Name, d.Notes) {
		return 0, ErrInvalidField
	}
	mac := model.NormalizeMAC(d.MAC)
	now := time.Now().UTC()
	var created model.Device
	err := s.mutate(func() error {
		for _, existing := range s.data.Devices {
			if model.NormalizeMAC(existing.MAC) == mac {
				return ErrDuplicate
			}
		}
		created = model.Device{
			ID:        s.nextDeviceID(),
			Name:      d.Name,
			MAC:       mac,
			Broadcast: d.Broadcast,
			Notes:     d.Notes,
			CreatedAt: now,
			UpdatedAt: now,
		}
		s.data.Devices = append(s.data.Devices, created)
		return nil
	})
	if err != nil {
		return 0, err
	}
	*d = created
	return created.ID, nil
}

// CreateDevices 批量创建设备，跳过非法/重复 MAC，单次落盘；返回成功创建的设备。
func (s *Store) CreateDevices(items []model.Device) ([]model.Device, error) {
	now := time.Now().UTC()
	var created []model.Device
	err := s.mutate(func() error {
		existing := make(map[string]bool, len(s.data.Devices))
		for _, d := range s.data.Devices {
			existing[model.NormalizeMAC(d.MAC)] = true
		}
		for _, it := range items {
			mac := model.NormalizeMAC(it.MAC)
			it.Name = strings.TrimSpace(it.Name)
			it.Notes = strings.TrimSpace(it.Notes)
			if !model.ValidMAC(mac) || existing[mac] || it.Name == "" || !model.ValidDeviceFields(it.Name, it.Notes) {
				continue
			}
			it.ID = s.nextDeviceID()
			it.MAC = mac
			it.CreatedAt = now
			it.UpdatedAt = now
			s.data.Devices = append(s.data.Devices, it)
			created = append(created, it)
			existing[mac] = true
		}
		return nil
	})
	return created, err
}

// ListDevices 返回全部设备，按名称排序（不区分大小写）。
func (s *Store) ListDevices() []model.Device {
	s.mu.Lock()
	defer s.mu.Unlock()

	out := make([]model.Device, len(s.data.Devices))
	copy(out, s.data.Devices)
	sort.Slice(out, func(i, j int) bool {
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out
}

func (s *Store) findDeviceByIDLocked(id int64) (*model.Device, bool) {
	for i := range s.data.Devices {
		if s.data.Devices[i].ID == id {
			return &s.data.Devices[i], true
		}
	}
	return nil, false
}

// GetDevice 按 ID 获取设备。
func (s *Store) GetDevice(id int64) (*model.Device, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	d, ok := s.findDeviceByIDLocked(id)
	if !ok {
		return nil, false
	}
	out := *d
	return &out, true
}

// UpdateDevice 更新设备信息（保留原创建时间），MAC 重复时返回 ErrDuplicate。
// 仅在落盘成功后才回填调用方传入的 d。
func (s *Store) UpdateDevice(d *model.Device) error {
	if !model.ValidMAC(d.MAC) {
		return ErrInvalidMAC
	}
	if strings.TrimSpace(d.Name) == "" || !model.ValidDeviceFields(d.Name, d.Notes) {
		return ErrInvalidField
	}
	mac := model.NormalizeMAC(d.MAC)
	var updated model.Device
	err := s.mutate(func() error {
		stored, ok := s.findDeviceByIDLocked(d.ID)
		if !ok {
			return ErrNotFound
		}
		for _, other := range s.data.Devices {
			if other.ID != d.ID && model.NormalizeMAC(other.MAC) == mac {
				return ErrDuplicate
			}
		}
		stored.Name = d.Name
		stored.MAC = mac
		stored.Broadcast = d.Broadcast
		stored.Notes = d.Notes
		stored.UpdatedAt = time.Now().UTC()
		updated = *stored
		return nil
	})
	if err != nil {
		return err
	}
	*d = updated
	return nil
}

// DeleteDevice 删除设备。
func (s *Store) DeleteDevice(id int64) error {
	return s.mutate(func() error {
		i := s.findDeviceIndexLocked(id)
		if i < 0 {
			return ErrNotFound
		}
		s.data.Devices = append(s.data.Devices[:i], s.data.Devices[i+1:]...)
		return nil
	})
}

// findDeviceIndexLocked 返回设备下标，未找到返回 -1。
func (s *Store) findDeviceIndexLocked(id int64) int {
	for i := range s.data.Devices {
		if s.data.Devices[i].ID == id {
			return i
		}
	}
	return -1
}

// GetDevicesByIDs 批量获取设备，按传入 ID 的顺序返回，忽略不存在的 ID。
func (s *Store) GetDevicesByIDs(ids []int64) []model.Device {
	s.mu.Lock()
	defer s.mu.Unlock()

	out := make([]model.Device, 0, len(ids))
	for _, id := range ids {
		if d, ok := s.findDeviceByIDLocked(id); ok {
			out = append(out, *d)
		}
	}
	return out
}
