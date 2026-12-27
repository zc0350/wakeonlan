package handler

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"wol/internal/db"
	"wol/internal/model"
	"wol/internal/wol"
)

const (
	// maxWakeIDs 限制单次批量唤醒的设备数量。
	maxWakeIDs = 100
	// maxConcurrentWakes 限制并发唤醒发包数，避免大量 goroutine/socket 堆积。
	maxConcurrentWakes = 8
	// wakeBatchTimeout 是批量唤醒的总时长上限，需小于 HTTP WriteTimeout（60s），
	// 超时后中止剩余发包并在结果中标记失败，避免客户端超时而服务端继续阻塞。
	wakeBatchTimeout = 50 * time.Second
)

// deviceRequest 是创建设备/更新设备时的请求体。
type deviceRequest struct {
	Name      string `json:"name"`
	MAC       string `json:"mac"`
	Broadcast string `json:"broadcast"`
	Notes     string `json:"notes"`
}

// normalizeBroadcast 校验并规范化广播地址：仅接受 IPv4 字面量，空值回退默认广播地址。
// 不接受域名，避免创建/校验设备时触发服务端 DNS 解析，也避免唤醒指向任意外部主机。
func normalizeBroadcast(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return wol.DefaultBroadcast, nil
	}
	ip := net.ParseIP(raw)
	if ip == nil || ip.To4() == nil {
		return "", errors.New("广播地址格式不正确（需为 IPv4 地址）")
	}
	return ip.To4().String(), nil
}

// validate 校验设备字段，返回规范化后的数据或错误。
func (r *deviceRequest) validate() error {
	r.Name = strings.TrimSpace(r.Name)
	r.Notes = strings.TrimSpace(r.Notes)
	r.MAC = model.NormalizeMAC(strings.TrimSpace(r.MAC))
	if r.Name == "" {
		return errors.New("设备名称不能为空")
	}
	if len(r.Name) > model.MaxNameBytes {
		return errors.New("设备名称不能超过 128 字节")
	}
	if len(r.Notes) > model.MaxNotesBytes {
		return errors.New("备注不能超过 1024 字节")
	}
	if _, err := model.ParseMAC(r.MAC); err != nil {
		return errors.New("MAC 地址格式不正确（需为 6 字节以太网地址）")
	}
	broadcast, err := normalizeBroadcast(r.Broadcast)
	if err != nil {
		return err
	}
	r.Broadcast = broadcast
	return nil
}

func (h *Handler) listDevices(w http.ResponseWriter, r *http.Request) {
	devices := h.store.ListDevices()
	writeJSON(w, http.StatusOK, map[string]interface{}{"devices": devices})
}

func (h *Handler) createDevice(w http.ResponseWriter, r *http.Request) {
	var req deviceRequest
	if err := readJSON(w, r, &req); err != nil {
		writeError(w, badRequestStatus(err), "请求格式错误")
		return
	}
	if err := req.validate(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	d := &model.Device{
		Name:      req.Name,
		MAC:       req.MAC,
		Broadcast: req.Broadcast,
		Notes:     req.Notes,
	}
	id, err := h.store.CreateDevice(d)
	if err != nil {
		if errors.Is(err, db.ErrInvalidMAC) {
			writeError(w, http.StatusBadRequest, "MAC 地址格式不正确（需为 6 字节以太网地址）")
			return
		}
		if errors.Is(err, db.ErrInvalidField) {
			writeError(w, http.StatusBadRequest, "设备名称或备注不符合长度要求")
			return
		}
		if errors.Is(err, db.ErrDuplicate) {
			writeError(w, http.StatusConflict, "该 MAC 地址已存在")
			return
		}
		writeError(w, http.StatusInternalServerError, "创建设备失败")
		return
	}
	d.ID = id
	writeJSON(w, http.StatusCreated, d)
}

func (h *Handler) updateDevice(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "无效的设备 ID")
		return
	}
	var req deviceRequest
	if err := readJSON(w, r, &req); err != nil {
		writeError(w, badRequestStatus(err), "请求格式错误")
		return
	}
	if err := req.validate(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	d := &model.Device{
		ID:        id,
		Name:      req.Name,
		MAC:       req.MAC,
		Broadcast: req.Broadcast,
		Notes:     req.Notes,
	}
	if err := h.store.UpdateDevice(d); err != nil {
		if errors.Is(err, db.ErrInvalidMAC) {
			writeError(w, http.StatusBadRequest, "MAC 地址格式不正确（需为 6 字节以太网地址）")
			return
		}
		if errors.Is(err, db.ErrNotFound) {
			writeError(w, http.StatusNotFound, "设备不存在")
			return
		}
		if errors.Is(err, db.ErrDuplicate) {
			writeError(w, http.StatusConflict, "该 MAC 地址已存在")
			return
		}
		writeError(w, http.StatusInternalServerError, "更新设备失败")
		return
	}
	writeJSON(w, http.StatusOK, d)
}

func (h *Handler) deleteDevice(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "无效的设备 ID")
		return
	}
	if err := h.store.DeleteDevice(id); err != nil {
		if errors.Is(err, db.ErrNotFound) {
			writeError(w, http.StatusNotFound, "设备不存在")
			return
		}
		writeError(w, http.StatusInternalServerError, "删除设备失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"message": "已删除"})
}

// wakeResult 描述单台设备的唤醒结果。
type wakeResult struct {
	ID    int64  `json:"id"`
	Name  string `json:"name"`
	MAC   string `json:"mac"`
	Error string `json:"error,omitempty"`
}

// wakeErrorText 把唤醒错误转成对用户友好的文案。
func wakeErrorText(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "唤醒超时，已中止剩余发包"
	case errors.Is(err, context.Canceled):
		return "请求已取消，已中止剩余发包"
	default:
		return err.Error()
	}
}

func (h *Handler) wakeDevice(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "无效的设备 ID")
		return
	}
	d, ok := h.store.GetDevice(id)
	if !ok {
		writeError(w, http.StatusNotFound, "设备不存在")
		return
	}
	res := wakeResult{ID: d.ID, Name: d.Name, MAC: d.MAC}
	if err := wol.WakeContext(r.Context(), d.MAC, d.Broadcast, h.wakeOptions()); err != nil {
		res.Error = wakeErrorText(err)
	}
	writeJSON(w, http.StatusOK, res)
}

type wakeRequest struct {
	IDs []int64 `json:"ids"`
}

func (h *Handler) wakeDevices(w http.ResponseWriter, r *http.Request) {
	var req wakeRequest
	if err := readJSON(w, r, &req); err != nil {
		writeError(w, badRequestStatus(err), "请求格式错误")
		return
	}
	if len(req.IDs) == 0 {
		writeError(w, http.StatusBadRequest, "未选择任何设备")
		return
	}
	if len(req.IDs) > maxWakeIDs {
		writeError(w, http.StatusBadRequest, "单次最多唤醒 100 台设备")
		return
	}
	// 去重，避免重复发送魔术包。
	seen := make(map[int64]bool, len(req.IDs))
	ids := make([]int64, 0, len(req.IDs))
	for _, id := range req.IDs {
		if !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	devices := h.store.GetDevicesByIDs(ids)
	results := make([]wakeResult, len(devices))
	opts := h.wakeOptions()
	ctx, cancel := context.WithTimeout(r.Context(), wakeBatchTimeout)
	defer cancel()
	sem := make(chan struct{}, maxConcurrentWakes)
	var wg sync.WaitGroup
	for i, d := range devices {
		wg.Add(1)
		go func(i int, d model.Device) {
			defer wg.Done()
			res := wakeResult{ID: d.ID, Name: d.Name, MAC: d.MAC}
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				res.Error = wakeErrorText(ctx.Err())
				results[i] = res
				return
			}
			if err := wol.WakeContext(ctx, d.MAC, d.Broadcast, opts); err != nil {
				res.Error = wakeErrorText(err)
			}
			results[i] = res
		}(i, d)
	}
	wg.Wait()
	writeJSON(w, http.StatusOK, map[string]interface{}{"results": results})
}

// wakeOptions 从数据文件的 server 配置段读取唤醒发包参数。
func (h *Handler) wakeOptions() wol.Options {
	attempts, intervalMS := h.store.WakeConfig()
	return wol.Options{
		Attempts: attempts,
		Interval: time.Duration(intervalMS) * time.Millisecond,
	}
}
