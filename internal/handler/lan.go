package handler

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"wol/internal/lan"
	"wol/internal/model"
	"wol/internal/wol"
)

// scanLAN 处理 GET /api/lan/scan?cidr=192.168.1.0/24。
// 未指定 cidr 时自动扫描本机所在的所有 /24 网段。
// 返回的每个主机带 exists 标记，表示该 MAC 是否已在设备列表中。
func (h *Handler) scanLAN(w http.ResponseWriter, r *http.Request) {
	cidrParam := strings.TrimSpace(r.URL.Query().Get("cidr"))
	cidrs := []string{cidrParam}
	if cidrParam == "" {
		detected, err := lan.DefaultCIDRs()
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		cidrs = detected
	}

	hosts, err := lan.Scan(r.Context(), cidrs)
	if err != nil {
		status := http.StatusBadRequest
		switch {
		case errors.Is(err, lan.ErrBusy):
			status = http.StatusTooManyRequests
		case errors.Is(err, lan.ErrARP):
			status = http.StatusInternalServerError
		case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
			status = http.StatusRequestTimeout
		}
		writeError(w, status, err.Error())
		return
	}

	// 标记已存在的设备（按规范化 MAC 比较）。
	existing := map[string]bool{}
	for _, d := range h.store.ListDevices() {
		existing[model.NormalizeMAC(d.MAC)] = true
	}
	type scanHost struct {
		lan.Host
		Exists bool `json:"exists"`
	}
	out := make([]scanHost, 0, len(hosts))
	for _, host := range hosts {
		out = append(out, scanHost{Host: host, Exists: existing[host.MAC]})
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"cidrs": cidrs, "hosts": out})
}

type batchDeviceItem struct {
	Name      string `json:"name"`
	MAC       string `json:"mac"`
	Broadcast string `json:"broadcast"`
	Notes     string `json:"notes"`
}

type batchDeviceRequest struct {
	Items []batchDeviceItem `json:"items"`
}

// batchCreateDevices 处理 POST /api/devices/batch，批量添加扫描到的设备。
// MAC 已存在或非法的条目会被跳过；请求体单次最多 500 条，全部数据单次落盘。
func (h *Handler) batchCreateDevices(w http.ResponseWriter, r *http.Request) {
	var req batchDeviceRequest
	if err := readJSON(w, r, &req); err != nil {
		writeError(w, badRequestStatus(err), "请求格式错误")
		return
	}
	if len(req.Items) == 0 {
		writeError(w, http.StatusBadRequest, "未选择任何设备")
		return
	}
	if len(req.Items) > 500 {
		writeError(w, http.StatusBadRequest, "单次最多添加 500 台设备")
		return
	}

	items := make([]model.Device, 0, len(req.Items))
	for _, it := range req.Items {
		name := strings.TrimSpace(it.Name)
		notes := strings.TrimSpace(it.Notes)
		if len(name) > model.MaxNameBytes || len(notes) > model.MaxNotesBytes {
			writeError(w, http.StatusBadRequest, "设备名称或备注超过长度上限")
			return
		}
		mac := model.NormalizeMAC(strings.TrimSpace(it.MAC))
		if !model.ValidMAC(mac) {
			continue
		}
		broadcast := wol.DefaultBroadcast
		if b, err := normalizeBroadcast(it.Broadcast); err == nil {
			broadcast = b // 非法广播地址时回退默认值
		}
		if name == "" {
			name = mac
		}
		items = append(items, model.Device{
			Name:      name,
			MAC:       mac,
			Broadcast: broadcast,
			Notes:     notes,
		})
	}
	if len(items) == 0 {
		// 所有条目均非法：无需触发一次无意义的落盘。
		writeJSON(w, http.StatusOK, map[string]int{
			"created": 0,
			"skipped": len(req.Items),
		})
		return
	}

	created, err := h.store.CreateDevices(items)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "批量添加设备失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]int{
		"created": len(created),
		"skipped": len(req.Items) - len(created),
	})
}
