package db

import "errors"

// ErrNotFound 表示请求的资源不存在。
var ErrNotFound = errors.New("not found")

// ErrAuthFailed 表示用户名或密码错误。
var ErrAuthFailed = errors.New("invalid username or password")

// ErrDuplicate 表示唯一字段（管理员用户名或设备 MAC）重复。
var ErrDuplicate = errors.New("duplicate entry")

// ErrLastAdmin 表示尝试删除最后一个管理员。
var ErrLastAdmin = errors.New("cannot delete the last admin")

// ErrInvalidMAC 表示设备 MAC 不是合法的 6 字节以太网地址。
var ErrInvalidMAC = errors.New("invalid MAC address")

// ErrInvalidUsername 表示管理员用户名为空或超过长度上限。
var ErrInvalidUsername = errors.New("invalid username")

// ErrInvalidField 表示设备名称/备注等字段为空或超过长度上限。
var ErrInvalidField = errors.New("invalid device field")
