//go:build !linux

package device

import (
	"paepcke.de/yubiguard/third_party/wireguard/conn"
	"paepcke.de/yubiguard/third_party/wireguard/rwcancel"
)

func (device *Device) startRouteListener(_ conn.Bind) (*rwcancel.RWCancel, error) {
	return nil, nil
}
