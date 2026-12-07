//go:build windows

package desktop

import (
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const inetKey = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

// ProxyState is the user's WinINET proxy configuration.
type ProxyState struct {
	Enable   uint32 `json:"enable"`
	Server   string `json:"server"`
	Override string `json:"override"`
}

func readProxy() (ProxyState, error) {
	k, err := registry.OpenKey(registry.CURRENT_USER, inetKey, registry.QUERY_VALUE)
	if err != nil {
		return ProxyState{}, err
	}
	defer k.Close()
	var s ProxyState
	if v, _, err := k.GetIntegerValue("ProxyEnable"); err == nil {
		s.Enable = uint32(v)
	}
	s.Server, _, _ = k.GetStringValue("ProxyServer")
	s.Override, _, _ = k.GetStringValue("ProxyOverride")
	return s, nil
}

func writeProxy(s ProxyState) error {
	k, err := registry.OpenKey(registry.CURRENT_USER, inetKey, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	if err := k.SetDWordValue("ProxyEnable", s.Enable); err != nil {
		return err
	}
	if s.Server == "" {
		k.DeleteValue("ProxyServer")
	} else if err := k.SetStringValue("ProxyServer", s.Server); err != nil {
		return err
	}
	if s.Override == "" {
		k.DeleteValue("ProxyOverride")
	} else if err := k.SetStringValue("ProxyOverride", s.Override); err != nil {
		return err
	}
	notifyProxyChanged()
	return nil
}

var (
	wininet           = windows.NewLazySystemDLL("wininet.dll")
	internetSetOption = wininet.NewProc("InternetSetOptionW")
)

// notifyProxyChanged makes running programs re-read the proxy settings.
func notifyProxyChanged() {
	const (
		optionSettingsChanged = 39
		optionRefresh         = 37
	)
	internetSetOption.Call(0, optionSettingsChanged, 0, 0)
	internetSetOption.Call(0, optionRefresh, 0, 0)
}

const proxyBypass = "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.2*;172.30.*;172.31.*;192.168.*;<local>"
