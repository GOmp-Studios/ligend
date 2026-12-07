package xray

import (
	"bytes"
	"testing"

	"github.com/ZakharKutikov/ligend/ligend2/vless"
	"github.com/xtls/xray-core/infra/conf/serial"
)

// Every common key shape must produce a config xray-core accepts.
func TestKeysLoad(t *testing.T) {
	id := "11111111-2222-3333-4444-555555555555"
	for _, k := range []string{
		"vless://" + id + "@h.example:443?type=tcp&security=reality&sni=a.com&fp=chrome&pbk=VbiGg2rjc2Q7bYDzYGGoZ4Wu3zQ0b8M9a5N6b7c8d9E&sid=ab12&flow=xtls-rprx-vision#r",
		"vless://" + id + "@h.example:443?type=ws&security=tls&sni=a.com&host=a.com&path=%2Fws&fp=chrome&alpn=h2,http/1.1#ws",
		"vless://" + id + "@h.example:443?type=grpc&security=tls&sni=a.com&serviceName=svc&mode=multi#grpc",
		"vless://" + id + "@h.example:443?type=xhttp&security=tls&sni=a.com&path=%2Fx&mode=auto&extra=%7B%22xPaddingBytes%22%3A%22100-1000%22%7D#xh",
		"vless://" + id + "@h.example:443?type=splithttp&security=tls&sni=a.com&path=%2Fx#sp",
		"vless://" + id + "@h.example:80?type=httpupgrade&host=a.com&path=%2Fu#hu",
		"vless://" + id + "@h.example:80?type=tcp&security=none&headerType=http&host=a.com#plain",
	} {
		l, err := vless.Parse(k)
		if err != nil {
			t.Fatal(k, err)
		}
		js, err := l.XrayConfig()
		if err != nil {
			t.Fatal(k, err)
		}
		if _, err := serial.LoadJSONConfig(bytes.NewReader(js)); err != nil {
			t.Errorf("%s: %v\n%s", l.Name, err, js)
		}
	}
}
