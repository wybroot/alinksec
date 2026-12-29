package collector

import (
	"errors"
	"net"
	"testing"

	pb "github.com/alinksec/alinksec-agent/internal/proto"
)

func TestHardwareKeepsAddressesOnTheirOwnAdapter(t *testing.T) {
	h := &pb.HostHardware{}
	collectInterfaces(h, []net.Interface{{Name: "lo", Flags: net.FlagLoopback}, {Name: "unplugged"}, {Name: "eth0", Flags: net.FlagUp, MTU: 1500, HardwareAddr: net.HardwareAddr{2, 1, 2, 3, 4, 5}}}, func(i *net.Interface) ([]net.Addr, error) {
		if i.Name != "eth0" {
			return nil, errors.New("unavailable")
		}
		return []net.Addr{&net.IPNet{IP: net.ParseIP("192.0.2.5"), Mask: net.CIDRMask(24, 32)}, &net.IPNet{IP: net.ParseIP("2001:db8::7"), Mask: net.CIDRMask(64, 128)}}, nil
	})
	if !h.Partial || len(h.Interfaces) != 2 || h.Interfaces[1].Up {
		t.Fatal("missing partial/down status")
	}
	link := h.Interfaces[0]
	if !link.Up || link.Name != "eth0" || link.Mac != "02:01:02:03:04:05" || link.Mtu != 1500 || len(link.Addresses) != 2 || link.Addresses[0] != "192.0.2.5/24" || link.Addresses[1] != "2001:db8::7/64" {
		t.Fatal("adapter association lost")
	}
}
func TestHardwareBounds(t *testing.T) {
	h := &pb.HostHardware{}
	links := make([]net.Interface, 40)
	for i := range links {
		links[i].Name = "adapter"
	}
	collectInterfaces(h, links, func(*net.Interface) ([]net.Addr, error) { return nil, nil })
	if len(h.Interfaces) != 32 || !h.Partial {
		t.Fatal("large inventory not bounded")
	}
}
