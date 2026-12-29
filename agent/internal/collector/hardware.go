package collector

import (
	"net"
	"net/netip"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	pb "github.com/alinksec/alinksec-agent/internal/proto"
	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/host"
	"github.com/shirou/gopsutil/v4/mem"
)

// Failure of a platform API must not discard the six independent asset results.
func hardwareSnapshot() (h *pb.HostHardware) {
	h = &pb.HostHardware{CollectedAt: time.Now().UnixMilli()}
	defer func() {
		if recover() != nil {
			h.Partial = true
		}
	}()
	if info, err := cpu.Info(); err == nil && len(info) > 0 {
		h.CpuModel = strings.Join(strings.Fields(strings.ToValidUTF8(info[0].ModelName, "")), " ")
		if len(h.CpuModel) > 256 {
			h.CpuModel = ""
		}
	}
	if n, err := cpu.Counts(true); err == nil && n > 0 {
		h.LogicalCpus = int32(n)
	}
	if n, err := cpu.Counts(false); err == nil && n > 0 && n <= int(h.LogicalCpus) {
		h.PhysicalCores = int32(n)
	}
	if v, err := mem.VirtualMemory(); err == nil {
		h.MemoryBytes = int64(v.Total)
	}
	if s, err := mem.SwapMemory(); err == nil {
		total := int64(s.Total)
		h.SwapBytes = &total
	}
	h.Partial = h.CpuModel == "" || h.LogicalCpus == 0 || h.PhysicalCores == 0 || h.MemoryBytes == 0 || h.SwapBytes == nil
	if system, role, err := host.Virtualization(); err == nil {
		h.Virtualization = system
		h.VirtualizationRole = role
	}
	if links, err := net.Interfaces(); err == nil {
		collectInterfaces(h, links, (*net.Interface).Addrs)
	} else {
		h.Partial = true
	}
	return h
}

func collectInterfaces(h *pb.HostHardware, links []net.Interface, addresses func(*net.Interface) ([]net.Addr, error)) {
	// Prefer active adapters over disconnected ones on hosts with many virtual links.
	sort.SliceStable(links, func(i, j int) bool { return links[i].Flags&net.FlagUp > links[j].Flags&net.FlagUp })
	for _, link := range links {
		if link.Flags&net.FlagLoopback != 0 {
			continue
		}
		if len(h.Interfaces) >= 32 {
			h.Partial = true
			break
		}
		if len(link.Name) > 128 || strings.TrimSpace(link.Name) == "" || !utf8.ValidString(link.Name) || strings.IndexFunc(link.Name, unicode.IsControl) >= 0 {
			h.Partial = true
			continue
		}
		card := &pb.HostInterface{Name: link.Name, Mac: link.HardwareAddr.String(), Mtu: int32(max(0, link.MTU)), Up: link.Flags&net.FlagUp != 0}
		h.Interfaces = append(h.Interfaces, card)
		addrs, err := addresses(&link)
		if err != nil {
			h.Partial = true
			continue
		}
		for _, addr := range addrs {
			if len(card.Addresses) >= 16 {
				h.Partial = true
				break
			}
			prefix, err := netip.ParsePrefix(addr.String())
			if err != nil {
				h.Partial = true
				continue
			}
			if !prefix.Addr().IsLoopback() && !prefix.Addr().IsUnspecified() {
				card.Addresses = append(card.Addresses, prefix.String())
			}
		}
	}
}
