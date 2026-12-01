//go:build windows && amd64

package proctrace

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/alinksec/alinksec-agent/internal/securestate"
	"golang.org/x/sys/windows"
)

// Microsoft-Windows-Kernel-Process {22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716}
var (
	advapi          = windows.NewLazySystemDLL("advapi32.dll")
	startTrace      = advapi.NewProc("StartTraceW")
	controlTrace    = advapi.NewProc("ControlTraceW")
	enableTrace     = advapi.NewProc("EnableTraceEx2")
	openTrace       = advapi.NewProc("OpenTraceW")
	processTrace    = advapi.NewProc("ProcessTrace")
	closeTrace      = advapi.NewProc("CloseTrace")
	tdh             = windows.NewLazySystemDLL("tdh.dll")
	getProperty     = tdh.NewProc("TdhGetProperty")
	kernel32        = windows.NewLazySystemDLL("kernel32.dll")
	queryDosDevice  = kernel32.NewProc("QueryDosDeviceW")
	processProvider = windows.GUID{Data1: 0x22fb2cd6, Data2: 0x0e7b, Data3: 0x422b, Data4: [8]byte{0xa0, 0xc7, 0x2f, 0xad, 0x1f, 0xd0, 0xe7, 0x16}}

	sessions    sync.Map
	nextSession atomic.Uint64

	recordCallback = windows.NewCallback(func(p uintptr) uintptr {
		r := (*eventRecord)(ptrFromCallback(p))
		if s, ok := sessions.Load(r.Context); ok {
			s.(*winTrace).onEvent(r)
		}
		return 0
	})
	bufferCallback = windows.NewCallback(func(p uintptr) uintptr {
		// EVENT_TRACE_LOGFILEW on amd64: EventsLost=416, Context=440.
		b := unsafe.Slice((*byte)(ptrFromCallback(p)), 448)
		if lost := binary.LittleEndian.Uint32(b[416:]); lost != 0 {
			if s, ok := sessions.Load(uintptr(binary.LittleEndian.Uint64(b[440:]))); ok {
				s.(*winTrace).m.recordKernelDrop(uint64(lost), "etw_events_lost")
			}
		}
		return 1
	})
)

// ptrFromCallback converts a Windows ETW C-stack pointer passed as uintptr into unsafe.Pointer.
func ptrFromCallback(p uintptr) unsafe.Pointer {
	return *(*unsafe.Pointer)(unsafe.Pointer(&p))
}

const kernelProcessKeyword = 0x10 // WINEVENT_KEYWORD_PROCESS

type traceProperties struct {
	WnodeSize, ProviderID                                                                         uint32
	History, Timestamp                                                                            uint64
	GUID                                                                                          windows.GUID
	ClientContext, Flags                                                                          uint32
	BufferSize, MinimumBuffers, MaximumBuffers, MaximumFileSize                                   uint32
	Mode, FlushTimer, EnableFlags, AgeLimit                                                       uint32
	NumberOfBuffers, FreeBuffers, EventsLost, BuffersWritten, LogBuffersLost, RealTimeBuffersLost uint32
	LoggerThread                                                                                  uintptr
	LogFileOffset, LoggerNameOffset                                                               uint32
}

type eventRecord struct {
	Size, HeaderType, Flags, Property uint16
	ThreadID, PID                     uint32
	Timestamp                         uint64
	Provider                          windows.GUID
	ID                                uint16
	Version, Channel, Level, Opcode   uint8
	Task                              uint16
	Keyword                           uint64
	ProcessorTime                     uint64
	Activity                          windows.GUID
	BufferContext                     uint32
	ExtendedCount, DataLength         uint16
	Extended, Data, Context           uintptr
}

type propertyDescriptor struct {
	Name            uint64
	Index, Reserved uint32
}

type traceOwner struct {
	Name    string `json:"name"`
	PID     uint32 `json:"pid"`
	Created uint64 `json:"created"`
}

type winTrace struct {
	m        *Monitor
	workDir  string
	mu       sync.Mutex
	handle   uint64
	consumer uintptr
	key      uintptr
	done     chan error
	unlock   func()
	owner    traceOwner
	devices  map[string]string
	lastLost uint64
}

func newNative(workDir string) nativeRunner {
	return &winTrace{workDir: workDir}
}

func (s *winTrace) run(ctx context.Context, m *Monitor) {
	s.m = m
	if err := s.start(); err != nil {
		reason := "etw_unavailable"
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			reason = "etw_access_denied"
		}
		m.setState("etw_kernel_process", "fallback_polling", reason)
		<-ctx.Done()
		return
	}
	m.setState("etw_kernel_process", "event_active", "")
	defer func() {
		_ = s.close()
		m.setState("etw_kernel_process", "fallback_polling", "stopped")
	}()

	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case err := <-s.done:
			if err != nil {
				m.setState("etw_kernel_process", "fallback_polling", "etw_unavailable")
			} else {
				m.setState("etw_kernel_process", "fallback_polling", "stopped")
			}
			<-ctx.Done()
			return
		case <-ticker.C:
			if err := s.pollHealth(); err != nil {
				m.setState("etw_kernel_process", "fallback_polling", "etw_unavailable")
				<-ctx.Done()
				return
			}
		}
	}
}

func props() []byte {
	b := make([]byte, 120+2048)
	p := (*traceProperties)(unsafe.Pointer(&b[0]))
	p.WnodeSize = uint32(len(b))
	p.ClientContext = 1
	p.Flags = 0x20000
	p.BufferSize = 64
	p.MinimumBuffers = 4
	p.MaximumBuffers = 16
	p.Mode = 0x100 | 0x10000000 // REAL_TIME | NO_PER_PROCESSOR_BUFFERING
	p.FlushTimer = 1
	p.LoggerNameOffset = 120
	return b
}

func apiError(name string, code uintptr) error {
	if code == 0 {
		return nil
	}
	return fmt.Errorf("%s: %w", name, windows.Errno(code))
}

func (s *winTrace) ownerPath() string { return filepath.Join(s.workDir, "proctrace-etw", "owner.json") }

func (s *winTrace) prefix() string {
	abs, _ := filepath.Abs(s.workDir)
	sum := sha256.Sum256([]byte(strings.ToLower(abs)))
	return "ALinkSec-Proc-" + hex.EncodeToString(sum[:8]) + "-"
}

func (s *winTrace) start() (err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.handle != 0 {
		return fmt.Errorf("session already started")
	}
	s.unlock, err = securestate.Lock(filepath.Dir(s.ownerPath()))
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = s.closeLocked()
		}
	}()
	var previous traceOwner
	if e := securestate.ReadJSON(s.ownerPath(), &previous); e == nil {
		if !strings.HasPrefix(previous.Name, s.prefix()) || len(previous.Name) != len(s.prefix())+32 || previous.PID <= 4 || previous.Created == 0 {
			return fmt.Errorf("invalid session ownership")
		}
		if h, e := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, previous.PID); e == nil {
			birth, e := creation(h)
			wait, waitErr := windows.WaitForSingleObject(h, 0)
			windows.CloseHandle(h)
			if e != nil || waitErr != nil || (birth == previous.Created && wait != windows.WAIT_OBJECT_0) {
				return fmt.Errorf("session owner is still present")
			}
		} else if !errors.Is(e, windows.ERROR_INVALID_PARAMETER) {
			return fmt.Errorf("cannot verify previous session owner: %w", e)
		}
		if e := stopNamed(previous.Name); e != nil {
			return e
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return e
	}

	var random [16]byte
	if _, err = rand.Read(random[:]); err != nil {
		return err
	}
	birth, e := creation(windows.CurrentProcess())
	if e != nil {
		return e
	}
	s.owner = traceOwner{Name: s.prefix() + hex.EncodeToString(random[:]), PID: uint32(os.Getpid()), Created: birth}
	if err = securestate.WriteJSON(s.ownerPath(), s.owner); err != nil {
		return err
	}

	name, _ := windows.UTF16PtrFromString(s.owner.Name)
	b := props()
	r, _, _ := startTrace.Call(uintptr(unsafe.Pointer(&s.handle)), uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&b[0])))
	if err = apiError("StartTraceW", r); err != nil {
		s.handle = 0
		return err
	}
	s.devices = devicePaths()
	s.lastLost = 0
	s.key = uintptr(nextSession.Add(1))
	sessions.Store(s.key, s)

	logfile := make([]uint64, 56)
	lb := unsafe.Slice((*byte)(unsafe.Pointer(&logfile[0])), 448)
	binary.LittleEndian.PutUint64(lb[8:], uint64(uintptr(unsafe.Pointer(name))))
	binary.LittleEndian.PutUint32(lb[28:], 0x100|0x10000000)
	binary.LittleEndian.PutUint64(lb[400:], uint64(bufferCallback))
	binary.LittleEndian.PutUint64(lb[424:], uint64(recordCallback))
	binary.LittleEndian.PutUint64(lb[440:], uint64(s.key))

	s.consumer, _, e = openTrace.Call(uintptr(unsafe.Pointer(&logfile[0])))
	runtime.KeepAlive(name)
	if s.consumer == ^uintptr(0) {
		s.consumer = 0
		return fmt.Errorf("OpenTraceW: %w", e)
	}
	s.done = make(chan error, 1)
	consumer := s.consumer
	done := s.done
	go func() {
		r, _, _ := processTrace.Call(uintptr(unsafe.Pointer(&consumer)), 1, 0, 0)
		done <- apiError("ProcessTrace", r)
	}()

	r, _, _ = enableTrace.Call(uintptr(s.handle), uintptr(unsafe.Pointer(&processProvider)), 1, 4, kernelProcessKeyword, 0, 5000, 0)
	if err = apiError("EnableTraceEx2", r); err != nil {
		return err
	}
	return nil
}

func (s *winTrace) pollHealth() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.handle == 0 {
		return fmt.Errorf("session inactive")
	}
	b := props()
	r, _, _ := controlTrace.Call(uintptr(s.handle), 0, uintptr(unsafe.Pointer(&b[0])), 0)
	if e := apiError("ControlTrace(query)", r); e != nil {
		return e
	}
	p := (*traceProperties)(unsafe.Pointer(&b[0]))
	totalLost := uint64(p.EventsLost) + uint64(p.RealTimeBuffersLost) + uint64(p.LogBuffersLost)
	if totalLost > s.lastLost {
		delta := totalLost - s.lastLost
		s.lastLost = totalLost
		s.m.recordKernelDrop(delta, "etw_events_lost")
	}
	return nil
}

func (s *winTrace) close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closeLocked()
}

func (s *winTrace) closeLocked() error {
	var err error
	if s.handle != 0 {
		_, _, _ = enableTrace.Call(uintptr(s.handle), uintptr(unsafe.Pointer(&processProvider)), 0, 0, 0, 0, 0, 0)
		err = stopNamed(s.owner.Name)
		if err == nil {
			s.handle = 0
		}
	}
	if s.consumer != 0 {
		closeTrace.Call(s.consumer)
		s.consumer = 0
	}
	if s.done != nil {
		select {
		case <-s.done:
			s.done = nil
		case <-time.After(5 * time.Second):
			return fmt.Errorf("consumer shutdown timed out")
		}
	}
	if s.key != 0 {
		sessions.Delete(s.key)
		s.key = 0
	}
	if err == nil && s.owner.Name != "" {
		_ = os.Remove(s.ownerPath())
		s.owner = traceOwner{}
	}
	if s.unlock != nil {
		s.unlock()
		s.unlock = nil
	}
	return err
}

func (s *winTrace) onEvent(r *eventRecord) {
	if r.Provider != processProvider || r.Flags&0x10c != 0 || r.ID != 1 {
		return
	}
	pidVal, ok := number(r, "ProcessID")
	if !ok || pidVal == 0 {
		pidVal = uint64(r.PID)
	}
	if pidVal == 0 {
		return
	}
	ppidVal, _ := number(r, "ParentProcessID")
	var imagePath string
	var b [8192]byte
	if property(r, "ImageName", b[:]) {
		imagePath = s.dosPath(utf16At(b[:], 0))
	}
	s.m.emit(Event{
		PID:       int32(pidVal),
		PPID:      int32(ppidVal),
		Image:     imagePath,
		Timestamp: time.Now(),
		Source:    "etw_kernel_process",
	})
}

func stopNamed(name string) error {
	n, _ := windows.UTF16PtrFromString(name)
	b := props()
	r, _, _ := controlTrace.Call(0, uintptr(unsafe.Pointer(n)), uintptr(unsafe.Pointer(&b[0])), 1)
	if r == uintptr(windows.ERROR_WMI_INSTANCE_NOT_FOUND) || r == uintptr(windows.ERROR_MORE_DATA) {
		return nil
	}
	return apiError("ControlTrace(stop)", r)
}

func creation(h windows.Handle) (uint64, error) {
	var c, e, k, u windows.Filetime
	if err := windows.GetProcessTimes(h, &c, &e, &k, &u); err != nil {
		return 0, err
	}
	return uint64(c.HighDateTime)<<32 | uint64(c.LowDateTime), nil
}

func property(r *eventRecord, name string, out []byte) bool {
	n, _ := windows.UTF16PtrFromString(name)
	d := propertyDescriptor{Name: uint64(uintptr(unsafe.Pointer(n))), Index: 0xffffffff}
	v, _, _ := getProperty.Call(uintptr(unsafe.Pointer(r)), 0, 0, 1, uintptr(unsafe.Pointer(&d)), uintptr(len(out)), uintptr(unsafe.Pointer(&out[0])))
	runtime.KeepAlive(n)
	return v == 0
}

func number(r *eventRecord, names ...string) (uint64, bool) {
	for _, name := range names {
		var b [8]byte
		if property(r, name, b[:]) {
			return binary.LittleEndian.Uint64(b[:]), true
		}
	}
	return 0, false
}

func utf16At(b []byte, off uint32) string {
	if off >= uint32(len(b)) || off%2 != 0 {
		return ""
	}
	u := make([]uint16, 0, (len(b)-int(off))/2)
	for i := int(off); i+1 < len(b); i += 2 {
		v := binary.LittleEndian.Uint16(b[i:])
		if v == 0 {
			break
		}
		u = append(u, v)
	}
	return windows.UTF16ToString(u)
}

func devicePaths() map[string]string {
	out := map[string]string{}
	for drive := 'A'; drive <= 'Z'; drive++ {
		name, _ := windows.UTF16PtrFromString(string(drive) + ":")
		b := make([]uint16, 4096)
		r, _, _ := queryDosDevice.Call(uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)))
		if r > 0 {
			out[strings.ToLower(windows.UTF16ToString(b))] = strings.ToLower(string(drive) + ":")
		}
	}
	return out
}

func (s *winTrace) dosPath(p string) string {
	p = filepath.Clean(p)
	lower := strings.ToLower(p)
	for device, drive := range s.devices {
		if strings.HasPrefix(lower, device+`\`) {
			return drive + p[len(device):]
		}
	}
	return p
}
