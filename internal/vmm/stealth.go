package vmm

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"os"
	"regexp"
	"strings"
)

// CPU profiles and the stealth machine identity (vm_create cpu=, stealth=).
//
// A CPU profile presents a real processor: QEMU's named model of its
// microarchitecture, i.e. that generation's instruction set (checked with
// "enforce": the VM does not start if the host lacks one of them, rather
// than silently dropping it), with the part's brand string, family, model
// and stepping. Under KVM a guest gets at most the host's instructions and
// its vendor, so the profiles a host can run are those of its vendor and
// generation or older.
//
// Stealth removes what only virtual machines have: the CPUID hypervisor bit
// and KVM signature, the Hyper-V enlightenments, QEMU's SMBIOS and ACPI
// strings (WAET, fw_cfg's QEMU0002, the BOCHS/BXPC table ids, via qfa's
// QEMU patch 0003), virtio storage, network and RNG, QEMU's USB and PCIe
// root port ids, the disk's "QEMU HARDDISK", 52:54:00 MACs, pvpanic and the
// monitor's EDID. In their place a plausible desktop or workstation of the
// CPU's era: OEM, model, BIOS, board and chassis serials, memory, a SATA
// disk of a real model. The identity derives from the VM id (a clone keeps
// its source's), so it is stable across restarts.

// CPUProfile is a processor a VM can present.
type CPUProfile struct {
	Name     string `json:"name"`
	Brand    string `json:"brand"`
	Vendor   string `json:"vendor"` // GenuineIntel, AuthenticAMD
	Model    string `json:"qemu_model"`
	Family   int    `json:"family"`
	ModelNo  int    `json:"model"`
	Stepping int    `json:"stepping"`
	MHz      int    `json:"mhz"`
	Cores    int    `json:"cores"`
	Threads  int    `json:"threads"`
	Kind     string `json:"kind"` // desktop, workstation
	memory   string // DDR3, DDR4
	systems  []oemSystem
}

// oemSystem is a real machine the SMBIOS describes.
type oemSystem struct {
	oem          string // dell, hp, lenovo, asus
	product      string
	family       string
	version      string
	sku          string
	board        string
	biosVersion  string
	biosDate     string // MM/DD/YYYY
	biosRelease  string // major.minor
	oemTable     string // ACPI OEM table id
	chassisTower bool
}

var cpuProfiles = []CPUProfile{
	{Name: "westmere-i7-980x", Brand: "Intel(R) Core(TM) i7 CPU       X 980  @ 3.33GHz", Vendor: "GenuineIntel", Model: "Westmere-IBRS",
		Family: 6, ModelNo: 44, Stepping: 2, MHz: 3333, Cores: 6, Threads: 12, Kind: "desktop", memory: "DDR3",
		systems: []oemSystem{
			{oem: "dell", product: "Precision WorkStation T3500", board: "09KPNV", biosVersion: "A17", biosDate: "08/29/2013", biosRelease: "17.0", oemTable: "WN09   ", chassisTower: true},
			{oem: "asus", board: "P6X58D-E", biosVersion: "0701", biosDate: "11/22/2010", biosRelease: "8.15", oemTable: "OEMXSDT ", chassisTower: true},
		}},
	{Name: "sandybridge-i7-2600", Brand: "Intel(R) Core(TM) i7-2600 CPU @ 3.40GHz", Vendor: "GenuineIntel", Model: "SandyBridge-IBRS",
		Family: 6, ModelNo: 42, Stepping: 7, MHz: 3400, Cores: 4, Threads: 8, Kind: "desktop", memory: "DDR3",
		systems: []oemSystem{
			{oem: "dell", product: "OptiPlex 990", board: "0VNP2H", biosVersion: "A23", biosDate: "11/02/2017", biosRelease: "4.6", oemTable: "CBX3   "},
			{oem: "lenovo", product: "4518A1U", family: "ThinkCentre M91p", version: "ThinkCentre M91p", board: "LENOVO", biosVersion: "9HKT61AUS", biosDate: "03/20/2013", biosRelease: "1.97", oemTable: "TC-9H   "},
		}},
	{Name: "ivybridge-i5-3570", Brand: "Intel(R) Core(TM) i5-3570 CPU @ 3.40GHz", Vendor: "GenuineIntel", Model: "IvyBridge-IBRS",
		Family: 6, ModelNo: 58, Stepping: 9, MHz: 3400, Cores: 4, Threads: 4, Kind: "desktop", memory: "DDR3",
		systems: []oemSystem{
			{oem: "dell", product: "OptiPlex 7010", board: "0GY6Y8", biosVersion: "A29", biosDate: "06/28/2018", biosRelease: "4.6", oemTable: "CBX3   "},
			{oem: "hp", product: "HP Compaq Elite 8300 SFF", sku: "QV996AV", board: "3397", biosVersion: "K01 v03.06", biosDate: "03/05/2018", biosRelease: "3.6", oemTable: "SLIC-BPC"},
		}},
	{Name: "haswell-i7-4790", Brand: "Intel(R) Core(TM) i7-4790 CPU @ 3.60GHz", Vendor: "GenuineIntel", Model: "Haswell-noTSX-IBRS",
		Family: 6, ModelNo: 60, Stepping: 3, MHz: 3600, Cores: 4, Threads: 8, Kind: "desktop", memory: "DDR3",
		systems: []oemSystem{
			{oem: "dell", product: "OptiPlex 9020", board: "0PC5F7", biosVersion: "A25", biosDate: "05/30/2019", biosRelease: "4.6", oemTable: "CBX3   "},
			{oem: "hp", product: "HP EliteDesk 800 G1 SFF", sku: "C8N26AV", board: "18E7", biosVersion: "L01 v02.75", biosDate: "05/04/2018", biosRelease: "2.75", oemTable: "SLIC-BPC"},
			{oem: "lenovo", product: "10A7S0J300", family: "ThinkCentre M93p", version: "ThinkCentre M93p", board: "SHARKBAY", biosVersion: "FBKTD8AUS", biosDate: "04/11/2019", biosRelease: "1.216", oemTable: "TC-FB   "},
		}},
	{Name: "haswell-xeon-e5-2680v3", Brand: "Intel(R) Xeon(R) CPU E5-2680 v3 @ 2.50GHz", Vendor: "GenuineIntel", Model: "Haswell-noTSX-IBRS",
		Family: 6, ModelNo: 63, Stepping: 2, MHz: 2500, Cores: 12, Threads: 24, Kind: "workstation", memory: "DDR4",
		systems: []oemSystem{
			{oem: "dell", product: "Precision Tower 5810", board: "0K240Y", biosVersion: "A34", biosDate: "10/14/2019", biosRelease: "65.34", oemTable: "CBX3   ", chassisTower: true},
			{oem: "hp", product: "HP Z440 Workstation", sku: "G1X55AV", board: "212B", biosVersion: "M60 v02.51", biosDate: "08/20/2019", biosRelease: "2.51", oemTable: "SLIC-WKS", chassisTower: true},
		}},
	{Name: "broadwell-i7-5775c", Brand: "Intel(R) Core(TM) i7-5775C CPU @ 3.30GHz", Vendor: "GenuineIntel", Model: "Broadwell-noTSX-IBRS",
		Family: 6, ModelNo: 71, Stepping: 1, MHz: 3300, Cores: 4, Threads: 8, Kind: "desktop", memory: "DDR3",
		systems: []oemSystem{
			{oem: "asus", board: "Z97-A", biosVersion: "2801", biosDate: "11/11/2015", biosRelease: "4.6", oemTable: "A M I   ", chassisTower: true},
		}},
	{Name: "broadwell-xeon-e5-2690v4", Brand: "Intel(R) Xeon(R) CPU E5-2690 v4 @ 2.60GHz", Vendor: "GenuineIntel", Model: "Broadwell-noTSX-IBRS",
		Family: 6, ModelNo: 79, Stepping: 1, MHz: 2600, Cores: 14, Threads: 28, Kind: "workstation", memory: "DDR4",
		systems: []oemSystem{
			{oem: "dell", product: "Precision Tower 7810", board: "0GWHMW", biosVersion: "A33", biosDate: "08/06/2019", biosRelease: "65.33", oemTable: "CBX3   ", chassisTower: true},
			{oem: "hp", product: "HP Z640 Workstation", sku: "T4K59AV", board: "212A", biosVersion: "M60 v02.51", biosDate: "08/20/2019", biosRelease: "2.51", oemTable: "SLIC-WKS", chassisTower: true},
			{oem: "asus", board: "X99-A II", biosVersion: "1902", biosDate: "11/29/2017", biosRelease: "5.11", oemTable: "A M I   ", chassisTower: true},
		}},
}

// hostSystems describe the machine of a VM that keeps the host's CPU.
var hostSystems = []oemSystem{
	{oem: "asus", board: "PRIME B250M-A", biosVersion: "1205", biosDate: "05/11/2018", biosRelease: "5.12", oemTable: "A M I   ", chassisTower: true},
	{oem: "dell", product: "Precision 3630 Tower", board: "0NNNCT", biosVersion: "2.15.0", biosDate: "06/21/2022", biosRelease: "2.15", oemTable: "CBX3   ", chassisTower: true},
}

// CPUProfiles lists the CPU profiles.
func CPUProfiles() []CPUProfile { return cpuProfiles }

// HostCPUBrand is the host's CPU, as its vendor and brand.
func HostCPUBrand() string {
	h := hostCPU()
	return strings.TrimSpace(h.vendor + " " + h.brand)
}

// cpuProfile finds a profile by name ("" and "host": none).
func cpuProfile(name string) (*CPUProfile, error) {
	if name == "" || name == "host" {
		return nil, nil
	}
	for i := range cpuProfiles {
		if cpuProfiles[i].Name == name {
			p := &cpuProfiles[i]
			if v := hostCPU().vendor; v != "" && v != p.Vendor {
				return nil, fmt.Errorf("cpu %s is a %s part; under KVM a guest can only present the host's vendor (%s)", name, p.Vendor, v)
			}
			return p, nil
		}
	}
	names := []string{"host"}
	for _, p := range cpuProfiles {
		names = append(names, p.Name)
	}
	return nil, fmt.Errorf("unknown cpu %q; one of: %s", name, strings.Join(names, ", "))
}

type hostCPUInfo struct{ vendor, brand string }

// hostCPU reads the host's CPU vendor and brand (the container shares the
// host's /proc/cpuinfo).
func hostCPU() hostCPUInfo {
	b, err := os.ReadFile("/proc/cpuinfo")
	if err != nil {
		return hostCPUInfo{}
	}
	var h hostCPUInfo
	for _, l := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		switch strings.TrimSpace(k) {
		case "vendor_id":
			h.vendor = strings.TrimSpace(v)
		case "model name":
			h.brand = strings.TrimSpace(v)
		}
		if h.vendor != "" && h.brand != "" {
			break
		}
	}
	return h
}

// cpuEnv sets a profile's model and flags: its microarchitecture with
// enforce, family/model/stepping, VT-x for VBS (named models lack it). The
// brand string has spaces: it goes in the VM's config file (cpuConfig).
func cpuEnv(env map[string]string, p *CPUProfile, vbs bool) {
	env["CPU_MODEL"] = p.Model
	flags := fmt.Sprintf("enforce,family=%d,model=%d,stepping=%d", p.Family, p.ModelNo, p.Stepping)
	if vbs {
		flags += ",+vmx"
	}
	env["CPU_FLAGS"] = joinFlags(env["CPU_FLAGS"], flags)
}

func cpuConfig(p *CPUProfile) string {
	return globalCfg(p.Model+"-x86_64-cpu", "model-id", p.Brand)
}

func joinFlags(a, b string) string {
	switch {
	case a == "":
		return b
	case b == "":
		return a
	}
	return a + "," + b
}

// ---------------------------------------------------------------- stealth identity

// identity is what a stealth VM's firmware and devices say about it.
type identity struct {
	sys                                oemSystem
	manufacturer, boardMfr, biosVendor string
	serial, boardSerial, uuid          string
	brand                              string
	mhz                                int
	memMfr, memPart, memSerial         string
	memSpeed                           int
	disk                               diskModel
	diskSerial                         string
	mac, kdnetMAC                      string
	oemID                              string
	subsysVendor, subsysID             int // PCI subsystem of the board's devices
}

type diskModel struct {
	model, firmware, serial string // serial: pattern (# digit, ? alnum, % hex)
	gb                      int
	ssd                     bool
	era                     string // DDR3 (older desktops), DDR4 or "" (any)
}

var diskModels = []diskModel{
	{model: "Samsung SSD 840 EVO 250GB", firmware: "EXT0BB6Q", serial: "S1DBNSAD#####?", gb: 250, ssd: true, era: "DDR3"},
	{model: "Samsung SSD 850 EVO 500GB", firmware: "EMT02B6Q", serial: "S21JNXAG#####?", gb: 500, ssd: true},
	{model: "Crucial_CT275MX300SSD1", firmware: "M0CR040", serial: "1640%%%%%%%%", gb: 275, ssd: true},
	{model: "ST1000DM003-1CH162", firmware: "CC47", serial: "Z1D?????", gb: 1000, era: "DDR3"},
	{model: "WDC WD10EZEX-08WN4A0", firmware: "01.01A01", serial: "WD-WCC6Y???????", gb: 1000},
	{model: "Samsung SSD 850 PRO 512GB", firmware: "EXM04B6Q", serial: "S250NXAG#####?", gb: 512, ssd: true, era: "DDR4"},
	{model: "INTEL SSDSC2BB480G6", firmware: "G2010150", serial: "BTWA########480BGN", gb: 480, ssd: true, era: "DDR4"},
}

// Locally administered-free OUIs of the NICs these machines ship with.
var ouis = map[string][]string{
	"dell":   {"B8:CA:3A", "F8:B1:56", "18:66:DA", "D4:BE:D9"},
	"hp":     {"3C:D9:2B", "9C:8E:99", "A0:D3:C1", "70:5A:0F"},
	"asus":   {"BC:EE:7B", "2C:56:DC", "AC:22:0B", "30:5A:3A"},
	"lenovo": {"00:1B:21", "A0:36:9F", "68:05:CA", "6C:88:14"},
}

// seeded returns a generator fixed by the VM's MAC id (a clone keeps its
// source's identity).
func seeded(id, what string) *rand.Rand {
	h := sha256.Sum256([]byte("qfa-stealth/" + what + "/" + id))
	return rand.New(rand.NewPCG(binary.LittleEndian.Uint64(h[:8]), binary.LittleEndian.Uint64(h[8:16])))
}

func pattern(r *rand.Rand, p string, n int) string {
	const digits, alnum, hex = "0123456789", "0123456789ABCDEFGHJKLMNPRSTVWXYZ", "0123456789ABCDEF"
	var b strings.Builder
	for _, c := range p {
		switch c {
		case '#':
			b.WriteByte(digits[r.IntN(len(digits))])
		case '?':
			b.WriteByte(alnum[r.IntN(len(alnum))])
		case '%':
			b.WriteByte(hex[r.IntN(len(hex))])
		default:
			b.WriteRune(c)
		}
	}
	for b.Len() < n {
		b.WriteByte(digits[r.IntN(len(digits))])
	}
	return b.String()
}

func macFrom(r *rand.Rand, oui string) string {
	return fmt.Sprintf("%s:%02X:%02X:%02X", oui, r.IntN(256), r.IntN(256), r.IntN(256))
}

// stealthKDNetMAC is the MAC of a stealth VM's KDNET NIC.
func stealthKDNetMAC(id string) string {
	r := seeded(id, "kdnet")
	return macFrom(r, ouis["lenovo"][r.IntN(len(ouis["lenovo"]))])
}

// newIdentity picks a machine for the CPU (p nil: the host's) and fills in
// its serials. minGB: the smallest disk that holds the image.
func newIdentity(id string, p *CPUProfile, minGB int) identity {
	r := seeded(id, "identity")
	var it identity
	systems, mem := hostSystems, "DDR4"
	it.brand, it.mhz = hostCPU().brand, 0
	if p != nil {
		systems, mem, it.brand, it.mhz = p.systems, p.memory, p.Brand, p.MHz
	}
	if it.brand == "" {
		it.brand = "Intel(R) Core(TM) i7-4790 CPU @ 3.60GHz"
	}
	if it.mhz == 0 {
		it.mhz = 3600
		if m := regexp.MustCompile(`@ ([0-9.]+)GHz`).FindStringSubmatch(it.brand); m != nil {
			var g float64
			if _, err := fmt.Sscan(m[1], &g); err == nil {
				it.mhz = int(g * 1000)
			}
		}
	}
	it.sys = systems[r.IntN(len(systems))]
	s := it.sys
	switch s.oem {
	case "dell":
		it.manufacturer, it.boardMfr, it.biosVendor, it.oemID = "Dell Inc.", "Dell Inc.", "Dell Inc.", "DELL  "
		tag := pattern(r, "???????", 7)
		it.serial = tag
		it.boardSerial = "/" + tag + "/CN" + pattern(r, "#############", 13) + "/"
	case "hp":
		it.manufacturer, it.boardMfr, it.biosVendor, it.oemID = "Hewlett-Packard", "Hewlett-Packard", "Hewlett-Packard", "HPQOEM"
		it.serial = "CZC" + pattern(r, "####???", 7)
		it.boardSerial = "PG" + pattern(r, "???###########", 14)
	case "lenovo":
		it.manufacturer, it.boardMfr, it.biosVendor, it.oemID = "LENOVO", "LENOVO", "LENOVO", "LENOVO"
		it.serial = "MJ" + pattern(r, "??????", 6)
		it.boardSerial = "L1HF" + pattern(r, "######?", 7)
	default: // asus: a home-built PC, the OEM fields left at the board's defaults
		it.manufacturer, it.boardMfr, it.biosVendor, it.oemID = "System manufacturer", "ASUSTeK COMPUTER INC.", "American Megatrends Inc.", "ALASKA"
		it.serial = "System Serial Number"
		it.boardSerial = pattern(r, "###############", 15)
	}
	u := make([]byte, 16)
	for i := range u {
		u[i] = byte(r.IntN(256))
	}
	u[6] = u[6]&0x0f | 0x40
	u[8] = u[8]&0x3f | 0x80
	it.uuid = fmt.Sprintf("%X-%X-%X-%X-%X", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])
	if s.oem == "dell" { // Dell's UUIDs spell DELL and the service tag
		t := it.serial
		it.uuid = fmt.Sprintf("4C4C4544-00%X-%X10-80%X-%XC04F%X", t[0:1], t[1:2], t[2:3], t[3:4], t[4:7])
	}
	// memory
	if mem == "DDR4" {
		it.memMfr, it.memPart, it.memSpeed = "Samsung", "M393A2G40DB0-CPB", 2133
		if r.IntN(2) == 0 {
			it.memMfr, it.memPart = "SK Hynix", "HMA42GR7AFR4N-TF"
		}
	} else {
		it.memMfr, it.memPart, it.memSpeed = "Samsung", "M378B1G73QH0-CK0", 1600
		if r.IntN(2) == 0 {
			it.memMfr, it.memPart = "Kingston", "99U5471-031.A00LF"
		}
	}
	it.memSerial = pattern(r, "%%%%%%%%", 8)
	// disk: a model of the era that holds the image
	var fits []diskModel
	for _, d := range diskModels {
		if d.gb >= minGB && (d.era == "" || d.era == mem) {
			fits = append(fits, d)
		}
	}
	if len(fits) == 0 {
		fits = []diskModel{{model: "WDC WD20EZRZ-00Z5HB0", firmware: "80.00A80", serial: "WD-WCC4M???????", gb: max(2000, minGB)}}
	}
	it.disk = fits[r.IntN(len(fits))]
	it.diskSerial = pattern(r, it.disk.serial, 0)
	it.subsysVendor = map[string]int{"dell": 0x1028, "hp": 0x103c, "lenovo": 0x17aa, "asus": 0x1043}[s.oem]
	it.subsysID = 0x0500 + r.IntN(0x200)
	oui := ouis[s.oem]
	it.mac = macFrom(r, oui[r.IntN(len(oui))])
	it.kdnetMAC = stealthKDNetMAC(id)
	return it
}

// diskGiB is the disk size a stealth VM gets: its model's capacity (GB),
// in whole GiB as the overlay is sized.
func (it identity) diskGiB() int { return int(int64(it.disk.gb) * 1000_000_000 >> 30) }

// stealthEnv turns off qemux's virtual devices and picks real ones: SATA
// (AHCI) disk, an Intel e1000e NIC with the OEM's MAC, NEC's xHCI, no
// virtio RNG, the VGA without its "QEMU Monitor" EDID, no hypervisor CPUID.
func stealthEnv(env map[string]string, it identity) {
	env["VM"] = "N"
	env["CPU_FLAGS"] = joinFlags(env["CPU_FLAGS"], "-hypervisor,kvm=off")
	env["DISK_TYPE"] = "sata"
	if it.disk.ssd {
		env["DISK_ROTATION"] = "1"
	} else {
		env["DISK_ROTATION"] = "7200"
	}
	env["ADAPTER"] = "e1000e"
	env["MAC"] = it.mac
	env["USB"] = "nec-usb-xhci,id=xhci"
	env["RNG"] = "N"
	env["VGA"] = "VGA,edid=off"
	env["UUID"] = it.uuid
	env["HPET"] = "Y"
	env["BALLOON"] = "N"
	env["SMBIOS_HOST_SERIAL"] = "N"
}

// stealthConfig is the VM's QEMU config file part (-readconfig): machine
// and device properties, whose values have spaces.
func stealthConfig(it identity) string {
	var b strings.Builder
	fmt.Fprintf(&b, "[machine]\n  x-stealth = \"on\"\n  x-oem-id = %q\n  x-oem-table-id = %q\n", it.oemID, fmt.Sprintf("%-8s", it.sys.oemTable))
	b.WriteString(globalCfg("ide-hd", "model", it.disk.model))
	b.WriteString(globalCfg("ide-hd", "serial", it.diskSerial))
	b.WriteString(globalCfg("ide-hd", "ver", it.disk.firmware))
	b.WriteString(globalCfg("ide-cd", "model", "HL-DT-ST DVD+-RW GHB0N"))
	b.WriteString(globalCfg("ide-cd", "ver", "A1C0"))
	// The tablet (absolute pointer, which VNC needs) as a Logitech mouse.
	b.WriteString(globalCfg("usb-tablet", "x-manufacturer", "Logitech"))
	b.WriteString(globalCfg("usb-tablet", "x-product", "USB Optical Mouse"))
	b.WriteString(globalCfg("usb-tablet", "x-id-vendor", "0x046d"))
	b.WriteString(globalCfg("usb-tablet", "x-id-product", "0xc077"))
	// PCIe root ports (Red Hat 1b36:000c) as Intel 8 Series ones.
	b.WriteString(globalCfg("pcie-root-port", "x-id-vendor", "0x8086"))
	b.WriteString(globalCfg("pcie-root-port", "x-id-device", "0x8c10"))
	// Every PCI device carries the board maker's subsystem id, as onboard
	// devices do (QEMU's is Red Hat 1af4:1100)...
	b.WriteString(globalCfg("pci-device", "x-id-subsys-vendor", fmt.Sprintf("0x%04x", it.subsysVendor)))
	b.WriteString(globalCfg("pci-device", "x-id-subsys", fmt.Sprintf("0x%04x", it.subsysID)))
	// ...but the virtio-serial channel, whose Windows driver matches its own.
	b.WriteString(globalCfg("virtio-serial-pci", "x-id-subsys-vendor", "0x1af4"))
	b.WriteString(globalCfg("virtio-serial-pci", "x-id-subsys", "0x0003"))
	return b.String()
}

// stealthArgs are the SMBIOS options, one argument per line of the file
// qemux appends to QEMU's command line (QFA_ARGS_FILE): readconfig does not
// take -smbios, and qemux splits ARGUMENTS on spaces.
func stealthArgs(it identity) []string {
	s := it.sys
	opt := func(kv ...string) string {
		var parts []string
		for i := 0; i+1 < len(kv); i += 2 {
			if kv[i+1] != "" {
				parts = append(parts, kv[i]+"="+strings.ReplaceAll(kv[i+1], ",", ",,"))
			}
		}
		return strings.Join(parts, ",")
	}
	product, family, version := s.product, s.family, s.version
	if version == "" { // QEMU would put its machine type (pc-q35-x.y)
		version = "Not Specified"
	}
	if s.oem == "asus" {
		product, family, version = "System Product Name", "To be filled by O.E.M.", "System Version"
	}
	sku := s.sku
	if sku == "" && s.oem == "dell" {
		f := strings.Fields(s.product)
		sku = f[len(f)-1]
	}
	boardVer := "A00"
	if s.oem == "asus" {
		boardVer = "Rev 1.xx"
	}
	return []string{
		"-smbios", opt("type", "0", "vendor", it.biosVendor, "version", s.biosVersion, "date", s.biosDate, "release", s.biosRelease, "uefi", "on", "vm", "off"),
		"-smbios", opt("type", "1", "manufacturer", it.manufacturer, "product", product, "version", version, "serial", it.serial, "sku", sku, "family", family),
		"-smbios", opt("type", "2", "manufacturer", it.boardMfr, "product", s.board, "version", boardVer, "serial", it.boardSerial, "asset", "Default string", "location", "To be filled by O.E.M."),
		"-smbios", opt("type", "3", "manufacturer", it.manufacturer, "version", "Not Specified", "serial", it.serial, "asset", "Default string", "sku", "Default string"),
		"-smbios", opt("type", "4", "sock_pfx", "SOCKET", "manufacturer", "Intel(R) Corporation", "version", it.brand, "serial", "To Be Filled By O.E.M.",
			"asset", "To Be Filled By O.E.M.", "part", "To Be Filled By O.E.M.", "max-speed", fmt.Sprint(it.mhz+400), "current-speed", fmt.Sprint(it.mhz)),
		"-smbios", opt("type", "17", "loc_pfx", "DIMM", "bank", "BANK", "manufacturer", it.memMfr, "serial", it.memSerial, "part", it.memPart, "speed", fmt.Sprint(it.memSpeed)),
	}
}

func globalCfg(driver, prop, value string) string {
	if value == "" {
		return ""
	}
	return fmt.Sprintf("[global]\n  driver = %q\n  property = %q\n  value = %q\n", driver, prop, value)
}
