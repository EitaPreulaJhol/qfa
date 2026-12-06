package vmm

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"math/rand/v2"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
)

// CPU profiles and the stealth machine identity (vm_create cpu=, stealth=).
//
// A CPU profile presents a real processor: QEMU's named model of its
// microarchitecture, i.e. that generation's instruction set (checked with
// "enforce": the VM does not start if the host lacks one of them, rather
// than silently dropping it), with the part's brand string, family, model,
// stepping, core and thread layout and caches. Under KVM a guest gets at
// most the host's instructions and its vendor, so the profiles a host can
// run are those of its vendor and generation or older; and the TSC runs at
// the host's frequency (no TSC scaling before Skylake), so a profile whose
// brand string names the host's clock is the convincing one.
//
// Stealth removes what only virtual machines have: the CPUID hypervisor bit
// and KVM signature, the Hyper-V enlightenments, QEMU's SMBIOS and ACPI
// strings (WAET, fw_cfg's QEMU0002, the BOCHS/BXPC table ids, via qfa's
// QEMU patch 0003), virtio storage, network and RNG, QEMU's USB and PCIe
// root port ids, the disk's "QEMU HARDDISK", 52:54:00 MACs, pvpanic and the
// "QEMU Monitor". In their place a plausible desktop or workstation of the
// CPU's era: OEM, model, BIOS, board and chassis serials, memory modules,
// caches, ports, slots, sensors, a SATA disk and a monitor of real models.
// The identity derives from the VM id (a clone keeps its source's), so it
// is stable across restarts.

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
	L3KB     int    `json:"l3_kb"`
	Kind     string `json:"kind"` // desktop, workstation
	gen      int    // 1 Westmere, 2 Sandy Bridge, 3 Ivy Bridge, 4 Haswell, 5 Broadwell
	socket   byte   // SMBIOS processor upgrade (socket)
	family   byte   // SMBIOS processor family
	memory   string // DDR3, DDR4
	systems  []oemSystem
	// The platform's PCI ids: the host bridge (the CPU's DMI/DRAM
	// controller, at 00:00.0) and the graphics (the CPU's integrated GPU,
	// or a discrete card of the era for a CPU without one).
	hostBridge uint16
	gpu        [2]uint16 // vendor, device
}

// SMBIOS processor families and sockets.
const (
	famXeon, famI7, famI5           = 0xB3, 0xC6, 0xCD
	lga1366, lga1155, lga2011       = 0x20, 0x24, 0x26
	lga1150, lga2011v3, socketOther = 0x2D, 0x39, 0x01
)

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
	chipset      *chipset
	codec        uint32    // HD Audio codec vendor and device id
	tpm          *tpmModel // nil: none (or a TPM 1.2, off in setup)
}

// tpmModel is a discrete TPM 2.0 chip on the LPC bus (TIS at 0xfed40000)
// as qemu's tpm-tis presents it (patch 0003): its TIS ids and the vendor
// properties TPM2_GetCapability reports (Windows' Get-Tpm: ManufacturerIdTxt,
// ManufacturerVersion), over swtpm's IBM ones.
type tpmModel struct {
	name         string
	vid, did     uint16
	rid          uint8
	manufacturer string // TPM_PT_MANUFACTURER, 4 chars
	vendor       string // TPM_PT_VENDOR_STRING_1..4
	fw1, fw2     uint32 // TPM_PT_FIRMWARE_VERSION_1/2
	revision     uint32 // spec revision * 100
	year, day    uint32 // the revision's date
}

var (
	// Dell's TPM 2.0 update (DellTpm2.0_Fw1.3.2.8) for the Nuvoton NPCT650
	// TPM 1.2 of its 2014 Precision towers.
	nuvotonNPCT650 = &tpmModel{name: "Nuvoton NPCT650 (TPM 2.0 1.3.2.8)", vid: 0x1050, did: 0x00fe, rid: 0x02,
		manufacturer: "NTC", vendor: "NPCT65x", fw1: 0x00010003, fw2: 0x00020008, revision: 116, year: 2014, day: 303}
	// HP's Infineon TPM SoftPaq for the SLB9660 TPM 1.2 of its Z workstations:
	// TPM 2.0 firmware 5.62.3126.0 (an SLB9665).
	infineonSLB9665 = &tpmModel{name: "Infineon SLB9665 (TPM 2.0 5.62.3126.0)", vid: 0x15d1, did: 0x001b, rid: 0x10,
		manufacturer: "IFX", vendor: "SLB9665", fw1: 0x0005003e, fw2: 0x000c3600, revision: 116, year: 2014, day: 303}
)

// chipset is the PCI ids of a board's southbridge (PCH) functions, which
// replace Q35's ICH9 ones (2007, older than any profile). The host bridge
// (MCH 8086:29c0) stays: OVMF only boots on Q35's or i440FX's.
type chipset struct {
	name                            string
	lpc, ahci, smbus, hda, rootPort uint16
	xhci                            uint16    // 0: none in the chipset (an add-on NEC controller)
	mei                             uint16    // the ME's HECI at 00:16.0; 0: none
	ehci                            [2]uint16 // EHCI #1 (00:1d), #2 (00:1a)
	rmh                             [2]uint16 // Intel's rate matching hubs on them (8087:...)
	uhci                            [6]uint16 // ICH10R: UHCI companions instead of hubs
	// The board's memory map: the MMCONFIG area's base (PCIEXBAR, which
	// OVMF build programs it: ovmfCode), where RAM below 4 GB ends (TOLUD),
	// and the RAM the firmware takes from the OS (TSEG, the ME's UMA, the
	// integrated graphics' stolen memory), in MiB.
	mmcfg, tolud uint32
	stolenMiB    int64
}

// ovmfCode is qfa's OVMF build (images/qemu/Dockerfile) with the
// chipset's MMCONFIG base: client boards 0xF8000000 (64 MB, buses 0-63),
// Xeon E5 ones 0x80000000, X58 and X79 0xE0000000 (QEMU's).
func (cs *chipset) ovmfCode() string {
	switch cs.mmcfg {
	case 0xF8000000:
		return "OVMF_CODE_4M.qfa-f8.fd"
	case 0x80000000:
		return "OVMF_CODE_4M.qfa-80.fd"
	}
	return "OVMF_CODE_4M.qfa.fd"
}

// The memory maps (TOLUD, MMCONFIG) of the boards: X58/X79 3 GB of RAM
// below 4 GB and MMCONFIG at 0xE0000000; client boards (integrated
// graphics) RAM up to 0xDF800000 and MMCONFIG at 0xF8000000; Xeon E5 2 GB
// and MMCONFIG at 0x80000000, the PCI window above it.
const (
	memX58    = 0xC0000000
	memClient = 0xDF800000
	memXeon   = 0x80000000
)

var (
	ich10r = &chipset{name: "X58 + ICH10R", lpc: 0x3a16, ahci: 0x3a22, smbus: 0x3a30, hda: 0x3a3e, rootPort: 0x3a40,
		ehci: [2]uint16{0x3a3a, 0x3a3c}, uhci: [6]uint16{0x3a34, 0x3a35, 0x3a36, 0x3a37, 0x3a38, 0x3a39}, mmcfg: 0xE0000000, tolud: memX58, stolenMiB: 40}
	q67 = &chipset{name: "Q67", lpc: 0x1c4e, ahci: 0x1c02, smbus: 0x1c22, hda: 0x1c20, rootPort: 0x1c10,
		mei: 0x1c3a, ehci: [2]uint16{0x1c26, 0x1c2d}, rmh: [2]uint16{0x0024, 0x0024}, mmcfg: 0xF8000000, tolud: memClient, stolenMiB: 136}
	x79 = &chipset{name: "X79", lpc: 0x1d41, ahci: 0x1d02, smbus: 0x1d22, hda: 0x1d20, rootPort: 0x1d10,
		mei: 0x1d3a, ehci: [2]uint16{0x1d26, 0x1d2d}, rmh: [2]uint16{0x0024, 0x0024}, mmcfg: 0xE0000000, tolud: memX58, stolenMiB: 72}
	q77 = &chipset{name: "Q77", lpc: 0x1e47, ahci: 0x1e02, smbus: 0x1e22, hda: 0x1e20, rootPort: 0x1e10, xhci: 0x1e31,
		mei: 0x1e3a, ehci: [2]uint16{0x1e26, 0x1e2d}, rmh: [2]uint16{0x0024, 0x0024}, mmcfg: 0xF8000000, tolud: memClient, stolenMiB: 136}
	q87 = &chipset{name: "Q87", lpc: 0x8c4e, ahci: 0x8c02, smbus: 0x8c22, hda: 0x8c20, rootPort: 0x8c10, xhci: 0x8c31,
		mei: 0x8c3a, ehci: [2]uint16{0x8c26, 0x8c2d}, rmh: [2]uint16{0x8000, 0x8008}, mmcfg: 0xF8000000, tolud: memClient, stolenMiB: 136}
	z97 = &chipset{name: "Z97", lpc: 0x8cc4, ahci: 0x8c82, smbus: 0x8ca2, hda: 0x8ca0, rootPort: 0x8c90, xhci: 0x8cb1,
		mei: 0x8cba, ehci: [2]uint16{0x8ca6, 0x8cad}, rmh: [2]uint16{0x8000, 0x8008}, mmcfg: 0xF8000000, tolud: memClient, stolenMiB: 136}
	c612 = &chipset{name: "C612", lpc: 0x8d44, ahci: 0x8d02, smbus: 0x8d22, hda: 0x8d20, rootPort: 0x8d10, xhci: 0x8d31,
		mei: 0x8d3a, ehci: [2]uint16{0x8d26, 0x8d2d}, rmh: [2]uint16{0x8002, 0x800a}, mmcfg: 0x80000000, tolud: memXeon, stolenMiB: 72}
	x99 = &chipset{name: "X99", lpc: 0x8d47, ahci: 0x8d02, smbus: 0x8d22, hda: 0x8d20, rootPort: 0x8d10, xhci: 0x8d31,
		mei: 0x8d3a, ehci: [2]uint16{0x8d26, 0x8d2d}, rmh: [2]uint16{0x8002, 0x800a}, mmcfg: 0x80000000, tolud: memXeon, stolenMiB: 72}
)

// keyboards: the OEM's USB keyboard (vendor, product, strings); a
// home-built PC and Lenovo's get a Logitech K120.
var keyboards = map[string]struct {
	vendor, product uint16
	mfr, name       string
}{
	"dell":   {0x413c, 0x2107, "Dell", "Dell USB Entry Keyboard"},
	"hp":     {0x03f0, 0x0024, "CHICONY", "HP Basic USB Keyboard"},
	"lenovo": {0x046d, 0xc31c, "Logitech", "USB Keyboard"},
	"asus":   {0x046d, 0xc31c, "Logitech", "USB Keyboard"},
}

// lanPort is the PCIe root port function (00:1c.N) of the onboard NIC,
// the next one the KDNET NIC's: after the hotplug ports.
const lanPortID = "qfa_lan"

// kdnetBus puts a stealth VM's KDNET NIC behind the second LAN port.
func kdnetBus(stealth bool) string {
	if !stealth {
		return ""
	}
	return ",bus=" + lanPortID + "1"
}

// stealthOnboard is the rest of an Intel board's onboard devices: the
// ME's HECI (00:16.0), the EHCI controllers (00:1d.0, 00:1a.0) with
// Intel's rate matching hubs (ICH10R: EHCI at .7 with UHCI companions),
// and a USB keyboard on the xHCI. Their ids are in stealthConfig.
func stealthOnboard(it identity) string {
	cs := it.sys.chipset
	var b strings.Builder
	if cs.mei != 0 {
		b.WriteString(" -device x-mei,bus=pcie.0,addr=0x16")
	}
	for i, slot := range []int{0x1d, 0x1a} {
		if cs.uhci[0] != 0 {
			fmt.Fprintf(&b, " -device ich9-usb-ehci%d,id=ehci%d,bus=pcie.0,addr=0x%x.7,multifunction=on", i+1, i+1, slot)
			for f := 0; f < 3; f++ {
				mf := ""
				if f == 0 {
					mf = ",multifunction=on"
				}
				fmt.Fprintf(&b, " -device ich9-usb-uhci%d,masterbus=ehci%d.0,firstport=%d,bus=pcie.0,addr=0x%x.%d%s", i*3+f+1, i+1, f*2, slot, f, mf)
			}
			continue
		}
		ports := []int{8, 6}[i]
		fmt.Fprintf(&b, " -device ich9-usb-ehci%d,id=ehci%d,bus=pcie.0,addr=0x%x.0", i+1, i+1, slot)
		fmt.Fprintf(&b, " -device usb-hub,bus=ehci%d.0,port=1,x-high-speed=on,ports=%d,x-id-vendor=0x8087,x-id-product=0x%04x", i+1, ports, cs.rmh[i])
	}
	b.WriteString(" -device usb-kbd,bus=xhci.0")
	return b.String()
}

// onboardConfig: the ids of stealthOnboard's devices.
func onboardConfig(it identity) string {
	cs := it.sys.chipset
	id := func(v uint16) string { return fmt.Sprintf("0x%04x", v) }
	var b strings.Builder
	if cs.mei != 0 {
		b.WriteString(globalCfg("x-mei", "x-id-device", id(cs.mei)))
	}
	for i := range cs.ehci {
		b.WriteString(globalCfg(fmt.Sprintf("ich9-usb-ehci%d", i+1), "x-id-device", id(cs.ehci[i])))
	}
	for i, d := range cs.uhci {
		if d != 0 {
			b.WriteString(globalCfg(fmt.Sprintf("ich9-usb-uhci%d", i+1), "x-id-device", id(d)))
		}
	}
	// Mice and keyboards are low/full-speed devices, not high-speed.
	b.WriteString(globalCfg("usb-tablet", "usb_version", "1"))
	b.WriteString(globalCfg("usb-kbd", "usb_version", "1"))
	k := keyboards[it.sys.oem]
	b.WriteString(globalCfg("usb-kbd", "x-id-vendor", id(k.vendor)))
	b.WriteString(globalCfg("usb-kbd", "x-id-product", id(k.product)))
	b.WriteString(globalCfg("usb-kbd", "x-manufacturer", k.mfr))
	b.WriteString(globalCfg("usb-kbd", "x-product", k.name))
	return b.String()
}

// HD Audio codecs (vendor << 16 | device).
const (
	alc221, alc269, alc280, alc662   = 0x10ec0221, 0x10ec0269, 0x10ec0280, 0x10ec0662
	alc889, alc892, alc1150, ad1984a = 0x10ec0889, 0x10ec0892, 0x10ec0900, 0x11d4194a
)

var (
	dellT3500  = oemSystem{oem: "dell", product: "Precision WorkStation T3500", board: "09KPNV", biosVersion: "A17", biosDate: "08/29/2013", biosRelease: "17.0", oemTable: "WN09   ", chassisTower: true, chipset: ich10r, codec: ad1984a}
	asusX58    = oemSystem{oem: "asus", board: "P6X58D-E", biosVersion: "0701", biosDate: "11/22/2010", biosRelease: "8.15", oemTable: "OEMXSDT ", chassisTower: true, chipset: ich10r, codec: alc889}
	asusX79    = oemSystem{oem: "asus", board: "P9X79", biosVersion: "4801", biosDate: "08/07/2014", biosRelease: "4.6", oemTable: "A M I   ", chassisTower: true, chipset: x79, codec: alc892}
	dell990    = oemSystem{oem: "dell", product: "OptiPlex 990", board: "0VNP2H", biosVersion: "A23", biosDate: "11/02/2017", biosRelease: "4.6", oemTable: "CBX3   ", chipset: q67, codec: alc269}
	lenovoM91p = oemSystem{oem: "lenovo", product: "4518A1U", family: "ThinkCentre M91p", version: "ThinkCentre M91p", board: "LENOVO", biosVersion: "9HKT61AUS", biosDate: "03/20/2013", biosRelease: "1.97", oemTable: "TC-9H   ", chipset: q67, codec: alc662}
	dell7010   = oemSystem{oem: "dell", product: "OptiPlex 7010", board: "0GY6Y8", biosVersion: "A29", biosDate: "06/28/2018", biosRelease: "4.6", oemTable: "CBX3   ", chipset: q77, codec: alc269}
	hp8300     = oemSystem{oem: "hp", product: "HP Compaq Elite 8300 SFF", sku: "QV996AV", board: "3397", biosVersion: "K01 v03.06", biosDate: "03/05/2018", biosRelease: "3.6", oemTable: "SLIC-BPC", chipset: q77, codec: alc221}
	lenovoM92p = oemSystem{oem: "lenovo", product: "3238C6U", family: "ThinkCentre M92p", version: "ThinkCentre M92p", board: "MAHOBAY", biosVersion: "9SKT9BAUS", biosDate: "03/07/2018", biosRelease: "1.155", oemTable: "TC-9S   ", chipset: q77, codec: alc662}
	dell9020   = oemSystem{oem: "dell", product: "OptiPlex 9020", board: "0PC5F7", biosVersion: "A25", biosDate: "05/30/2019", biosRelease: "4.6", oemTable: "CBX3   ", chipset: q87, codec: alc280}
	hp800g1    = oemSystem{oem: "hp", product: "HP EliteDesk 800 G1 SFF", sku: "C8N26AV", board: "18E7", biosVersion: "L01 v02.75", biosDate: "05/04/2018", biosRelease: "2.75", oemTable: "SLIC-BPC", chipset: q87, codec: alc221}
	lenovoM93p = oemSystem{oem: "lenovo", product: "10A7S0J300", family: "ThinkCentre M93p", version: "ThinkCentre M93p", board: "SHARKBAY", biosVersion: "FBKTD8AUS", biosDate: "04/11/2019", biosRelease: "1.216", oemTable: "TC-FB   ", chipset: q87, codec: alc662}
	dell5810   = oemSystem{oem: "dell", product: "Precision Tower 5810", board: "0K240Y", biosVersion: "A34", biosDate: "10/14/2019", biosRelease: "65.34", oemTable: "CBX3   ", chassisTower: true, chipset: c612, codec: alc280, tpm: nuvotonNPCT650}
	hpZ440     = oemSystem{oem: "hp", product: "HP Z440 Workstation", sku: "G1X55AV", board: "212B", biosVersion: "M60 v02.51", biosDate: "08/20/2019", biosRelease: "2.51", oemTable: "SLIC-WKS", chassisTower: true, chipset: c612, codec: alc221, tpm: infineonSLB9665}
	asusZ97    = oemSystem{oem: "asus", board: "Z97-A", biosVersion: "2801", biosDate: "11/11/2015", biosRelease: "4.6", oemTable: "A M I   ", chassisTower: true, chipset: z97, codec: alc892}
	dell7810   = oemSystem{oem: "dell", product: "Precision Tower 7810", board: "0GWHMW", biosVersion: "A33", biosDate: "08/06/2019", biosRelease: "65.33", oemTable: "CBX3   ", chassisTower: true, chipset: c612, codec: alc280, tpm: nuvotonNPCT650}
	hpZ640     = oemSystem{oem: "hp", product: "HP Z640 Workstation", sku: "T4K59AV", board: "212A", biosVersion: "M60 v02.51", biosDate: "08/20/2019", biosRelease: "2.51", oemTable: "SLIC-WKS", chassisTower: true, chipset: c612, codec: alc221, tpm: infineonSLB9665}
	asusX99    = oemSystem{oem: "asus", board: "X99-A II", biosVersion: "1902", biosDate: "11/29/2017", biosRelease: "5.11", oemTable: "A M I   ", chassisTower: true, chipset: x99, codec: alc1150}
)

var cpuProfiles = []CPUProfile{
	{Name: "westmere-i7-970", Brand: "Intel(R) Core(TM) i7 CPU         970  @ 3.20GHz", Vendor: "GenuineIntel", Model: "Westmere-IBRS",
		Family: 6, ModelNo: 44, Stepping: 2, MHz: 3200, Cores: 6, Threads: 12, L3KB: 12288, Kind: "desktop", gen: 1, socket: lga1366, family: famI7, memory: "DDR3", hostBridge: 0x3405, gpu: [2]uint16{0x10de, 0x0e22},
		systems: []oemSystem{dellT3500, asusX58}},
	{Name: "westmere-i7-980x", Brand: "Intel(R) Core(TM) i7 CPU       X 980  @ 3.33GHz", Vendor: "GenuineIntel", Model: "Westmere-IBRS",
		Family: 6, ModelNo: 44, Stepping: 2, MHz: 3333, Cores: 6, Threads: 12, L3KB: 12288, Kind: "desktop", gen: 1, socket: lga1366, family: famI7, memory: "DDR3", hostBridge: 0x3405, gpu: [2]uint16{0x10de, 0x0e22},
		systems: []oemSystem{dellT3500, asusX58}},
	{Name: "sandybridge-i7-2600", Brand: "Intel(R) Core(TM) i7-2600 CPU @ 3.40GHz", Vendor: "GenuineIntel", Model: "SandyBridge-IBRS",
		Family: 6, ModelNo: 42, Stepping: 7, MHz: 3400, Cores: 4, Threads: 8, L3KB: 8192, Kind: "desktop", gen: 2, socket: lga1155, family: famI7, memory: "DDR3", hostBridge: 0x0100, gpu: [2]uint16{0x8086, 0x0102},
		systems: []oemSystem{dell990, lenovoM91p}},
	{Name: "sandybridge-i7-3930k", Brand: "Intel(R) Core(TM) i7-3930K CPU @ 3.20GHz", Vendor: "GenuineIntel", Model: "SandyBridge-IBRS",
		Family: 6, ModelNo: 45, Stepping: 7, MHz: 3200, Cores: 6, Threads: 12, L3KB: 12288, Kind: "desktop", gen: 2, socket: lga2011, family: famI7, memory: "DDR3", hostBridge: 0x3c00, gpu: [2]uint16{0x10de, 0x11c0},
		systems: []oemSystem{asusX79}},
	{Name: "ivybridge-i5-3470", Brand: "Intel(R) Core(TM) i5-3470 CPU @ 3.20GHz", Vendor: "GenuineIntel", Model: "IvyBridge-IBRS",
		Family: 6, ModelNo: 58, Stepping: 9, MHz: 3200, Cores: 4, Threads: 4, L3KB: 6144, Kind: "desktop", gen: 3, socket: lga1155, family: famI5, memory: "DDR3", hostBridge: 0x0150, gpu: [2]uint16{0x8086, 0x0152},
		systems: []oemSystem{dell7010, hp8300, lenovoM92p}},
	{Name: "ivybridge-i5-3570", Brand: "Intel(R) Core(TM) i5-3570 CPU @ 3.40GHz", Vendor: "GenuineIntel", Model: "IvyBridge-IBRS",
		Family: 6, ModelNo: 58, Stepping: 9, MHz: 3400, Cores: 4, Threads: 4, L3KB: 6144, Kind: "desktop", gen: 3, socket: lga1155, family: famI5, memory: "DDR3", hostBridge: 0x0150, gpu: [2]uint16{0x8086, 0x0152},
		systems: []oemSystem{dell7010, hp8300}},
	{Name: "haswell-i5-4570", Brand: "Intel(R) Core(TM) i5-4570 CPU @ 3.20GHz", Vendor: "GenuineIntel", Model: "Haswell-noTSX-IBRS",
		Family: 6, ModelNo: 60, Stepping: 3, MHz: 3200, Cores: 4, Threads: 4, L3KB: 6144, Kind: "desktop", gen: 4, socket: lga1150, family: famI5, memory: "DDR3", hostBridge: 0x0c00, gpu: [2]uint16{0x8086, 0x0412},
		systems: []oemSystem{dell9020, hp800g1, lenovoM93p}},
	{Name: "haswell-i7-4790", Brand: "Intel(R) Core(TM) i7-4790 CPU @ 3.60GHz", Vendor: "GenuineIntel", Model: "Haswell-noTSX-IBRS",
		Family: 6, ModelNo: 60, Stepping: 3, MHz: 3600, Cores: 4, Threads: 8, L3KB: 8192, Kind: "desktop", gen: 4, socket: lga1150, family: famI7, memory: "DDR3", hostBridge: 0x0c00, gpu: [2]uint16{0x8086, 0x0412},
		systems: []oemSystem{dell9020, hp800g1, lenovoM93p}},
	{Name: "haswell-xeon-e5-2667v3", Brand: "Intel(R) Xeon(R) CPU E5-2667 v3 @ 3.20GHz", Vendor: "GenuineIntel", Model: "Haswell-noTSX-IBRS",
		Family: 6, ModelNo: 63, Stepping: 2, MHz: 3200, Cores: 8, Threads: 16, L3KB: 20480, Kind: "workstation", gen: 4, socket: lga2011v3, family: famXeon, memory: "DDR4", hostBridge: 0x2f00, gpu: [2]uint16{0x10de, 0x13bb},
		systems: []oemSystem{dell5810, hpZ440}},
	{Name: "haswell-xeon-e5-2680v3", Brand: "Intel(R) Xeon(R) CPU E5-2680 v3 @ 2.50GHz", Vendor: "GenuineIntel", Model: "Haswell-noTSX-IBRS",
		Family: 6, ModelNo: 63, Stepping: 2, MHz: 2500, Cores: 12, Threads: 24, L3KB: 30720, Kind: "workstation", gen: 4, socket: lga2011v3, family: famXeon, memory: "DDR4", hostBridge: 0x2f00, gpu: [2]uint16{0x10de, 0x13bb},
		systems: []oemSystem{dell5810, hpZ440}},
	{Name: "broadwell-i7-5775c", Brand: "Intel(R) Core(TM) i7-5775C CPU @ 3.30GHz", Vendor: "GenuineIntel", Model: "Broadwell-noTSX-IBRS",
		Family: 6, ModelNo: 71, Stepping: 1, MHz: 3300, Cores: 4, Threads: 8, L3KB: 6144, Kind: "desktop", gen: 5, socket: lga1150, family: famI7, memory: "DDR3", hostBridge: 0x1610, gpu: [2]uint16{0x8086, 0x1622},
		systems: []oemSystem{asusZ97}},
	{Name: "broadwell-xeon-e5-2690v4", Brand: "Intel(R) Xeon(R) CPU E5-2690 v4 @ 2.60GHz", Vendor: "GenuineIntel", Model: "Broadwell-noTSX-IBRS",
		Family: 6, ModelNo: 79, Stepping: 1, MHz: 2600, Cores: 14, Threads: 28, L3KB: 35840, Kind: "workstation", gen: 5, socket: lga2011v3, family: famXeon, memory: "DDR4", hostBridge: 0x6f00, gpu: [2]uint16{0x10de, 0x13bb},
		systems: []oemSystem{dell7810, hpZ640, asusX99}},
}

// CPUProfileInfo is a profile as it would run on this host.
type CPUProfileInfo struct {
	CPUProfile
	RunsHere   bool   `json:"runs_here"`
	HostClock  bool   `json:"matches_host_clock"`
	VCPUs      int    `json:"vcpus"`
	Topology   string `json:"topology"`
	AutoPicked bool   `json:"stealth_default,omitempty"`
	Note       string `json:"note,omitempty"`
}

// CPUProfiles lists the CPU profiles, as they would run on this host.
func CPUProfiles() []CPUProfileInfo {
	h := hostCPU()
	auto := autoProfile(h)
	var out []CPUProfileInfo
	for i := range cpuProfiles {
		p := &cpuProfiles[i]
		n, c, t := topology(p, 0, h.threads)
		in := CPUProfileInfo{CPUProfile: *p, RunsHere: runsOn(p, h) == nil, HostClock: clockMatches(p, h),
			VCPUs: n, Topology: fmt.Sprintf("1 socket, %d cores, %d threads each", c, t), AutoPicked: p == auto}
		if err := runsOn(p, h); err != nil {
			in.Note = err.Error()
		} else if !in.HostClock && h.mhz > 0 {
			in.Note = fmt.Sprintf("the guest measures the host's %d MHz, not the brand string's %d", h.mhz, p.MHz)
		}
		if n < p.Threads {
			in.Note = strings.TrimPrefix(in.Note+fmt.Sprintf("; the host has %d threads, fewer than the part's %d", h.threads, p.Threads), "; ")
		}
		out = append(out, in)
	}
	return out
}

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
			if err := runsOn(p, hostCPU()); err != nil {
				return nil, fmt.Errorf("cpu %s: %w", name, err)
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

func runsOn(p *CPUProfile, h hostCPUInfo) error {
	if h.vendor != "" && h.vendor != p.Vendor {
		return fmt.Errorf("a %s part; under KVM a guest can only present the host's vendor (%s)", p.Vendor, h.vendor)
	}
	if h.gen > 0 && p.gen > h.gen {
		return fmt.Errorf("a newer generation than the host's %s: the host lacks its instructions", h.brand)
	}
	return nil
}

func clockMatches(p *CPUProfile, h hostCPUInfo) bool {
	return h.mhz > 0 && p.MHz >= h.mhz-50 && p.MHz <= h.mhz+50
}

// autoProfile is the profile a stealth VM without cpu= presents: one the
// host runs, whose clock is the host's (the guest measures the TSC), a
// desktop of the newest generation; nil when none fits (keep the host's
// CPU).
func autoProfile(h hostCPUInfo) *CPUProfile {
	var best *CPUProfile
	score := func(p *CPUProfile) int {
		s := p.gen
		if clockMatches(p, h) {
			s += 100
		}
		if p.Kind == "desktop" {
			s += 10 // lighter: a workstation takes the host's every thread
		}
		return s
	}
	for i := range cpuProfiles {
		p := &cpuProfiles[i]
		if runsOn(p, h) != nil || h.vendor == "" {
			continue
		}
		if best == nil || score(p) > score(best) {
			best = p
		}
	}
	return best
}

// topology lays out a profile's vCPUs: its cores and threads (cpus 0: all
// of them), as many as the host's threads allow.
func topology(p *CPUProfile, cpus, hostThreads int) (n, cores, threads int) {
	tpc := max(p.Threads/max(p.Cores, 1), 1)
	if cpus <= 0 {
		cores = p.Cores
		if hostThreads > 0 && cores*tpc > hostThreads {
			cores = max(hostThreads/tpc, 1)
		}
		return cores * tpc, cores, tpc
	}
	if cpus%tpc == 0 {
		return cpus, cpus / tpc, tpc
	}
	return cpus, cpus, 1
}

type hostCPUInfo struct {
	vendor, brand string
	model, gen    int
	mhz, l3KB     int
	threads       int
}

// hostGens maps Intel family 6 models to the profiles' generations.
var hostGens = map[int]int{
	26: 1, 30: 1, 31: 1, 46: 1, 37: 1, 44: 1, 47: 1, // Nehalem, Westmere
	42: 2, 45: 2, // Sandy Bridge
	58: 3, 62: 3, // Ivy Bridge
	60: 4, 63: 4, 69: 4, 70: 4, // Haswell
	61: 5, 71: 5, 79: 5, 86: 5, // Broadwell
}

var ghzRe = regexp.MustCompile(`@ ([0-9.]+)GHz`)

// hostCPU reads the host's CPU (the container shares the host's
// /proc/cpuinfo).
func hostCPU() hostCPUInfo {
	h := hostCPUInfo{threads: runtime.NumCPU()}
	b, err := os.ReadFile("/proc/cpuinfo")
	if err != nil {
		return h
	}
	first, _, _ := strings.Cut(string(b), "\n\n")
	for _, l := range strings.Split(first, "\n") {
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch strings.TrimSpace(k) {
		case "vendor_id":
			h.vendor = v
		case "model name":
			h.brand = v
		case "model":
			h.model, _ = strconv.Atoi(v)
		case "cache size":
			h.l3KB, _ = strconv.Atoi(strings.TrimSuffix(v, " KB"))
		}
	}
	if h.vendor == "GenuineIntel" {
		h.gen = hostGens[h.model]
		if h.gen == 0 && h.model > 79 {
			h.gen = 6 // Skylake or newer
		}
	}
	h.mhz = brandMHz(h.brand)
	return h
}

func brandMHz(brand string) int {
	if m := ghzRe.FindStringSubmatch(brand); m != nil {
		if g, err := strconv.ParseFloat(m[1], 64); err == nil {
			return int(g*1000 + 0.5)
		}
	}
	return 0
}

// hostProfile describes the host's own CPU for a stealth VM that keeps it
// (cpu=host).
func hostProfile(h hostCPUInfo) *CPUProfile {
	p := &CPUProfile{Name: "host", Brand: h.brand, Vendor: h.vendor, MHz: h.mhz, Cores: max(h.threads/2, 1), Threads: max(h.threads, 1),
		L3KB: h.l3KB, Kind: "workstation", gen: h.gen, socket: socketOther, family: famI7, memory: "DDR4",
		systems: []oemSystem{asusX99, dell7810}}
	if strings.Contains(h.brand, "Xeon") {
		p.family = famXeon
	}
	if h.model == 63 || h.model == 79 {
		p.socket = lga2011v3
	}
	p.hostBridge, p.gpu = 0x0c00, [2]uint16{0x10de, 0x13bb}
	switch h.model {
	case 63:
		p.hostBridge = 0x2f00
	case 79:
		p.hostBridge = 0x6f00
	}
	if p.Brand == "" {
		p.Brand = "Intel(R) Xeon(R) CPU E5-2667 v3 @ 3.20GHz"
	}
	if p.MHz == 0 {
		p.MHz = 3200
	}
	if p.L3KB == 0 {
		p.L3KB = 20480
	}
	return p
}

// pmData is a part's power management as its MSRs and ACPI P-states show
// it (patch 0003's x-pm-*): ratios of the bus clock (133 MHz for Westmere,
// 100 after), turbo ratios by active cores (1, 2, ...), TjMax in C, TDP in
// W, and the last microcode Intel released for it (MSR 0x8B; QEMU's
// default is 1).
type pmData struct {
	base, min  int
	turbo      []int
	tjmax, tdp int
	ucode      uint32
}

var pmProfiles = map[string]pmData{
	"westmere-i7-970":          {24, 12, []int{26, 26, 25, 25}, 100, 130, 0x1f},
	"westmere-i7-980x":         {25, 12, []int{27, 27, 26, 26}, 100, 130, 0x1f},
	"sandybridge-i7-2600":      {34, 16, []int{38, 37, 36, 35}, 98, 95, 0x2f},
	"sandybridge-i7-3930k":     {32, 12, []int{38, 38, 37, 36, 36, 36}, 95, 130, 0x71a},
	"ivybridge-i5-3470":        {32, 16, []int{36, 36, 35, 34}, 105, 77, 0x21},
	"ivybridge-i5-3570":        {34, 16, []int{38, 38, 37, 36}, 105, 77, 0x21},
	"haswell-i5-4570":          {32, 8, []int{36, 36, 35, 34}, 100, 84, 0x28},
	"haswell-i7-4790":          {36, 8, []int{40, 40, 39, 38}, 100, 84, 0x28},
	"haswell-xeon-e5-2667v3":   {32, 12, []int{36, 36, 35, 35, 34, 34, 34, 34}, 90, 135, 0x49},
	"haswell-xeon-e5-2680v3":   {25, 12, []int{33, 33, 31, 30, 29, 29, 29, 29}, 90, 120, 0x49},
	"broadwell-i7-5775c":       {33, 8, []int{37, 36, 35, 34}, 100, 65, 0x22},
	"broadwell-xeon-e5-2690v4": {26, 12, []int{35, 35, 33, 32, 32, 32, 32, 32}, 90, 135, 0xb000040},
}

// pmFlags gives a stealth VM's CPU its part's power management (Intel
// only): MSRs, CPUID thermal/power bits, ACPI P-states.
func pmFlags(p *CPUProfile) string {
	if p == nil || p.Vendor != "GenuineIntel" {
		return ""
	}
	d, ok := pmProfiles[p.Name]
	if !ok { // the host's CPU: its clock, a few bins of turbo
		b := max(p.MHz/100, 12)
		d = pmData{base: b, min: 12, turbo: []int{b + 4, b + 4, b + 3, b + 3, b + 2, b + 2, b + 2, b + 2}, tjmax: 90, tdp: 140}
	}
	bus := 100
	if p.gen == 1 {
		bus = 133
	}
	var turbo uint64
	for i, r := range d.turbo {
		turbo |= uint64(r) << (8 * i)
	}
	f := fmt.Sprintf("x-pm-ratio-base=%d,x-pm-ratio-min=%d,x-pm-turbo=0x%x,x-pm-tjmax=%d,x-pm-tdp=%d,x-pm-gen=%d,x-pm-bus-mhz=%d",
		d.base, d.min, turbo, d.tjmax, d.tdp, min(max(p.gen, 1), 5), bus)
	if p.Kind == "workstation" && p.family == famXeon {
		f += ",x-pm-server=on"
	}
	if d.ucode != 0 {
		f += fmt.Sprintf(",ucode-rev=0x%x", uint64(d.ucode)<<32)
	}
	return f
}

// cpuEnv sets a profile's model, flags and topology: its microarchitecture
// with enforce, family/model/stepping, VT-x for VBS (named models lack it).
// The brand string has spaces: it goes in the VM's config file (cpuConfig).
func cpuEnv(env map[string]string, p *CPUProfile, vbs bool, n, cores, threads int) {
	env["CPU_MODEL"] = p.Model
	// QEMU's models without cache data claim 4 MiB of L2 per core and
	// 16 MiB of L3 (patch 0003's x-l*-cache-*: the part's own).
	flags := fmt.Sprintf("enforce,family=%d,model=%d,stepping=%d,x-l2-cache-kb=256,x-l2-cache-ways=8,x-l3-cache-kb=%d,x-l3-cache-ways=%d",
		p.Family, p.ModelNo, p.Stepping, p.L3KB, l3Ways(p.L3KB))
	if vbs {
		flags += ",+vmx"
	}
	env["CPU_FLAGS"] = joinFlags(env["CPU_FLAGS"], flags)
	env["SMP"] = fmt.Sprintf("%d,sockets=1,dies=1,cores=%d,threads=%d", n, cores, threads)
}

// l3Ways is the associativity of an Intel L3 of the era by its size.
func l3Ways(kb int) int {
	switch {
	case kb <= 6144:
		return 12
	case kb >= 20480:
		return 20
	}
	return 16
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
	cpu                                *CPUProfile
	cores                              int
	manufacturer, boardMfr, biosVendor string
	serial, boardSerial, uuid          string
	memVendor                          int // dimmParts' maker
	memSerial                          string
	memSpeed                           int
	disk                               diskModel
	diskSerial                         string
	diskWear                           diskWear
	mac, kdnetMAC                      string
	oemID                              string
	subsysVendor, subsysID             int // PCI subsystem of the board's devices
	monitor                            monitorModel
	monitorSerial                      string
	monitorSerialNr                    uint32
}

type diskModel struct {
	model, firmware, serial string // serial: pattern (# digit, ? alnum, % hex)
	gb                      int
	ssd                     bool
	era                     string // DDR3 (older desktops), DDR4 or "" (any)
	smart                   string // SMART attribute set (smartFamilies)
	// IDENTIFY: ATA major and minor versions (words 80, 81), SATA transport
	// version (222), the maker's IEEE OUI (the WWN's)
	ataMajor, ataMinor, transport uint16
	oui                           uint64
}

// ATA major versions (word 80: ATA/ATAPI-4 to ...) and SATA transport
// versions (word 222: SATA 1.0a to ...).
const (
	ata8   = 0x01f0
	acs2   = 0x03f0
	acs3   = 0x07f0
	sata30 = 0x103f
	sata31 = 0x107f
	sata32 = 0x10ff
)

var diskModels = []diskModel{
	{model: "Samsung SSD 840 EVO 250GB", firmware: "EXT0BB6Q", serial: "S1DBNSAD#####?", gb: 250, ssd: true, era: "DDR3",
		smart: "samsung", ataMajor: acs2, ataMinor: 0x0039, transport: sata31, oui: 0x002538},
	{model: "Samsung SSD 850 EVO 500GB", firmware: "EMT02B6Q", serial: "S21JNXAG#####?", gb: 500, ssd: true,
		smart: "samsung", ataMajor: acs2, ataMinor: 0x0039, transport: sata31, oui: 0x002538},
	{model: "Crucial_CT275MX300SSD1", firmware: "M0CR040", serial: "1640%%%%%%%%", gb: 275, ssd: true,
		smart: "crucial", ataMajor: acs3, ataMinor: 0x011b, transport: sata32, oui: 0x00a075},
	{model: "ST1000DM003-1CH162", firmware: "CC47", serial: "Z1D?????", gb: 1000, era: "DDR3",
		smart: "seagate", ataMajor: ata8, ataMinor: 0x0029, transport: sata30, oui: 0x000c50},
	{model: "WDC WD10EZEX-08WN4A0", firmware: "01.01A01", serial: "WD-WCC6Y???????", gb: 1000,
		smart: "wd", ataMajor: acs3, ataMinor: 0x006d, transport: sata31, oui: 0x0014ee},
	{model: "Samsung SSD 850 PRO 512GB", firmware: "EXM04B6Q", serial: "S250NXAG#####?", gb: 512, ssd: true, era: "DDR4",
		smart: "samsung", ataMajor: acs2, ataMinor: 0x0039, transport: sata31, oui: 0x002538},
	{model: "INTEL SSDSC2BB480G6", firmware: "G2010150", serial: "BTWA########480BGN", gb: 480, ssd: true, era: "DDR4",
		smart: "intel", ataMajor: acs2, ataMinor: 0x0110, transport: sata30, oui: 0x5cd2e4},
}

// diskWear is a disk's life so far, from which its SMART data is made.
type diskWear struct {
	hours, cycles, unsafe  int // power-on hours, power cycles, unsafe shutdowns
	loadCycles             int // head load/unload cycles (HDD)
	temp, tempMin, tempMax int
	gbWritten, gbRead      int
	readErrors, seeks      int // Seagate's raw read error and seek counters
	spinUpMs               int
	wwn                    uint64
}

func newDiskWear(r *rand.Rand, d diskModel) diskWear {
	w := diskWear{hours: 6000 + r.IntN(24000)}
	if d.ssd {
		w.hours = 3000 + r.IntN(17000)
	}
	w.cycles = w.hours / (6 + r.IntN(9))
	w.unsafe = w.cycles/40 + r.IntN(20)
	w.loadCycles = w.cycles + r.IntN(400)
	if d.smart == "seagate" { // the DM003's notorious head parking
		w.loadCycles = w.hours * (2 + r.IntN(3))
	}
	w.temp = 28 + r.IntN(8)
	w.tempMin, w.tempMax = w.temp-6-r.IntN(6), w.temp+4+r.IntN(8)
	w.gbWritten = w.hours * (300 + r.IntN(900)) / 1000
	w.gbRead = w.gbWritten * (150 + r.IntN(200)) / 100
	w.readErrors = 50_000_000 + r.IntN(190_000_000)
	w.seeks = w.hours*3000 + r.IntN(1_000_000)
	w.spinUpMs = 2100 + r.IntN(400)
	w.wwn = 5<<60 | d.oui<<36 | uint64(r.Int64N(1<<36))
	return w
}

type smartAttr struct {
	id                  int
	flags               int
	value, worst, thres int
	raw                 uint64
}

// clampNorm keeps a normalized SMART value in 1..253.
func clampNorm(v int) int { return max(1, min(253, v)) }

// smartData is the disk's SMART attributes as its maker's firmware reports
// them (the attributes, flags, thresholds and how values age, after
// smartctl reports of the models), for its wear.
func smartData(d diskModel, w diskWear) []smartAttr {
	lba := func(gb int) uint64 { return uint64(gb) * 1_000_000_000 / 512 }
	tmm := func(b2, b3 int) uint64 {
		return uint64(w.temp) | uint64(w.tempMin)<<uint(8*b2) | uint64(w.tempMax)<<uint(8*b3)
	}
	switch d.smart {
	case "seagate":
		poh := clampNorm(100 - w.hours/876)
		return []smartAttr{
			{1, 0x000f, 110 + w.readErrors%10, 99, 6, uint64(w.readErrors)},
			{3, 0x0003, 97, 96, 0, 0},
			{4, 0x0032, clampNorm(100 - w.cycles/1000), clampNorm(100 - w.cycles/1000), 20, uint64(w.cycles + 13)},
			{5, 0x0033, 100, 100, 10, 0},
			{7, 0x000f, 78 + w.seeks%10, 60, 30, uint64(w.seeks)},
			{9, 0x0032, poh, poh, 0, uint64(w.hours)},
			{10, 0x0013, 100, 100, 97, 0},
			{12, 0x0032, clampNorm(100 - w.cycles/1000), clampNorm(100 - w.cycles/1000), 20, uint64(w.cycles)},
			{183, 0x0032, 100, 100, 0, 0},
			{184, 0x0032, 100, 100, 99, 0},
			{187, 0x0032, 100, 100, 0, 0},
			{188, 0x0032, 100, 100, 0, 0},
			{189, 0x003a, 100, 100, 0, 0},
			{190, 0x0022, 100 - w.temp, 100 - w.tempMax, 45, tmm(2, 3)},
			{191, 0x0032, 100, 100, 0, 0},
			{192, 0x0032, 100, 100, 0, uint64(w.unsafe)},
			{193, 0x0032, clampNorm(100 - w.loadCycles/2000), clampNorm(100 - w.loadCycles/2000), 0, uint64(w.loadCycles)},
			{194, 0x0022, w.temp, w.tempMax, 0, uint64(w.temp) | uint64(w.tempMin)<<24},
			{197, 0x0012, 100, 100, 0, 0},
			{198, 0x0010, 100, 100, 0, 0},
			{199, 0x003e, 200, 200, 0, 0},
			{240, 0x0000, 100, 253, 0, uint64(w.hours * 98 / 100)},
			{241, 0x0000, 100, 253, 0, lba(w.gbWritten)},
			{242, 0x0000, 100, 253, 0, lba(w.gbRead)},
		}
	case "wd":
		poh := clampNorm(100 - w.hours/730)
		return []smartAttr{
			{1, 0x002f, 200, 200, 51, 0},
			{3, 0x0027, 175, 171, 21, uint64(w.spinUpMs)},
			{4, 0x0032, clampNorm(100 - w.cycles/1000), clampNorm(100 - w.cycles/1000), 0, uint64(w.cycles + 7)},
			{5, 0x0033, 200, 200, 140, 0},
			{7, 0x002e, 200, 200, 0, 0},
			{9, 0x0032, poh, poh, 0, uint64(w.hours)},
			{10, 0x0032, 100, 100, 0, 0},
			{11, 0x0032, 100, 100, 0, 0},
			{12, 0x0032, clampNorm(100 - w.cycles/1000), clampNorm(100 - w.cycles/1000), 0, uint64(w.cycles)},
			{192, 0x0032, 200, 200, 0, uint64(w.unsafe)},
			{193, 0x0032, 200, 200, 0, uint64(w.loadCycles)},
			{194, 0x0022, 143 - w.temp, 143 - w.tempMax, 0, uint64(w.temp)},
			{196, 0x0032, 200, 200, 0, 0},
			{197, 0x0032, 200, 200, 0, 0},
			{198, 0x0030, 100, 253, 0, 0},
			{199, 0x0032, 200, 200, 0, 0},
			{200, 0x0008, 100, 253, 0, 0},
		}
	case "samsung":
		pe := w.gbWritten * 3 / 2 / d.gb // P/E cycles: writes and amplification over the capacity
		return []smartAttr{
			{5, 0x0033, 100, 100, 10, 0},
			{9, 0x0032, clampNorm(99 - w.hours/4000), clampNorm(99 - w.hours/4000), 0, uint64(w.hours)},
			{12, 0x0032, clampNorm(99 - w.cycles/1000), clampNorm(99 - w.cycles/1000), 0, uint64(w.cycles)},
			{177, 0x0013, clampNorm(100 - pe/30), clampNorm(100 - pe/30), 0, uint64(pe)},
			{179, 0x0013, 100, 100, 10, 0},
			{181, 0x0032, 100, 100, 10, 0},
			{182, 0x0032, 100, 100, 10, 0},
			{183, 0x0013, 100, 100, 10, 0},
			{187, 0x0032, 100, 100, 0, 0},
			{190, 0x0032, 100 - w.temp, 100 - w.tempMax, 0, uint64(w.temp)},
			{195, 0x001a, 200, 200, 0, 0},
			{199, 0x003e, 100, 100, 0, 0},
			{235, 0x0012, 99, 99, 0, uint64(w.unsafe)},
			{241, 0x0032, 99, 99, 0, lba(w.gbWritten)},
		}
	case "crucial":
		erase := w.gbWritten * 2 / d.gb
		used := erase * 100 / 1500
		return []smartAttr{
			{1, 0x002f, 100, 100, 0, 0},
			{5, 0x0032, 100, 100, 10, 0},
			{9, 0x0032, 100, 100, 0, uint64(w.hours)},
			{12, 0x0032, 100, 100, 0, uint64(w.cycles)},
			{171, 0x0032, 100, 100, 0, 0},
			{172, 0x0032, 100, 100, 0, 0},
			{173, 0x0032, clampNorm(100 - used), clampNorm(100 - used), 0, uint64(erase)},
			{174, 0x0032, 100, 100, 0, uint64(w.unsafe)},
			{180, 0x0033, 0, 0, 0, 2005},
			{183, 0x0032, 100, 100, 0, 0},
			{184, 0x0032, 100, 100, 0, 0},
			{187, 0x0032, 100, 100, 0, 0},
			{194, 0x0022, 100 - w.temp, 100 - w.tempMax, 0, uint64(w.temp) | uint64(w.tempMax)<<32},
			{196, 0x0032, 100, 100, 0, 0},
			{197, 0x0032, 100, 100, 0, 0},
			{198, 0x0030, 100, 100, 0, 0},
			{199, 0x0032, 100, 100, 0, 0},
			{202, 0x0030, clampNorm(100 - used), clampNorm(100 - used), 1, uint64(used)},
			{206, 0x000e, 100, 100, 0, 0},
			{210, 0x0032, 100, 100, 0, 0},
			{246, 0x0032, 100, 100, 0, lba(w.gbWritten)},
			{247, 0x0032, 100, 100, 0, uint64(w.gbWritten) * 1_000_000_000 / 32768},
			{248, 0x0032, 100, 100, 0, uint64(w.gbWritten) * 1_000_000_000 / 32768 * 3 / 2},
		}
	case "intel":
		mib32 := func(gb int) uint64 { return uint64(gb) * 1000 / 32 * 1000 / 1024 * 1000 / 1024 }
		wear := w.gbWritten * 2 / d.gb / 30
		return []smartAttr{
			{5, 0x0032, 100, 100, 0, 0},
			{9, 0x0032, 100, 100, 0, uint64(w.hours)},
			{12, 0x0032, 100, 100, 0, uint64(w.cycles)},
			{170, 0x0033, 100, 100, 10, 0},
			{171, 0x0032, 100, 100, 0, 0},
			{172, 0x0032, 100, 100, 0, 0},
			{174, 0x0032, 100, 100, 0, uint64(w.unsafe)},
			{175, 0x0033, 100, 100, 10, 0xffff00250277},
			{183, 0x0032, 100, 100, 0, 0},
			{184, 0x0033, 100, 100, 90, 0},
			{187, 0x0032, 100, 100, 0, 0},
			{190, 0x0022, 100 - w.temp, 100 - w.tempMax, 0, tmm(2, 3)},
			{192, 0x0032, 100, 100, 0, uint64(w.unsafe)},
			{194, 0x0022, 100, 100, 0, uint64(w.temp)},
			{197, 0x0032, 100, 100, 0, 0},
			{199, 0x003e, 100, 100, 0, 0},
			{232, 0x0033, 100, 100, 10, 0},
			{233, 0x0032, clampNorm(100 - wear), clampNorm(100 - wear), 0, 0},
			{234, 0x0032, 100, 100, 0, 0},
			{241, 0x0032, 100, 100, 0, mib32(w.gbWritten)},
			{242, 0x0032, 100, 100, 0, mib32(w.gbRead)},
		}
	}
	return nil
}

// smartOffline is the SMART data's off-line collection and self-test
// fields of the model: status, seconds, capability, short, extended and
// conveyance self-test minutes (ide-hd x-smart-offline).
func smartOffline(d diskModel) string {
	switch d.smart {
	case "seagate":
		return "82:600:73:1:106:2"
	case "wd":
		return "82:10980:7b:2:113:5"
	case "samsung":
		return fmt.Sprintf("0:0:53:2:%d:0", max(20, d.gb/6))
	case "crucial":
		return "80:1385:7b:2:10:3"
	case "intel":
		return "0:0:79:1:2:0"
	}
	return ""
}

// diskConfig is the drive's ide-hd and the AHCI controller's properties
// (patch 0003): a SATA drive's IDENTIFY data, its SMART data, the link
// speed of the board's chipset (ICH10R: 3 Gb/s), no TRIM on a hard disk,
// whose 4 KiB physical sectors it reports.
func diskConfig(it identity) string {
	var b strings.Builder
	gen := "3"
	if it.sys.chipset == ich10r {
		gen = "2"
	}
	b.WriteString(globalCfg("ich9-ahci", "x-speed", gen))
	d := it.disk
	if d.smart == "" {
		return b.String()
	}
	b.WriteString(globalCfg("ide-hd", "x-sata-gen", gen))
	b.WriteString(globalCfg("ide-hd", "x-ata-major", fmt.Sprintf("0x%04x", d.ataMajor)))
	b.WriteString(globalCfg("ide-hd", "x-ata-minor", fmt.Sprintf("0x%04x", d.ataMinor)))
	b.WriteString(globalCfg("ide-hd", "x-transport", fmt.Sprintf("0x%04x", d.transport)))
	b.WriteString(globalCfg("ide-hd", "wwn", fmt.Sprintf("0x%016x", it.diskWear.wwn)))
	var attrs []string
	for _, a := range smartData(d, it.diskWear) {
		attrs = append(attrs, fmt.Sprintf("%d:%x:%d:%d:%d:%x", a.id, a.flags, a.value, a.worst, a.thres, a.raw&(1<<48-1)))
	}
	b.WriteString(globalCfg("ide-hd", "x-smart", strings.Join(attrs, " ")))
	b.WriteString(globalCfg("ide-hd", "x-smart-offline", smartOffline(d)))
	if d.ssd {
		b.WriteString(globalCfg("ide-hd", "x-form-factor", "3")) // 2.5"
	} else {
		b.WriteString(globalCfg("ide-hd", "x-form-factor", "2")) // 3.5"
		b.WriteString(globalCfg("ide-hd", "physical_block_size", "4096"))
		b.WriteString(globalCfg("ide-hd", "discard_granularity", "0"))
	}
	return b.String()
}

// monitorModel is the display the EDID describes (1920x1080).
type monitorModel struct {
	vendor, name, serial string // serial: pattern
	model                uint32
	year, wMM, hMM       int
}

var monitors = map[string]monitorModel{
	"dell":   {vendor: "DEL", name: "DELL P2414H", serial: "?????4#?###L", model: 0xA0A2, year: 2014, wMM: 527, hMM: 296},
	"hp":     {vendor: "HWP", name: "HP E231", serial: "3CQ#######", model: 0x3070, year: 2013, wMM: 509, hMM: 286},
	"lenovo": {vendor: "LEN", name: "LEN T2324pA", serial: "V5#?####", model: 0x60A6, year: 2014, wMM: 509, hMM: 286},
	"asus":   {vendor: "ACI", name: "VS248", serial: "D#LMQS######", model: 0x249A, year: 2013, wMM: 531, hMM: 299},
}

// OUIs of the NICs these machines ship with.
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

// stealthKDNetMAC is the MAC of a stealth VM's KDNET NIC (an Intel OUI).
func stealthKDNetMAC(id string) string {
	r := seeded(id, "kdnet")
	return macFrom(r, ouis["lenovo"][r.IntN(len(ouis["lenovo"]))])
}

// newIdentity picks a machine for the CPU and fills in its serials. cores:
// the VM's cores (caches scale with them); minGB: the smallest disk that
// holds the image.
func newIdentity(id string, p *CPUProfile, cores, minGB int) identity {
	r := seeded(id, "identity")
	it := identity{cpu: p, cores: max(cores, 1)}
	mem := p.memory
	it.sys = p.systems[r.IntN(len(p.systems))]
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
	it.memSpeed = 1600
	if mem == "DDR4" {
		it.memSpeed = 2133
	}
	it.memVendor = 1 - r.IntN(2)
	it.memSerial = pattern(r, "%%%%%%%%", 8)
	// disk: a model of the era that holds the image
	var fits []diskModel
	for _, d := range diskModels {
		if d.gb >= minGB && (d.era == "" || d.era == mem) {
			fits = append(fits, d)
		}
	}
	if len(fits) == 0 {
		fits = []diskModel{{model: "WDC WD20EZRZ-00Z5HB0", firmware: "80.00A80", serial: "WD-WCC4M???????", gb: max(2000, minGB),
			smart: "wd", ataMajor: acs3, ataMinor: 0x011b, transport: sata31, oui: 0x0014ee}}
	}
	it.disk = fits[r.IntN(len(fits))]
	it.diskSerial = pattern(r, it.disk.serial, 0)
	it.subsysVendor = map[string]int{"dell": 0x1028, "hp": 0x103c, "lenovo": 0x17aa, "asus": 0x1043}[s.oem]
	it.subsysID = 0x0500 + r.IntN(0x200)
	oui := ouis[s.oem]
	it.mac = macFrom(r, oui[r.IntN(len(oui))])
	it.kdnetMAC = stealthKDNetMAC(id)
	it.monitor = monitors[s.oem]
	it.monitorSerial = pattern(r, it.monitor.serial, 0)
	it.monitorSerialNr = r.Uint32()
	it.diskWear = newDiskWear(r, it.disk)
	return it
}

// diskGiB is the disk size a stealth VM gets: its model's capacity (GB),
// in whole GiB as the overlay is sized.
func (it identity) diskGiB() int { return int(int64(it.disk.gb) * 1000_000_000 >> 30) }

// ramDefault is the memory of the machine a stealth VM is.
func (it identity) ramDefault() string {
	if it.cpu.Kind == "workstation" {
		return "16G"
	}
	return "8G"
}

// dimmPart is a memory module: unbuffered DDR3 (desktops, X58), DDR4
// registered ECC (Xeon E5 workstations).
type dimmPart struct {
	mfr, part string
	mib       int64
	ranks     int
}

// dimmParts: per memory type, per maker, the 8 GB and 4 GB modules.
var dimmParts = map[string][2][2]dimmPart{
	"DDR3": {
		{{"Samsung", "M378B1G73QH0-CK0", 8192, 2}, {"Samsung", "M378B5173QH0-CK0", 4096, 1}},
		{{"SK Hynix", "HMT41GU6BFR8C-PB", 8192, 2}, {"SK Hynix", "HMT451U6BFR8C-PB", 4096, 1}},
	},
	"DDR4": {
		{{"Samsung", "M393A1G40DB0-CPB", 8192, 1}, {"Samsung", "M393A5143DB0-CPB", 4096, 1}},
		{{"SK Hynix", "HMA41GR7AFR4N-TF", 8192, 1}, {"SK Hynix", "HMA451R7AFR8N-TF", 4096, 1}},
	},
}

// memSlot is a memory slot: SMBIOS type 17's device and bank locators.
type memSlot struct{ locator, bank string }

// memSlots is the board's memory slots, as its firmware names them (Dell
// and HP: DIMM1..n; AMI's reference: ChannelA-DIMM0 / BANK 0, Asus' X79
// and X99 boards DIMM_A1 / NODE 1), in the order they are filled (one
// module per channel first).
func (it identity) memSlots() []memSlot {
	s := it.sys
	n := 4
	switch s.chipset {
	case ich10r:
		n = 6
	case x79, x99, c612:
		n = 8
	}
	if s.product == "Precision Tower 7810" { // two sockets' slots
		n = 16
	}
	var slots []memSlot
	switch {
	case s.oem == "dell" || s.oem == "hp":
		for i := 1; i <= n; i++ {
			slots = append(slots, memSlot{fmt.Sprintf("DIMM%d", i), "Not Specified"})
		}
	case s.oem == "asus" && n == 8:
		for _, c := range "ABCD" {
			for j := 1; j <= 2; j++ {
				slots = append(slots, memSlot{fmt.Sprintf("DIMM_%c%d", c, j), "NODE 1"})
			}
		}
	default:
		ch := n / 2
		for c := 0; c < ch; c++ {
			for d := 0; d < 2; d++ {
				slots = append(slots, memSlot{fmt.Sprintf("Channel%c-DIMM%d", 'A'+c, d), fmt.Sprintf("BANK %d", c*2+d)})
			}
		}
	}
	return slots
}

// memModules is the modules the board's slots hold for ramMiB of RAM (in
// slot order, 0: empty): 8 GB modules, or 4 GB ones when the RAM is not a
// multiple of 8 GB, filled one per channel first; nil when the RAM is not
// a multiple of 4 GB or does not fit the slots.
func (it identity) memModules(ramMiB int64) (sizes []int64, part dimmPart) {
	slots := it.memSlots()
	parts := dimmParts[it.cpu.memory]
	if it.cpu.memory != "DDR4" {
		parts = dimmParts["DDR3"]
	}
	part = parts[it.memVendor][0]
	if ramMiB%part.mib != 0 {
		part = parts[it.memVendor][1]
	}
	n := ramMiB / part.mib
	if ramMiB%part.mib != 0 || n == 0 || n > int64(len(slots)) {
		return nil, part
	}
	// channels: Dell and HP's DIMMn and Asus' DIMM_xn are two per channel
	// (DIMM1 and DIMM2 on A, ...), AMI's ChannelX-DIMMn too.
	sizes = make([]int64, len(slots))
	order := make([]int, 0, len(slots))
	for d := 0; d < 2; d++ {
		for c := 0; c < len(slots)/2; c++ {
			order = append(order, c*2+d)
		}
	}
	for _, i := range order[:n] {
		sizes[i] = part.mib
	}
	return sizes, part
}

// stealthAudio is the board's onboard sound: HD Audio at 00:1b.0 (where
// Intel's PCHs have it) with a codec, playing into nothing.
const stealthAudio = " -audiodev none,id=qfasnd -device ich9-intel-hda,id=qfahda,bus=pcie.0,addr=0x1b -device hda-duplex,bus=qfahda.0,audiodev=qfasnd"

// stealthEnv turns off qemux's virtual devices and picks real ones: SATA
// (AHCI) disk, an Intel e1000e NIC with the OEM's MAC, NEC's xHCI, no
// virtio RNG or balloon, a VGA with a real monitor, no hypervisor CPUID.
func stealthEnv(env map[string]string, it identity) {
	env["CPU_FLAGS"] = joinFlags(env["CPU_FLAGS"], pmFlags(it.cpu))
	env["VM"] = "N"
	// kvm-pv-enforce-cpuid: KVM's own MSRs (kvmclock, steal time, PV EOI:
	// 0x4b564d00-) fault as on a real CPU, rather than answer a guest
	// that has no KVM CPUID leaves (kvm=off).
	env["CPU_FLAGS"] = joinFlags(env["CPU_FLAGS"], "-hypervisor,kvm=off,kvm-pv-enforce-cpuid=on")
	env["DISK_TYPE"] = "sata"
	if it.disk.ssd {
		env["DISK_ROTATION"] = "1"
	} else {
		env["DISK_ROTATION"] = "7200"
	}
	// The NIC behind its own PCIe root port, as a discrete 82574L sits on
	// a board (vmm.go declares the port).
	env["ADAPTER"] = "e1000e,bus=" + lanPortID + "0"
	// The TPM 2.0 of the systems that have one (qemux: swtpm, tpm-tis).
	env["TPM"] = "N"
	if it.sys.tpm != nil {
		env["TPM"] = "Y"
	}
	env["MAC"] = it.mac
	// The RAM the OS sees: the modules' less what the firmware keeps (the
	// SMBIOS still lists the modules).
	if mib, err := ParseRAM(env["RAM_SIZE"]); err == nil && mib >= 1024 {
		env["RAM_SIZE"] = fmt.Sprintf("%dM", mib-it.sys.chipset.stolenMiB)
	}
	// Where Intel boards have them: graphics 00:02.0, xHCI 00:14.0, the
	// disk on the chipset's AHCI (00:1f.2), port 0.
	env["USB"] = "nec-usb-xhci,id=xhci,addr=0x14"
	env["SATA_ONBOARD"] = "Y"
	env["RNG"] = "N"
	// The monitor's EDID (stealthConfig) offers 1920x1080, which OVMF and
	// then Windows' basic display driver take.
	env["VGA"] = "VGA,id=video0,xres=1920,yres=1080,addr=0x2"
	env["UUID"] = it.uuid
	env["HPET"] = "Y"
	env["BALLOON"] = "N"
	env["SMBIOS_HOST_SERIAL"] = "N"
	// qemux puts a QEMU logo in the firmware (boot screen, ACPI BGRT).
	env["LOGO"] = "N"
}

// stealthConfig is the VM's QEMU config file part (-readconfig): machine
// and device properties, whose values have spaces.
// stealthConfig is the VM's QEMU config file part; gpuIDs: give the VGA the
// platform's graphics ids (Windows drives any VGA with its basic display
// driver through the firmware's framebuffer; Linux would load i915 or
// nouveau for them, which do not drive QEMU's VGA).
func stealthConfig(it identity, gpuIDs bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "[machine]\n  max-ram-below-4g = \"%d\"\n  x-stealth = \"on\"\n  x-oem-id = %q\n  x-oem-table-id = %q\n", it.sys.chipset.tolud, it.oemID, fmt.Sprintf("%-8s", it.sys.oemTable))
	b.WriteString(globalCfg("ide-hd", "model", it.disk.model))
	b.WriteString(globalCfg("ide-hd", "serial", it.diskSerial))
	b.WriteString(globalCfg("ide-hd", "ver", it.disk.firmware))
	b.WriteString(diskConfig(it))
	b.WriteString(globalCfg("ide-cd", "model", "HL-DT-ST DVD+-RW GHB0N"))
	b.WriteString(globalCfg("ide-cd", "ver", "A1C0"))
	// The tablet (absolute pointer, which VNC needs) as a Logitech mouse.
	b.WriteString(globalCfg("usb-tablet", "x-manufacturer", "Logitech"))
	b.WriteString(globalCfg("usb-tablet", "x-product", "USB Optical Mouse"))
	b.WriteString(globalCfg("usb-tablet", "x-id-vendor", "0x046d"))
	b.WriteString(globalCfg("usb-tablet", "x-id-product", "0xc077"))
	// The board's chipset: ICH9's functions and the PCIe root ports (Red
	// Hat 1b36:000c) with its PCH's ids, its HD Audio codec.
	cs := it.sys.chipset
	id := func(v uint16) string { return fmt.Sprintf("0x%04x", v) }
	b.WriteString(globalCfg("pcie-root-port", "x-id-vendor", "0x8086"))
	b.WriteString(globalCfg("pcie-root-port", "x-id-device", id(cs.rootPort)))
	// No option ROMs: QEMU's VGA BIOS ("SeaBIOS"/bochs strings) and iPXE
	// would sit behind the PCI ROM BARs; OVMF drives both devices itself.
	for _, d := range []string{"VGA", "e1000e"} {
		fmt.Fprintf(&b, "[global]\n  driver = %q\n  property = \"romfile\"\n  value = \"\"\n", d)
	}
	// fw_cfg turns itself off once the OS runs (patch 0003's x-lock, which
	// qfa's OVMF triggers at ExitBootServices): its ports answer "QEMU".
	b.WriteString(globalCfg("fw_cfg_io", "x-lock", "on"))
	// The CPU's host bridge (patches/ovmf: OVMF boots with it).
	b.WriteString(globalCfg("mch", "x-id-device", id(it.cpu.hostBridge)))
	// MCHBAR where Intel boards' firmware puts it (and LDRC reserves it).
	b.WriteString(globalCfg("mch", "x-mchbar", "0xfed10001"))
	if gpuIDs {
		b.WriteString(globalCfg("VGA", "x-id-vendor", id(it.cpu.gpu[0])))
		b.WriteString(globalCfg("VGA", "x-id-device", id(it.cpu.gpu[1])))
	}
	b.WriteString(globalCfg("ICH9-LPC", "x-id-device", id(cs.lpc)))
	b.WriteString(globalCfg("ich9-ahci", "x-id-device", id(cs.ahci)))
	b.WriteString(globalCfg("ICH9-SMB", "x-id-device", id(cs.smbus)))
	b.WriteString(globalCfg("ich9-intel-hda", "x-id-device", id(cs.hda)))
	if cs.xhci != 0 {
		b.WriteString(globalCfg("nec-usb-xhci", "x-id-vendor", "0x8086"))
		b.WriteString(globalCfg("nec-usb-xhci", "x-id-device", id(cs.xhci)))
	}
	b.WriteString(globalCfg("hda-duplex", "x-vendor-id", fmt.Sprintf("0x%08x", it.sys.codec)))
	b.WriteString(globalCfg("hda-duplex", "x-subsystem-id", fmt.Sprintf("0x%04x%04x", it.subsysVendor, it.subsysID)))
	b.WriteString(globalCfg("hda-duplex", "x-revision-id", "0x00100001"))
	b.WriteString(onboardConfig(it))
	if t := it.sys.tpm; t != nil {
		for _, kv := range [][2]string{{"x-vid", fmt.Sprintf("0x%04x", t.vid)}, {"x-did", fmt.Sprintf("0x%04x", t.did)},
			{"x-rid", fmt.Sprintf("0x%02x", t.rid)}, {"x-manufacturer", t.manufacturer}, {"x-vendor", t.vendor},
			{"x-fw1", fmt.Sprintf("0x%08x", t.fw1)}, {"x-fw2", fmt.Sprintf("0x%08x", t.fw2)},
			{"x-revision", fmt.Sprint(t.revision)}, {"x-year", fmt.Sprint(t.year)}, {"x-day", fmt.Sprint(t.day)}} {
			b.WriteString(globalCfg("tpm-tis", kv[0], kv[1]))
		}
	}
	// Every PCI device carries the board maker's subsystem id, as onboard
	// devices do (QEMU's is Red Hat 1af4:1100)...
	b.WriteString(globalCfg("pci-device", "x-id-subsys-vendor", fmt.Sprintf("0x%04x", it.subsysVendor)))
	b.WriteString(globalCfg("pci-device", "x-id-subsys", fmt.Sprintf("0x%04x", it.subsysID)))
	// ...but the virtio-serial channel, whose Windows driver matches its own.
	b.WriteString(globalCfg("virtio-serial-pci", "x-id-subsys-vendor", "0x1af4"))
	b.WriteString(globalCfg("virtio-serial-pci", "x-id-subsys", "0x0003"))
	// The monitor.
	m := it.monitor
	b.WriteString(globalCfg("VGA", "x-edid-vendor", m.vendor))
	b.WriteString(globalCfg("VGA", "x-edid-name", m.name))
	b.WriteString(globalCfg("VGA", "x-edid-serial", it.monitorSerial))
	b.WriteString(globalCfg("VGA", "x-edid-model", fmt.Sprint(m.model)))
	b.WriteString(globalCfg("VGA", "x-edid-serial-nr", fmt.Sprint(it.monitorSerialNr)))
	b.WriteString(globalCfg("VGA", "x-edid-year", fmt.Sprint(m.year)))
	b.WriteString(globalCfg("VGA", "x-edid-week", fmt.Sprint(1+it.monitorSerialNr%52)))
	b.WriteString(globalCfg("VGA", "x-edid-width-mm", fmt.Sprint(m.wMM)))
	b.WriteString(globalCfg("VGA", "x-edid-height-mm", fmt.Sprint(m.hMM)))
	return b.String()
}

// SMBIOS handles of the tables qfa adds as binaries (QEMU's own use 0x0000
// to 0x2fff and 0x7f00).
const (
	hL1, hL2, hL3               = 0x3000, 0x3001, 0x3002
	hLang                       = 0x3010
	hCPUTemp, hCPUFan, hCaseFan = 0x3020, 0x3021, 0x3022
	hCPUVolt                    = 0x3023
	hOnboard                    = 0x3030
)

// stealthSMBIOS is the machine's SMBIOS: QEMU's options (one argument per
// line of the file qemux appends to QEMU's command line, QFA_ARGS_FILE:
// readconfig does not take -smbios, and qemux splits ARGUMENTS on spaces)
// and binary tables of the types QEMU does not build (caches, language,
// sensors, fans, onboard devices), as files the arguments load from dir
// (in the VM's container). ports: the hotplug root ports, which become
// the board's PCIe slots; nic: whether the VM has a network adapter (net0).
func stealthSMBIOS(it identity, dir string, ports int, nic bool, ramMiB int64) (args []string, blobs map[string][]byte) {
	s, p := it.sys, it.cpu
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
	extClock, voltage := 100, 0x80|11 // 100 MHz, 1.1 V
	if p.gen == 1 {
		extClock, voltage = 133, 0x80|12
	}
	chars := 0xFC // 64-bit, multi-core, hardware threads, NX, VT-x, EIST
	if p.Threads == p.Cores {
		chars &^= 0x10
	}
	memType, detail, volt, width := 0x18, 0x0080, 1500, 64 // DDR3, synchronous, unbuffered
	if p.memory == "DDR4" {
		memType, detail, volt, width = 0x1A, 0x2080, 1200, 72 // DDR4, synchronous registered, ECC
	}
	args = []string{
		"-smbios", opt("type", "0", "vendor", it.biosVendor, "version", s.biosVersion, "date", s.biosDate, "release", s.biosRelease, "uefi", "on", "vm", "off"),
		"-smbios", opt("type", "1", "manufacturer", it.manufacturer, "product", product, "version", version, "serial", it.serial, "sku", sku, "family", family),
		"-smbios", opt("type", "2", "manufacturer", it.boardMfr, "product", s.board, "version", boardVer, "serial", it.boardSerial, "asset", "Default string", "location", "To be filled by O.E.M."),
		"-smbios", opt("type", "3", "manufacturer", it.manufacturer, "version", "Not Specified", "serial", it.serial, "asset", "Default string", "sku", "Default string"),
		"-smbios", opt("type", "4", "sock_pfx", "SOCKET", "manufacturer", "Intel(R) Corporation", "version", p.Brand, "serial", "To Be Filled By O.E.M.",
			"asset", "To Be Filled By O.E.M.", "part", "To Be Filled By O.E.M.", "max-speed", fmt.Sprint(p.MHz+400), "current-speed", fmt.Sprint(p.MHz),
			"processor-family", fmt.Sprint(p.family), "x-l1-cache-handle", fmt.Sprint(hL1), "x-l2-cache-handle", fmt.Sprint(hL2), "x-l3-cache-handle", fmt.Sprint(hL3),
			"x-external-clock", fmt.Sprint(extClock), "x-voltage", fmt.Sprint(voltage), "x-upgrade", fmt.Sprint(p.socket), "x-characteristics", fmt.Sprint(chars)),
	}
	// Memory: the board's slots with modules of the RAM's size (patch
	// 0003's x-slots), else (RAM of no module sizes) QEMU's one DIMM.
	sizes, part := it.memModules(ramMiB)
	var slots []string
	for i, sl := range it.memSlots() {
		if sizes == nil {
			break
		}
		serial := ""
		if sizes[i] != 0 {
			serial = fmt.Sprintf("%08X", crc32.ChecksumIEEE([]byte(fmt.Sprintf("%s/%d", it.memSerial, i))))
		}
		slots = append(slots, fmt.Sprintf("%s|%s|%d|%s", sl.locator, sl.bank, sizes[i], serial))
	}
	maxMiB := int64(len(it.memSlots())) * 8192
	if p.memory == "DDR4" {
		maxMiB *= 4
	}
	t17 := []string{"type", "17", "loc_pfx", "DIMM", "bank", "BANK", "manufacturer", part.mfr, "serial", it.memSerial, "part", part.part, "speed", fmt.Sprint(it.memSpeed),
		"x-memory-type", fmt.Sprint(memType), "x-type-detail", fmt.Sprint(detail), "x-width", fmt.Sprint(width), "x-voltage", fmt.Sprint(volt), "x-rank", fmt.Sprint(part.ranks)}
	if slots != nil {
		t17 = append(t17, "x-slots", strings.Join(slots, ","), "x-max-mb", fmt.Sprint(maxMiB))
	}
	args = append(args, "-smbios", opt(t17...))
	// OEM strings.
	switch s.oem {
	case "dell":
		args = append(args, "-smbios", opt("type", "11", "value", "Dell System")+","+opt("value", fmt.Sprintf("1[%04X]", it.subsysID))+","+opt("value", "3[1.0]")+","+opt("value", "12[www.dell.com]")+","+opt("value", "14[1]")+","+opt("value", "15[0]"))
	case "hp":
		args = append(args, "-smbios", opt("type", "11", "value", "ABS 70/71 79 7A 7B 7C")+","+opt("value", "CSM v01.5B")+","+opt("value", "$HP$"))
	default:
		args = append(args, "-smbios", opt("type", "11", "value", "Default string"))
	}
	// External ports.
	port := func(in, ext string, conn, typ int) {
		args = append(args, "-smbios", opt("type", "8", "internal_reference", in, "external_reference", ext,
			"connector_type", fmt.Sprint(conn), "port_type", fmt.Sprint(typ)))
	}
	if p.gen <= 3 {
		port("J1A1", "PS2Mouse", 0x0F, 0x0E)
		port("J1A1", "Keyboard", 0x0F, 0x0D)
	}
	port("J2A1", "COM 1", 0x08, 0x09)
	port("J2A2", "VGA", 0x07, 0x1C)
	if p.gen >= 3 {
		port("J2A3", "DisplayPort", 0xFF, 0x1C)
	}
	for i := 1; i <= 6; i++ {
		port(fmt.Sprintf("J3A%d", i), fmt.Sprintf("USB %d", i), 0x12, 0x10)
	}
	port("J4A1", "LAN", 0x0B, 0x1F)
	port("J5A1", "Line Out", 0x1F, 0x1D)
	port("J5A2", "Mic In", 0x1F, 0x1D)
	// PCIe slots on the hotplug root ports (empty, as device_add finds them).
	slotNames := []string{"PCIEX16_1", "PCIEX1_1", "PCIEX1_2", "PCIEX4_1", "PCIEX16_2", "PCIEX1_3", "PCIEX1_4", "PCIEX1_5"}
	gen3 := p.gen >= 3
	for i := 0; i < min(ports, len(slotNames)); i++ {
		typ, w := 0xAC, 0x08 // Gen2 x1
		switch {
		case strings.HasPrefix(slotNames[i], "PCIEX16") && gen3:
			typ, w = 0xB6, 0x0D
		case strings.HasPrefix(slotNames[i], "PCIEX16"):
			typ, w = 0xB0, 0x0D
		case strings.HasPrefix(slotNames[i], "PCIEX4"):
			typ, w = 0xAE, 0x0A
		}
		length := 0x03
		if w == 0x0D {
			length = 0x04
		}
		args = append(args, "-smbios", opt("type", "9", "slot_designation", slotNames[i], "slot_type", fmt.Sprint(typ), "slot_data_bus_width", fmt.Sprint(w),
			"current_usage", "3", "slot_length", fmt.Sprint(length), "slot_id", fmt.Sprint(i+1), "slot_characteristics1", "4", "slot_characteristics2", "1",
			"pci_device", fmt.Sprintf("%s%d", hotplugPortPrefix, i)))
	}
	// Onboard devices.
	args = append(args, "-smbios", opt("type", "41", "designation", "Onboard IGD", "kind", "video", "instance", "1", "pcidev", "video0"))
	args = append(args, "-smbios", opt("type", "41", "designation", "Onboard Audio", "kind", "sound", "instance", "1", "pcidev", "qfahda"))
	if nic {
		args = append(args, "-smbios", opt("type", "41", "designation", "Onboard LAN", "kind", "ethernet", "instance", "1", "pcidev", "net0"))
	}
	// Binary tables.
	l1, l2 := it.cores*64, it.cores*256
	assoc3 := map[int]int{12: 0x09, 16: 0x08, 20: 0x0E}[l3Ways(p.L3KB)]
	blobs = map[string][]byte{
		"smbios-7-l1.bin":   smbiosCache(hL1, "L1 Cache", 1, l1, 0x04, 0x07),
		"smbios-7-l2.bin":   smbiosCache(hL2, "L2 Cache", 2, l2, 0x05, 0x07),
		"smbios-7-l3.bin":   smbiosCache(hL3, "L3 Cache", 3, p.L3KB, 0x06, assoc3),
		"smbios-13.bin":     smbiosLanguage(hLang),
		"smbios-28-cpu.bin": smbiosProbe(28, hCPUTemp, "CPU Thermal Probe", 0x63, 1000, 0, 10),
		"smbios-26-cpu.bin": smbiosProbe(26, hCPUVolt, "CPU Core Voltage Probe", 0x63, 1500, 500, 10),
		"smbios-27-cpu.bin": smbiosFan(hCPUFan, hCPUTemp, "CPU Fan", 1),
		"smbios-27-sys.bin": smbiosFan(hCaseFan, 0xFFFF, "System Fan", 2),
		"smbios-10.bin":     smbiosOnboard(hOnboard, nic),
	}
	for _, name := range []string{"smbios-7-l1.bin", "smbios-7-l2.bin", "smbios-7-l3.bin", "smbios-13.bin", "smbios-28-cpu.bin", "smbios-26-cpu.bin", "smbios-27-cpu.bin", "smbios-27-sys.bin", "smbios-10.bin"} {
		args = append(args, "-smbios", "file="+dir+"/"+name)
	}
	return args, blobs
}

// smbiosStruct encodes an SMBIOS structure: header, formatted area (after
// the header) and its strings.
func smbiosStruct(typ byte, handle uint16, formatted []byte, strs ...string) []byte {
	b := []byte{typ, byte(4 + len(formatted)), byte(handle), byte(handle >> 8)}
	b = append(b, formatted...)
	if len(strs) == 0 {
		return append(b, 0, 0)
	}
	for _, s := range strs {
		b = append(append(b, s...), 0)
	}
	return append(b, 0)
}

func le16(v int) []byte { return []byte{byte(v), byte(v >> 8)} }
func le32(v int) []byte { return []byte{byte(v), byte(v >> 8), byte(v >> 16), byte(v >> 24)} }

// smbiosCache is a type 7 table (SMBIOS 3.1, 0x1B bytes): an enabled,
// internal, write-back cache of the given level and size.
func smbiosCache(handle uint16, name string, level, kb, ecc, assoc int) []byte {
	size := kb // 1K granularity up to 32767K, else 64K
	if kb > 0x7FFF {
		size = 0x8000 | kb/64
	}
	f := []byte{1}                           // socket designation: string 1
	f = append(f, le16(0x0180|(level-1))...) // configuration: write-back, enabled, internal
	f = append(f, le16(size)...)             // maximum size
	f = append(f, le16(size)...)             // installed size
	f = append(f, le16(0x0020)...)           // supported SRAM: synchronous
	f = append(f, le16(0x0020)...)           // current SRAM
	f = append(f, 0, byte(ecc), 0x05, byte(assoc))
	f = append(f, le32(kb)...) // maximum size 2
	f = append(f, le32(kb)...) // installed size 2
	return smbiosStruct(7, handle, f, name)
}

// smbiosLanguage is a type 13 table: English, long format.
func smbiosLanguage(handle uint16) []byte {
	f := []byte{1, 0}
	f = append(f, make([]byte, 15)...)
	f = append(f, 1)
	return smbiosStruct(13, handle, f, "en|US|iso8859-1")
}

// smbiosProbe is a type 26 (voltage, mV) or 28 (temperature, 1/10 °C)
// probe table: located at the processor, status OK.
func smbiosProbe(typ byte, handle uint16, desc string, locStatus, maxV, minV, res int) []byte {
	f := []byte{1, byte(locStatus)}
	f = append(f, le16(maxV)...)
	f = append(f, le16(minV)...)
	f = append(f, le16(res)...)
	f = append(f, le16(0x8000)...) // tolerance: unknown
	f = append(f, le16(0x8000)...) // accuracy: unknown
	f = append(f, le32(0)...)      // OEM
	f = append(f, le16(0x8000)...) // nominal: unknown
	return smbiosStruct(typ, handle, f, desc)
}

// smbiosFan is a type 27 cooling device table: a fan, status OK.
func smbiosFan(handle uint16, probe int, desc string, group int) []byte {
	f := le16(probe)
	f = append(f, 0x63, byte(group))
	f = append(f, le32(0)...)      // OEM
	f = append(f, le16(0x8000)...) // nominal speed: unknown
	f = append(f, 1)               // description: string 1
	return smbiosStruct(27, handle, f, desc)
}

// smbiosOnboard is a type 10 table: the board's video, SATA and network.
func smbiosOnboard(handle uint16, nic bool) []byte {
	f := []byte{0x83, 1, 0x89, 2, 0x87, 3}
	strs := []string{"Onboard IGD", "Onboard SATA Controller", "Onboard Audio"}
	if nic {
		f = append(f, 0x85, 4)
		strs = append(strs, "Onboard LAN")
	}
	return smbiosStruct(10, handle, f, strs...)
}

func globalCfg(driver, prop, value string) string {
	if value == "" {
		return ""
	}
	return fmt.Sprintf("[global]\n  driver = %q\n  property = %q\n  value = %q\n", driver, prop, value)
}
