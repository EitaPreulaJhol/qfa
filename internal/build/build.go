// Package build runs Linux kernel and out-of-tree module builds in
// throwaway containers and stores their outputs as artifacts that VMs can
// boot (kernels) or load (modules).
package build

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"qfa/internal/dockerapi"
)

// Config configures a Builder.
type Config struct {
	// Root is the qfa data directory (same absolute path on host and server).
	Root string
	// Image is the build container image (see images/build-linux).
	Image string
	// WinImage builds Windows drivers (see images/build-windows), WDKImage
	// those with Microsoft's WDK (images/build-windows-wdk).
	WinImage, WDKImage string
	// QemuImage builds QEMU (images/qemu, stage "build").
	QemuImage string
	Docker    *dockerapi.Client
	// Workspaces are the host directories source trees may live under.
	Workspaces []string
	Log        *slog.Logger
	// OnSuccess, if set, runs after a build succeeds (e.g. to publish a
	// Windows driver's PDB to the symbol cache).
	OnSuccess func(Status)
	// Tool is a host path of qfa-linhelper, mounted into the Windows
	// build container for "mkcat" (driver package catalogs).
	Tool string
	// MaxRunning is how many builds run at once (0: no limit); the others
	// wait in state "queued".
	MaxRunning int
	// MinFreeGiB: a build does not start when QFA_ROOT's filesystem has
	// less than this plus buildNeedGiB free.
	MinFreeGiB int64
}

// buildNeedGiB is roughly what a build writes (a kernel's object directory
// grows by a few GiB on a first build).
const buildNeedGiB = 5

// Status describes a build.
type Status struct {
	ID          string            `json:"build_id"`
	Kind        string            `json:"kind"` // kernel | module | windriver | qemu
	Name        string            `json:"name,omitempty"`
	KMDF        string            `json:"kmdf,omitempty"`
	Src         string            `json:"src"`
	Preset      string            `json:"preset,omitempty"`
	Kernel      string            `json:"kernel_build,omitempty"`
	State       string            `json:"state"` // queued | running | succeeded | failed
	ExitCode    int               `json:"exit_code"`
	Error       string            `json:"error,omitempty"`
	StartedAt   time.Time         `json:"started_at"`
	FinishedAt  *time.Time        `json:"finished_at,omitempty"`
	DurationS   float64           `json:"duration_s"`
	Artifacts   map[string]string `json:"artifacts,omitempty"`
	ObjDir      string            `json:"obj_dir,omitempty"`
	KernelRel   string            `json:"kernel_release,omitempty"`
	LogTail     string            `json:"log_tail,omitempty"`
	ArtifactDir string            `json:"artifact_dir"`
}

type entry struct {
	mu     sync.Mutex
	st     Status
	doneCh chan struct{}
}

// Builder runs builds.
type Builder struct {
	cfg     Config
	mu      sync.Mutex
	builds  map[string]*entry
	objBusy map[string]string // obj dir -> running build id
	slots   chan struct{}     // MaxRunning tokens (nil: no limit)
}

// New returns a Builder and loads finished builds from disk.
func New(cfg Config) *Builder {
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	b := &Builder{cfg: cfg, builds: map[string]*entry{}, objBusy: map[string]string{}}
	if cfg.MaxRunning > 0 {
		b.slots = make(chan struct{}, cfg.MaxRunning)
	}
	for _, kind := range []string{"kernels", "modules", "windrivers", "qemu"} {
		dirs, _ := filepath.Glob(filepath.Join(cfg.Root, "artifacts", kind, "*", "status.json"))
		for _, f := range dirs {
			var st Status
			if raw, err := os.ReadFile(f); err == nil && json.Unmarshal(raw, &st) == nil {
				if st.State == "running" || st.State == "queued" { // server died mid-build
					st.State, st.Error = "failed", "qfa-server restarted during the build"
				}
				e := &entry{st: st, doneCh: make(chan struct{})}
				close(e.doneCh)
				b.builds[st.ID] = e
			}
		}
	}
	return b
}

var idRe = regexp.MustCompile(`^[0-9a-f]{8}$`)

func newID() string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// checkSrc makes sure src is an absolute path inside an allowed workspace.
func (b *Builder) checkSrc(src string) (string, error) {
	if !filepath.IsAbs(src) {
		return "", fmt.Errorf("src must be an absolute host path")
	}
	src = filepath.Clean(src)
	// kernel_bisect's checkouts: qfa's own copies of a workspace tree.
	if bis := filepath.Join(b.cfg.Root, "bisect"); strings.HasPrefix(src, bis+string(filepath.Separator)) {
		return src, nil
	}
	for _, w := range b.cfg.Workspaces {
		w = filepath.Clean(w)
		if src == w || strings.HasPrefix(src, w+string(filepath.Separator)) {
			return src, nil
		}
	}
	if len(b.cfg.Workspaces) == 0 {
		return "", fmt.Errorf("no workspaces configured: set QFA_WORKSPACES to the host directories holding source trees")
	}
	return "", fmt.Errorf("src %s is outside the configured workspaces %v", src, b.cfg.Workspaces)
}

var cfgLineRe = regexp.MustCompile(`^CONFIG_[A-Z0-9_]+=(y|n|m|-?[0-9]+|0x[0-9a-fA-F]+|"[^"\\` + "`" + `$]*")$`)

// KernelOptions describes a kernel build.
type KernelOptions struct {
	Src         string
	Preset      string   // default | kasan | lockdep | full
	Config      []string // extra CONFIG_X=... lines
	Reconfigure bool     // start again from defconfig + kvm_guest.config
	Jobs        int
}

// Presets maps preset names to Kconfig lines applied on top of the qfa
// debug baseline (see kernelScript).
var Presets = map[string][]string{
	"default": nil,
	"kasan":   {"CONFIG_KASAN=y", "CONFIG_KASAN_GENERIC=y", "CONFIG_KASAN_INLINE=y"},
	"lockdep": {"CONFIG_PROVE_LOCKING=y", "CONFIG_DEBUG_ATOMIC_SLEEP=y", "CONFIG_DEBUG_LOCKDEP=y"},
	"full": {"CONFIG_KASAN=y", "CONFIG_KASAN_GENERIC=y", "CONFIG_KASAN_INLINE=y",
		"CONFIG_PROVE_LOCKING=y", "CONFIG_DEBUG_ATOMIC_SLEEP=y", "CONFIG_DEBUG_LIST=y",
		"CONFIG_UBSAN=y", "CONFIG_KFENCE=y", "CONFIG_DEBUG_OBJECTS=y"},
	// fuzz: KASAN plus code coverage (KCOV, used by cov_run and by
	// coverage-guided fuzzers such as syzkaller) and fault injection.
	"fuzz": {"CONFIG_KASAN=y", "CONFIG_KASAN_GENERIC=y", "CONFIG_KASAN_INLINE=y",
		"CONFIG_KCOV=y", "CONFIG_KCOV_INSTRUMENT_ALL=y", "CONFIG_KCOV_ENABLE_COMPARISONS=y",
		"CONFIG_DEBUG_FS=y", "CONFIG_FAULT_INJECTION=y", "CONFIG_FAULT_INJECTION_DEBUG_FS=y",
		"CONFIG_FAILSLAB=y", "CONFIG_FAIL_PAGE_ALLOC=y", "CONFIG_FAULT_INJECTION_USERCOPY=y",
		"CONFIG_FUNCTION_ERROR_INJECTION=y", "CONFIG_FAIL_FUNCTION=y", "CONFIG_FAULT_INJECTION_STACKTRACE_FILTER=y"},
	// faults: fault injection (fault_inject) with KASAN, which catches the
	// memory errors that error paths tend to have.
	"faults": {"CONFIG_KASAN=y", "CONFIG_KASAN_GENERIC=y", "CONFIG_KASAN_INLINE=y",
		"CONFIG_DEBUG_FS=y", "CONFIG_FAULT_INJECTION=y", "CONFIG_FAULT_INJECTION_DEBUG_FS=y",
		"CONFIG_FAILSLAB=y", "CONFIG_FAIL_PAGE_ALLOC=y", "CONFIG_FAULT_INJECTION_USERCOPY=y",
		"CONFIG_FUNCTION_ERROR_INJECTION=y", "CONFIG_FAIL_FUNCTION=y", "CONFIG_FAULT_INJECTION_STACKTRACE_FILTER=y"},
}

// baseline makes kernels debuggable and bootable on qfa VMs.
var baseline = []string{
	// device_add: PCIe hot-plug into qfa's spare root ports. QEMU's q35
	// hands hot-plug to ACPI (_OSC denies native PCIe hot-plug), so the
	// ACPI driver is the one that sees devices arrive.
	"CONFIG_HOTPLUG_PCI=y", "CONFIG_HOTPLUG_PCI_PCIE=y", "CONFIG_HOTPLUG_PCI_ACPI=y",
	"CONFIG_DEBUG_KERNEL=y", "CONFIG_DEBUG_INFO_DWARF5=y", "CONFIG_DEBUG_INFO_NONE=n",
	"CONFIG_DEBUG_INFO_REDUCED=n", "CONFIG_GDB_SCRIPTS=y", "CONFIG_FRAME_POINTER=y",
	"CONFIG_RANDOMIZE_BASE=n", "CONFIG_MAGIC_SYSRQ=y", "CONFIG_KALLSYMS_ALL=y",
	"CONFIG_IKCONFIG=y", "CONFIG_IKCONFIG_PROC=y", "CONFIG_PVPANIC=y", "CONFIG_PVPANIC_MMIO=y",
	"CONFIG_PVPANIC_PCI=y", "CONFIG_VIRTIO_CONSOLE=y", "CONFIG_SCSI_VIRTIO=y", "CONFIG_EXT4_FS=y",
	"CONFIG_VFAT_FS=y", "CONFIG_MODULES=y", "CONFIG_MODULE_UNLOAD=y", "CONFIG_DEVTMPFS=y",
	"CONFIG_DEVTMPFS_MOUNT=y", "CONFIG_FW_CFG_SYSFS=y",
	// ftrace (trace_run): function and function_graph tracers.
	"CONFIG_FUNCTION_TRACER=y", "CONFIG_FUNCTION_GRAPH_TRACER=y", "CONFIG_DYNAMIC_FTRACE=y",
	// BPF (bpf_run): kprobes, uprobes, tracepoints, system calls, and the
	// kernel's types (BTF, made by pahole).
	"CONFIG_BPF_SYSCALL=y", "CONFIG_BPF_JIT=y", "CONFIG_KPROBES=y", "CONFIG_UPROBES=y", "CONFIG_UPROBE_EVENTS=y", "CONFIG_BPF_EVENTS=y",
	"CONFIG_FTRACE_SYSCALLS=y", "CONFIG_CGROUPS=y", "CONFIG_CGROUP_BPF=y", "CONFIG_DEBUG_INFO_BTF=y",
}

// kernelScript runs inside the build container. /obj persists between
// builds of the same tree (incremental builds); /out is the artifact dir.
const kernelScript = `set -eo pipefail
exec > >(tee /out/build.log) 2>&1
mk() { make -C "$SRC" O=/obj -j"$JOBS" "$@"; }
if [ ! -f /obj/.config ] || [ "$RECONFIG" = 1 ]; then
  echo "== qfa: configuring from defconfig + kvm_guest.config"
  mk defconfig
  mk kvm_guest.config
fi
echo "== qfa: applying config ($PRESET)"
printf '%s\n' "$KCONFIG" | while IFS= read -r line; do
  [ -z "$line" ] && continue
  name="${line%%=*}"; val="${line#*=}"
  sed -i -e "/^${name}=/d" -e "/^# ${name} is not set/d" /obj/.config
  if [ "$val" = n ]; then echo "# ${name} is not set" >> /obj/.config; else echo "$line" >> /obj/.config; fi
done
mk olddefconfig
echo "== qfa: building with $JOBS jobs"
mk bzImage vmlinux modules
mk scripts_gdb || echo "== qfa: scripts_gdb target not available"
cp /obj/arch/x86/boot/bzImage /obj/vmlinux /obj/System.map /out/
cp /obj/.config /out/config
# gdb helpers (lx-symbols, lx-dmesg, ...): dereference the symlinks into the
# source tree so the artifact dir is self-contained.
if [ -e /obj/vmlinux-gdb.py ]; then
  cp -L /obj/vmlinux-gdb.py /out/
  mkdir -p /out/scripts && cp -rL /obj/scripts/gdb /out/scripts/
fi
[ -f /obj/Module.symvers ] && cp /obj/Module.symvers /out/
mk -s kernelrelease > /out/kernelrelease
echo "== qfa: done: $(cat /out/kernelrelease)"
`

// moduleScript builds an out-of-tree module against a kernel build. The
// source is copied first because kbuild writes next to the sources.
const moduleScript = `set -eo pipefail
exec > >(tee /out/build.log) 2>&1
mkdir -p /work && cp -a "$MSRC"/. /work/
make -C /kobj M=/work -j"$JOBS" modules
find /work -name '*.ko' -exec cp {} /out/ \;
ls -l /out/*.ko
`

// objDirFor is the object directory of a kernel source tree built with a
// configuration (kconfig: the preset's and the caller's config lines).
// Builds with the same ones are incremental; a different configuration gets
// its own directory, so modules built against an earlier build keep
// matching it.
func objDirFor(root, src, kconfig string) string {
	h := sha256.Sum256([]byte(src + "\x00" + kconfig))
	return filepath.Join(root, "build", hex.EncodeToString(h[:4]))
}

// StartKernel starts a kernel build and returns immediately.
func (b *Builder) StartKernel(ctx context.Context, o KernelOptions) (*Status, error) {
	src, err := b.checkSrc(o.Src)
	if err != nil {
		return nil, err
	}
	if o.Preset == "" {
		o.Preset = "default"
	}
	preset, ok := Presets[o.Preset]
	if !ok {
		return nil, fmt.Errorf("unknown preset %q (have: default, kasan, lockdep, full, fuzz, faults)", o.Preset)
	}
	lines := append(append(append([]string{}, baseline...), preset...), o.Config...)
	for _, l := range o.Config {
		if !cfgLineRe.MatchString(l) {
			return nil, fmt.Errorf("invalid config line %q (want CONFIG_NAME=y|n|m|number|\"string\")", l)
		}
	}
	if o.Jobs <= 0 {
		o.Jobs = 8
	}
	reconf := "0"
	if o.Reconfigure {
		reconf = "1"
	}
	kconfig := strings.Join(lines, "\n")
	obj := objDirFor(b.cfg.Root, src, kconfig)
	st := Status{Kind: "kernel", Src: src, Preset: o.Preset, ObjDir: obj}
	env := []string{"SRC=" + src, "JOBS=" + fmt.Sprint(o.Jobs), "PRESET=" + o.Preset,
		"RECONFIG=" + reconf, "KCONFIG=" + kconfig}
	mounts := []dockerapi.Mount{dockerapi.Bind(src, src, true), dockerapi.Bind(obj, "/obj", false)}
	return b.start(ctx, "kernels", b.cfg.Image, st, kernelScript, env, mounts, obj)
}

// ModuleOptions describes an out-of-tree module build.
type ModuleOptions struct {
	Src    string
	Kernel string // kernel build id
	Jobs   int
}

// StartModule starts a module build against a finished kernel build.
func (b *Builder) StartModule(ctx context.Context, o ModuleOptions) (*Status, error) {
	src, err := b.checkSrc(o.Src)
	if err != nil {
		return nil, err
	}
	k, err := b.Get(o.Kernel)
	if err != nil {
		return nil, err
	}
	if k.Kind != "kernel" || k.State != "succeeded" {
		return nil, fmt.Errorf("build %s is not a successful kernel build", o.Kernel)
	}
	// The module builds in the kernel's object directory: refuse if a later
	// kernel build has reconfigured it since (the module would reference
	// symbols the booted kernel lacks).
	built, err1 := os.ReadFile(filepath.Join(k.ArtifactDir, "config"))
	now, err2 := os.ReadFile(filepath.Join(k.ObjDir, ".config"))
	if err1 == nil && err2 == nil && !bytes.Equal(built, now) {
		return nil, fmt.Errorf("the object directory of kernel build %s (%s) has been reconfigured by a later build; "+
			"build the kernel again (same preset and config) and build the module against that", o.Kernel, k.ObjDir)
	}
	if o.Jobs <= 0 {
		o.Jobs = 8
	}
	st := Status{Kind: "module", Src: src, Kernel: o.Kernel, KernelRel: k.KernelRel}
	env := []string{"MSRC=/msrc", "JOBS=" + fmt.Sprint(o.Jobs)}
	mounts := []dockerapi.Mount{
		dockerapi.Bind(src, "/msrc", true),
		dockerapi.Bind(k.ObjDir, "/kobj", true),
		dockerapi.Bind(k.Src, k.Src, true), // the O= Makefile refers to the source by path
	}
	return b.start(ctx, "modules", b.cfg.Image, st, moduleScript, env, mounts, "")
}

// The scripts of a Windows kernel driver's build: one of the two toolchains
// makes /out/$NAME.unsigned.sys and its CodeView PDB for kd from the sources
// at the top of /src, and winDriverSign signs it with a persistent
// self-signed certificate (enough for test-signing mode).
const winDriverStart = `set -eo pipefail
exec > >(tee /out/build.log) 2>&1
shopt -s nullglob
`

// winDriverMingw: llvm-mingw and the mingw-w64 DDK headers (images/build-windows).
const winDriverMingw = `
srcs=(/src/*.c)
[ ${#srcs[@]} -gt 0 ] || { echo "error: no .c files at the top of the source directory"; exit 1; }
mkdir -p /tmp/obj
DDK=/opt/llvm-mingw/x86_64-w64-mingw32/include/ddk
CFLAGS="-O1 -gcodeview -Wall -Wno-pragma-pack -fno-stack-protector -mno-stack-arg-probe -D_AMD64_ -DNTDDI_VERSION=0x0A000000"
ENTRY=DriverEntry
EXTRA=
if [ -n "$KMDF" ]; then
  # KMDF: the framework headers (MSVC-flavoured: forward enum references,
  # unhandled switch cases) and qfa's loader stub, whose FxDriverEntry
  # binds to wdfldr.sys and then calls the driver's DriverEntry.
  [ -d /opt/wdf/kmdf/$KMDF ] || { echo "error: this build image has no KMDF $KMDF headers (make build-images)"; exit 1; }
  CFLAGS="$CFLAGS -fms-extensions -Wno-microsoft-enum-forward-reference -Wno-nonportable-include-path -Wno-switch -Wno-unknown-pragmas -I/opt/wdf/kmdf/$KMDF -DKMDF_VERSION_MAJOR=1 -DKMDF_VERSION_MINOR=${KMDF#1.}"
  x86_64-w64-mingw32-clang -c $CFLAGS -I"$DDK" -DQFA_KMDF_MINOR=${KMDF#1.} /opt/wdf/qfa_kmdf_stub.c -o /tmp/obj/__qfa_kmdf_stub.o
  ENTRY=FxDriverEntry
  EXTRA=/opt/wdf/libwdfldr.a
fi
for f in "${srcs[@]}"; do
  x86_64-w64-mingw32-clang -c $CFLAGS $DEFINES -I"$DDK" -I/src "$f" -o /tmp/obj/$(basename "$f" .c).o
done
# x64 code is RIP-relative, so lld may emit no .reloc at all; the kernel
# refuses to load a relocatable image without one (ERROR_INVALID_ADDRESS).
printf '__attribute__((used)) void *const __qfa_reloc_anchor = (void *)&__qfa_reloc_anchor;\n' > /tmp/anchor.c
x86_64-w64-mingw32-clang -c -O1 /tmp/anchor.c -o /tmp/obj/__qfa_anchor.o
cd /out
x86_64-w64-mingw32-clang -shared -nostdlib -nostartfiles -Wl,--subsystem,native -Wl,--entry,$ENTRY \
  -Wl,--dynamicbase -Wl,--nxcompat -Wl,--exclude-all-symbols -Wl,--pdb="$NAME.pdb" -o "$NAME.unsigned.sys" \
  /tmp/obj/*.o -lntoskrnl -lhal $LIBS $EXTRA
`

// winDriverWDK: clang-cl with Microsoft's headers and libraries, for C and
// C++ (images/build-windows-wdk).
const winDriverWDK = `
srcs=(/src/*.c /src/*.cpp /src/*.cc /src/*.cxx)
[ ${#srcs[@]} -gt 0 ] || { echo "error: no .c, .cpp, .cc or .cxx files at the top of the source directory"; exit 1; }
mkdir -p /tmp/obj
W=/opt/wdk
CC="clang --driver-mode=cl --target=x86_64-pc-windows-msvc -Xclang -ivfsoverlay -Xclang $W/overlay.yaml"
CC="$CC /nologo /c /kernel /O1 /Z7 /GS /Gy /W3 /X -D_AMD64_ -DAMD64 -D_WIN64 -D_WIN32_WINNT=0x0A00"
case "$DEFINES" in *NTDDI_VERSION=*) ;; *) CC="$CC -DNTDDI_VERSION=0x0A000000" ;; esac
ENTRY=GsDriverEntry
KLIBS=
if [ -n "$KMDF" ]; then
  [ -d $W/include/kmdf/$KMDF ] || { echo "error: this WDK has no KMDF $KMDF"; exit 1; }
  CC="$CC -DKMDF_VERSION_MAJOR=1 -DKMDF_VERSION_MINOR=${KMDF#1.} -imsvc $W/include/kmdf/$KMDF"
  ENTRY=FxDriverEntry
  KLIBS="/libpath:$W/lib/kmdf/$KMDF wdfdriverentry.lib wdfldr.lib"
fi
for f in "${srcs[@]}"; do
  case "$f" in
  # km/crt, the WDK's C library, is too old for Visual C++'s headers: C++
  # gets the current one, whose printf functions are the kernel's then.
  *.c) LANG_FLAGS="/std:c17" INC="km/crt km shared-wdk shared" ;;
  *) LANG_FLAGS="/std:c++20 /GR- /EHs-c- /Zc:threadSafeInit- -Wglobal-constructors -D_NO_CRT_STDIO_INLINE" INC="vc ucrt km shared-wdk shared" ;;
  esac
  for d in $INC; do LANG_FLAGS="$LANG_FLAGS -imsvc $W/include/$d"; done
  $CC $LANG_FLAGS $DEFINES -I/src "$f" /Fo/tmp/obj/$(basename "$f").obj
done
# As in the other toolchain: the kernel wants a .reloc section.
printf 'void *const __qfa_reloc_anchor = (void *)&__qfa_reloc_anchor;\n' > /tmp/anchor.c
$CC /tmp/anchor.c /Fo/tmp/obj/__qfa_anchor.obj
cd /out
# /tsaware:no: the kernel does not load a driver with that flag
# (ERROR_INVALID_ADDRESS), and lld sets it unless told.
lld-link /nologo /driver /tsaware:no /subsystem:native,10.00 /entry:$ENTRY /nodefaultlib /debug /pdb:"$NAME.pdb" /pdbaltpath:"$NAME.pdb" \
  /dynamicbase /nxcompat /release /opt:ref /opt:icf /include:__qfa_reloc_anchor /out:"$NAME.unsigned.sys" \
  /tmp/obj/*.obj /libpath:$W/lib/km $KLIBS ntoskrnl.lib hal.lib wmilib.lib bufferoverflowfastfailk.lib ntstrsafe.lib libcntpr.lib $LIBS
`

const winDriverSign = `
# A code signing certificate, not a CA (openssl's default): Authenticode
# rejects a CA certificate as the signer of a catalog (TRUST_E_BASIC_CONSTRAINTS).
if [ ! -f /sign/qfa-test.key ] || openssl x509 -in /sign/qfa-test.crt -noout -ext basicConstraints 2>/dev/null | grep -q CA:TRUE; then
  printf '[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=qfa test signing\n[ext]\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=codeSigning\nsubjectKeyIdentifier=hash\n' > /tmp/sign.cnf
  openssl req -x509 -newkey rsa:2048 -nodes -keyout /sign/qfa-test.key -out /sign/qfa-test.crt \
    -days 3650 -config /tmp/sign.cnf 2>/dev/null
fi
osslsigncode sign -certs /sign/qfa-test.crt -key /sign/qfa-test.key -h sha256 -in "$NAME.unsigned.sys" -out "$NAME.sys"
rm "$NAME.unsigned.sys"
cp /sign/qfa-test.crt .
# Driver package: INF (the source's, else a generated one for a
# root-enumerated device Root\$NAME) and a catalog signed with the same
# certificate, for win_driver_load inf=true (pnputil-style install).
if [ -x /qfa/tool ]; then
  infs=(/src/*.inf)
  if [ ${#infs[@]} -gt 0 ]; then
    cp "${infs[0]}" "$NAME.inf"
  else
    ver="1.0.$(( $(date +%s) / 86400 )).$(( $(date +%s) % 86400 / 2 ))"
    {
      printf '[Version]\r\nSignature="$WINDOWS NT$"\r\nClass=System\r\nClassGuid={4d36e97d-e325-11ce-bfc1-08002be10318}\r\n'
      printf 'Provider=%%Prov%%\r\nDriverVer=%s,%s\r\nCatalogFile=%s.cat\r\nPnpLockdown=1\r\n\r\n' "$(date +%m/%d/%Y)" "$ver" "$NAME"
      printf '[DestinationDirs]\r\nDefaultDestDir=13\r\n\r\n[SourceDisksNames]\r\n1=%%Disk%%\r\n\r\n[SourceDisksFiles]\r\n%s.sys=1\r\n\r\n' "$NAME"
      printf '[Manufacturer]\r\n%%Prov%%=QFA,NTamd64\r\n\r\n[QFA.NTamd64]\r\n%%Desc%%=Install,Root\\%s\r\n\r\n' "$NAME"
      printf '[Install.NT]\r\nCopyFiles=Drivers\r\n\r\n[Drivers]\r\n%s.sys\r\n\r\n' "$NAME"
      printf '[Install.NT.Services]\r\nAddService=%s,0x00000002,Service\r\n\r\n' "$NAME"
      printf '[Service]\r\nServiceType=1\r\nStartType=3\r\nErrorControl=1\r\nServiceBinary=%%13%%\\%s.sys\r\n\r\n' "$NAME"
      if [ -n "$KMDF" ]; then
        printf '[Install.NT.Wdf]\r\nKmdfService=%s,Wdf\r\n\r\n[Wdf]\r\nKmdfLibraryVersion=%s\r\n\r\n' "$NAME" "$KMDF"
      fi
      printf '[Strings]\r\nProv="qfa"\r\nDisk="qfa driver package"\r\nDesc="qfa test device (%s)"\r\n' "$NAME"
    } > "$NAME.inf"
  fi
  /qfa/tool mkcat -out "$NAME.unsigned.cat" "$NAME.inf" "$NAME.sys"
  osslsigncode sign -certs /sign/qfa-test.crt -key /sign/qfa-test.key -h sha256 -in "$NAME.unsigned.cat" -out "$NAME.cat"
  rm "$NAME.unsigned.cat"
fi
ls -l /out
`

var (
	winNameRe   = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,31}$`)
	winDefineRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(=[A-Za-z0-9_.]*)?$`)
	winLibRe    = regexp.MustCompile(`^[a-z0-9_]+$`)
	// The WDK keeps some in directories: spb/1.1/spbcxstubs.
	wdkLibRe = regexp.MustCompile(`^[a-z0-9_]+(\.[a-z0-9_]+)*(/[a-z0-9_]+(\.[a-z0-9_]+)*)*$`)
	// KMDF versions with public headers (Windows-Driver-Frameworks); the WDK
	// has 1.35 too.
	kmdfRe = regexp.MustCompile(`^1\.(15|17|19|21|23|25|27|31|33)$`)
)

// WinDriverOptions configures a Windows driver build.
type WinDriverOptions struct {
	Src     string
	Name    string   // driver/service name; default: source directory name
	Defines []string // NAME or NAME=VALUE
	Libs    []string // extra import libraries, e.g. "fltmgr", "ndis"
	// KMDF is the framework version for a KMDF driver ("1.15" ... "1.33");
	// empty for WDM.
	KMDF string
	// Toolchain is ToolchainMingw or ToolchainWDK; empty: the WDK for C++
	// sources, else mingw.
	Toolchain string
}

// The toolchains of a Windows driver build.
const (
	ToolchainMingw = "mingw"
	ToolchainWDK   = "wdk"
)

// hasCXX says whether there are C++ files at the top of dir.
func hasCXX(dir string) bool {
	for _, ext := range []string{"cpp", "cc", "cxx"} {
		if l, _ := filepath.Glob(filepath.Join(dir, "*."+ext)); len(l) > 0 {
			return true
		}
	}
	return false
}

// StartWinDriver starts a Windows kernel driver build.
func (b *Builder) StartWinDriver(ctx context.Context, o WinDriverOptions) (*Status, error) {
	src, err := b.checkSrc(o.Src)
	if err != nil {
		return nil, err
	}
	if o.Name == "" {
		o.Name = filepath.Base(src)
	}
	if !winNameRe.MatchString(o.Name) {
		return nil, fmt.Errorf("invalid driver name %q (letters, digits, _; max 32)", o.Name)
	}
	cxx := hasCXX(src)
	switch o.Toolchain {
	case "":
		o.Toolchain = ToolchainMingw
		if cxx {
			o.Toolchain = ToolchainWDK
		}
	case ToolchainMingw:
		if cxx {
			return nil, errors.New("C++ sources need toolchain wdk")
		}
	case ToolchainWDK:
	default:
		return nil, fmt.Errorf("toolchain %q: %s or %s", o.Toolchain, ToolchainMingw, ToolchainWDK)
	}
	wdk := o.Toolchain == ToolchainWDK
	var defs, libs []string
	for _, d := range o.Defines {
		if !winDefineRe.MatchString(d) {
			return nil, fmt.Errorf("invalid define %q", d)
		}
		defs = append(defs, "-D"+d)
	}
	for _, l := range o.Libs {
		switch {
		case wdk && wdkLibRe.MatchString(l):
			libs = append(libs, l+".lib")
		case !wdk && winLibRe.MatchString(l):
			libs = append(libs, "-l"+l)
		default:
			return nil, fmt.Errorf("invalid library %q", l)
		}
	}
	sign := filepath.Join(b.cfg.Root, "build", "win-signing")
	if err := os.MkdirAll(sign, 0o755); err != nil {
		return nil, err
	}
	if o.KMDF != "" && !kmdfRe.MatchString(o.KMDF) && !(wdk && o.KMDF == "1.35") {
		return nil, fmt.Errorf("unsupported KMDF version %q (1.15, 1.17, 1.19, 1.21, 1.23, 1.25, 1.27, 1.31 or 1.33; toolchain wdk: 1.35 too)", o.KMDF)
	}
	st := Status{Kind: "windriver", Src: src, Name: o.Name, KMDF: o.KMDF}
	env := []string{"NAME=" + o.Name, "DEFINES=" + strings.Join(defs, " "), "LIBS=" + strings.Join(libs, " "), "KMDF=" + o.KMDF}
	mounts := []dockerapi.Mount{
		dockerapi.Bind(src, "/src", true),
		dockerapi.Bind(sign, "/sign", false),
	}
	if b.cfg.Tool != "" {
		mounts = append(mounts, dockerapi.Bind(b.cfg.Tool, "/qfa/tool", true))
	}
	image, script := b.cfg.WinImage, winDriverMingw
	if wdk {
		image, script = b.cfg.WDKImage, winDriverWDK
	}
	started, err := b.start(ctx, "windrivers", image, st, winDriverStart+script+winDriverSign, env, mounts, "")
	if err != nil && wdk {
		err = fmt.Errorf("%w; the WDK image is made with `make wdk-image`, see docs/windows.md", err)
	}
	return started, err
}

func (b *Builder) start(ctx context.Context, kind, image string, st Status, script string, env []string, mounts []dockerapi.Mount, lockObj string) (_ *Status, err error) {
	if lockObj != "" {
		if err := os.MkdirAll(lockObj, 0o755); err != nil {
			return nil, err
		}
		b.mu.Lock()
		if other, busy := b.objBusy[lockObj]; busy {
			b.mu.Unlock()
			return nil, fmt.Errorf("build %s is already running for this source tree", other)
		}
		b.objBusy[lockObj] = "(starting)"
		b.mu.Unlock()
		defer func() {
			if err != nil {
				b.mu.Lock()
				delete(b.objBusy, lockObj)
				b.mu.Unlock()
			}
		}()
	}
	if err := b.cfg.Docker.PullIfMissing(ctx, image); err != nil {
		return nil, fmt.Errorf("build image %s: %w (build it with `make build-images`)", image, err)
	}
	st.ID = newID()
	st.State = "queued"
	st.StartedAt = time.Now().UTC()
	st.ArtifactDir = filepath.Join(b.cfg.Root, "artifacts", kind, st.ID)
	if err := os.MkdirAll(st.ArtifactDir, 0o755); err != nil {
		return nil, err
	}
	mounts = append(mounts, dockerapi.Bind(st.ArtifactDir, "/out", false))
	spec := dockerapi.ContainerSpec{
		Image:  image,
		Cmd:    []string{"/bin/bash", "-c", script},
		Env:    env,
		Labels: map[string]string{"qfa.build": st.ID},
		HostConfig: dockerapi.HostConfig{
			Mounts:      mounts,
			NetworkMode: "none",
		},
	}
	e := &entry{st: st, doneCh: make(chan struct{})}
	b.mu.Lock()
	b.builds[st.ID] = e
	if lockObj != "" {
		b.objBusy[lockObj] = st.ID
	}
	b.mu.Unlock()
	b.save(e)
	go b.run(e, spec, lockObj)
	cp := e.st
	return &cp, nil
}

// run waits for a build slot, then starts the build's container and waits
// for it.
func (b *Builder) run(e *entry, spec dockerapi.ContainerSpec, lockObj string) {
	if b.slots != nil {
		b.slots <- struct{}{}
		defer func() { <-b.slots }()
	}
	ctx := context.Background()
	e.mu.Lock()
	id := e.st.ID
	e.st.State, e.st.StartedAt = "running", time.Now().UTC()
	e.mu.Unlock()
	b.save(e)
	fail := func(err error) {
		now := time.Now().UTC()
		e.mu.Lock()
		e.st.State, e.st.Error, e.st.FinishedAt = "failed", err.Error(), &now
		e.mu.Unlock()
		b.save(e)
		b.mu.Lock()
		if lockObj != "" {
			delete(b.objBusy, lockObj)
		}
		b.mu.Unlock()
		close(e.doneCh)
		b.cfg.Log.Warn("build failed to start", "build", id, "err", err)
	}
	if err := b.checkDisk(); err != nil {
		fail(err)
		return
	}
	cid, err := b.cfg.Docker.Create(ctx, "qfa-build-"+id, spec)
	if err != nil {
		fail(err)
		return
	}
	if err := b.cfg.Docker.Start(ctx, cid); err != nil {
		_ = b.cfg.Docker.Remove(ctx, cid)
		fail(err)
		return
	}
	b.finish(e, cid, lockObj)
}

// checkDisk refuses to start a build that could fill QFA_ROOT's filesystem.
func (b *Builder) checkDisk() error {
	if b.cfg.MinFreeGiB <= 0 {
		return nil
	}
	var st syscall.Statfs_t
	if syscall.Statfs(b.cfg.Root, &st) != nil {
		return nil
	}
	free := int64(st.Bavail) * int64(st.Bsize)
	if free < (b.cfg.MinFreeGiB+buildNeedGiB)<<30 {
		return fmt.Errorf("not enough disk to build: %.1f GiB free; a build needs ~%d GiB and qfa keeps %d GiB free (QFA_MIN_FREE_GIB). Free space with gc",
			float64(free)/(1<<30), buildNeedGiB, b.cfg.MinFreeGiB)
	}
	return nil
}

// Running counts the builds running and queued.
func (b *Builder) Running() (running, queued int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, e := range b.builds {
		e.mu.Lock()
		switch e.st.State {
		case "running":
			running++
		case "queued":
			queued++
		}
		e.mu.Unlock()
	}
	return
}

// MaxRunning is the configured limit of simultaneous builds (0: none).
func (b *Builder) MaxRunning() int { return b.cfg.MaxRunning }

// finish waits for a started build's container and records the outcome.
func (b *Builder) finish(e *entry, cid, lockObj string) {
	ctx := context.Background()
	code, err := b.cfg.Docker.Wait(ctx, cid)
	now := time.Now().UTC()

	e.mu.Lock()
	e.st.FinishedAt = &now
	e.st.DurationS = now.Sub(e.st.StartedAt).Round(time.Second).Seconds()
	e.st.ExitCode = code
	switch {
	case err != nil:
		e.st.State, e.st.Error = "failed", err.Error()
	case code != 0:
		e.st.State, e.st.Error = "failed", fmt.Sprintf("build exited with status %d", code)
	default:
		e.st.State = "succeeded"
	}
	e.st.Artifacts = map[string]string{}
	files, _ := os.ReadDir(e.st.ArtifactDir)
	for _, f := range files {
		if f.Name() == "status.json" {
			continue
		}
		e.st.Artifacts[f.Name()] = filepath.Join(e.st.ArtifactDir, f.Name())
	}
	if rel, err := os.ReadFile(filepath.Join(e.st.ArtifactDir, "kernelrelease")); err == nil {
		e.st.KernelRel = strings.TrimSpace(string(rel))
	}
	e.mu.Unlock()
	b.save(e)
	_ = b.cfg.Docker.Remove(ctx, cid)

	b.mu.Lock()
	if lockObj != "" {
		delete(b.objBusy, lockObj)
	}
	b.mu.Unlock()
	if b.cfg.OnSuccess != nil {
		e.mu.Lock()
		st := e.st
		e.mu.Unlock()
		if st.State == "succeeded" {
			b.cfg.OnSuccess(st)
		}
	}
	close(e.doneCh)
	b.cfg.Log.Info("build finished", "build", e.st.ID, "state", e.st.State, "duration_s", e.st.DurationS)
}

func (b *Builder) save(e *entry) {
	e.mu.Lock()
	raw, _ := json.MarshalIndent(e.st, "", "  ")
	dir := e.st.ArtifactDir
	e.mu.Unlock()
	_ = os.WriteFile(filepath.Join(dir, "status.json"), raw, 0o644)
}

// Get returns the status of a build (without log tail).
func (b *Builder) Get(id string) (*Status, error) {
	if !idRe.MatchString(id) {
		return nil, fmt.Errorf("invalid build id %q", id)
	}
	b.mu.Lock()
	e, ok := b.builds[id]
	b.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("no build %q", id)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	st := e.st
	return &st, nil
}

// Wait waits up to ctx for the build to finish and returns its status with
// the last logLines lines of the build log (errors are usually there).
func (b *Builder) Wait(ctx context.Context, id string, logLines int) (*Status, error) {
	if _, err := b.Get(id); err != nil {
		return nil, err
	}
	b.mu.Lock()
	e := b.builds[id]
	b.mu.Unlock()
	select {
	case <-e.doneCh:
	case <-ctx.Done():
	}
	st, err := b.Get(id)
	if err != nil {
		return nil, err
	}
	if logLines > 0 {
		st.LogTail = tailFile(filepath.Join(st.ArtifactDir, "build.log"), logLines, st.State == "failed")
	}
	return st, nil
}

// List returns all known builds, newest first.
func (b *Builder) List() []Status {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]Status, 0, len(b.builds))
	for _, e := range b.builds {
		e.mu.Lock()
		out = append(out, e.st)
		e.mu.Unlock()
	}
	sort.Slice(out, func(i, j int) bool { return out[i].StartedAt.After(out[j].StartedAt) })
	return out
}

var errLineRe = regexp.MustCompile(`(?i)\berror\b|\*\*\*|undefined reference|warning: .* \[-Werror`)

// tailFile returns the last n lines; for failed builds it also prepends
// up to 20 error-looking lines from earlier in the log.
func tailFile(path string, n int, failed bool) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	start := len(lines) - n
	if start < 0 {
		start = 0
	}
	var errs []string
	if failed {
		for _, l := range lines[:start] {
			if errLineRe.MatchString(l) && len(errs) < 20 {
				errs = append(errs, l)
			}
		}
	}
	out := strings.Join(lines[start:], "\n")
	if len(errs) > 0 {
		out = "[earlier error lines]\n" + strings.Join(errs, "\n") + "\n[last lines]\n" + out
	}
	return out
}

// CheckSrc makes sure src is an absolute path inside an allowed workspace.
func (b *Builder) CheckSrc(src string) (string, error) { return b.checkSrc(src) }

// Git runs a shell script with git in a throwaway build container, without
// network: repo is mounted read-only at its own path, work read-write at its
// own path. It returns the script's output (stdout and stderr) and exit code.
func (b *Builder) Git(ctx context.Context, repo, work, script string) (string, int, error) {
	if err := b.cfg.Docker.PullIfMissing(ctx, b.cfg.Image); err != nil {
		return "", -1, fmt.Errorf("build image %s: %w (build it with `make build-images`)", b.cfg.Image, err)
	}
	spec := dockerapi.ContainerSpec{
		Image: b.cfg.Image,
		Cmd:   []string{"/bin/bash", "-c", "git config --global --add safe.directory '*'; " + script},
		Env:   []string{"REPO=" + repo, "WORK=" + work},
		HostConfig: dockerapi.HostConfig{
			Mounts:      []dockerapi.Mount{dockerapi.Bind(repo, repo, true), dockerapi.Bind(work, work, false)},
			NetworkMode: "none",
		},
	}
	cid, err := b.cfg.Docker.Create(ctx, "qfa-git-"+newID(), spec)
	if err != nil {
		return "", -1, err
	}
	defer func() { _ = b.cfg.Docker.Remove(context.WithoutCancel(ctx), cid) }()
	if err := b.cfg.Docker.Start(ctx, cid); err != nil {
		return "", -1, err
	}
	code, err := b.cfg.Docker.Wait(ctx, cid)
	if err != nil {
		return "", -1, err
	}
	out, err := b.cfg.Docker.Logs(context.WithoutCancel(ctx), cid, 2000)
	return out, code, err
}

// QemuOptions describes a QEMU build.
type QemuOptions struct {
	// Src is a QEMU source tree in a workspace; empty builds the version
	// bundled in the build image (images/qemu, QEMU_VERSION).
	Src string
	// Patches are workspace directories of *.patch files, applied after
	// qfa's own patches (unless NoQfaPatches).
	Patches      []string
	NoQfaPatches bool
	Reconfigure  bool
	Jobs         int
}

// StartQemu starts a QEMU build; its artifact is qemu-system-x86_64, for
// VMs created with qemu_build.
func (b *Builder) StartQemu(ctx context.Context, o QemuOptions) (*Status, error) {
	if b.cfg.QemuImage == "" {
		return nil, fmt.Errorf("no QEMU build image configured (QFA_QEMU_BUILD_IMAGE)")
	}
	var mounts []dockerapi.Mount
	src := "/usr/share/qfa/qemu.tar.xz"
	label := "bundled"
	if o.Src != "" {
		s, err := b.checkSrc(o.Src)
		if err != nil {
			return nil, err
		}
		src, label = s, s
		mounts = append(mounts, dockerapi.Bind(s, s, true))
	}
	var dirs []string
	if !o.NoQfaPatches {
		dirs = append(dirs, "/usr/share/qfa/patches")
	}
	for _, d := range o.Patches {
		s, err := b.checkSrc(d)
		if err != nil {
			return nil, fmt.Errorf("patches: %w", err)
		}
		dirs = append(dirs, s)
		mounts = append(mounts, dockerapi.Bind(s, s, true))
	}
	if o.Jobs <= 0 {
		o.Jobs = 8
	}
	// One object directory per source (incremental builds); patches change
	// files in its copy of the source, and rsync -c keeps the rest.
	obj := objDirFor(b.cfg.Root, "qemu:"+label, "")
	reconf := "0"
	if o.Reconfigure {
		reconf = "1"
	}
	mounts = append(mounts, dockerapi.Bind(obj, "/obj", false))
	st := Status{Kind: "qemu", Src: label, ObjDir: obj, Name: strings.Join(dirs, " ")}
	env := []string{"SRC=" + src, "PATCHES=" + strings.Join(dirs, " "), "OUT=/out", "OBJ=/obj", "JOBS=" + fmt.Sprint(o.Jobs), "RECONFIGURE=" + reconf}
	script := "set -o pipefail; qfa-build-qemu 2>&1 | tee /out/build.log"
	return b.start(ctx, "qemu", b.cfg.QemuImage, st, script, env, mounts, obj)
}

// Remove deletes a finished build and its artifacts (gc).
func (b *Builder) Remove(id string) error {
	if !idRe.MatchString(id) {
		return fmt.Errorf("invalid build id %q", id)
	}
	b.mu.Lock()
	e, ok := b.builds[id]
	if !ok {
		b.mu.Unlock()
		return fmt.Errorf("no build %q", id)
	}
	e.mu.Lock()
	state, dir := e.st.State, e.st.ArtifactDir
	e.mu.Unlock()
	if state == "running" || state == "queued" {
		b.mu.Unlock()
		return fmt.Errorf("build %s is %s", id, state)
	}
	delete(b.builds, id)
	b.mu.Unlock()
	return os.RemoveAll(dir)
}

// ObjBusy reports whether a build is using (or waiting for) obj.
func (b *Builder) ObjBusy(obj string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	_, busy := b.objBusy[filepath.Clean(obj)]
	return busy
}
