package main

// "qfa-winhelper devnode" manages root-enumerated test devices, so a PnP
// driver can be loaded without an INF (and without the signed catalog a
// driver package needs): the devnode's Service property names the kernel
// service win_driver_load registered, and PnP starts that service as the
// device's function driver (AddDevice / EvtDriverDeviceAdd).
//
//	qfa-winhelper devnode create -hwid Root\mydrv -service mydrv
//	qfa-winhelper devnode remove -hwid Root\mydrv
//
// With -inf, the device gets a driver package installed through the regular
// setup path instead (catalog signature, driver store, INF sections):
//
//	qfa-winhelper devnode create -hwid Root\mydrv -inf C:\pkg\mydrv.inf

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

// GUID_DEVCLASS_SYSTEM
var classSystem = windows.GUID{Data1: 0x4d36e97d, Data2: 0xe325, Data3: 0x11ce,
	Data4: [8]byte{0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18}}

func devnodeMain(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: qfa-winhelper devnode create|remove -hwid ID [-service NAME | -inf PATH]")
		return 2
	}
	fs := flag.NewFlagSet("devnode", flag.ContinueOnError)
	hwid := fs.String("hwid", "", `hardware id, e.g. Root\mydrv`)
	service := fs.String("service", "", "kernel service to bind as the function driver")
	desc := fs.String("desc", "", "device description")
	inf := fs.String("inf", "", "install this driver package on the device (as devcon install does) instead of naming a service")
	if err := fs.Parse(args[1:]); err != nil || *hwid == "" {
		return 2
	}
	n, err := removeDevnodes(*hwid)
	if err != nil {
		fmt.Fprintln(os.Stderr, "remove:", err)
		return 1
	}
	if n > 0 {
		fmt.Printf("removed %d device(s) with hardware id %s\n", n, *hwid)
	}
	switch args[0] {
	case "remove":
		return 0
	case "create":
		if (*service == "") == (*inf == "") {
			fmt.Fprintln(os.Stderr, "create needs -service or -inf")
			return 2
		}
		if *desc == "" {
			*desc = "qfa test device (" + *service + filepath.Base(*inf) + ")"
		}
		var id string
		var prob uint32
		var err error
		if *inf != "" {
			id, prob, err = installDevnode(*hwid, *inf, *desc)
		} else {
			id, prob, err = createDevnode(*hwid, *service, *desc)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "create:", err)
			return 1
		}
		fmt.Printf("instance %s\nproblem %d\n", id, prob)
		if prob != 0 {
			return 3
		}
		return 0
	}
	fmt.Fprintln(os.Stderr, "unknown devnode command", args[0])
	return 2
}

func multiSZ(s string) []byte {
	u := utf16.Encode([]rune(s + "\x00\x00"))
	return unsafe.Slice((*byte)(unsafe.Pointer(&u[0])), len(u)*2)
}

// removeDevnodes removes every root device listing hwid (which unloads its
// driver) and returns how many there were.
func removeDevnodes(hwid string) (int, error) {
	set, err := windows.SetupDiGetClassDevsEx(nil, "ROOT", 0, windows.DIGCF_ALLCLASSES, 0, "")
	if err != nil {
		return 0, err
	}
	defer set.Close()
	n := 0
	for i := 0; ; i++ {
		data, err := set.EnumDeviceInfo(i)
		if errors.Is(err, windows.ERROR_NO_MORE_ITEMS) {
			break
		}
		if err != nil {
			continue
		}
		v, err := set.DeviceRegistryProperty(data, windows.SPDRP_HARDWAREID)
		if err != nil {
			continue
		}
		ids, _ := v.([]string)
		match := false
		for _, id := range ids {
			if strings.EqualFold(id, hwid) {
				match = true
			}
		}
		if !match {
			continue
		}
		if err := windows.SetupDiCallClassInstaller(windows.DIF_REMOVE, set, data); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

func createDevnode(hwid, service, desc string) (string, uint32, error) {
	set, err := windows.SetupDiCreateDeviceInfoListEx(&classSystem, 0, "")
	if err != nil {
		return "", 0, err
	}
	defer set.Close()
	name := hwid
	if i := strings.LastIndexByte(name, '\\'); i >= 0 {
		name = name[i+1:]
	}
	data, err := windows.SetupDiCreateDeviceInfo(set, name, &classSystem, desc, 0, windows.DICD_GENERATE_ID)
	if err != nil {
		return "", 0, err
	}
	if err := set.SetDeviceRegistryProperty(data, windows.SPDRP_HARDWAREID, multiSZ(hwid)); err != nil {
		return "", 0, fmt.Errorf("hardware id: %w", err)
	}
	if err := windows.SetupDiCallClassInstaller(windows.DIF_REGISTERDEVICE, set, data); err != nil {
		return "", 0, fmt.Errorf("register: %w", err)
	}
	// No driver package: name the service directly and clear the "needs
	// install" flags, then let PnP (re)start the device.
	if err := set.SetDeviceRegistryPropertyString(data, windows.SPDRP_SERVICE, service); err != nil {
		return "", 0, fmt.Errorf("service: %w", err)
	}
	zero := make([]byte, 4)
	if err := set.SetDeviceRegistryProperty(data, windows.SPDRP_CONFIGFLAGS, zero); err != nil {
		return "", 0, fmt.Errorf("config flags: %w", err)
	}
	id, err := set.DeviceInstanceID(data)
	if err != nil {
		return "", 0, err
	}
	if err := restartDevnode(id); err != nil {
		return id, 0, err
	}
	var status, prob uint32
	for i := 0; i < 20; i++ {
		if windows.CM_Get_DevNode_Status(&status, &prob, data.DevInst, 0) == nil && status&dnStarted != 0 {
			return id, 0, nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	return id, prob, nil
}

// installDevnode registers a root-enumerated device and installs a driver
// package on it through the regular setup path (driver store, catalog
// signature check, INF sections), like "devcon install".
func installDevnode(hwid, inf, desc string) (string, uint32, error) {
	abs, err := filepath.Abs(inf)
	if err != nil {
		return "", 0, err
	}
	set, err := windows.SetupDiCreateDeviceInfoListEx(&classSystem, 0, "")
	if err != nil {
		return "", 0, err
	}
	defer set.Close()
	name := hwid
	if i := strings.LastIndexByte(name, '\\'); i >= 0 {
		name = name[i+1:]
	}
	data, err := windows.SetupDiCreateDeviceInfo(set, name, &classSystem, desc, 0, windows.DICD_GENERATE_ID)
	if err != nil {
		return "", 0, err
	}
	if err := set.SetDeviceRegistryProperty(data, windows.SPDRP_HARDWAREID, multiSZ(hwid)); err != nil {
		return "", 0, fmt.Errorf("hardware id: %w", err)
	}
	if err := windows.SetupDiCallClassInstaller(windows.DIF_REGISTERDEVICE, set, data); err != nil {
		return "", 0, fmt.Errorf("register: %w", err)
	}
	id, err := set.DeviceInstanceID(data)
	if err != nil {
		return "", 0, err
	}
	h, _ := windows.UTF16PtrFromString(hwid)
	p, _ := windows.UTF16PtrFromString(abs)
	var reboot int32
	r, _, e := procUpdateDriver.Call(0, uintptr(unsafe.Pointer(h)), uintptr(unsafe.Pointer(p)), installFlagForce, uintptr(unsafe.Pointer(&reboot)))
	if r == 0 {
		return id, 0, fmt.Errorf("UpdateDriverForPlugAndPlayDevices: %w", e)
	}
	if reboot != 0 {
		fmt.Println("reboot required")
	}
	var status, prob uint32
	for i := 0; i < 20; i++ {
		if windows.CM_Get_DevNode_Status(&status, &prob, data.DevInst, 0) == nil && status&dnStarted != 0 {
			return id, 0, nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	return id, prob, nil
}

const installFlagForce = 0x1 // INSTALLFLAG_FORCE

var procUpdateDriver = windows.NewLazySystemDLL("newdev.dll").NewProc("UpdateDriverForPlugAndPlayDevicesW")

const dnStarted = 0x00000008 // DN_STARTED

var (
	cfgmgr32               = windows.NewLazySystemDLL("cfgmgr32.dll")
	procCMLocateDevNode    = cfgmgr32.NewProc("CM_Locate_DevNodeW")
	procCMSetupDevNode     = cfgmgr32.NewProc("CM_Setup_DevNode")
	procCMReenumerateDNode = cfgmgr32.NewProc("CM_Reenumerate_DevNode")
)

// restartDevnode asks PnP to (re)start the device with its new properties.
func restartDevnode(id string) error {
	p, err := windows.UTF16PtrFromString(id)
	if err != nil {
		return err
	}
	var dn uint32
	if r, _, _ := procCMLocateDevNode.Call(uintptr(unsafe.Pointer(&dn)), uintptr(unsafe.Pointer(p)), 0); r != 0 {
		return fmt.Errorf("CM_Locate_DevNode: CR %d", r)
	}
	const cmSetupDevnodeReset = 0x00000004 // CM_SETUP_DEVNODE_RESET: clear problems, restart
	if r, _, _ := procCMSetupDevNode.Call(uintptr(dn), cmSetupDevnodeReset); r != 0 {
		return fmt.Errorf("CM_Setup_DevNode: CR %d", r)
	}
	procCMReenumerateDNode.Call(uintptr(dn), 0)
	return nil
}
