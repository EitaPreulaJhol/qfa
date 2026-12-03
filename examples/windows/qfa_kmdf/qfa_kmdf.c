/* qfa_kmdf: a minimal non-PnP KMDF driver, built with
 *   build_windows_driver {"src": ".../qfa_kmdf", "kmdf": "1.15"}
 * and loaded with win_driver_load like a WDM driver. With the parameter
 * Boom=1 (Parameters subkey, read through WDF) it dereferences NULL after
 * WdfDriverCreate. */
#include <ntddk.h>
#include <wdf.h>

DRIVER_INITIALIZE DriverEntry;
static EVT_WDF_DRIVER_UNLOAD qfaEvtUnload;

static ULONG qfaLoads;

static VOID qfaEvtUnload(WDFDRIVER Driver)
{
	UNREFERENCED_PARAMETER(Driver);
	DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL, "qfa_kmdf: unload\n");
}

static ULONG qfaReadBoom(WDFDRIVER driver)
{
	WDFKEY key;
	ULONG boom = 0;
	DECLARE_CONST_UNICODE_STRING(name, L"Boom");
	if (NT_SUCCESS(WdfDriverOpenParametersRegistryKey(driver, KEY_READ, WDF_NO_OBJECT_ATTRIBUTES, &key))) {
		WdfRegistryQueryULong(key, &name, &boom);
		WdfRegistryClose(key);
	}
	return boom;
}

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
	WDF_DRIVER_CONFIG config;
	WDFDRIVER driver;
	NTSTATUS status;

	WDF_DRIVER_CONFIG_INIT(&config, WDF_NO_EVENT_CALLBACK);
	config.DriverInitFlags |= WdfDriverInitNonPnpDriver;
	config.EvtDriverUnload = qfaEvtUnload;
	status = WdfDriverCreate(DriverObject, RegistryPath, WDF_NO_OBJECT_ATTRIBUTES, &config, &driver);
	if (!NT_SUCCESS(status))
		return status;
	qfaLoads++;
	DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL, "qfa_kmdf: loaded (load #%lu)\n", qfaLoads);
	if (qfaReadBoom(driver) == 1) {
		volatile ULONG *p = NULL;
		*p = 42;
	}
	return STATUS_SUCCESS;
}
