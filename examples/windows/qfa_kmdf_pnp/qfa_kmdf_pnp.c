/* qfa_kmdf_pnp: a PnP KMDF function driver for qfa's root-enumerated test
 * device. Build and load:
 *   build_windows_driver {"src": ".../qfa_kmdf_pnp", "kmdf": "1.33"}
 *   win_driver_load {"vm_id": ..., "build_id": ..., "pnp": true, "params": {"Boom": 2}}
 * Boom (Parameters subkey) picks where it crashes: 1 = EvtDriverDeviceAdd,
 * 2 = EvtDeviceD0Entry (power-up), 0 = nowhere. The device exposes an
 * interface whose IOCTL 0x800 returns how many times it powered up. */
#include <ntddk.h>
#include <wdf.h>

/* {6c3c9b4e-6f1d-4b8a-9a52-0f7a1f0c2a11} */
static const GUID QFA_INTERFACE = {0x6c3c9b4e, 0x6f1d, 0x4b8a, {0x9a, 0x52, 0x0f, 0x7a, 0x1f, 0x0c, 0x2a, 0x11}};
#define IOCTL_QFA_GET_D0_COUNT CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_READ_ACCESS)

typedef struct _QFA_DEVICE {
	ULONG D0Entries;
} QFA_DEVICE;
WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(QFA_DEVICE, QfaGetDevice)

DRIVER_INITIALIZE DriverEntry;
static EVT_WDF_DRIVER_DEVICE_ADD qfaEvtDeviceAdd;
static EVT_WDF_DEVICE_D0_ENTRY qfaEvtD0Entry;
static EVT_WDF_IO_QUEUE_IO_DEVICE_CONTROL qfaEvtIoctl;

static ULONG qfaBoom;

static VOID qfaCrash(void)
{
	volatile ULONG *p = NULL;
	*p = 42;
}

static NTSTATUS qfaEvtD0Entry(WDFDEVICE Device, WDF_POWER_DEVICE_STATE PreviousState)
{
	QFA_DEVICE *ctx = QfaGetDevice(Device);
	UNREFERENCED_PARAMETER(PreviousState);
	ctx->D0Entries++;
	DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL, "qfa_kmdf_pnp: D0 entry #%lu\n", ctx->D0Entries);
	if (qfaBoom == 2)
		qfaCrash();
	return STATUS_SUCCESS;
}

static VOID qfaEvtIoctl(WDFQUEUE Queue, WDFREQUEST Request, size_t OutLen, size_t InLen, ULONG Code)
{
	QFA_DEVICE *ctx = QfaGetDevice(WdfIoQueueGetDevice(Queue));
	ULONG *out;
	NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
	size_t info = 0;
	UNREFERENCED_PARAMETER(InLen);
	if (Code == IOCTL_QFA_GET_D0_COUNT && OutLen >= sizeof(ULONG)) {
		status = WdfRequestRetrieveOutputBuffer(Request, sizeof(ULONG), (PVOID *)&out, NULL);
		if (NT_SUCCESS(status)) {
			*out = ctx->D0Entries;
			info = sizeof(ULONG);
		}
	}
	WdfRequestCompleteWithInformation(Request, status, info);
}

static NTSTATUS qfaEvtDeviceAdd(WDFDRIVER Driver, PWDFDEVICE_INIT DeviceInit)
{
	WDF_PNPPOWER_EVENT_CALLBACKS pnp;
	WDF_OBJECT_ATTRIBUTES attrs;
	WDF_IO_QUEUE_CONFIG qcfg;
	WDFDEVICE device;
	NTSTATUS status;
	UNREFERENCED_PARAMETER(Driver);

	if (qfaBoom == 1)
		qfaCrash();
	WDF_PNPPOWER_EVENT_CALLBACKS_INIT(&pnp);
	pnp.EvtDeviceD0Entry = qfaEvtD0Entry;
	WdfDeviceInitSetPnpPowerEventCallbacks(DeviceInit, &pnp);
	WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&attrs, QFA_DEVICE);
	status = WdfDeviceCreate(&DeviceInit, &attrs, &device);
	if (!NT_SUCCESS(status))
		return status;
	WDF_IO_QUEUE_CONFIG_INIT_DEFAULT_QUEUE(&qcfg, WdfIoQueueDispatchSequential);
	qcfg.EvtIoDeviceControl = qfaEvtIoctl;
	status = WdfIoQueueCreate(device, &qcfg, WDF_NO_OBJECT_ATTRIBUTES, WDF_NO_HANDLE);
	if (!NT_SUCCESS(status))
		return status;
	return WdfDeviceCreateDeviceInterface(device, &QFA_INTERFACE, NULL);
}

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
	WDF_DRIVER_CONFIG config;
	WDFDRIVER driver;
	WDFKEY key;
	NTSTATUS status;
	DECLARE_CONST_UNICODE_STRING(boom, L"Boom");

	WDF_DRIVER_CONFIG_INIT(&config, qfaEvtDeviceAdd);
	status = WdfDriverCreate(DriverObject, RegistryPath, WDF_NO_OBJECT_ATTRIBUTES, &config, &driver);
	if (!NT_SUCCESS(status))
		return status;
	if (NT_SUCCESS(WdfDriverOpenParametersRegistryKey(driver, KEY_READ, WDF_NO_OBJECT_ATTRIBUTES, &key))) {
		WdfRegistryQueryULong(key, &boom, &qfaBoom);
		WdfRegistryClose(key);
	}
	DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL, "qfa_kmdf_pnp: loaded, Boom=%lu\n", qfaBoom);
	return STATUS_SUCCESS;
}
