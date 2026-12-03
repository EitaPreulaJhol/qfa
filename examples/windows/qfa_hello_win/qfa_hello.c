#include <ntddk.h>

/* Missing from the mingw-w64 DDK headers (values from the WDK). */
#ifndef RTL_QUERY_REGISTRY_TYPECHECK
#define RTL_QUERY_REGISTRY_TYPECHECK 0x00000100
#define RTL_QUERY_REGISTRY_TYPECHECK_SHIFT 24
#endif

static ULONG boom;

static void qfa_read_params(PUNICODE_STRING reg)
{
	RTL_QUERY_REGISTRY_TABLE q[2];
	ULONG def = 0;

	RtlZeroMemory(q, sizeof(q));
	q[0].Flags = RTL_QUERY_REGISTRY_DIRECT | RTL_QUERY_REGISTRY_TYPECHECK;
	q[0].Name = L"Boom";
	q[0].EntryContext = &boom;
	q[0].DefaultType = (REG_DWORD << RTL_QUERY_REGISTRY_TYPECHECK_SHIFT) | REG_DWORD;
	q[0].DefaultData = &def;
	q[0].DefaultLength = sizeof(def);
	RtlQueryRegistryValues(RTL_REGISTRY_ABSOLUTE, reg->Buffer, q, NULL, NULL);
}

static void qfa_unload(PDRIVER_OBJECT drv)
{
	UNREFERENCED_PARAMETER(drv);
	DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL, "qfa_hello: unload\n");
}

NTSTATUS DriverEntry(PDRIVER_OBJECT drv, PUNICODE_STRING reg)
{
	volatile int *p = NULL;

	qfa_read_params(reg);
	DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL, "qfa_hello: loaded, boom=%lu\n", boom);
	if (boom == 1)
		*p = 42; /* NULL dereference on purpose */
	drv->DriverUnload = qfa_unload;
	return STATUS_SUCCESS;
}
