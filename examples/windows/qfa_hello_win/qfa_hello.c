/* qfa_hello_win: a WDM test driver. The Boom value (REG_DWORD in the service
 * key) picks a bug:
 *   1 = NULL dereference in DriverEntry (bugchecks with or without Verifier)
 *   2 = writes one byte past a 13-byte pool allocation (silent without Driver
 *       Verifier; with special pool: bugcheck 0xD6 right at the write)
 *   3 = leaks a pool allocation and unloads (silent without Driver Verifier;
 *       with it: bugcheck 0xC4, parameter 1 = 0x62, at unload) */
#include <ntddk.h>

/* Missing from the mingw-w64 DDK headers (values from the WDK). */
#ifndef RTL_QUERY_REGISTRY_TYPECHECK
#define RTL_QUERY_REGISTRY_TYPECHECK 0x00000100
#define RTL_QUERY_REGISTRY_TYPECHECK_SHIFT 24
#endif

#ifndef NonPagedPoolNx
#define NonPagedPoolNx 512
#endif
#define QFA_TAG 'aFfQ' /* "QfFa" in pool dumps */

static ULONG boom;
static volatile UCHAR *leaked;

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
	if (boom == 2) {
		UCHAR *b = ExAllocatePoolWithTag((POOL_TYPE)NonPagedPoolNx, 13, QFA_TAG);
		if (b) {
			b[13] = 0x5a; /* one past the end */
			ExFreePoolWithTag(b, QFA_TAG);
		}
	}
	if (boom == 3)
		leaked = ExAllocatePoolWithTag((POOL_TYPE)NonPagedPoolNx, 64, QFA_TAG); /* never freed */
	drv->DriverUnload = qfa_unload;
	return STATUS_SUCCESS;
}
