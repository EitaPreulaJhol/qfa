/* qfa's KMDF loader stub: the open-source equivalent of the WDK's
 * WdfDriverEntry.lib. FxDriverEntry binds the driver to the in-box KMDF
 * runtime through wdfldr.sys (WdfVersionBind fills WdfFunctions and
 * WdfDriverGlobals), calls the driver's DriverEntry, and unbinds on unload. */
#include <ntddk.h>
#include <wdf.h>

#ifndef QFA_KMDF_MINOR
#error QFA_KMDF_MINOR must be defined
#endif

typedef struct _QFA_WDF_VERSION { ULONG Major, Minor, Build; } QFA_WDF_VERSION;
typedef struct _QFA_WDF_BIND_INFO {
	ULONG Size;
	PWCHAR Component;
	QFA_WDF_VERSION Version;
	ULONG FuncCount;
	WDFFUNC *FuncTable;
	PVOID Module;
} QFA_WDF_BIND_INFO;

#if QFA_KMDF_MINOR >= 25
/* Bind info v2 (KMDF 1.25+): pointers to the client globals through which
 * the headers check, at run time, what an older framework provides. */
typedef struct _QFA_WDF_BIND_INFO2 {
	QFA_WDF_BIND_INFO V1;
	ULONG *MinimumVersionRequired;
	BOOLEAN *ClientVersionHigherThanFramework;
	ULONG *FuncCountPtr;
	ULONG *StructCountPtr;
	WDF_STRUCT_INFO *StructTable;
} QFA_WDF_BIND_INFO2;

BOOLEAN WdfClientVersionHigherThanFramework;
ULONG WdfFunctionCount = WdfFunctionTableNumEntries;
ULONG WdfStructureCount = WDF_STRUCTURE_TABLE_NUM_ENTRIES;
WDF_STRUCT_INFO WdfStructures;
#define QFA_BIND_SIZE sizeof(QFA_WDF_BIND_INFO2)
#else
#define QFA_BIND_SIZE sizeof(QFA_WDF_BIND_INFO)
#endif

NTSTATUS WdfVersionBind(PDRIVER_OBJECT, PUNICODE_STRING, QFA_WDF_BIND_INFO *, PWDF_DRIVER_GLOBALS *);
NTSTATUS WdfVersionUnbind(PUNICODE_STRING, QFA_WDF_BIND_INFO *, PWDF_DRIVER_GLOBALS);
DRIVER_INITIALIZE DriverEntry;

const WDFFUNC *WdfFunctions;
PWDF_DRIVER_GLOBALS WdfDriverGlobals;

#if QFA_KMDF_MINOR >= 25
static QFA_WDF_BIND_INFO2 qfaBind = {
	{QFA_BIND_SIZE, L"KmdfLibrary", {1, QFA_KMDF_MINOR, 0},
	 WdfFunctionTableNumEntries, (WDFFUNC *)&WdfFunctions, NULL},
	(ULONG *)&WdfMinimumVersionRequired, &WdfClientVersionHigherThanFramework,
	&WdfFunctionCount, &WdfStructureCount, &WdfStructures,
};
#define qfaBindInfo (qfaBind.V1)
#else
static QFA_WDF_BIND_INFO qfaBindInfo = {
	QFA_BIND_SIZE, L"KmdfLibrary", {1, QFA_KMDF_MINOR, 0},
	WdfFunctionTableNumEntries, (WDFFUNC *)&WdfFunctions, NULL,
};
#endif
static UNICODE_STRING qfaRegistryPath;
static WCHAR qfaRegistryBuf[512];
static PDRIVER_UNLOAD qfaOriginalUnload;

static VOID qfaStubUnload(PDRIVER_OBJECT DriverObject)
{
	if (qfaOriginalUnload)
		qfaOriginalUnload(DriverObject);
	WdfVersionUnbind(&qfaRegistryPath, &qfaBindInfo, WdfDriverGlobals);
}

NTSTATUS FxDriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
	NTSTATUS status;

	qfaRegistryPath.Buffer = qfaRegistryBuf;
	qfaRegistryPath.MaximumLength = sizeof(qfaRegistryBuf);
	RtlCopyUnicodeString(&qfaRegistryPath, RegistryPath);

	status = WdfVersionBind(DriverObject, &qfaRegistryPath, &qfaBindInfo, &WdfDriverGlobals);
	if (!NT_SUCCESS(status))
		return status;
	status = DriverEntry(DriverObject, RegistryPath);
	if (!NT_SUCCESS(status)) {
		WdfVersionUnbind(&qfaRegistryPath, &qfaBindInfo, WdfDriverGlobals);
		return status;
	}
	if (WdfDriverGlobals->DisplaceDriverUnload) {
		qfaOriginalUnload = DriverObject->DriverUnload;
		DriverObject->DriverUnload = qfaStubUnload;
	}
	return status;
}
