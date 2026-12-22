/* qfa_cpp: a KMDF driver in C++ (toolchain wdk), with a control device to
 * talk to with ioctl_send:
 *   build_windows_driver {"src": ".../qfa_cpp", "kmdf": "1.33"}
 *   ioctl_send {"device": "QfaCpp", "calls": [{"code": "0x222000",
 *     "data": "01000000 02000000 03000000", "out_len": 8}]}
 * IOCTL 0x222000 adds up the 32-bit numbers it gets, 0x222004 returns how
 * many calls there were. The kernel has no C++ runtime: no exceptions, no
 * RTTI, and constructors of global objects do not run. */
#include <ntddk.h>
#include <wdf.h>
#include <new>
#include <type_traits>
#include <utility>

constexpr ULONG Tag = 'pCfQ';
constexpr ULONG IoctlSum = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS);
constexpr ULONG IoctlCount = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS);

void *operator new(size_t size, const std::nothrow_t &) noexcept
{
	return ExAllocatePoolZero(NonPagedPoolNx, size, Tag);
}

void operator delete(void *p) noexcept
{
	if (p)
		ExFreePoolWithTag(p, Tag);
}

void operator delete(void *p, size_t) noexcept
{
	operator delete(p);
}

template <class T> class Unique {
public:
	explicit Unique(T *p) : p_(p) {}
	Unique(Unique &&o) noexcept : p_(std::exchange(o.p_, nullptr)) {}
	~Unique() { delete p_; }
	Unique(const Unique &) = delete;
	Unique &operator=(const Unique &) = delete;
	T *operator->() const { return p_; }
	explicit operator bool() const { return p_ != nullptr; }

private:
	T *p_;
};

template <class To, class From> class Sum {
	static_assert(std::is_unsigned_v<To> && std::is_unsigned_v<From> && sizeof(To) > sizeof(From));

public:
	void add(const From *v, size_t n)
	{
		for (size_t i = 0; i < n; i++)
			total_ += v[i];
	}
	To total() const { return total_; }

private:
	To total_ = 0;
};

template <class T> static NTSTATUS reply(WDFREQUEST request, T value, size_t &done)
{
	T *out;
	NTSTATUS status = WdfRequestRetrieveOutputBuffer(request, sizeof(T), reinterpret_cast<void **>(&out), nullptr);
	if (NT_SUCCESS(status)) {
		*out = value;
		done = sizeof(T);
	}
	return status;
}

static volatile LONG calls;

static void onIoctl(WDFQUEUE, WDFREQUEST request, size_t, size_t inLen, ULONG code)
{
	NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
	size_t done = 0;

	InterlockedIncrement(&calls);
	if (code == IoctlSum) {
		ULONG *in;
		status = WdfRequestRetrieveInputBuffer(request, sizeof(ULONG), reinterpret_cast<void **>(&in), nullptr);
		if (NT_SUCCESS(status)) {
			Unique<Sum<ULONGLONG, ULONG>> sum(new (std::nothrow) Sum<ULONGLONG, ULONG>);
			if (sum) {
				sum->add(in, inLen / sizeof(ULONG));
				status = reply(request, sum->total(), done);
			} else {
				status = STATUS_INSUFFICIENT_RESOURCES;
			}
		}
	} else if (code == IoctlCount) {
		status = reply(request, static_cast<ULONG>(calls), done);
	}
	WdfRequestCompleteWithInformation(request, status, done);
}

static void onUnload(WDFDRIVER)
{
	DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL, "qfa_cpp: unload\n");
}

static NTSTATUS createDevice(WDFDRIVER driver)
{
	DECLARE_CONST_UNICODE_STRING(sddl, L"D:P(A;;GA;;;SY)(A;;GA;;;BA)");
	DECLARE_CONST_UNICODE_STRING(name, L"\\Device\\QfaCpp");
	DECLARE_CONST_UNICODE_STRING(link, L"\\DosDevices\\QfaCpp");
	WDFDEVICE device;
	WDF_IO_QUEUE_CONFIG queue;

	PWDFDEVICE_INIT init = WdfControlDeviceInitAllocate(driver, &sddl);
	if (!init)
		return STATUS_INSUFFICIENT_RESOURCES;
	NTSTATUS status = WdfDeviceInitAssignName(init, &name);
	if (NT_SUCCESS(status))
		status = WdfDeviceCreate(&init, WDF_NO_OBJECT_ATTRIBUTES, &device);
	if (!NT_SUCCESS(status)) {
		if (init)
			WdfDeviceInitFree(init);
		return status;
	}
	WDF_IO_QUEUE_CONFIG_INIT_DEFAULT_QUEUE(&queue, WdfIoQueueDispatchParallel);
	queue.EvtIoDeviceControl = onIoctl;
	status = WdfDeviceCreateSymbolicLink(device, &link);
	if (NT_SUCCESS(status))
		status = WdfIoQueueCreate(device, &queue, WDF_NO_OBJECT_ATTRIBUTES, WDF_NO_HANDLE);
	if (NT_SUCCESS(status))
		WdfControlFinishInitializing(device);
	return status;
}

extern "C" NTSTATUS DriverEntry(PDRIVER_OBJECT driverObject, PUNICODE_STRING registryPath)
{
	WDF_DRIVER_CONFIG config;
	WDFDRIVER driver;

	WDF_DRIVER_CONFIG_INIT(&config, WDF_NO_EVENT_CALLBACK);
	config.DriverInitFlags = WdfDriverInitNonPnpDriver;
	config.EvtDriverUnload = onUnload;
	NTSTATUS status = WdfDriverCreate(driverObject, registryPath, WDF_NO_OBJECT_ATTRIBUTES, &config, &driver);
	if (NT_SUCCESS(status))
		status = createDevice(driver);
	return status;
}
