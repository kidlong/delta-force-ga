#include <ntddk.h>

#define IOCTL_READ_MEMORY  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_WRITE_MEMORY CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)

typedef struct { ULONG pid; uintptr_t addr; SIZE_T len; } MemIOCTL;

// Forward declarations
NTSTATUS IoDefaultDriverHandler(PDEVICE_OBJECT DeviceObject, PIRP Irp);
VOID DriverUnload(PDRIVER_OBJECT DriverObject);

// Runtime DSE bypass: locate MmVerifyCallbackFunction dynamically instead of hardcoding.
static PVOID ResolveMmVerifyCallbackFunction() {
    // WARNING: This requires knowing the pattern or export. 
    // Modern Windows does not export MmVerifyCallbackFunction; signature scanning
    // in kernel space is required. Placeholder below returns NULL.
    UNREFERENCED_PARAMETER(0);
    return NULL;
}

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath) {
    UNREFERENCED_PARAMETER(RegistryPath);

    // Set default handlers and unload routine
    for (int i = 0; i < IRP_MJ_MAXIMUM_FUNCTION; ++i) {
        DriverObject->MajorFunction[i] = IoDefaultDriverHandler;
    }
    DriverObject->DriverUnload = DriverUnload;

    // Dynamic resolution of MmVerifyCallbackFunction (placeholder)
    PVOID MmVCF = ResolveMmVerifyCallbackFunction();
    if (MmVCF) {
        // Patch only if address was successfully resolved.
        // NOTE: Patching kernel code is unstable and version-dependent.
        KdPrint(("DeltaForceDrv: MmVerifyCallbackFunction resolved at %p\n", MmVCF));
        // Real implementation would perform a short relative jump or inline hook here.
        // Left as no-op to prevent BSOD on placeholder addresses.
    } else {
        KdPrint(("DeltaForceDrv: MmVerifyCallbackFunction not resolved; DSE bypass inactive.\n"));
    }

    KdPrint(("DeltaForceDrv: Driver loaded.\n"));
    return STATUS_SUCCESS;
}

VOID DriverUnload(PDRIVER_OBJECT DriverObject) {
    UNREFERENCED_PARAMETER(DriverObject);
    KdPrint(("DeltaForceDrv: Driver unloaded.\n"));
}

NTSTATUS IoDefaultDriverHandler(PDEVICE_OBJECT DeviceObject, PIRP Irp) {
    UNREFERENCED_PARAMETER(DeviceObject);
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
    NTSTATUS status = STATUS_SUCCESS;
    SIZE_T info = 0;

    if (stack->Parameters.DeviceIoControl.IoControlCode == IOCTL_READ_MEMORY ||
        stack->Parameters.DeviceIoControl.IoControlCode == IOCTL_WRITE_MEMORY) {

        if (stack->Parameters.DeviceIoControl.InputBufferLength < sizeof(MemIOCTL)) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            MemIOCTL* ctl = (MemIOCTL*)Irp->AssociatedIrp.SystemBuffer;
            if (!ctl || ctl->pid == 0 || ctl->len == 0) {
                status = STATUS_INVALID_PARAMETER;
            } else {
                PEPROCESS proc = NULL;
                status = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)ctl->pid, &proc);
                if (NT_SUCCESS(status)) {
                    PVOID targetBuf = Irp->AssociatedIrp.SystemBuffer;
                    SIZE_T bufSize = stack->Parameters.DeviceIoControl.OutputBufferLength;

                    if (stack->Parameters.DeviceIoControl.IoControlCode == IOCTL_READ_MEMORY) {
                        if (bufSize < ctl->len) {
                            status = STATUS_BUFFER_TOO_SMALL;
                        } else {
                            // Use MmCopyVirtualMemory for safe cross-process copy
                            SIZE_T copied = 0;
                            status = MmCopyVirtualMemory(
                                proc,
                                (PVOID)ctl->addr,
                                PsGetCurrentProcess(),
                                targetBuf,
                                ctl->len,
                                KernelMode,
                                &copied
                            );
                            info = copied;
                        }
                    } else { // IOCTL_WRITE_MEMORY
                        SIZE_T copied = 0;
                        status = MmCopyVirtualMemory(
                            PsGetCurrentProcess(),
                            targetBuf,
                            proc,
                            (PVOID)ctl->addr,
                            ctl->len,
                            KernelMode,
                            &copied
                        );
                        info = copied;
                    }
                    ObDereferenceObject(proc);
                }
            }
        }
    } else {
        status = STATUS_INVALID_DEVICE_REQUEST;
    }

    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = info;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}
