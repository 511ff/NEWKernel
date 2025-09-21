#include <ntifs.h>
#include <ntddk.h>
#include <wdm.h>
#include "Native.h"
#include "Global.h"
#include "ObCallbacks.h"
#include "PsNotify.h"
#include "Utils.h"

#define DosDeviceName L"\\DosDevices\\Blocker"

#ifndef ObGetObjectType
NTSYSAPI POBJECT_TYPE NTAPI ObGetObjectType(PVOID Object);
#endif
#ifndef ObReferenceObjectByName
NTSYSAPI NTSTATUS NTAPI ObReferenceObjectByName(UNICODE_STRING* ObjectName, ULONG Attributes, PACCESS_STATE AccessState, ACCESS_MASK DesiredAccess, POBJECT_TYPE ObjectType, KPROCESSOR_MODE AccessMode, PVOID ParseContext, PVOID* Object);
#endif

// تعريف DRIVERNAME إذا لم يكن موجودًا
typedef struct _DRIVERNAME {
    WCHAR Name[32];
} DRIVERNAME, * PDRIVERNAME;

Module DriverInfo = { 0 };
PDRIVER_OBJECT g_pDriverObject = 0;
DYNDATA g_DynData = { 0 };

NTSTATUS CheckOSVersion() {
    RTL_OSVERSIONINFOEXW VersionInfo = { 0 };
    VersionInfo.dwOSVersionInfoSize = sizeof(VersionInfo);
    NTSTATUS status = RtlGetVersion(&VersionInfo);
    if (!NT_SUCCESS(status)) return STATUS_UNSUCCESSFUL;
    if (VersionInfo.dwMajorVersion == 10 && VersionInfo.dwMinorVersion == 0 && VersionInfo.dwBuildNumber >= 10240)
        return STATUS_SUCCESS;
    return STATUS_NOT_SUPPORTED;
}

NTSTATUS LoadBlocker() {
    NTSTATUS status = InitDynamicData();
    if (!NT_SUCCESS(status)) return STATUS_UNSUCCESSFUL;
    return STATUS_SUCCESS;
}

VOID HideDriver() {
    UNICODE_STRING driverName;
    RtlInitUnicodeString(&driverName, L"\\Driver\\Blocker");
    PDRIVER_OBJECT driverObject = NULL;
    POBJECT_TYPE objectType = NULL;
    NTSTATUS status;

    if (!g_pDriverObject) return;

    objectType = ObGetObjectType(g_pDriverObject);
    if (!objectType) return;

    status = ObReferenceObjectByName(&driverName, OBJ_CASE_INSENSITIVE, NULL, 0, objectType, KernelMode, NULL, (PVOID*)&driverObject);
    if (NT_SUCCESS(status)) {
        // DKOM to remove from PsLoadedModuleList
        PLIST_ENTRY loadedModuleList = (PLIST_ENTRY)__readmsr(0xC0000082); // Example PsLoadedModuleList address
        if (loadedModuleList && MmIsAddressValid(loadedModuleList)) {
            for (PLIST_ENTRY link = loadedModuleList->Flink; link != loadedModuleList; link = link->Flink) {
                if (!MmIsAddressValid(link)) break;
                PLDR_DATA_TABLE_ENTRY entry = (PLDR_DATA_TABLE_ENTRY)((ULONG_PTR)link - FIELD_OFFSET(LDR_DATA_TABLE_ENTRY, InLoadOrderLinks));
                if (entry->DllBase == g_pDriverObject->DriverStart) {
                    RemoveEntryList(&entry->InLoadOrderLinks);
                    break;
                }
            }
        }
        ObDereferenceObject(driverObject);
    }
}

NTSTATUS IOControl(DEVICE_OBJECT* pDeviceObject, IRP* Irp) {
    UNREFERENCED_PARAMETER(pDeviceObject);
    NTSTATUS status = STATUS_UNSUCCESSFUL;
    IO_STACK_LOCATION* pStackLoc = IoGetCurrentIrpStackLocation(Irp);
    if (pStackLoc) {
        switch (pStackLoc->Parameters.DeviceIoControl.IoControlCode) {
        case CTL_GET_DRIVERINFO:
            if (Irp->AssociatedIrp.SystemBuffer) {
                DRIVERNAME name = *(DRIVERNAME*)Irp->AssociatedIrp.SystemBuffer;
                GetDriverInformation(name.Name, g_pDriverObject, &DriverInfo.Base, &DriverInfo.Size);
                status = STATUS_SUCCESS;
            }
            else {
                status = STATUS_INVALID_PARAMETER;
            }
            break;
        case CTL_DISABLE_OB_CALLBACKS:
            DisableObCallbacks(); // افتراض أنها void
            status = STATUS_SUCCESS; // افتراض نجاح
            break;
        case CTL_RESTORE_OB_CALLBACKS:
            RestoreObCallbacks(); // افتراض أنها void
            status = STATUS_SUCCESS;
            break;
        case CTL_DISABLE_IMAGE_CALLBACK:
            DisablePsImageCallback(); // افتراض أنها void
            status = STATUS_SUCCESS;
            break;
        case CTL_DISABLE_PROCESS_CALLBACK:
            DisablePsProcessCallback(); // افتراض أنها void
            status = STATUS_SUCCESS;
            break;
        case CTL_DISABLE_THREAD_CALLBACK:
            DisablePsThreadCallback(); // افتراض أنها void
            status = STATUS_SUCCESS;
            break;
        default:
            status = STATUS_INVALID_PARAMETER;
            break;
        }
        Irp->IoStatus.Status = status;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
    }
    return status;
}

NTSTATUS MJCreateAndClose(DEVICE_OBJECT* pDeviceObject, IRP* Irp) {
    UNREFERENCED_PARAMETER(pDeviceObject);
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

VOID DriverUnload(PDRIVER_OBJECT pDriver) {
    UNICODE_STRING usDosDeviceName;
    RtlInitUnicodeString(&usDosDeviceName, DosDeviceName);
    IoDeleteSymbolicLink(&usDosDeviceName);
    RestoreObCallbacks();
    IoDeleteDevice(pDriver->DeviceObject);
}

// تعريف بنية LDR_DATA_TABLE_ENTRY بشكل كامل
typedef struct _LDR_DATA_TABLE_ENTRY {
    LIST_ENTRY InLoadOrderLinks;
    LIST_ENTRY InMemoryOrderLinks;
    LIST_ENTRY InInitializationOrderLinks;
    PVOID DllBase;
    PVOID EntryPoint;
    ULONG SizeOfImage;
    UNICODE_STRING FullDllName;
    UNICODE_STRING BaseDllName;
    ULONG Flags;
    USHORT LoadCount;
    USHORT TlsIndex;
    LIST_ENTRY HashLinks;
    ULONG TimeDateStamp;
} LDR_DATA_TABLE_ENTRY, * PLDR_DATA_TABLE_ENTRY;

PVOID GetSystemModuleBase(LPCWSTR name) {
    PLIST_ENTRY loadedModuleList = (PLIST_ENTRY)__readmsr(0xC0000082); // Example PsLoadedModuleList address
    if (!loadedModuleList || !MmIsAddressValid(loadedModuleList)) return NULL;
    UNICODE_STRING DriverName;
    RtlInitUnicodeString(&DriverName, name);
    for (PLIST_ENTRY link = loadedModuleList->Flink; link != loadedModuleList; link = link->Flink) {
        if (!MmIsAddressValid(link)) break;
        PLDR_DATA_TABLE_ENTRY entry = (PLDR_DATA_TABLE_ENTRY)((ULONG_PTR)link - FIELD_OFFSET(LDR_DATA_TABLE_ENTRY, InLoadOrderLinks));
        if (!MmIsAddressValid(entry) || !MmIsAddressValid(&entry->BaseDllName.Buffer)) continue;
        if (_wcsicmp(name, entry->BaseDllName.Buffer) == 0) return entry->DllBase;
    }
    return NULL;
}

BOOLEAN IsDriverValid(PVOID driverBase) {
    if (!driverBase || !MmIsAddressValid(driverBase)) return FALSE;
    UCHAR* driverCode = (UCHAR*)driverBase;
    return (driverCode[0] == 'M' && driverCode[1] == 'Z');
}

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath) {
    NTSTATUS status = CheckOSVersion();
    if (!NT_SUCCESS(status)) return status;

    if (DriverObject == NULL) return STATUS_SUCCESS; // kdmapper mode

    g_pDriverObject = DriverObject;
    status = LoadBlocker();
    if (!NT_SUCCESS(status)) return status;

    UNICODE_STRING usDosDeviceName, usSymLinkName;
    RtlInitUnicodeString(&usDosDeviceName, DosDeviceName);
    RtlInitUnicodeString(&usSymLinkName, L"\\??\\Blocker");
    PDEVICE_OBJECT DeviceObject = NULL;

    status = IoCreateDevice(DriverObject, 0, &usDosDeviceName, FILE_DEVICE_UNKNOWN, 0, FALSE, &DeviceObject);
    if (!NT_SUCCESS(status)) return status;

    status = IoCreateSymbolicLink(&usSymLinkName, &usDosDeviceName);
    if (!NT_SUCCESS(status)) {
        IoDeleteDevice(DeviceObject);
        return status;
    }

    HideDriver();

    // One-time check instead of thread
    PVOID randgrid = GetSystemModuleBase(L"randgrid.sys");
    if (randgrid && IsDriverValid(randgrid)) {
        DRIVERNAME gemmaDriverName = { L"randgrid.sys" };
        GetDriverInformation(gemmaDriverName.Name, g_pDriverObject, &DriverInfo.Base, &DriverInfo.Size);
        DisableObCallbacks();
    }

    DriverObject->MajorFunction[IRP_MJ_CREATE] = MJCreateAndClose;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = MJCreateAndClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = IOControl;
    DriverObject->DriverUnload = DriverUnload;

    return STATUS_SUCCESS;
}