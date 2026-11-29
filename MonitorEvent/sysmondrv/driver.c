#include "public.h"
#include "devctrl.h"
#include "driver.h"
#include "process.h"
#include "thread.h"
#include "imagemod.h"
#include "register.h"
#include "syswmi.h"
#include "sysfile.h"
#include "syssession.h"
#include "minifilter.h"
#include "kflt.h"
#include "utiltools.h"

#include <fltKernel.h>
#include <dontuse.h>

#define PTDBG_TRACE_ROUTINES            0x00000001
#define PTDBG_TRACE_OPERATION_STATUS    0x00000002

ULONG_PTR       OperationStatusCtx = 1;
ULONG           gTraceFlags = 0;
PFLT_PORT		gClientPort;
PFLT_FILTER		gFilterHandle = NULL;
WCHAR*          g_processname = NULL;
unsigned int	g_processnamelen = 0;
PFLT_PORT       gServerPort;
static BOOLEAN  g_unDriverLoadFlag = FALSE;
static BOOLEAN  g_Win10Version = FALSE;
static BOOLEAN g_miniInitialized = FALSE;
static BOOLEAN g_ioInitialized = FALSE;
static BOOLEAN g_processInitialized = FALSE;
static BOOLEAN g_threadInitialized = FALSE;
static BOOLEAN g_imageInitialized = FALSE;
static BOOLEAN g_registerInitialized = FALSE;
static BOOLEAN g_wmiInitialized = FALSE;
static BOOLEAN g_fileInitialized = FALSE;
static BOOLEAN g_sessionInitialized = FALSE;

typedef NTSTATUS(*PfnNtQueryInformationProcess) (
    __in HANDLE ProcessHandle,
    __in PROCESSINFOCLASS ProcessInformationClass,
    __out_bcount(ProcessInformationLength) PVOID ProcessInformation,
    __in ULONG ProcessInformationLength,
    __out_opt PULONG ReturnLength
    );
static PfnNtQueryInformationProcess ZwQueryInformationProcess;

#define PT_DBG_PRINT( _dbgLevel, _string )          \
    (FlagOn(gTraceFlags,(_dbgLevel)) ?              \
        DbgPrint _string :                          \
        ((int)0))

PVOID VerifierExAllocatePoolTag(
    _In_ SIZE_T NumberOfBytes,
    _In_ ULONG Tag)
{
#if (NTDDI_VERSION >= NTDDI_WIN8)
    return ExAllocatePoolWithTag(NonPagedPoolNx, NumberOfBytes, Tag);
#else
    return ExAllocatePoolWithTag(NonPagedPool, NumberOfBytes, Tag);
#endif;
}

VOID VerifierExInitializeNPagedLookasideList(
    _Out_ PNPAGED_LOOKASIDE_LIST Lookaside,
    _In_opt_ PALLOCATE_FUNCTION Allocate,
    _In_opt_ PFREE_FUNCTION Free,
    _In_ ULONG Flags,
    _In_ SIZE_T Size,
    _In_ ULONG Tag,
    _In_ USHORT Depth
)
{
    UNREFERENCED_PARAMETER(Flags);

#if (NTDDI_VERSION >= NTDDI_WIN8)
     ExInitializeNPagedLookasideList(
        Lookaside,
        Allocate,
        Free,
        POOL_NX_ALLOCATION,
        Size,
        Tag,
        Depth
    );
#else
    ExInitializeNPagedLookasideList(
        Lookaside,
        Allocate,
        Free,
        0,
        Size,
        Tag,
        Depth
    );
#endif
}

PVOID VerifierMmGetSystemAddressForMdlSafe(
    _Inout_ PMDL Mdl,
    _In_    ULONG Priority
)
{
#if (NTDDI_VERSION >= NTDDI_WIN8)
    return  MmGetSystemAddressForMdlSafe(Mdl, Priority | MdlMappingNoExecute);
#else
    return  MmGetSystemAddressForMdlSafe(Mdl, Priority);
#endif
}

/*************************************************************************
    Prototypes
*************************************************************************/
EXTERN_C_START
DRIVER_INITIALIZE DriverEntry;
NTSTATUS
DriverEntry (
    _In_ PDRIVER_OBJECT DriverObject,
    _In_ PUNICODE_STRING RegistryPath
    );

VOID driverUnload(
    _In_ struct _DRIVER_OBJECT* DriverObject
);

EXTERN_C_END

//
//  Assign text sections for each routine.
//
#ifdef ALLOC_PRAGMA
#pragma alloc_text(INIT, DriverEntry)
#pragma alloc_text(PAGE, driverUnload)
#endif

VOID driverUnload(
    _In_ struct _DRIVER_OBJECT* DriverObject
)
{
    UNREFERENCED_PARAMETER(DriverObject);

    PAGED_CODE();

    FsFltPortDelete();
    if (g_ioInitialized)
        devctrl_ioThreadFree();
    if (g_sessionInitialized) Session_Free();
    if (g_fileInitialized) File_Free();
    if (g_wmiInitialized) Wmi_Free();
    if (g_registerInitialized) Register_Free();
    if (g_imageInitialized) Imagemod_Free();
    if (g_threadInitialized) Thread_Free();
    if (g_processInitialized) Process_Free();
    if (g_ioInitialized) devctrl_free();
    if (g_miniInitialized) FsMiniFree();
    g_sessionInitialized = g_fileInitialized = g_wmiInitialized = FALSE;
    g_registerInitialized = g_imageInitialized = g_threadInitialized = FALSE;
    g_processInitialized = g_ioInitialized = g_miniInitialized = FALSE;
    if (g_processname) {
        ExFreePoolWithTag(g_processname, 'CM');
        g_processname = NULL;
    }
    return;
}


/*************************************************************************
	Driver Entry
*************************************************************************/
NTSTATUS
	DriverEntry(
		_In_ PDRIVER_OBJECT DriverObject,
		_In_ PUNICODE_STRING RegistryPath
	)
{
	NTSTATUS status = STATUS_UNSUCCESSFUL;
	UNREFERENCED_PARAMETER(RegistryPath);
	UNREFERENCED_PARAMETER(DriverObject);
	ExInitializeDriverRuntime(DrvRtPoolNxOptIn);
	PT_DBG_PRINT(PTDBG_TRACE_ROUTINES,
		("driver!DriverEntry: Entered\n"));

    // Init MiniFilter
    status = FsMiniInitialize(DriverObject);
    if (!NT_SUCCESS(status))
        return status;
    g_miniInitialized = TRUE;
    
    int i = 0;
    for (i = 0; i <= IRP_MJ_MAXIMUM_FUNCTION; ++i)
    {
        DriverObject->MajorFunction[i] = (PDRIVER_DISPATCH)devctrl_dispatch;
    }
    
    DriverObject->DriverUnload = driverUnload;
    
    // Get System Version
    RTL_OSVERSIONINFOEXW osver;
    RtlSecureZeroMemory(&osver, sizeof(osver));
    osver.dwOSVersionInfoSize = sizeof(osver);
    status = RtlGetVersion((PRTL_OSVERSIONINFOW)&osver);
    if (!NT_SUCCESS(status))
    {
        goto Cleanup;
    }

    // Os <= Win8 (FileObject 8.1也可能PG)
    if ((osver.dwMajorVersion == 6) && (osver.dwMinorVersion <= 1))
        g_Win10Version = TRUE;
    else if ((osver.dwMajorVersion < 6) && (osver.dwMajorVersion > 4))
        g_Win10Version = TRUE;
    else
        g_Win10Version = FALSE;
    devctrl_pushversion(g_Win10Version);

    const ULONG ver_short = (osver.dwMajorVersion << 8) | (osver.dwMinorVersion << 4) | osver.wServicePackMajor;
    thr_pushversion(ver_short);

    InitGloableFunction_Process();
    if (!ZwQueryInformationProcess)
    {
        status = STATUS_PROCEDURE_NOT_FOUND;
        goto Cleanup;
    }

    do {
        g_processname = VerifierExAllocatePoolTag(260 * (260 * sizeof(WCHAR)), 'CM');
        if (!g_processname)
        {
            status = STATUS_INSUFFICIENT_RESOURCES;
            break;
        }

        g_processInitialized = TRUE;
        status = Process_Init();
        if (!NT_SUCCESS(status))
            break;

        g_threadInitialized = TRUE;
        status = Thread_Init();
        if (!NT_SUCCESS(status))
            break;

        g_imageInitialized = TRUE;
        status = Imagemod_Init();
        if (!NT_SUCCESS(status))
            break;

        g_registerInitialized = TRUE;
        status = Register_Init(DriverObject);
        if (!NT_SUCCESS(status))
            break;

        g_wmiInitialized = TRUE;
        status = Wmi_Init();
        if (!NT_SUCCESS(status))
            break;

        if (g_Win10Version)
        {
            g_fileInitialized = TRUE;
            status = File_Init(DriverObject);
            if (!NT_SUCCESS(status))
                break;
        }

        g_sessionInitialized = TRUE;
        status = Session_Init(DriverObject);
        if (!NT_SUCCESS(status))
            break;

        // Publish the device only after callback queues and rules are initialized.
        g_ioInitialized = TRUE;
        status = devctrl_ioInit(DriverObject);
        if (!NT_SUCCESS(status))
            break;
        status = FsFltPortInitialize();
        if (!NT_SUCCESS(status))
            break;
        status = FsMiniStartFilter();

    } while (0);

Cleanup:
    if (!NT_SUCCESS(status))
        driverUnload(DriverObject);
	return status;
}
