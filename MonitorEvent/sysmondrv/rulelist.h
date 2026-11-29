#ifndef HADES_RULELIST_H
#define HADES_RULELIST_H

static NTSTATUS HadesSetRuleList(PIRP irp, PIO_STACK_LOCATION irpSp,
    PWCHAR* destination, KSPIN_LOCK* lock, ULONG prefixBytes)
{
    const ULONG length = irpSp->Parameters.DeviceIoControl.InputBufferLength;
    const PVOID input = irp->AssociatedIrp.SystemBuffer;
    NTSTATUS status = STATUS_INVALID_PARAMETER;
    if (destination && input && length >= sizeof(WCHAR) && length >= prefixBytes &&
        length % sizeof(WCHAR) == 0 && length <= 1024 * 1024)
    {
        const ULONG dataLength = length - prefixBytes;
        PWCHAR next = (PWCHAR)VerifierExAllocatePoolTag(dataLength + 2 * sizeof(WCHAR), MEM_TAG_DK);
        if (next)
        {
            RtlZeroMemory(next, dataLength + 2 * sizeof(WCHAR));
            RtlCopyMemory(next, (PUCHAR)input + prefixBytes, dataLength);
            for (ULONG index = 0; index < dataLength / sizeof(WCHAR); ++index)
                if (next[index] == L'|') next[index] = 0;
            KLOCK_QUEUE_HANDLE handle;
            sl_lock(lock, &handle);
            PWCHAR previous = *destination;
            *destination = next;
            sl_unlock(&handle);
            if (previous) ExFreePool(previous);
            status = STATUS_SUCCESS;
        }
        else
            status = STATUS_INSUFFICIENT_RESOURCES;
    }
    irp->IoStatus.Status = status;
    irp->IoStatus.Information = 0;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return status;
}

#endif
