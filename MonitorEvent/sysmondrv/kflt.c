/*
* 为了解决Event上下文等待唤醒非同步，可以用FltSendMessage方案上下文同步
*/
#include "public.h"
#include <fltKernel.h>
#include "kflt.h"

extern PFLT_FILTER g_FltServerPortEvnet;
static PFLT_PORT   g_FltServerPortEvnetPort = NULL;
static PFLT_PORT   g_FltClientPortEvnetPort = NULL;
//static KSPIN_LOCK  g_FltSendMsgLock = 0;

NTSTATUS
CommunicateConnect(
	IN PFLT_PORT ClientPort,
	IN PVOID ServerPortCookie,
	IN PVOID ConnectionContext,
	IN ULONG SizeOfContext,
	OUT PVOID* ConnectionPortCookie
) {
	UNREFERENCED_PARAMETER(ServerPortCookie);
	UNREFERENCED_PARAMETER(ConnectionContext);
	UNREFERENCED_PARAMETER(SizeOfContext);
	UNREFERENCED_PARAMETER(ConnectionPortCookie);
	PAGED_CODE();
	g_FltClientPortEvnetPort = ClientPort;
	return STATUS_SUCCESS;
}

VOID
CommunicateDisconnect(
	IN PVOID ConnectionCookie
) {
	UNREFERENCED_PARAMETER(ConnectionCookie);
	PAGED_CODE();
	if (g_FltServerPortEvnet)
	{
		FltCloseClientPort(g_FltServerPortEvnet, &g_FltClientPortEvnetPort);
		g_FltClientPortEvnetPort = NULL;
	}
}

NTSTATUS FsFltPortInitialize()
{
	NTSTATUS status;
	OBJECT_ATTRIBUTES oa;
	PSECURITY_DESCRIPTOR sd;
	UNICODE_STRING EventPortName;

	//sl_init(&g_FltSendMsgLock);

	if (g_FltServerPortEvnet == NULL)
		return STATUS_INSUFFICIENT_RESOURCES;

	status = FltBuildDefaultSecurityDescriptor(&sd, FLT_PORT_ALL_ACCESS);
	if (NT_SUCCESS(status)) 
	{
		RtlInitUnicodeString(&EventPortName, L"\\HadesEventFltPort");
		InitializeObjectAttributes(
			&oa,
			&EventPortName,
			OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE,
			NULL,
			sd
		);
		status = FltCreateCommunicationPort(
			g_FltServerPortEvnet,
			&g_FltServerPortEvnetPort,
			&oa,
			NULL,
			CommunicateConnect,
			CommunicateDisconnect,
			NULL,
			1
		);

		FltFreeSecurityDescriptor(sd);
	}
	return status;
}

// Synchronize
NTSTATUS FsFltPortSendMessage(PVOID SenderBuffer, ULONG SenderBufferLength, PVOID ReplyBuffer, PULONG ReplyLength)
{
	if (g_FltServerPortEvnet && g_FltClientPortEvnetPort)
	{
		LARGE_INTEGER liTimeOut;
		liTimeOut.QuadPart = -30 * 1000000;
		const NTSTATUS nRet = FltSendMessage(g_FltServerPortEvnet, &g_FltClientPortEvnetPort, SenderBuffer, SenderBufferLength, ReplyBuffer, ReplyLength, &liTimeOut);
		if ((STATUS_PORT_DISCONNECTED == nRet) && g_FltServerPortEvnet)
		{
			FltCloseClientPort(g_FltServerPortEvnet, &g_FltClientPortEvnetPort);
			g_FltClientPortEvnetPort = NULL;
		}
		return nRet;
	}
	return STATUS_PORT_DISCONNECTED;
}

// Asynchronous
NTSTATUS FsFltPortSendMessageTo(PVOID SenderBuffer, ULONG SenderBufferLength, PVOID ReplyBuffer, PULONG ReplyLength)
{
	return STATUS_SUCCESS;
}

void FsFltPortClose()
{
	if (g_FltServerPortEvnetPort) {
		FltCloseCommunicationPort(g_FltServerPortEvnetPort);
		g_FltServerPortEvnetPort = NULL;
	}
	if (g_FltServerPortEvnet && g_FltClientPortEvnetPort)
		FltCloseClientPort(g_FltServerPortEvnet, &g_FltClientPortEvnetPort);
}

void FsFltPortDelete()
{
	FsFltPortClose();
}
