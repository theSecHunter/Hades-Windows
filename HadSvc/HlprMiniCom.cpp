/*
* 负责接收SysMonDrv驱动同步数据处理
* SysMonDrv <--> HadesSvc <--> HadesContrl
*/
#include "HlprMiniCom.h"
#include <fltuser.h>
#include <sysinfo.h>
#include "socketMsg.h"

#include <RegisterRuleAssist.h>
#include <array>
#include <memory>
#include <limits>

#define NOTIFICATION_KEY ((ULONG_PTR)-1)

static HANDLE g_hPort = nullptr;
static HANDLE g_comPletion = nullptr;
static std::atomic<bool> g_InitPortStatus{ false };
static constexpr size_t HADES_MINIPORT_PENDING_COUNT = 4;

#define HADES_READ_BUFFER_SIZE  4096 
typedef struct _HADES_NOTIFICATION {

	ULONG CommandId;
	ULONG Reserved;
	UCHAR Contents[HADES_READ_BUFFER_SIZE];
} HADES_NOTIFICATION, * PHADES_NOTIFICATION;
typedef struct _HADES_REPLY {
	DWORD SafeToOpen;
} HADES_REPLY, * PHADES_REPLY;
// GetMsg
typedef struct _COMAND_MESSAGE
{
	FILTER_MESSAGE_HEADER MessageHeader;
	HADES_NOTIFICATION Notification;
	OVERLAPPED Overlapped;
} COMMAND_MESSAGE, * PCOMMAND_MESSAGE;
static std::array<std::shared_ptr<COMMAND_MESSAGE>, HADES_MINIPORT_PENDING_COUNT> g_pendingMessages;

static void ResetPendingMiniPortMessages()
{
	for (auto& message : g_pendingMessages)
	{
		if (message && message->Overlapped.hEvent)
			CloseHandle(message->Overlapped.hEvent);
		message.reset();
	}
}

// Reply
typedef struct _REPLY_MESSAGE
{
	FILTER_REPLY_HEADER ReplyHeader;
	HADES_REPLY			Reply;
}REPLY_MESSAGE, * PREPLY_MESSAGE;

static DWORD WINAPI ThreadMiniPortConnectNotify(LPVOID pData)
{
	if (pData)
		(reinterpret_cast<HlprMiniPortIpc*>(pData))->StartMiniPortWaitConnectWork();
	return 0;
}
static DWORD WINAPI ThreadMiniPortGetMsgNotify(LPVOID pData)
{
	if (pData)
		(reinterpret_cast<HlprMiniPortIpc*>(pData))->GetMsgNotifyWork();
	return 0;
}

HlprMiniPortIpc::HlprMiniPortIpc()
{
	// 线程回调都是静态全局/这里不单独写Init函数了
	// 如果访问成员变量这里封装成函数调用，别在构造起线程
	DWORD threadid = 0;
	m_stopEvent = CreateEvent(NULL, TRUE, FALSE, NULL);
	if (!m_stopEvent)
		return;
	m_connectThread = CreateThread(NULL, 0, ThreadMiniPortConnectNotify, this, 0, &threadid);
	m_receiveThread = CreateThread(NULL, 0, ThreadMiniPortGetMsgNotify, this, 0, &threadid);
	if (!m_connectThread || !m_receiveThread)
	{
		m_stopping = true;
		SetEvent(m_stopEvent);
	}
}
HlprMiniPortIpc::~HlprMiniPortIpc()
{
	m_stopping = true;
	if (m_stopEvent) SetEvent(m_stopEvent);
	if (m_connectThread)
	{
		WaitForSingleObject(m_connectThread, INFINITE);
		CloseHandle(m_connectThread);
	}
	g_InitPortStatus = false;
	if (g_hPort) CancelIoEx(g_hPort, nullptr);
	if (g_comPletion) PostQueuedCompletionStatus(g_comPletion, 0, NOTIFICATION_KEY, nullptr);
	if (m_receiveThread)
	{
		WaitForSingleObject(m_receiveThread, INFINITE);
		CloseHandle(m_receiveThread);
	}
	if (g_hPort)
	{
		CancelIoEx(g_hPort, nullptr);
		for (const auto& message : g_pendingMessages)
		{
			DWORD transferred = 0;
			if (message)
				GetOverlappedResult(g_hPort, &message->Overlapped, &transferred, TRUE);
		}
	}
	if (g_hPort)
		CloseHandle(g_hPort);
	if (g_comPletion)
		CloseHandle(g_comPletion);
	g_hPort = nullptr;
	g_comPletion = nullptr;
	ResetPendingMiniPortMessages();
	if (m_stopEvent) CloseHandle(m_stopEvent);
}

bool HlprMiniPortIpc::SetRuleProcess(PVOID64 rulebuffer, unsigned int buflen, unsigned int processnamelen) {
	UNREFERENCED_PARAMETER(processnamelen);

	if (FALSE == g_InitPortStatus || !g_hPort || !rulebuffer || buflen == 0)
		return false;
	if (buflen > (std::numeric_limits<unsigned int>::max)() - sizeof(COMMAND_MESSAGE) - 1)
		return false;

	DWORD bytesReturned = 0;
	DWORD hResult = E_FAIL;
	unsigned int total = sizeof(COMMAND_MESSAGE) + buflen + 1;
	auto InputBuffer = VirtualAlloc(NULL, total, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
	if (!InputBuffer)
		return false;

	RtlSecureZeroMemory(InputBuffer, total);
	COMMAND_MESSAGE command_message = {};
	memcpy(InputBuffer, &command_message, sizeof(COMMAND_MESSAGE));
	memcpy((void*)((DWORD64)InputBuffer + sizeof(COMMAND_MESSAGE)), rulebuffer, buflen);

	hResult = FilterSendMessage(g_hPort, InputBuffer, total, NULL, NULL, &bytesReturned);

	if (InputBuffer)
	{
		VirtualFree(InputBuffer, 0, MEM_RELEASE);
	}

	return hResult == S_OK;
}
void HlprMiniPortIpc::StartMiniPortWaitConnectWork()
{
	HRESULT Status = 0;
	g_hPort = nullptr;
	g_comPletion = nullptr;

	do {
		if (m_stopping)
			return;
		Status = FilterConnectCommunicationPort(
			L"\\HadesEventFltPort",
			0,
			NULL,
			0,
			NULL,
			&g_hPort);
		if (Status == HRESULT_FROM_WIN32(S_OK))
		{
			// 绑定IoComplet
			g_comPletion = CreateIoCompletionPort(g_hPort, NULL, 0, 4);
			if (nullptr == g_comPletion)
			{
				CloseHandle(g_hPort);
				g_hPort = nullptr;
				continue;
			}

			// 初始化先GetMsg, Notify线程等待处理
			// 不要只GetMsg一次，因为IOCP端口可能error会浪费掉，驱动再次SendMsg没有GetMsg就会一直阻塞
			int iGetMessageCounter = 0;
			ResetPendingMiniPortMessages();
			for (size_t idx = 0; idx < HADES_MINIPORT_PENDING_COUNT; ++idx)
			{
				g_pendingMessages[idx] = std::make_shared<COMMAND_MESSAGE>();
				std::shared_ptr<COMMAND_MESSAGE>& pCommandMsg = g_pendingMessages[idx];
				if (nullptr == pCommandMsg)
					break;

				RtlSecureZeroMemory(pCommandMsg.get(), sizeof(COMMAND_MESSAGE));
				pCommandMsg->Overlapped.hEvent = CreateEvent(NULL, TRUE, FALSE, NULL);
				if (!pCommandMsg->Overlapped.hEvent)
				{
					g_pendingMessages[idx].reset();
					break;
				}
				Status = FilterGetMessage(
					g_hPort,
					&pCommandMsg->MessageHeader,
					FIELD_OFFSET(COMMAND_MESSAGE, Overlapped),
					&pCommandMsg->Overlapped
				);

				// Pending状态成功
				if (Status != HRESULT_FROM_WIN32(ERROR_IO_PENDING))
				{
					CloseHandle(pCommandMsg->Overlapped.hEvent);
					g_pendingMessages[idx].reset();
					break;
				}
				iGetMessageCounter++;
			}

			if (!iGetMessageCounter)
			{
				CloseHandle(g_hPort);
				CloseHandle(g_comPletion);
				g_hPort = nullptr;
				g_comPletion = nullptr;
				g_InitPortStatus = false;
				return;
			}

			g_InitPortStatus = true;
			OutputDebugString(L"Connect sysmondriver miniPort Success");
			break;
		}
		else
			WaitForSingleObject(m_stopEvent, 2000);
	} while (!m_stopping);
}
void HlprMiniPortIpc::GetMsgNotifyWork()
{
	DWORD outSize = 0;
	ULONG_PTR key = 0;
	BOOL nRet = FALSE;
	LPOVERLAPPED pOvlp = nullptr;
	HRESULT result = FALSE;
	PCOMMAND_MESSAGE message = nullptr;
	REPLY_MESSAGE replyMessage;
	PHADES_NOTIFICATION notification = nullptr;
	RtlSecureZeroMemory(&replyMessage, sizeof(REPLY_MESSAGE));

	// Waiting Connect Driver MiniPort_Server - Modify EventWaiting
	do {
		if (m_stopping)
			return;
		if (g_InitPortStatus && (nullptr != g_hPort) && (nullptr != g_comPletion))
			break;
		else
			WaitForSingleObject(m_stopEvent, 2000);
	} while (1);

	// Recv While Driver Send to Client Msg_Handler
	DWORD error_code = 0;
	do {
		if (m_stopping)
			break;
		if (g_comPletion)
			nRet = GetQueuedCompletionStatus(g_comPletion, &outSize, &key, &pOvlp, INFINITE);
		else
			break;
		if (FALSE == nRet) {
			OutputDebugString(L"[HadesSvc] GetQueuedCompletionStatus sysmondriver miniPort Error");
			if (!g_comPletion)
				break;
			continue;
		}
		else if (!pOvlp || (key == NOTIFICATION_KEY))
			continue;
		message = CONTAINING_RECORD(pOvlp, COMMAND_MESSAGE, Overlapped);
		// handler buffer
		notification = &message->Notification;
		// 默认放行
		replyMessage.Reply.SafeToOpen = 2;
		switch (notification->CommandId)
		{
		case MIN_COMMAND::IPS_PROCESSSTART:
		{
			PROCESSINFO* processinfo = nullptr;
			processinfo = (PROCESSINFO*)notification->Contents;
			if (processinfo == nullptr)
				break;
			OutputDebugString(processinfo->commandLine);

			// 启动界面情况发送到界面等待用户操作
			socketMsg socketPip;
			if (false == socketPip.sendDlgMsg(IPS_PROCESSSTART, (char*)processinfo, sizeof(PROCESSINFO)))
				break;
			replyMessage.Reply.SafeToOpen = socketPip.recv();
		}
		break;
		case MIN_COMMAND::IPS_REGISTERTAB:
		{
			// 测试默认
			const REGISTERINFO* const registerinfo = (REGISTERINFO*)notification->Contents;
			const bool nReplay = FindRegisterRuleHit(registerinfo);
			if (nReplay)
				replyMessage.Reply.SafeToOpen = 2;
			else
				replyMessage.Reply.SafeToOpen = 1;
		}
		break;
		case MIN_COMMAND::IPS_IMAGEDLL: break;
		}

		if (g_hPort == nullptr)
			break;
		replyMessage.ReplyHeader.Status = 0;
		replyMessage.ReplyHeader.MessageId = message->MessageHeader.MessageId;
		result = FilterReplyMessage(
			g_hPort,
			(PFILTER_REPLY_HEADER)&replyMessage,
			FIELD_OFFSET(REPLY_MESSAGE, Reply) + sizeof(replyMessage.Reply)
		);
		if (FAILED(result))
		{
			OutputDebugString(L"[HadesSvc] FilterReplyMessage sysmondriver miniPort Error");
			// An expired reply must not stop receiving subsequent driver messages.
		}
		HANDLE completedEvent = message->Overlapped.hEvent;
		memset(&message->Overlapped, 0, sizeof(OVERLAPPED));
		message->Overlapped.hEvent = completedEvent;
		ResetEvent(completedEvent);
		result = FilterGetMessage(
			g_hPort,
			&message->MessageHeader,
			FIELD_OFFSET(COMMAND_MESSAGE, Overlapped),
			&message->Overlapped
		);
		if (result != HRESULT_FROM_WIN32(ERROR_IO_PENDING))
		{
			if (FAILED(result))
				OutputDebugString(L"[HadesSvc] FilterGetMessage sysmondriver miniPort Error");
			break;
		}
#pragma warning(push)
#pragma warning(disable:4127)
	} while (TRUE);
#pragma warning(pop)
	g_InitPortStatus = false;
}
