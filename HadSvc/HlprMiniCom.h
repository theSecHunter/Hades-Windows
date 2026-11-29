#pragma once
#include <Windows.h>
#include <atomic>

class HlprMiniPortIpc
{
public:
	HlprMiniPortIpc();
	~HlprMiniPortIpc();

	// 等待驱动创建端口 - 连接
	void GetMsgNotifyWork();
	void StartMiniPortWaitConnectWork();
	bool SetRuleProcess(PVOID64 rulebuffer, unsigned int buflen, unsigned int processnamelen);

private:
	std::atomic<bool> m_stopping{ false };
	HANDLE m_stopEvent = nullptr;
	HANDLE m_connectThread = nullptr;
	HANDLE m_receiveThread = nullptr;
};


