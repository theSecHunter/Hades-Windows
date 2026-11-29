#include "public.h"
#include "rRegister.h"
#include "utiltools.h"
#include "rulelist.h"

static	PWCHAR					g_reg_ipsNameList = NULL;
static	KSPIN_LOCK				g_reg_ipsNameListlock = 0;

void rRegister_IpsInit()
{
	KeInitializeSpinLock(&g_reg_ipsNameListlock);
}
void rRegister_IpsClean()
{
	KLOCK_QUEUE_HANDLE lh;
	sl_lock(&g_reg_ipsNameListlock, &lh);
	if (g_reg_ipsNameList)
	{
		ExFreePool(g_reg_ipsNameList);
		g_reg_ipsNameList = NULL;
	}
	sl_unlock(&lh);
}
BOOLEAN rRegister_IsIpsProcessNameInList(const PWCHAR path)
{
	if (!g_reg_ipsNameList)
		return FALSE;

	BOOLEAN bRet = FALSE;
	KLOCK_QUEUE_HANDLE lh;
	sl_lock(&g_reg_ipsNameListlock, &lh);
	if (g_reg_ipsNameList)
	{
		PWCHAR pName = wcsrchr(path, L'\\');
		if (pName)
		{
			PWCHAR pIpsName = g_reg_ipsNameList;
			pName++;
			while (*pIpsName)
			{
				if (wcscmp(pIpsName, pName) == 0)
				{
					bRet = TRUE;
					break;
				}
				while (*pIpsName++);
			}
		}
	}
	sl_unlock(&lh);
	return bRet;
}
NTSTATUS rRegister_SetIpsProcessName(PIRP irp, PIO_STACK_LOCATION irpSp)
{
    return HadesSetRuleList(irp, irpSp, &g_reg_ipsNameList, &g_reg_ipsNameListlock, 0);
}
