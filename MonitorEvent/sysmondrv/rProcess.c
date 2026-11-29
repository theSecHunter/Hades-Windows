#include "public.h"
#include "rProcess.h" 
#include "utiltools.h"
#include "rulelist.h"

static  PWCHAR	    g_proc_ipsList = NULL;
static  KSPIN_LOCK  g_proc_ipsListlock = 0;

void rProcess_IpsInit()
{
    sl_init(&g_proc_ipsListlock);
}
void rProcess_IpsClean()
{
    KLOCK_QUEUE_HANDLE lh;
    sl_lock(&g_proc_ipsListlock, &lh);
    if (g_proc_ipsList)
    {
        ExFreePool(g_proc_ipsList);
        g_proc_ipsList = NULL;
    }
    sl_unlock(&lh);
}
BOOLEAN rProcess_IsIpsProcessNameInList(const PWCHAR path)
{
    if (!g_proc_ipsList)
        return FALSE;
    BOOLEAN bRet = FALSE;
    KLOCK_QUEUE_HANDLE lh;
    sl_lock(&g_proc_ipsListlock, &lh);
    if (g_proc_ipsList)
    {
        PWCHAR pName = wcsrchr(path, L'\\');
        if (pName)
        {
            PWCHAR pIpsName = g_proc_ipsList;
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
NTSTATUS rProcess_SetIpsProcessName(PIRP irp, PIO_STACK_LOCATION irpSp)
{
    return HadesSetRuleList(irp, irpSp, &g_proc_ipsList, &g_proc_ipsListlock, 0);
}
