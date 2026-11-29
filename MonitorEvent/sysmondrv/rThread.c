#include "public.h"
#include "utiltools.h"
#include "rulelist.h"
#include "rThread.h"

static  PWCHAR	    g_thrinject_ipsList = NULL;
static  KSPIN_LOCK  g_thrinject_ipsListlock = 0;

void rThrInject_IpsInit()
{
    sl_init(&g_thrinject_ipsListlock);
}
void rThrInject_IpsClean()
{
    KLOCK_QUEUE_HANDLE lh;
    sl_lock(&g_thrinject_ipsListlock, &lh);
    if (g_thrinject_ipsList)
    {
        ExFreePool(g_thrinject_ipsList);
        g_thrinject_ipsList = NULL;
    }
    sl_unlock(&lh);
}
BOOLEAN rThrInject_IsIpsProcessNameInList(const PWCHAR path)
{
    if (!g_thrinject_ipsList)
        return FALSE;
    BOOLEAN bRet = FALSE;
    KLOCK_QUEUE_HANDLE lh;
    sl_lock(&g_thrinject_ipsListlock, &lh);
    if (g_thrinject_ipsList)
    {
        PWCHAR pName = wcsrchr(path, L'\\');
        if (pName)
        {
            PWCHAR pIpsName = g_thrinject_ipsList;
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
NTSTATUS rThrInject_SetIpsProcessName(PIRP irp, PIO_STACK_LOCATION irpSp)
{
    return HadesSetRuleList(irp, irpSp, &g_thrinject_ipsList, &g_thrinject_ipsListlock, 0);
}
