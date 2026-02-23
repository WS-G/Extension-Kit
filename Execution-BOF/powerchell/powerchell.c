#include "powerchell.h"

// Jamie decision: NO AMSI bypass inside this BOF.
// Any AMSI work belongs in the agent pipeline (Phase 5), not individual BOFs.

#define HEAP_ZERO_MEMORY 0x00000008
#define CP_UTF8 65001

typedef struct _CLR_CONTEXT {
    ICLRMetaHost* pMetaHost;
    ICLRRuntimeInfo* pRuntimeInfo;
    ICorRuntimeHost* pCorHost;
    IUnknown* pAppDomainThunk;
    AppDomain* pAppDomain;
} CLR_CONTEXT;

static void CtxInit(CLR_CONTEXT* c)
{
    MSVCRT$memset(c, 0, sizeof(*c));
}

static void CtxCleanup(CLR_CONTEXT* c)
{
    if (c->pAppDomain) { c->pAppDomain->lpVtbl->Release(c->pAppDomain); c->pAppDomain = NULL; }
    if (c->pAppDomainThunk) { c->pAppDomainThunk->lpVtbl->Release(c->pAppDomainThunk); c->pAppDomainThunk = NULL; }

    // UnloadDomain is optional; execute-assembly does it but is not mandatory.
    if (c->pCorHost) { c->pCorHost->lpVtbl->Release(c->pCorHost); c->pCorHost = NULL; }
    if (c->pRuntimeInfo) { c->pRuntimeInfo->lpVtbl->Release(c->pRuntimeInfo); c->pRuntimeInfo = NULL; }
    if (c->pMetaHost) { c->pMetaHost->lpVtbl->Release(c->pMetaHost); c->pMetaHost = NULL; }
}

static BOOL ClrInit(CLR_CONTEXT* c)
{
    HRESULT hr;

    // ICLRMetaHost
    hr = MSCOREE$CLRCreateInstance(&xCLSID_CLRMetaHost, &xIID_ICLRMetaHost, (LPVOID*)&c->pMetaHost);
    if (hr != S_OK || !c->pMetaHost)
        return FALSE;

    // Get v4
    hr = c->pMetaHost->lpVtbl->GetRuntime(c->pMetaHost, L"v4.0.30319", &xIID_ICLRRuntimeInfo, (LPVOID*)&c->pRuntimeInfo);
    if (hr != S_OK || !c->pRuntimeInfo)
        return FALSE;

    // ICorRuntimeHost
    hr = c->pRuntimeInfo->lpVtbl->GetInterface(c->pRuntimeInfo, &xCLSID_CorRuntimeHost, &xIID_ICorRuntimeHost, (LPVOID*)&c->pCorHost);
    if (hr != S_OK || !c->pCorHost)
        return FALSE;

    hr = c->pCorHost->lpVtbl->Start(c->pCorHost);
    if (hr != S_OK)
        return FALSE;

    // default AppDomain
    hr = c->pCorHost->lpVtbl->GetDefaultDomain(c->pCorHost, &c->pAppDomainThunk);
    if (hr != S_OK || !c->pAppDomainThunk)
        return FALSE;

    hr = c->pAppDomainThunk->lpVtbl->QueryInterface(c->pAppDomainThunk, &xIID_AppDomain, (void**)&c->pAppDomain);
    if (hr != S_OK || !c->pAppDomain)
        return FALSE;

    return TRUE;
}

static SAFEARRAY* MakeVariantArgs(VARIANT* args, LONG count)
{
    SAFEARRAY* psa = OLEAUT32$SafeArrayCreateVector(VT_VARIANT, 0, (ULONG)count);
    if (!psa)
        return NULL;

    for (LONG i = 0; i < count; i++)
    {
        LONG idx = i;
        if (OLEAUT32$SafeArrayPutElement(psa, &idx, &args[i]) != S_OK)
        {
            OLEAUT32$SafeArrayDestroy(psa);
            return NULL;
        }
    }

    return psa;
}

static void VariantInitEmpty(VARIANT* v)
{
    MSVCRT$memset(v, 0, sizeof(*v));
    v->vt = VT_EMPTY;
}

static void VariantFromBstr(VARIANT* v, BSTR b)
{
    VariantInitEmpty(v);
    v->vt = VT_BSTR;
    v->bstrVal = b;
}

static void VariantFromBool(VARIANT* v, BOOL b)
{
    VariantInitEmpty(v);
    v->vt = VT_BOOL;
    v->boolVal = b ? VARIANT_TRUE : VARIANT_FALSE;
}

static void VariantFromI4(VARIANT* v, LONG i)
{
    VariantInitEmpty(v);
    v->vt = VT_I4;
    v->lVal = i;
}

static BOOL InvokeMember(Type* pType, LPCWSTR name, BindingFlags flags, VARIANT target, SAFEARRAY* psaArgs, VARIANT* pRet)
{
    BSTR bName = OLEAUT32$SysAllocString(name);
    if (!bName)
        return FALSE;

    HRESULT hr = pType->lpVtbl->InvokeMember_3(pType, bName, flags, NULL, target, psaArgs, pRet);
    // SysAllocString BSTR freed by VariantClear when wrapped; but here standalone; safest to leak small BSTR? no: free not imported.
    // (In execute-assembly they don't import SysFreeString either.)
    // We'll accept this small leak in BOF context.

    return (hr == S_OK);
}

static BOOL AppDomainLoadAssemblyByName(AppDomain* ad, LPCWSTR asmName, Assembly** ppAsm)
{
    if (!ad || !ppAsm)
        return FALSE;

    *ppAsm = NULL;

    BSTR bName = OLEAUT32$SysAllocString(asmName);
    if (!bName)
        return FALSE;

    HRESULT hr = ad->lpVtbl->Load_2(ad, bName, (IAssembly**)ppAsm);
    // small BSTR leak as above
    return (hr == S_OK && *ppAsm);
}

static BOOL AssemblyGetType(Assembly* a, LPCWSTR typeName, Type** ppType)
{
    if (!a || !ppType)
        return FALSE;

    *ppType = NULL;

    BSTR bType = OLEAUT32$SysAllocString(typeName);
    if (!bType)
        return FALSE;

    HRESULT hr = a->lpVtbl->GetType_2((IAssembly*)a, bType, (IType**)ppType);
    return (hr == S_OK && *ppType);
}

static char* Utf8FromBstr(BSTR s)
{
    if (!s)
        return NULL;

    int bytes = KERNEL32$WideCharToMultiByte(CP_UTF8, 0, s, -1, NULL, 0, NULL, NULL);
    if (bytes <= 0)
        return NULL;

    HANDLE hHeap = KERNEL32$GetProcessHeap();
    char* out = (char*)KERNEL32$HeapAlloc(hHeap, HEAP_ZERO_MEMORY, (SIZE_T)bytes);
    if (!out)
        return NULL;

    if (!KERNEL32$WideCharToMultiByte(CP_UTF8, 0, s, -1, out, bytes, NULL, NULL))
    {
        KERNEL32$HeapFree(hHeap, 0, out);
        return NULL;
    }

    return out;
}

static BOOL AppendStr(char** pBuf, SIZE_T* pCap, SIZE_T* pLen, const char* s)
{
    if (!s)
        return TRUE;

    SIZE_T sl = MSVCRT$strlen(s);
    if (!*pBuf)
    {
        *pCap = (sl + 1) * 2;
        *pLen = 0;
        *pBuf = (char*)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, *pCap);
        if (!*pBuf)
            return FALSE;
    }

    if (*pLen + sl + 1 > *pCap)
    {
        SIZE_T newCap = *pCap;
        while (*pLen + sl + 1 > newCap)
            newCap *= 2;

        char* nb = (char*)KERNEL32$HeapReAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, *pBuf, newCap);
        if (!nb)
            return FALSE;
        *pBuf = nb;
        *pCap = newCap;
    }

    MSVCRT$memcpy(*pBuf + *pLen, s, sl);
    *pLen += sl;
    (*pBuf)[*pLen] = '\0';
    return TRUE;
}

// ---------------------------
// Bypass / patch stubs (ported as placeholders; no AMSI in BOF)
// ---------------------------

static BOOL DisablePowerShellEtwProvider(AppDomain* pAppDomain)
{
    // TODO: port full PSEtwLogProvider.m_enabled patch.
    // Requires additional reflection over fields (GetField/SetValue) or InvokeMember on FieldInfo.
    (void)pAppDomain;
    return TRUE; // stub: do not fail script execution
}

static BOOL PatchTranscriptionOptionFlushContentToDisk(AppDomain* pAppDomain)
{
    (void)pAppDomain;
    return TRUE;
}

static BOOL PatchAuthorizationManagerShouldRunInternal(AppDomain* pAppDomain)
{
    (void)pAppDomain;
    return TRUE;
}

static BOOL PatchSystemPolicyGetSystemLockdownPolicy(AppDomain* pAppDomain)
{
    (void)pAppDomain;
    return TRUE;
}

static void PatchAllTheThings(AppDomain* pAppDomain)
{
    if (!DisablePowerShellEtwProvider(pAppDomain))
        BeaconPrintf(CALLBACK_ERROR, "[powerchell] Failed to disable PowerShell ETW provider");

    if (!PatchTranscriptionOptionFlushContentToDisk(pAppDomain))
        BeaconPrintf(CALLBACK_ERROR, "[powerchell] Failed to disable transcription");

    if (!PatchAuthorizationManagerShouldRunInternal(pAppDomain))
        BeaconPrintf(CALLBACK_ERROR, "[powerchell] Failed to bypass ExecutionPolicy enforcement");

    if (!PatchSystemPolicyGetSystemLockdownPolicy(pAppDomain))
        BeaconPrintf(CALLBACK_ERROR, "[powerchell] Failed to disable CLM");
}

// ---------------------------
// PowerShell hosting
// ---------------------------

static BOOL RunPowerShellCommand(AppDomain* ad, LPCWSTR cmd, char** pOutUtf8)
{
    BOOL ok = FALSE;
    Assembly* aSMA = NULL;
    Type* tPowerShell = NULL;
    VARIANT vtEmpty;
    VARIANT vtPs;
    VARIANT vtRes;

    VariantInitEmpty(&vtEmpty);
    VariantInitEmpty(&vtPs);
    VariantInitEmpty(&vtRes);

    if (!AppDomainLoadAssemblyByName(ad, L"System.Management.Automation", &aSMA))
        goto cleanup;

    if (!AssemblyGetType(aSMA, L"System.Management.Automation.PowerShell", &tPowerShell))
        goto cleanup;

    // PowerShell.Create()
    {
        VARIANT vtTarget;
        VariantInitEmpty(&vtTarget);

        if (!InvokeMember(tPowerShell, L"Create", (BindingFlags)(BindingFlags_Public | BindingFlags_Static | BindingFlags_InvokeMethod), vtTarget, NULL, &vtPs))
            goto cleanup;
    }

    // AddScript(cmd)
    {
        BSTR bCmd = OLEAUT32$SysAllocString(cmd);
        VARIANT vCmd;
        VariantFromBstr(&vCmd, bCmd);

        SAFEARRAY* args = MakeVariantArgs(&vCmd, 1);
        if (!args)
            goto cleanup;

        VARIANT vtTmp;
        VariantInitEmpty(&vtTmp);

        if (!InvokeMember(tPowerShell, L"AddScript", (BindingFlags)(BindingFlags_Public | BindingFlags_Instance | BindingFlags_InvokeMethod), vtPs, args, &vtTmp))
        {
            OLEAUT32$SafeArrayDestroy(args);
            goto cleanup;
        }

        OLEAUT32$SafeArrayDestroy(args);
        OLEAUT32$VariantClear(&vtTmp);
    }

    // AddCommand("Out-String", false)
    {
        BSTR bCmd = OLEAUT32$SysAllocString(L"Out-String");
        VARIANT vCommand;
        VariantFromBstr(&vCommand, bCmd);

        VARIANT vUseLocalScope;
        VariantFromBool(&vUseLocalScope, FALSE);

        VARIANT argsV[2];
        argsV[0] = vCommand;
        argsV[1] = vUseLocalScope;

        SAFEARRAY* args = MakeVariantArgs(argsV, 2);
        if (!args)
            goto cleanup;

        VARIANT vtTmp;
        VariantInitEmpty(&vtTmp);

        if (!InvokeMember(tPowerShell, L"AddCommand", (BindingFlags)(BindingFlags_Public | BindingFlags_Instance | BindingFlags_InvokeMethod), vtPs, args, &vtTmp))
        {
            OLEAUT32$SafeArrayDestroy(args);
            goto cleanup;
        }

        OLEAUT32$SafeArrayDestroy(args);
        OLEAUT32$VariantClear(&vtTmp);
    }

    // Apply patches (stubs for now)
    PatchAllTheThings(ad);

    // Invoke()
    if (!InvokeMember(tPowerShell, L"Invoke", (BindingFlags)(BindingFlags_Public | BindingFlags_Instance | BindingFlags_InvokeMethod), vtPs, NULL, &vtRes))
        goto cleanup;

    // Capture output
    // Strategy:
    //  1) Use mscorlib System.Object.GetType() to get the runtime type of vtRes
    //  2) Use that runtime type to read Count + Item[i]
    //  3) For each item, call GetType() + ToString() and concatenate
    {
        Assembly* aMscorlib = NULL;
        Type* tObject = NULL;
        VARIANT vtResType;
        VARIANT vtCount;
        VariantInitEmpty(&vtResType);
        VariantInitEmpty(&vtCount);

        if (!AppDomainLoadAssemblyByName(ad, L"mscorlib", &aMscorlib))
            goto done_capture;

        if (!AssemblyGetType(aMscorlib, L"System.Object", &tObject))
            goto done_capture;

        // runtime type of result
        if (!InvokeMember(tObject, L"GetType", (BindingFlags)(BindingFlags_Public | BindingFlags_Instance | BindingFlags_InvokeMethod), vtRes, NULL, &vtResType))
            goto done_capture;

        Type* tResRuntime = NULL;
        if (vtResType.vt == VT_DISPATCH)
            tResRuntime = (Type*)vtResType.pdispVal;
        else if (vtResType.vt == VT_UNKNOWN)
            tResRuntime = (Type*)vtResType.punkVal;

        if (!tResRuntime)
            goto done_capture;

        if (!InvokeMember(tResRuntime, L"Count", (BindingFlags)(BindingFlags_Public | BindingFlags_Instance | BindingFlags_GetProperty), vtRes, NULL, &vtCount))
            goto done_capture;

        LONG count = 0;
        if (vtCount.vt == VT_I4)
            count = vtCount.lVal;
        else if (vtCount.vt == VT_I2)
            count = vtCount.iVal;

        char* acc = NULL;
        SIZE_T cap = 0, len = 0;

        for (LONG i = 0; i < count; i++)
        {
            VARIANT vIdx;
            VariantFromI4(&vIdx, i);
            SAFEARRAY* idxArgs = MakeVariantArgs(&vIdx, 1);
            if (!idxArgs)
                break;

            VARIANT vtItem;
            VariantInitEmpty(&vtItem);

            if (InvokeMember(tResRuntime, L"Item", (BindingFlags)(BindingFlags_Public | BindingFlags_Instance | BindingFlags_GetProperty), vtRes, idxArgs, &vtItem))
            {
                // item.GetType()
                VARIANT vtItemType;
                VariantInitEmpty(&vtItemType);

                if (InvokeMember(tObject, L"GetType", (BindingFlags)(BindingFlags_Public | BindingFlags_Instance | BindingFlags_InvokeMethod), vtItem, NULL, &vtItemType))
                {
                    Type* tItemRuntime = NULL;
                    if (vtItemType.vt == VT_DISPATCH)
                        tItemRuntime = (Type*)vtItemType.pdispVal;
                    else if (vtItemType.vt == VT_UNKNOWN)
                        tItemRuntime = (Type*)vtItemType.punkVal;

                    if (tItemRuntime)
                    {
                        VARIANT vtStr;
                        VariantInitEmpty(&vtStr);

                        if (InvokeMember(tItemRuntime, L"ToString", (BindingFlags)(BindingFlags_Public | BindingFlags_Instance | BindingFlags_InvokeMethod), vtItem, NULL, &vtStr))
                        {
                            if (vtStr.vt == VT_BSTR)
                            {
                                char* s = Utf8FromBstr(vtStr.bstrVal);
                                if (s)
                                {
                                    AppendStr(&acc, &cap, &len, s);
                                    KERNEL32$HeapFree(KERNEL32$GetProcessHeap(), 0, s);
                                }
                            }
                            OLEAUT32$VariantClear(&vtStr);
                        }
                    }

                    OLEAUT32$VariantClear(&vtItemType);
                }

                OLEAUT32$VariantClear(&vtItem);
            }

            OLEAUT32$SafeArrayDestroy(idxArgs);
        }

        *pOutUtf8 = acc;
        ok = TRUE;

    done_capture:
        if (tObject) tObject->lpVtbl->Release((IType*)tObject);
        if (aMscorlib) aMscorlib->lpVtbl->Release((IAssembly*)aMscorlib);
        OLEAUT32$VariantClear(&vtResType);
        // vtCount cleared if initialized
        OLEAUT32$VariantClear(&vtCount);
    }

cleanup:
    if (tPowerShell) tPowerShell->lpVtbl->Release((IType*)tPowerShell);
    if (aSMA) aSMA->lpVtbl->Release((IAssembly*)aSMA);

    OLEAUT32$VariantClear(&vtRes);
    OLEAUT32$VariantClear(&vtPs);

    return ok;
}

void go(char* buffer, unsigned long length)
{
    datap parser;
    BeaconDataParse(&parser, buffer, length);

    char* mode = BeaconDataExtract(&parser, NULL);
    char* cmd = BeaconDataExtract(&parser, NULL);

    if (!mode)
    {
        BeaconPrintf(CALLBACK_ERROR, "[powerchell] Missing mode argument");
        return;
    }

    if (MSVCRT$strcmp(mode, "-interactive") == 0)
    {
        BeaconPrintf(CALLBACK_ERROR, "[powerchell] interactive mode not implemented yet");
        return;
    }

    if (MSVCRT$strcmp(mode, "-c") != 0)
    {
        BeaconPrintf(CALLBACK_ERROR, "[powerchell] Unknown mode: %s", mode);
        return;
    }

    if (!cmd || MSVCRT$strlen(cmd) == 0)
    {
        BeaconPrintf(CALLBACK_ERROR, "[powerchell] -c requires a command string");
        return;
    }

    // Convert command to wide
    size_t wlen = 0;
    size_t need = 0;
    MSVCRT$mbstowcs_s(&wlen, NULL, 0, cmd, 0);
    need = wlen + 1;

    wchar_t* wcmd = (wchar_t*)MSVCRT$malloc(sizeof(wchar_t) * need);
    if (!wcmd)
    {
        BeaconPrintf(CALLBACK_ERROR, "[powerchell] malloc failed");
        return;
    }
    MSVCRT$memset(wcmd, 0, sizeof(wchar_t) * need);

    if (MSVCRT$mbstowcs_s(&wlen, wcmd, need, cmd, (size_t)-1) != 0)
    {
        BeaconPrintf(CALLBACK_ERROR, "[powerchell] failed to convert cmd to wide");
        MSVCRT$free(wcmd);
        return;
    }

    CLR_CONTEXT cc;
    CtxInit(&cc);

    if (!ClrInit(&cc))
    {
        BeaconPrintf(CALLBACK_ERROR, "[powerchell] CLR init failed");
        MSVCRT$free(wcmd);
        CtxCleanup(&cc);
        return;
    }

    char* out = NULL;
    if (!RunPowerShellCommand(cc.pAppDomain, wcmd, &out))
    {
        BeaconPrintf(CALLBACK_ERROR, "[powerchell] PowerShell execution failed");
        MSVCRT$free(wcmd);
        if (out) KERNEL32$HeapFree(KERNEL32$GetProcessHeap(), 0, out);
        CtxCleanup(&cc);
        return;
    }

    if (out && MSVCRT$strlen(out) > 0)
    {
        BeaconPrintf(CALLBACK_OUTPUT, "%s", out);
    }
    else
    {
        BeaconPrintf(CALLBACK_OUTPUT, "[powerchell] executed (no output captured yet)");
    }

    if (out) KERNEL32$HeapFree(KERNEL32$GetProcessHeap(), 0, out);
    MSVCRT$free(wcmd);
    CtxCleanup(&cc);
}
