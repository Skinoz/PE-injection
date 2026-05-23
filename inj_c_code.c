#include <windows.h>
#include <winternl.h>
#include <cstdint>
#include <intrin.h> 

#pragma section("inject", read, execute)

constexpr uint32_t SECRET_KEY = 0xFFFFFFFF;

constexpr uint32_t rotr_c(uint32_t val, int count) {
    return (val >> count) | (val << (32 - count));
}

constexpr wchar_t to_lower_w(wchar_t c) {
    return (c >= L'A' && c <= L'Z') ? (c + (L'a' - L'A')) : c;
}

constexpr uint32_t keyed_hash_recursive(const char* str, uint32_t hash, uint32_t key) {
    return *str ? keyed_hash_recursive(str + 1, (rotr_c(hash, 13) + *str) ^ key, key) : hash;
}
constexpr uint32_t keyed_hash(const char* str, uint32_t key) {
    return keyed_hash_recursive(str, key, key);
}

constexpr uint32_t keyed_hash_w_icase_recursive(const wchar_t* str, uint32_t hash, uint32_t key) {
    return *str ? keyed_hash_w_icase_recursive(str + 1, (rotr_c(hash, 13) + to_lower_w(*str)) ^ key, key) : hash;
}
constexpr uint32_t keyed_hash_w_icase(const wchar_t* str, uint32_t key) {
    return keyed_hash_w_icase_recursive(str, key, key);
}

__declspec(allocate("inject"))
struct {
    const uint32_t kernel32_dll = keyed_hash_w_icase(L"kernel32.dll", SECRET_KEY);
    const uint32_t LoadLibraryA = keyed_hash("LoadLibraryA", SECRET_KEY);
    const uint32_t GetProcAddress = keyed_hash("GetProcAddress", SECRET_KEY);
    const uint32_t MessageBoxA = keyed_hash("MessageBoxA", SECRET_KEY);
} hashes;

__declspec(allocate("inject"))
const char msg_title[] = "Hack!";

__declspec(allocate("inject"))
const char msg_content[] = "Hack !";

__declspec(code_seg("inject"))
uint32_t keyed_hash_runtime(const char* str, uint32_t key) {
    uint32_t hash = key;
    char c;
    while ((c = *str++)) {
        hash = _rotr(hash, 13);
        hash = (hash + c) ^ key;
    }
    return hash;
}

__declspec(code_seg("inject"))
uint32_t keyed_hash_w_runtime_icase(const wchar_t* str, uint32_t key) {
    uint32_t hash = key;
    wchar_t c;
    while ((c = *str++)) {
        if (c >= L'A' && c <= L'Z') {
            c += L'a' - L'A';
        }
        hash = _rotr(hash, 13);
        hash = (hash + c) ^ key;
    }
    return hash;
}

__declspec(code_seg("inject"))
const wchar_t* get_base_name(const wchar_t* full_path) {
    if (!full_path) {
        return nullptr;
    }
    const wchar_t* base = full_path;
    while (*full_path) {
        if (*full_path == L'\\' || *full_path == L'/') {
            base = full_path + 1;
        }
        full_path++;
    }
    return base;
}

__declspec(code_seg("inject"))
void* get_dll_by_hash(uint32_t dll_hash, uint32_t key) {
    PTEB pTeb = NtCurrentTeb();
    PPEB pPeb = pTeb->ProcessEnvironmentBlock;
    PPEB_LDR_DATA pLdr = pPeb->Ldr;
    PLIST_ENTRY pList = &pLdr->InMemoryOrderModuleList;

    for (PLIST_ENTRY pNode = pList->Flink; pNode != pList; pNode = pNode->Flink) {
        PLDR_DATA_TABLE_ENTRY pEntry = CONTAINING_RECORD(pNode, LDR_DATA_TABLE_ENTRY, InMemoryOrderLinks);
        if (pEntry->FullDllName.Buffer) {
            const wchar_t* base_name = get_base_name(pEntry->FullDllName.Buffer);
            if (base_name && keyed_hash_w_runtime_icase(base_name, key) == dll_hash) {
                return pEntry->DllBase;
            }
        }
    }
    return NULL;
}

__declspec(code_seg("inject"))
void* get_func_by_hash(void* dll_base, uint32_t func_hash, uint32_t key) {
    PIMAGE_DOS_HEADER pDosHeader = (PIMAGE_DOS_HEADER)dll_base;
    PIMAGE_NT_HEADERS64 pNtHeader = (PIMAGE_NT_HEADERS64)((PUCHAR)dll_base + pDosHeader->e_lfanew);
    PIMAGE_DATA_DIRECTORY pDir = &pNtHeader->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];

    if (pDir->Size == 0) return NULL;

    PIMAGE_EXPORT_DIRECTORY pExport = (PIMAGE_EXPORT_DIRECTORY)((PUCHAR)dll_base + pDir->VirtualAddress);
    PDWORD rvaNames = (PDWORD)((PUCHAR)dll_base + pExport->AddressOfNames);
    PDWORD rvaFuncs = (PDWORD)((PUCHAR)dll_base + pExport->AddressOfFunctions);
    PWORD rvaOrds = (PWORD)((PUCHAR)dll_base + pExport->AddressOfNameOrdinals);

    for (DWORD i = 0; i < pExport->NumberOfNames; i++) {
        char* func_name = (char*)((PUCHAR)dll_base + rvaNames[i]);
        if (keyed_hash_runtime(func_name, key) == func_hash) {
            WORD ordinal = rvaOrds[i];
            return (void*)((PUCHAR)dll_base + rvaFuncs[ordinal]);
        }
    }
    return NULL;
}

typedef HMODULE(WINAPI* LoadLibraryA_t)(LPCSTR);
typedef FARPROC(WINAPI* GetProcAddress_t)(HMODULE, LPCSTR);
typedef int(WINAPI* MessageBoxA_t)(HWND, LPCSTR, LPCSTR, UINT);

extern "C" __declspec(code_seg("inject"))
int main_inject(int a) {
    const uint32_t key = SECRET_KEY;
    void* kern32 = get_dll_by_hash(hashes.kernel32_dll, key);
    GetProcAddress_t pGetProcAddress = (GetProcAddress_t)get_func_by_hash(kern32, hashes.GetProcAddress, key);
    LoadLibraryA_t pLoadLibraryA = (LoadLibraryA_t)get_func_by_hash(kern32, hashes.LoadLibraryA, key);
    char user32_str[] = { 'u', 's', 'e', 'r', '3', '2', '.', 'd', 'l', 'l', 0 };
    HMODULE user32 = pLoadLibraryA(user32_str);
    MessageBoxA_t pMessageBoxA = (MessageBoxA_t)get_func_by_hash(user32, hashes.MessageBoxA, key);
    pMessageBoxA(NULL, msg_content, msg_title, MB_OK | MB_ICONINFORMATION);
    return 0;
}