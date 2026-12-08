#include <windows.h>
#include <aclapi.h>
#include <vector>

#include "permission.h"

#pragma comment(lib, "Advapi32.lib")



namespace Ransom0 {
    namespace Firewall {
        namespace Permission {
            static DWORD GrantQuery(HANDLE object, PSID sid, DWORD mask) {
                PACL oldAcl = nullptr;
                PSECURITY_DESCRIPTOR sd = nullptr;
                DWORD error = GetSecurityInfo(object, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION,
                    nullptr, nullptr, &oldAcl, nullptr, &sd);
                if (error != ERROR_SUCCESS) return error;
                if (oldAcl != nullptr) {
                    EXPLICIT_ACCESSW entry{};
                    entry.grfAccessPermissions = mask;
                    entry.grfAccessMode = GRANT_ACCESS;
                    entry.grfInheritance = NO_INHERITANCE;
                    BuildTrusteeWithSidW(&entry.Trustee, sid);
                    PACL newAcl = nullptr;
                    error = SetEntriesInAclW(1, &entry, oldAcl, &newAcl);
                    if (error == ERROR_SUCCESS) {
                        error = SetSecurityInfo(object, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION,
                            nullptr, nullptr, newAcl, nullptr);
                        LocalFree(newAcl);
                    }
                }
                LocalFree(sd);
                return error;
            }

            unsigned long AllowStoragePeerQuery() {
                constexpr auto name = L"NT SERVICE\\Ransom0Storage";
                DWORD sidBytes = 0, domainChars = 0;
                SID_NAME_USE use;
                LookupAccountNameW(nullptr, name, nullptr, &sidBytes, nullptr, &domainChars, &use);
                DWORD error = GetLastError();
                if (error == ERROR_NONE_MAPPED) return ERROR_SUCCESS;
                if (error != ERROR_INSUFFICIENT_BUFFER) return error;
                std::vector<BYTE> sid(sidBytes);
                std::vector<wchar_t> domain(domainChars);
                if (!LookupAccountNameW(nullptr, name, sid.data(), &sidBytes,
                    domain.data(), &domainChars, &use)) return GetLastError();
                HANDLE token = nullptr;
                if (!OpenProcessToken(GetCurrentProcess(), READ_CONTROL | WRITE_DAC, &token))
                    return GetLastError();
                error = GrantQuery(token, sid.data(), TOKEN_QUERY);
                CloseHandle(token);
                if (error != ERROR_SUCCESS) return error;
                return GrantQuery(GetCurrentProcess(), sid.data(), PROCESS_QUERY_LIMITED_INFORMATION);
            }

            bool HasFirewallControl() {
                BOOL bIsAdmin = FALSE;
                BOOL bIsNetConfigOp = FALSE;

                SID_IDENTIFIER_AUTHORITY NtAuthority = SECURITY_NT_AUTHORITY;
                PSID pAdminGroup = NULL;
                PSID pNetConfigGroup = NULL;

                // 1. 관리자 그룹 (Administrators: S-1-5-32-544) 체크
                if (AllocateAndInitializeSid(
                    &NtAuthority, 2, SECURITY_BUILTIN_DOMAIN_RID,
                    DOMAIN_ALIAS_RID_ADMINS,
                    0, 0, 0, 0, 0, 0, &pAdminGroup))
                {
                    CheckTokenMembership(NULL, pAdminGroup, &bIsAdmin);
                    FreeSid(pAdminGroup);
                }

                // 2. 네트워크 구성 연산자 그룹 (Network Configuration Operators: S-1-5-32-556) 체크
                if (AllocateAndInitializeSid(
                    &NtAuthority, 2, SECURITY_BUILTIN_DOMAIN_RID,
                    DOMAIN_ALIAS_RID_NETWORK_CONFIGURATION_OPS,
                    0, 0, 0, 0, 0, 0, &pNetConfigGroup))
                {
                    CheckTokenMembership(NULL, pNetConfigGroup, &bIsNetConfigOp);
                    FreeSid(pNetConfigGroup);
                }

                // 둘 중 하나의 권한이라도 가지고 있다면 true 반환
                return (bIsAdmin == TRUE) || (bIsNetConfigOp == TRUE);
            }
        }
    }
}
