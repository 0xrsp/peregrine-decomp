// Emulator sandbox target (tests/fixtures/emu_sandbox.cmake, tests/test_emu_sandbox.cpp): HTTP downloads through
// wininet and winhttp against the sandbox's fake network (DLL-boundary stubs answer with the canned reply). Exit 23.
#include <windows.h>
#include <wininet.h>
#include <winhttp.h>
#include <stdio.h>

int main(void) {
    int ok = 1;
    HINTERNET in = InternetOpenW(L"EmuAgent/1.0", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
    HINTERNET url = in ? InternetOpenUrlW(in, L"http://dl.example.com/payload.bin", NULL, 0, INTERNET_FLAG_RELOAD, 0) : NULL;
    char buf[256];
    DWORD got = 0, total = 0;
    while (url && InternetReadFile(url, buf + total, (DWORD)(sizeof(buf) - 1 - total), &got) && got) total += got;
    buf[total] = 0;
    if (url) InternetCloseHandle(url);
    if (in) InternetCloseHandle(in);
    printf("wininet %s %lu: %.20s\n", url ? "ok" : "failed", total, buf);
    ok &= url && total > 0;

    HINTERNET ses = WinHttpOpen(L"EmuAgent/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    HINTERNET con = ses ? WinHttpConnect(ses, L"api.example.org", 443, 0) : NULL;
    HINTERNET req = con ? WinHttpOpenRequest(con, L"POST", L"/v1/report", NULL, NULL, NULL, WINHTTP_FLAG_SECURE) : NULL;
    static const char body[] = "host=DESKTOP-PG01";
    BOOL sent = req && WinHttpSendRequest(req, NULL, 0, (void*)body, sizeof(body) - 1, sizeof(body) - 1, 0);
    BOOL recvd = sent && WinHttpReceiveResponse(req, NULL);
    DWORD status = 0, ssize = sizeof(status);
    if (recvd)
        WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, NULL, &status, &ssize, NULL);
    DWORD avail = 0, rd = 0;
    char data[128] = "";
    if (recvd && WinHttpQueryDataAvailable(req, &avail) && avail) {
        WinHttpReadData(req, data, avail < sizeof(data) - 1 ? avail : sizeof(data) - 1, &rd);
        data[rd] = 0;
    }
    if (req) WinHttpCloseHandle(req);
    if (con) WinHttpCloseHandle(con);
    if (ses) WinHttpCloseHandle(ses);
    printf("winhttp %s status %lu read %lu\n", recvd ? "ok" : "failed", status, rd);
    ok &= recvd && status == 200 && rd > 0;
    return ok ? 23 : 1;
}
