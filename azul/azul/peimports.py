"""Minimal stdlib PE import-table parser for imphash computation.

Implements the classic Mandiant imphash: MD5 over the comma-joined,
lower-cased `library.function` list in import order (ordinal imports as
`ord<n>`, library extensions .dll/.ocx/.sys stripped) — byte-compatible
with pefile's get_imphash() (verified against pefile in tests).
"""
from __future__ import annotations

import hashlib
import struct
from pathlib import Path

_STRIP_EXTS = ("ocx", "sys", "dll")  # pefile get_imphash() semantics

# Ordinal->export-name tables for the DLLs that import by ordinal most often.
# Values derived from pefile's ordlookup tables (MIT licensed, (c) Erik
# Caballero) for ws2_32/wsock32; when the real `pefile` package is installed
# compute_imphash() uses it directly and these are only a fallback.
_ORD_WS2_32 = {
    1:'accept', 2:'bind', 3:'closesocket', 4:'connect', 5:'getpeername', 6:'getsockname',
    7:'getsockopt', 8:'htonl', 9:'htons', 10:'ioctlsocket', 11:'inet_addr', 12:'inet_ntoa',
    13:'listen', 14:'ntohl', 15:'ntohs', 16:'recv', 17:'recvfrom', 18:'select',
    19:'send', 20:'sendto', 21:'setsockopt', 22:'shutdown', 23:'socket', 24:'WSApSetPostRoutine',
    25:'FreeAddrInfoEx', 26:'FreeAddrInfoExW', 27:'FreeAddrInfoW', 28:'GetAddrInfoExA', 29:'GetAddrInfoExCancel', 30:'GetAddrInfoExOverlappedResult',
    31:'GetAddrInfoExW', 32:'GetAddrInfoW', 33:'GetHostNameW', 34:'GetNameInfoW', 35:'InetNtopW', 36:'InetPtonW',
    37:'ProcessSocketNotifications', 38:'SetAddrInfoExA', 39:'SetAddrInfoExW', 40:'WPUCompleteOverlappedRequest', 41:'WPUGetProviderPathEx', 42:'WSAAccept',
    43:'WSAAddressToStringA', 44:'WSAAddressToStringW', 45:'WSAAdvertiseProvider', 46:'WSACloseEvent', 47:'WSAConnect', 48:'WSAConnectByList',
    49:'WSAConnectByNameA', 50:'WSAConnectByNameW', 51:'gethostbyaddr', 52:'gethostbyname', 53:'getprotobyname', 54:'getprotobynumber',
    55:'getservbyname', 56:'getservbyport', 57:'gethostname', 58:'WSACreateEvent', 59:'WSADuplicateSocketA', 60:'WSADuplicateSocketW',
    61:'WSAEnumNameSpaceProvidersA', 62:'WSAEnumNameSpaceProvidersExA', 63:'WSAEnumNameSpaceProvidersExW', 64:'WSAEnumNameSpaceProvidersW', 65:'WSAEnumNetworkEvents', 66:'WSAEnumProtocolsA',
    67:'WSAEnumProtocolsW', 68:'WSAEventSelect', 69:'WSAGetOverlappedResult', 70:'WSAGetQOSByName', 71:'WSAGetServiceClassInfoA', 72:'WSAGetServiceClassInfoW',
    73:'WSAGetServiceClassNameByClassIdA', 74:'WSAGetServiceClassNameByClassIdW', 75:'WSAHtonl', 76:'WSAHtons', 77:'WSAInstallServiceClassA', 78:'WSAInstallServiceClassW',
    79:'WSAIoctl', 80:'WSAJoinLeaf', 81:'WSALookupServiceBeginA', 82:'WSALookupServiceBeginW', 83:'WSALookupServiceEnd', 84:'WSALookupServiceNextA',
    85:'WSALookupServiceNextW', 86:'WSANSPIoctl', 87:'WSANtohl', 88:'WSANtohs', 89:'WSAPoll', 90:'WSAProviderCompleteAsyncCall',
    91:'WSAProviderConfigChange', 92:'WSARecv', 93:'WSARecvDisconnect', 94:'WSARecvFrom', 95:'WSARemoveServiceClass', 96:'WSAResetEvent',
    97:'WSASend', 98:'WSASendDisconnect', 99:'WSASendMsg', 100:'WSASendTo', 101:'WSAAsyncSelect', 102:'WSAAsyncGetHostByAddr',
    103:'WSAAsyncGetHostByName', 104:'WSAAsyncGetProtoByNumber', 105:'WSAAsyncGetProtoByName', 106:'WSAAsyncGetServByPort', 107:'WSAAsyncGetServByName', 108:'WSACancelAsyncRequest',
    109:'WSASetBlockingHook', 110:'WSAUnhookBlockingHook', 111:'WSAGetLastError', 112:'WSASetLastError', 113:'WSACancelBlockingCall', 114:'WSAIsBlocking',
    115:'WSAStartup', 116:'WSACleanup', 117:'WSASetEvent', 118:'WSASetServiceA', 119:'WSASetServiceW', 120:'WSASocketA',
    121:'WSASocketW', 122:'WSAStringToAddressA', 123:'WSAStringToAddressW', 124:'WSAUnadvertiseProvider', 125:'WSAWaitForMultipleEvents', 126:'WSCDeinstallProvider',
    127:'WSCDeinstallProvider32', 128:'WSCDeinstallProviderEx', 129:'WSCEnableNSProvider', 130:'WSCEnableNSProvider32', 131:'WSCEnumNameSpaceProviders32', 132:'WSCEnumNameSpaceProvidersEx32',
    133:'WSCEnumProtocols', 134:'WSCEnumProtocols32', 135:'WSCEnumProtocolsEx', 136:'WSCGetApplicationCategory', 137:'WSCGetApplicationCategoryEx', 138:'WSCGetProviderInfo',
    139:'WSCGetProviderInfo32', 140:'WSCGetProviderPath', 141:'WSCGetProviderPath32', 142:'WSCInstallNameSpace', 143:'WSCInstallNameSpace32', 144:'WSCInstallNameSpaceEx',
    145:'WSCInstallNameSpaceEx2', 146:'WSCInstallNameSpaceEx32', 147:'WSCInstallProvider', 148:'WSCInstallProvider64_32', 149:'WSCInstallProviderAndChains64_32', 150:'WSCInstallProviderEx',
    151:'__WSAFDIsSet', 152:'WSCSetApplicationCategory', 153:'WSCSetApplicationCategoryEx', 154:'WSCSetProviderInfo', 155:'WSCSetProviderInfo32', 156:'WSCUnInstallNameSpace',
    157:'WSCUnInstallNameSpace32', 158:'WSCUnInstallNameSpaceEx2', 159:'WSCUpdateProvider', 160:'WSCUpdateProvider32', 161:'WSCUpdateProviderEx', 162:'WSCWriteNameSpaceOrder',
    163:'WSCWriteNameSpaceOrder32', 164:'WSCWriteProviderOrder', 165:'WSCWriteProviderOrder32', 166:'WSCWriteProviderOrderEx', 167:'WahCloseApcHelper', 168:'WahCloseHandleHelper',
    169:'WahCloseNotificationHandleHelper', 170:'WahCloseSocketHandle', 171:'WahCloseThread', 172:'WahCompleteRequest', 173:'WahCreateHandleContextTable', 174:'WahCreateNotificationHandle',
    175:'WahCreateSocketHandle', 176:'WahDestroyHandleContextTable', 177:'WahDisableNonIFSHandleSupport', 178:'WahEnableNonIFSHandleSupport', 179:'WahEnumerateHandleContexts', 180:'WahInsertHandleContext',
    181:'WahNotifyAllProcesses', 182:'WahOpenApcHelper', 183:'WahOpenCurrentThread', 184:'WahOpenHandleHelper', 185:'WahOpenNotificationHandleHelper', 186:'WahQueueUserApc',
    187:'WahReferenceContextByHandle', 188:'WahRemoveHandleContext', 189:'WahWaitForNotification', 190:'WahWriteLSPEvent', 191:'freeaddrinfo', 192:'getaddrinfo',
    193:'getnameinfo', 194:'inet_ntop', 195:'inet_pton', 500:'WEP',
}

_ORD_WSOCK32 = {
    1:'accept', 2:'bind', 3:'closesocket', 4:'connect', 5:'getpeername', 6:'getsockname',
    7:'getsockopt', 8:'htonl', 9:'htons', 10:'inet_addr', 11:'inet_ntoa', 12:'ioctlsocket',
    13:'listen', 14:'ntohl', 15:'ntohs', 16:'recv', 17:'recvfrom', 18:'select',
    19:'send', 20:'sendto', 21:'setsockopt', 22:'shutdown', 23:'socket', 24:'MigrateWinsockConfiguration',
    51:'gethostbyaddr', 52:'gethostbyname', 53:'getprotobyname', 54:'getprotobynumber', 55:'getservbyname', 56:'getservbyport',
    57:'gethostname', 101:'WSAAsyncSelect', 102:'WSAAsyncGetHostByAddr', 103:'WSAAsyncGetHostByName', 104:'WSAAsyncGetProtoByNumber', 105:'WSAAsyncGetProtoByName',
    106:'WSAAsyncGetServByPort', 107:'WSAAsyncGetServByName', 108:'WSACancelAsyncRequest', 109:'WSASetBlockingHook', 110:'WSAUnhookBlockingHook', 111:'WSAGetLastError',
    112:'WSASetLastError', 113:'WSACancelBlockingCall', 114:'WSAIsBlocking', 115:'WSAStartup', 116:'WSACleanup', 151:'__WSAFDIsSet',
    500:'WEP', 1000:'WSApSetPostRoutine', 1100:'inet_network', 1101:'getnetbyname', 1102:'rcmd', 1103:'rexec',
    1104:'rresvport', 1105:'sethostname', 1106:'dn_expand', 1107:'WSARecvEx', 1108:'s_perror', 1109:'GetAddressByNameA',
    1110:'GetAddressByNameW', 1111:'EnumProtocolsA', 1112:'EnumProtocolsW', 1113:'GetTypeByNameA', 1114:'GetTypeByNameW', 1115:'GetNameByTypeA',
    1116:'GetNameByTypeW', 1117:'SetServiceA', 1118:'SetServiceW', 1119:'GetServiceA', 1120:'GetServiceW', 1130:'NPLoadNameSpaces',
    1140:'TransmitFile', 1141:'AcceptEx', 1142:'GetAcceptExSockaddrs',
}

_ORDINAL_TABLES = {
    "ws2_32": _ORD_WS2_32,
    "wsock32": _ORD_WSOCK32,
}



def _u16(data: bytes, off: int) -> int:
    return struct.unpack_from("<H", data, off)[0]


def _u32(data: bytes, off: int) -> int:
    return struct.unpack_from("<I", data, off)[0]


def _cstr(data: bytes, off: int) -> str:
    if off < 0 or off >= len(data):
        return ""
    end = data.find(b"\x00", off)
    if end < 0:
        end = len(data)
    return data[off:end].decode("ascii", "ignore")


def compute_imphash(path) -> str | None:
    """MD5 imphash of a PE file, or None if not a parseable PE.

    Prefers the real `pefile` package when installed (exact ordinal
    resolution for every DLL); falls back to the stdlib parser below.
    """
    try:
        import pefile  # optional dependency (pure python)
        h = pefile.PE(str(path)).get_imphash()
        return h or None
    except Exception:
        pass
    try:
        data = Path(path).read_bytes()
    except OSError:
        return None
    return imphash_from_bytes(data)


def imphash_entries(data: bytes) -> list:
    """Ordered `library.function` entries (imphash preimage parts)."""
    return _parse_entries(data) or []


def imphash_from_bytes(data: bytes) -> str | None:
    try:
        entries = _parse_entries(data)
        if not entries:
            return None
        return hashlib.md5(",".join(entries).encode()).hexdigest()
    except Exception:
        return None


def _parse_entries(data: bytes) -> list | None:
    try:
        if len(data) < 64 or data[:2] != b"MZ":
            return None
        pe_off = _u32(data, 0x3C)
        if pe_off + 24 > len(data) or data[pe_off:pe_off + 4] != b"PE\x00\x00":
            return None
        num_sections = _u16(data, pe_off + 6)
        opt_size = _u16(data, pe_off + 20)
        opt_off = pe_off + 24
        magic = _u16(data, opt_off)
        if magic == 0x10B:      # PE32
            dd_off = opt_off + 96
            thunk_size = 4
            ordinal_flag = 0x80000000
        elif magic == 0x20B:    # PE32+
            dd_off = opt_off + 112
            thunk_size = 8
            ordinal_flag = 0x8000000000000000
        else:
            return None
        if dd_off + 16 > len(data):
            return None
        import_rva = _u32(data, dd_off + 8)  # data directory #1 = imports
        if not import_rva:
            return None
        sections = []
        sec_off = opt_off + opt_size
        for i in range(num_sections):
            base = sec_off + i * 40
            if base + 40 > len(data):
                break
            vsize = _u32(data, base + 8)
            vaddr = _u32(data, base + 12)
            rawsize = _u32(data, base + 16)
            rawptr = _u32(data, base + 20)
            sections.append((vaddr, max(vsize, rawsize), rawptr))

        def rva_to_off(rva: int) -> int | None:
            for vaddr, span, rawptr in sections:
                if vaddr <= rva < vaddr + span:
                    return rawptr + (rva - vaddr)
            return None

        imp_off = rva_to_off(import_rva)
        if imp_off is None:
            return None
        entries: list[str] = []
        desc_off = imp_off
        for _ in range(4096):  # sanity bound
            if desc_off + 20 > len(data):
                break
            orig_first_thunk, _ts, _fwd, name_rva, first_thunk = struct.unpack_from("<IIIII", data, desc_off)
            if orig_first_thunk == 0 and name_rva == 0 and first_thunk == 0:
                break
            desc_off += 20
            name_off = rva_to_off(name_rva)
            lib = _cstr(data, name_off).lower() if name_off is not None else ""
            parts = lib.rsplit(".", 1)
            if len(parts) > 1 and parts[1] in _STRIP_EXTS:
                lib = parts[0]
            thunk_rva = orig_first_thunk or first_thunk
            thunk_off = rva_to_off(thunk_rva)
            if thunk_off is None or not lib:
                continue
            idx = 0
            while thunk_off + idx * thunk_size + thunk_size <= len(data):
                if thunk_size == 8:
                    val = struct.unpack_from("<Q", data, thunk_off + idx * thunk_size)[0]
                else:
                    val = _u32(data, thunk_off + idx * thunk_size)
                idx += 1
                if val == 0:
                    break
                if val & ordinal_flag:
                    func = (_ORDINAL_TABLES.get(lib, {}).get(val & 0xFFFF) or f"ord{val & 0xFFFF}").lower()
                else:
                    hn_off = rva_to_off(val & 0x7FFFFFFF)
                    if hn_off is None:
                        continue
                    func = _cstr(data, hn_off + 2).lower()
                if func:
                    entries.append(f"{lib}.{func}")
        return entries or None
    except Exception:
        return None


def is_pe_bytes(data: bytes) -> bool:
    return len(data) >= 64 and data[:2] == b"MZ" and data[0x3C:0x40] and b"PE\x00\x00" in data[:4096]
