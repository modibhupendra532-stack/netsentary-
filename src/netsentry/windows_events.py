"""Local, read-only Windows Event Log access using named, narrowly selected event fields."""

import ctypes as ct
import sys
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Iterator

CHANNELS = {
    "security": ("Security", "Microsoft-Windows-Security-Auditing", {
        4624:"logon", 4625:"failed_logon", 4634:"logoff", 4648:"explicit_logon",
        4657:"registry_change", 4663:"object_access", 4672:"privileged_logon", 4673:"privilege_use",
        4688:"process_start", 4697:"service_installed", 4698:"task_created", 4719:"audit_policy",
        4732:"local_group_add", 4733:"local_group_remove"}),
    "system": ("System", "Service Control Manager",
               {7040:"service_start_mode", 7045:"service_installed", 7036:"service_transition"}),
    "session": ("Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
                "Microsoft-Windows-TerminalServices-LocalSessionManager",
                {21:"session_logon",23:"session_logoff",24:"session_disconnect",25:"session_reconnect"}),
    "defender": ("Microsoft-Windows-Windows Defender/Operational","Microsoft-Windows-Windows Defender",
                 {1116:"threat_detected",1117:"threat_action",1121:"attack_surface_block",
                  1123:"controlled_folder_block",5001:"protection_disabled",
                  5007:"protection_setting"}),
    "sysmon": ("Microsoft-Windows-Sysmon/Operational","Microsoft-Windows-Sysmon", {
        1:"process_start",3:"network_connect",6:"driver_load",11:"file_create",
        12:"registry_object",13:"registry_set",14:"registry_rename",16:"sysmon_configuration",
        23:"file_delete",26:"file_delete"}),
}

# No command lines, account names, rule text, registry values, rendered messages or event XML.
BASE = ("Event/System/EventRecordID", "Event/System/TimeCreated/@SystemTime", "Event/System/EventID")
EXTRA = {
    "security": ("SubjectLogonId","TargetLogonId","LogonType","IpAddress","ProcessId","NewProcessId",
                 "NewProcessName","ParentProcessName","ObjectName","ObjectType","TargetSid","AccessMask",
                 "TargetUserName","TargetDomainName","SubjectUserName","SubjectDomainName"),
    "sysmon": ("ProcessId","Image","ParentImage","DestinationIp","TargetFilename","TargetObject","User"),
    "system": (), "defender": (), "session": ("SessionID","User"),
}


@dataclass(frozen=True)
class Entry:
    """Transient selected fields. Never serialize this structure or log its representation."""
    record: int
    at: int
    code: int
    fields: dict = field(default_factory=dict, repr=False)


@dataclass
class Page:
    """A bounded forward page up to a stable channel watermark."""
    entries: list[Entry]
    cursor: int
    reset: bool = False
    backlog: bool = False


class _Value(ct.Structure):
    _fields_ = [("value",ct.c_uint64),("count",ct.c_uint32),("kind",ct.c_uint32)]

    def read(self) -> int | str | None:
        """Decode only supported scalar types inside the lifetime of the render buffer."""
        if self.kind == 1 and self.value:
            return ct.wstring_at(self.value)
        if self.kind in (4,6,8,20):
            return self.value & {4:0xff,6:0xffff,8:0xffffffff,20:0xffffffff}[self.kind]
        if self.kind in (10,21):
            return int(self.value)
        if self.kind == 17:
            return (self.value-116444736000000000)//10000
        if self.kind == 18 and self.value:
            y,m,_,d,h,mi,s,ms = (ct.c_uint16*8).from_address(self.value)
            return int(datetime(y,m,d,h,mi,s,tzinfo=timezone.utc).timestamp())*1000+ms
        return None


def error_status(exc: OSError) -> str:
    """Expose only non-sensitive capability categories."""
    return {5:"access_denied", 1314:"access_denied", 15007:"not_installed",
            2:"not_installed", 50:"unsupported", 15011:"stale_query"}.get(
                getattr(exc, "winerror", None) or exc.errno, "read_error")


class Reader:
    """Use the native Windows API without an agent service, shell or event log changes."""

    def __init__(self) -> None:
        if sys.platform != "win32":
            raise OSError(50, "Windows Event Log unavailable")
        api = ct.WinDLL("wevtapi.dll", use_last_error=True)
        ptr, word, string = ct.c_void_p, ct.c_uint32, ct.c_wchar_p
        self.query = api.EvtQuery
        self.query.argtypes, self.query.restype = [ptr,string,string,word],ptr
        self.next = api.EvtNext
        self.next.argtypes = [ptr,word,ct.POINTER(ptr),word,word,ct.POINTER(word)]
        self.context = api.EvtCreateRenderContext
        self.context.argtypes, self.context.restype = [word,ct.POINTER(string),word],ptr
        self.render = api.EvtRender
        self.render.argtypes = [ptr,ptr,word,word,ptr,ct.POINTER(word),ct.POINTER(word)]
        self.close = api.EvtClose
        self.close.argtypes = [ptr]

    @contextmanager
    def _handle(self, handle: int) -> Iterator[int]:
        if not handle:
            raise ct.WinError(ct.get_last_error())
        try:
            yield handle
        finally:
            self.close(handle)

    def _values(self, context: int, handle: int, count: int) -> list:
        size, used, n = 4096, ct.c_uint32(), ct.c_uint32()
        for _ in range(2):
            buffer = ct.create_string_buffer(size)
            if self.render(context,handle,0,size,buffer,ct.byref(used),ct.byref(n)):
                if n.value != count or used.value < count*ct.sizeof(_Value):
                    raise ValueError("Unexpected event field count")
                return [v.read() for v in (_Value*count).from_buffer(buffer)]
            error = ct.get_last_error()
            if error != 122 or used.value > 262144:
                raise ct.WinError(error)
            size = used.value
        raise ValueError("Unable to render selected event fields")

    def _read(self, source: str, expression: str, limit: int, *, latest: bool = False) -> list[Entry]:
        fields = () if latest else EXTRA[source]
        paths = list(BASE)
        for name in fields:
            paths.append(f"Event/UserData/EventXML/{name}" if source == "session"
                         else f"Event/EventData/Data[@Name='{name}']")
        selectors = (ct.c_wchar_p*len(paths))(*paths)
        rows = []
        channel = CHANNELS[source][0]
        with self._handle(self.query(None,channel,expression,1 | (512 if latest else 256))) as result:
            with self._handle(self.context(len(paths),selectors,0)) as context:
                while len(rows)<limit:
                    handle, returned = ct.c_void_p(), ct.c_uint32()
                    if not self.next(result,1,ct.byref(handle),2000,0,ct.byref(returned)):
                        err = ct.get_last_error()
                        if err == 259:
                            break
                        raise ct.WinError(err)
                    with self._handle(handle.value) as item:
                        record, at, code, *values = self._values(context,item,len(paths))
                        if not all(type(v) is int and v>0 for v in (record,at)) or type(code) is not int:
                            raise ValueError("Invalid Windows event header")
                        rows.append(Entry(record,at,code,dict(zip(fields,values))))
        return rows

    def page(self, source: str, cursor: int, limit: int = 256, lookback_hours: int = 24) -> Page:
        """Resume by record ID. Ignore the bootstrap time limit after a checkpoint."""
        if not 1 <= limit <= 2048 or not 1 <= lookback_hours <= 720 or type(cursor) is not int or cursor<0:
            raise ValueError("Invalid page parameters")
        tail = self._read(source,"*",1,latest=True)
        if not tail:
            return Page([],0,reset=cursor>0)
        end = tail[0].record
        if cursor == end:
            return Page([],end)
        reset = end < cursor
        _, provider, mapping = CHANNELS[source]
        types = " or ".join(f"EventID={code}" for code in mapping)
        since = (f"EventRecordID>{cursor}" if cursor and not reset
                 else f"TimeCreated[timediff(@SystemTime)<={lookback_hours*3600000}]")
        query = f"*[System[Provider[@Name='{provider}'] and ({types}) and {since} and EventRecordID<={end}]]"
        entries = self._read(source,query,limit+1)
        more = len(entries)>limit
        return Page(entries[:limit],entries[limit-1].record if more else end,reset,more)
