// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::inet_iproute::format_ipv6;
use rustbox_core::scols_filter::{Filter, ScolsCell, ScolsDataType};
use rustbox_core::util_linux::{
    format_ul_try_help, format_ul_version, linux_major, linux_makedev, linux_minor,
    lsfd_file_type_bits, scols_column_width,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const SPECS: [OptSpec<'static>; 20] = [
    OptSpec { long: "threads", short: Some(b'l'), arg_kind: OptArgKind::None, val: b'l' as i32 },
    OptSpec { long: "json", short: Some(b'J'), arg_kind: OptArgKind::None, val: b'J' as i32 },
    OptSpec { long: "noheadings", short: Some(b'n'), arg_kind: OptArgKind::None, val: b'n' as i32 },
    OptSpec { long: "output", short: Some(b'o'), arg_kind: OptArgKind::Required, val: b'o' as i32 },
    OptSpec { long: "raw", short: Some(b'r'), arg_kind: OptArgKind::None, val: b'r' as i32 },
    OptSpec { long: "notruncate", short: Some(b'u'), arg_kind: OptArgKind::None, val: b'u' as i32 },
    OptSpec { long: "pid", short: Some(b'p'), arg_kind: OptArgKind::Required, val: b'p' as i32 },
    OptSpec { long: "inet", short: Some(b'i'), arg_kind: OptArgKind::Optional, val: b'i' as i32 },
    OptSpec { long: "filter", short: Some(b'Q'), arg_kind: OptArgKind::Required, val: b'Q' as i32 },
    OptSpec { long: "debug-filter", short: None, arg_kind: OptArgKind::None, val: 256 },
    OptSpec { long: "counter", short: Some(b'C'), arg_kind: OptArgKind::Required, val: b'C' as i32 },
    OptSpec { long: "dump-counters", short: None, arg_kind: OptArgKind::None, val: 257 },
    OptSpec { long: "hyperlink", short: None, arg_kind: OptArgKind::Optional, val: 258 },
    OptSpec { long: "summary", short: None, arg_kind: OptArgKind::Optional, val: 259 },
    OptSpec { long: "_drop-privilege", short: None, arg_kind: OptArgKind::None, val: 260 },
    OptSpec { long: "output-all", short: Some(b'O'), arg_kind: OptArgKind::None, val: b'O' as i32 },
    OptSpec { long: "list-columns", short: Some(b'H'), arg_kind: OptArgKind::None, val: b'H' as i32 },
    OptSpec { long: "", short: Some(b's'), arg_kind: OptArgKind::None, val: b's' as i32 },
    OptSpec { long: "", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
    OptSpec { long: "", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
];

const LIST_COLUMNS_TEXT: &[u8] = b"        AINODECLASS <string>  class of anonymous inode
              ASSOC <string>  association between file and process
             BLKDRV <string>  block device driver name resolved by /proc/devices
         BPF-MAP.ID <integer> bpf map id associated with the fd
       BPF-MAP.TYPE <string>  bpf map type (decoded)
   BPF-MAP.TYPE.RAW <integer> bpf map type (raw)
           BPF.NAME <string>  bpf object name
        BPF-PROG.ID <integer> bpf program id associated with the fd
       BPF-PROG.TAG <string>  bpf program tag
      BPF-PROG.TYPE <string>  bpf program type (decoded)
  BPF-PROG.TYPE.RAW <integer> bpf program type (raw)
             CHRDRV <string>  character device driver name resolved by /proc/devices
            COMMAND <string>  command of the process opening the file
            DELETED <boolean> reachability from the file system
                DEV <string>  ID of device containing file
            DEVTYPE <string>  device type (blk, char, or nodev)
          ENDPOINTS <string>  IPC endpoints information communicated with the fd
         EVENTFD.ID <integer> eventfd ID
     EVENTPOLL.TFDS <string>  file descriptors targeted by the eventpoll file
                 FD <integer> file descriptor for the file
              FLAGS <string>  flags specified when opening the file
               FUID <integer> user ID number of the file's owner
         INET.LADDR <string>  local IP address
         INET.RADDR <string>  remote IP address
        INET6.LADDR <string>  local IPv6 address
        INET6.RADDR <string>  remote IPv6 address
              INODE <integer> inode number
     INOTIFY.INODES <string>  list of monitoring inodes (cooked)
 INOTIFY.INODES.RAW <string>  list of monitoring inodes (raw, don't decode devices)
              KNAME <string>  name of the file (raw)
            KTHREAD <boolean> opened by a kernel thread
            MAJ:MIN <string>  device ID for special, or ID of device containing file
             MAPLEN <integer> length of file mapping (in page)
            MISCDEV <string>  misc character device name resolved by /proc/misc
              MNTID <integer> mount id
               MODE <string>  access mode (rwx)
               NAME <string>  name of the file (cooked)
     NETLINK.GROUPS <integer> netlink multicast groups
      NETLINK.LPORT <integer> netlink local port id
   NETLINK.PROTOCOL <string>  netlink protocol
              NLINK <integer> link count
            NS.NAME <string>  name of the namespace (NS.TYPE:[INODE])
            NS.TYPE <string>  type of the namespace
              OWNER <string>  owner of the file
       PACKET.IFACE <string>  net interface associated with the packet socket
    PACKET.PROTOCOL <string>  L2 protocol name associated with the packet socket (decoded)
PACKET.PROTOCOL.RAW <integer> L2 protocol number associated with the packet socket (raw)
          PARTITION <string>  block device name resolved by /proc/partition
                PID <integer> PID of the process opening the file
         PIDFD.COMM <string>  command of the process targeted by the pidfd
        PIDFD.NSPID <string>  NSpid field in fdinfo of the pidfd
          PIDFD.PID <integer> PID of the process targeted by the pidfd
            PING.ID <integer> ICMP echo request ID
                POS <integer> file position
     PTMX.TTY-INDEX <integer> tty index of the counterpart
       RAW.PROTOCOL <string>  protocol name of the raw socket (decoded)
   RAW.PROTOCOL.RAW <integer> protocol number of the raw socket (raw)
               RDEV <string>  device ID (if special file)
      SIGNALFD.MASK <string>  masked signals
               SIZE <integer> file size
     SOCK.LISTENING <boolean> listening socket
         SOCK.NETNS <integer> inode identifying network namespace where the socket belongs
     SOCK.PROTONAME <string>  protocol name
      SOCK.SHUTDOWN <string>  shutdown state of socket ([-r?][-w?])
         SOCK.STATE <string>  state of socket
          SOCK.TYPE <string>  type of socket
             SOURCE <string>  file system, partition, or device containing file
             STTYPE <string>  file type (raw)
          TCP.LADDR <string>  local TCP address (INET address:TCP port)
          TCP.RADDR <string>  remote TCP address (INET address:TCP port)
          TCP.LPORT <integer> local TCP port
          TCP.RPORT <integer> remote TCP port
                TID <integer> thread ID of the process opening the file
    TIMERFD.CLOCKID <string>  clockid
   TIMERFD.INTERVAL <float>   interval
  TIMERFD.REMAINING <float>   remaining time
       TUN.DEVNETNS <integer> inode identifying network namespace where the device belongs
          TUN.IFACE <string>  network interface behind the tun device
               TYPE <string>  file type (cooked)
          UDP.LADDR <string>  local UDP address (INET address:UDP port)
          UDP.RADDR <string>  remote UDP address (INET address:UDP port)
          UDP.LPORT <integer> local UDP port
          UDP.RPORT <integer> remote UDP port
      UDPLITE.LADDR <string>  local UDPLite address (INET address:UDPLite port)
      UDPLITE.RADDR <string>  remote UDPLite address (INET address:UDPLite port)
      UDPLITE.LPORT <integer> local UDPLite port
      UDPLITE.RPORT <integer> remote UDPLite port
                UID <integer> user ID number of the process
         UNIX.IPEER <integer> inode number for the peer of the UNIX domain socket
          UNIX.PATH <string>  filesystem pathname for UNIX domain socket
               USER <string>  user of the process
        VSOCK.LADDR <string>  local VSOCK address (CID:PORT)
        VSOCK.RADDR <string>  remote VSOCK address (CID:PORT)
         VSOCK.LCID <integer> local VSOCK context identifier
         VSOCK.RCID <integer> remote VSOCK context identifier
        VSOCK.LPORT <integer> local VSOCK port
        VSOCK.RPORT <integer> remote VSOCK port
              XMODE <string>  extended version of MODE (rwxD[Ll]m)
";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum JsonType {
    String,
    Number,
    Float,
    Boolean,
    ArrayString,
    ArrayNumber,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
enum ColId {
    Ainodeclass = 0,
    Assoc,
    Blkdrv,
    BpfMapId,
    BpfMapType,
    BpfMapTypeRaw,
    BpfName,
    BpfProgId,
    BpfProgTag,
    BpfProgType,
    BpfProgTypeRaw,
    Chrdrv,
    Command,
    Deleted,
    Dev,
    Devtype,
    Endpoints,
    EventfdId,
    EventpollTfds,
    Fd,
    Flags,
    Fuid,
    InetLaddr,
    InetRaddr,
    Inet6Laddr,
    Inet6Raddr,
    Inode,
    InotifyInodes,
    InotifyInodesRaw,
    Kname,
    Kthread,
    MajMin,
    Maplen,
    Miscdev,
    Mntid,
    Mode,
    Name,
    NetlinkGroups,
    NetlinkLport,
    NetlinkProtocol,
    Nlink,
    NsName,
    NsType,
    Owner,
    PacketIface,
    PacketProtocol,
    PacketProtocolRaw,
    Partition,
    Pid,
    PidfdComm,
    PidfdNspid,
    PidfdPid,
    PingId,
    Pos,
    PtmxTtyIndex,
    RawProtocol,
    RawProtocolRaw,
    Rdev,
    SignalfdMask,
    Size,
    SockListening,
    SockNetns,
    SockProtoname,
    SockShutdown,
    SockState,
    SockType,
    Source,
    Sttype,
    TcpLaddr,
    TcpRaddr,
    TcpLport,
    TcpRport,
    Tid,
    TimerfdClockid,
    TimerfdInterval,
    TimerfdRemaining,
    TunDevnetns,
    TunIface,
    Type,
    UdpLaddr,
    UdpRaddr,
    UdpLport,
    UdpRport,
    UdpliteLaddr,
    UdpliteRaddr,
    UdpliteLport,
    UdpliteRport,
    Uid,
    UnixIpeer,
    UnixPath,
    User,
    VsockLaddr,
    VsockRaddr,
    VsockLcid,
    VsockRcid,
    VsockLport,
    VsockRport,
    Xmode,
}

struct ColMeta {
    id: ColId,
    name: &'static str,
    align_right: bool,
    is_wrap: bool,
    json_type: JsonType,
    hyperlink: bool,
}

impl ColMeta {
    const fn new(
        id: ColId,
        name: &'static str,
        align_right: bool,
        is_wrap: bool,
        json_type: JsonType,
        hyperlink: bool,
    ) -> Self {
        Self { id, name, align_right, is_wrap, json_type, hyperlink }
    }

    const fn filter_type(&self) -> ScolsDataType {
        match self.json_type {
            JsonType::Number => ScolsDataType::U64,
            JsonType::Float => ScolsDataType::Float,
            JsonType::Boolean => ScolsDataType::Bool,
            JsonType::String | JsonType::ArrayString | JsonType::ArrayNumber => {
                ScolsDataType::String
            }
        }
    }
}

const COL_METAS: [ColMeta; 98] = [
    ColMeta::new(ColId::Ainodeclass, "AINODECLASS", true, false, JsonType::String, false),
    ColMeta::new(ColId::Assoc, "ASSOC", true, false, JsonType::String, false),
    ColMeta::new(ColId::Blkdrv, "BLKDRV", true, false, JsonType::String, false),
    ColMeta::new(ColId::BpfMapId, "BPF-MAP.ID", true, false, JsonType::Number, false),
    ColMeta::new(ColId::BpfMapType, "BPF-MAP.TYPE", true, false, JsonType::String, false),
    ColMeta::new(ColId::BpfMapTypeRaw, "BPF-MAP.TYPE.RAW", true, false, JsonType::Number, false),
    ColMeta::new(ColId::BpfName, "BPF.NAME", true, false, JsonType::String, false),
    ColMeta::new(ColId::BpfProgId, "BPF-PROG.ID", true, false, JsonType::Number, false),
    ColMeta::new(ColId::BpfProgTag, "BPF-PROG.TAG", true, false, JsonType::String, false),
    ColMeta::new(ColId::BpfProgType, "BPF-PROG.TYPE", true, false, JsonType::String, false),
    ColMeta::new(ColId::BpfProgTypeRaw, "BPF-PROG.TYPE.RAW", true, false, JsonType::Number, false),
    ColMeta::new(ColId::Chrdrv, "CHRDRV", true, false, JsonType::String, false),
    ColMeta::new(ColId::Command, "COMMAND", false, false, JsonType::String, false),
    ColMeta::new(ColId::Deleted, "DELETED", true, false, JsonType::Boolean, false),
    ColMeta::new(ColId::Dev, "DEV", true, false, JsonType::String, false),
    ColMeta::new(ColId::Devtype, "DEVTYPE", true, false, JsonType::String, false),
    ColMeta::new(ColId::Endpoints, "ENDPOINTS", false, true, JsonType::ArrayString, false),
    ColMeta::new(ColId::EventfdId, "EVENTFD.ID", true, false, JsonType::Number, false),
    ColMeta::new(ColId::EventpollTfds, "EVENTPOLL.TFDS", false, true, JsonType::ArrayNumber, false),
    ColMeta::new(ColId::Fd, "FD", true, false, JsonType::Number, false),
    ColMeta::new(ColId::Flags, "FLAGS", true, false, JsonType::String, false),
    ColMeta::new(ColId::Fuid, "FUID", true, false, JsonType::Number, false),
    ColMeta::new(ColId::InetLaddr, "INET.LADDR", true, false, JsonType::String, false),
    ColMeta::new(ColId::InetRaddr, "INET.RADDR", true, false, JsonType::String, false),
    ColMeta::new(ColId::Inet6Laddr, "INET6.LADDR", true, false, JsonType::String, false),
    ColMeta::new(ColId::Inet6Raddr, "INET6.RADDR", true, false, JsonType::String, false),
    ColMeta::new(ColId::Inode, "INODE", true, false, JsonType::Number, false),
    ColMeta::new(ColId::InotifyInodes, "INOTIFY.INODES", false, true, JsonType::ArrayString, false),
    ColMeta::new(
        ColId::InotifyInodesRaw,
        "INOTIFY.INODES.RAW",
        false,
        true,
        JsonType::ArrayString,
        false,
    ),
    ColMeta::new(ColId::Kname, "KNAME", false, false, JsonType::String, true),
    ColMeta::new(ColId::Kthread, "KTHREAD", true, false, JsonType::Boolean, false),
    ColMeta::new(ColId::MajMin, "MAJ:MIN", true, false, JsonType::String, false),
    ColMeta::new(ColId::Maplen, "MAPLEN", true, false, JsonType::Number, false),
    ColMeta::new(ColId::Miscdev, "MISCDEV", true, false, JsonType::String, false),
    ColMeta::new(ColId::Mntid, "MNTID", true, false, JsonType::Number, false),
    ColMeta::new(ColId::Mode, "MODE", true, false, JsonType::String, false),
    ColMeta::new(ColId::Name, "NAME", false, false, JsonType::String, true),
    ColMeta::new(ColId::NetlinkGroups, "NETLINK.GROUPS", true, false, JsonType::Number, false),
    ColMeta::new(ColId::NetlinkLport, "NETLINK.LPORT", true, false, JsonType::Number, false),
    ColMeta::new(ColId::NetlinkProtocol, "NETLINK.PROTOCOL", true, false, JsonType::String, false),
    ColMeta::new(ColId::Nlink, "NLINK", true, false, JsonType::Number, false),
    ColMeta::new(ColId::NsName, "NS.NAME", true, false, JsonType::String, false),
    ColMeta::new(ColId::NsType, "NS.TYPE", true, false, JsonType::String, false),
    ColMeta::new(ColId::Owner, "OWNER", true, false, JsonType::String, false),
    ColMeta::new(ColId::PacketIface, "PACKET.IFACE", true, false, JsonType::String, false),
    ColMeta::new(ColId::PacketProtocol, "PACKET.PROTOCOL", true, false, JsonType::String, false),
    ColMeta::new(
        ColId::PacketProtocolRaw,
        "PACKET.PROTOCOL.RAW",
        true,
        false,
        JsonType::Number,
        false,
    ),
    ColMeta::new(ColId::Partition, "PARTITION", true, false, JsonType::String, false),
    ColMeta::new(ColId::Pid, "PID", true, false, JsonType::Number, false),
    ColMeta::new(ColId::PidfdComm, "PIDFD.COMM", false, false, JsonType::String, false),
    ColMeta::new(ColId::PidfdNspid, "PIDFD.NSPID", false, false, JsonType::String, false),
    ColMeta::new(ColId::PidfdPid, "PIDFD.PID", true, false, JsonType::Number, false),
    ColMeta::new(ColId::PingId, "PING.ID", true, false, JsonType::Number, false),
    ColMeta::new(ColId::Pos, "POS", true, false, JsonType::Number, false),
    ColMeta::new(ColId::PtmxTtyIndex, "PTMX.TTY-INDEX", true, false, JsonType::Number, false),
    ColMeta::new(ColId::RawProtocol, "RAW.PROTOCOL", true, false, JsonType::String, false),
    ColMeta::new(ColId::RawProtocolRaw, "RAW.PROTOCOL.RAW", true, false, JsonType::Number, false),
    ColMeta::new(ColId::Rdev, "RDEV", true, false, JsonType::String, false),
    ColMeta::new(ColId::SignalfdMask, "SIGNALFD.MASK", true, false, JsonType::String, false),
    ColMeta::new(ColId::Size, "SIZE", true, false, JsonType::Number, false),
    ColMeta::new(ColId::SockListening, "SOCK.LISTENING", true, false, JsonType::Boolean, false),
    ColMeta::new(ColId::SockNetns, "SOCK.NETNS", true, false, JsonType::Number, false),
    ColMeta::new(ColId::SockProtoname, "SOCK.PROTONAME", true, false, JsonType::String, false),
    ColMeta::new(ColId::SockShutdown, "SOCK.SHUTDOWN", true, false, JsonType::String, false),
    ColMeta::new(ColId::SockState, "SOCK.STATE", true, false, JsonType::String, false),
    ColMeta::new(ColId::SockType, "SOCK.TYPE", true, false, JsonType::String, false),
    ColMeta::new(ColId::Source, "SOURCE", true, false, JsonType::String, false),
    ColMeta::new(ColId::Sttype, "STTYPE", true, false, JsonType::String, false),
    ColMeta::new(ColId::TcpLaddr, "TCP.LADDR", true, false, JsonType::String, false),
    ColMeta::new(ColId::TcpRaddr, "TCP.RADDR", true, false, JsonType::String, false),
    ColMeta::new(ColId::TcpLport, "TCP.LPORT", true, false, JsonType::Number, false),
    ColMeta::new(ColId::TcpRport, "TCP.RPORT", true, false, JsonType::Number, false),
    ColMeta::new(ColId::Tid, "TID", true, false, JsonType::Number, false),
    ColMeta::new(ColId::TimerfdClockid, "TIMERFD.CLOCKID", true, false, JsonType::String, false),
    ColMeta::new(ColId::TimerfdInterval, "TIMERFD.INTERVAL", true, false, JsonType::Float, false),
    ColMeta::new(ColId::TimerfdRemaining, "TIMERFD.REMAINING", true, false, JsonType::Float, false),
    ColMeta::new(ColId::TunDevnetns, "TUN.DEVNETNS", true, false, JsonType::Number, false),
    ColMeta::new(ColId::TunIface, "TUN.IFACE", true, false, JsonType::String, false),
    ColMeta::new(ColId::Type, "TYPE", true, false, JsonType::String, false),
    ColMeta::new(ColId::UdpLaddr, "UDP.LADDR", true, false, JsonType::String, false),
    ColMeta::new(ColId::UdpRaddr, "UDP.RADDR", true, false, JsonType::String, false),
    ColMeta::new(ColId::UdpLport, "UDP.LPORT", true, false, JsonType::Number, false),
    ColMeta::new(ColId::UdpRport, "UDP.RPORT", true, false, JsonType::Number, false),
    ColMeta::new(ColId::UdpliteLaddr, "UDPLITE.LADDR", true, false, JsonType::String, false),
    ColMeta::new(ColId::UdpliteRaddr, "UDPLITE.RADDR", true, false, JsonType::String, false),
    ColMeta::new(ColId::UdpliteLport, "UDPLITE.LPORT", true, false, JsonType::Number, false),
    ColMeta::new(ColId::UdpliteRport, "UDPLITE.RPORT", true, false, JsonType::Number, false),
    ColMeta::new(ColId::Uid, "UID", true, false, JsonType::Number, false),
    ColMeta::new(ColId::UnixIpeer, "UNIX.IPEER", true, false, JsonType::Number, false),
    ColMeta::new(ColId::UnixPath, "UNIX.PATH", false, false, JsonType::String, false),
    ColMeta::new(ColId::User, "USER", true, false, JsonType::String, false),
    ColMeta::new(ColId::VsockLaddr, "VSOCK.LADDR", true, false, JsonType::String, false),
    ColMeta::new(ColId::VsockRaddr, "VSOCK.RADDR", true, false, JsonType::String, false),
    ColMeta::new(ColId::VsockLcid, "VSOCK.LCID", true, false, JsonType::Number, false),
    ColMeta::new(ColId::VsockRcid, "VSOCK.RCID", true, false, JsonType::Number, false),
    ColMeta::new(ColId::VsockLport, "VSOCK.LPORT", true, false, JsonType::Number, false),
    ColMeta::new(ColId::VsockRport, "VSOCK.RPORT", true, false, JsonType::Number, false),
    ColMeta::new(ColId::Xmode, "XMODE", true, false, JsonType::String, false),
];

const DEFAULT_COLUMNS: [ColId; 10] = [
    ColId::Command,
    ColId::Pid,
    ColId::User,
    ColId::Assoc,
    ColId::Xmode,
    ColId::Type,
    ColId::Source,
    ColId::Mntid,
    ColId::Inode,
    ColId::Name,
];

const DEFAULT_THREADS_COLUMNS: [ColId; 11] = [
    ColId::Command,
    ColId::Pid,
    ColId::Tid,
    ColId::User,
    ColId::Assoc,
    ColId::Xmode,
    ColId::Type,
    ColId::Source,
    ColId::Mntid,
    ColId::Inode,
    ColId::Name,
];

const DEFAULT_COUNTERS: [(&str, &str); 16] = [
    ("processes", "ASSOC == 'cwd'"),
    ("root owned processes", "(ASSOC == 'cwd') && (UID == 0)"),
    ("kernel threads", "(ASSOC == 'cwd') && KTHREAD"),
    ("open files", "FD >= 0"),
    ("RO open files", "(FD >= 0) and (MODE == 'r--')"),
    ("WO open files", "(FD >= 0) and (MODE == '-w-')"),
    ("shared mappings", "ASSOC == 'shm'"),
    ("RO shared mappings", "(ASSOC == 'shm') and (MODE == 'r--')"),
    ("WO shared mappings", "(ASSOC == 'shm') and (MODE == '-w-')"),
    ("regular files", "(FD >= 0) && (STTYPE == 'REG')"),
    ("directories", "(FD >= 0) && (STTYPE == 'DIR')"),
    ("sockets", "(FD >= 0) && (STTYPE == 'SOCK')"),
    ("fifos/pipes", "(FD >= 0) && (STTYPE == 'FIFO')"),
    ("character devices", "(FD >= 0) && (STTYPE == 'CHR')"),
    ("block devices", "(FD >= 0) && (STTYPE == 'BLK')"),
    ("unknown types", "(FD >= 0) && (STTYPE == 'UNKN')"),
];

const INET4_REG: &str = "TCP|UDP|RAW|PING|UDP-Lite|SCTP|DCCP|L2TP/IP|SMC";
const INET6_REG: &str = "TCPv6|UDPv6|RAWv6|PINGv6|UDPLITEv6|SCTPv6|DCCPv6|L2TP/IPv6|SMC6";

const NS_TOP: [(&str, &str, &str); 3] = [
    ("ns/cgroup", "cgroup", "cgroup"),
    ("ns/ipc", "ipc", "ipc"),
    ("ns/mnt", "mnt", "mnt"),
];

const NS_BOTTOM: [(&str, &str, &str); 7] = [
    ("ns/net", "net", "net"),
    ("ns/pid", "pid", "pid"),
    ("ns/pid_for_children", "pid4c", "pid"),
    ("ns/time", "time", "time"),
    ("ns/time_for_children", "time4c", "time"),
    ("ns/user", "user", "user"),
    ("ns/uts", "uts", "uts"),
];

fn emit_out(sys: &mut dyn Sys, prog: &[u8], data: &[u8]) -> i32 {
    match write_stdout_checked(sys, prog, data, 1) {
        Ok(()) => 0,
        Err(rc) => rc,
    }
}

fn format_help(prog: &[u8]) -> Vec<u8> {
    let p = String::from_utf8_lossy(prog);
    format!(
        "\nUsage:\n {p} [options]\n\nOptions:\n -l, --threads                list in threads level\n -J, --json                   use JSON output format\n -n, --noheadings             don't print headings\n -o, --output <list>          output columns (see --list-columns)\n -r, --raw                    use raw output format\n -u, --notruncate             don't truncate text in columns\n -p, --pid <list>             collect information only for specified processes\n -i[4|6], --inet[=4|=6]       list only IPv4 and/or IPv6 sockets\n -Q, --filter <expr>          apply display filter\n     --debug-filter           dump the internal data structure of filter and exit\n -C, --counter <name>:<expr>  define custom counter for --summary output\n     --dump-counters          dump counter definitions\n     --hyperlink[=<when>]     print paths as hyperlinks (always|never|auto)\n     --summary[=<mode>]       print summary information (append|only|never)\n     --_drop-privilege        (testing purpose) do setuid(1) just after starting\n\n -H, --list-columns           list the available columns\n -h, --help                   display this help\n -V, --version                display version\n\nDefault columns:\n        Default: COMMAND,PID,USER,ASSOC,XMODE,TYPE,SOURCE,MNTID,INODE,NAME\n With --threads: COMMAND,PID,TID,USER,ASSOC,XMODE,TYPE,SOURCE,MNTID,INODE,NAME\n\nFor more details see lsfd(1).\n"
    )
    .into_bytes()
}

fn column_name_to_id(name: &str) -> Option<ColId> {
    COL_METAS.iter().find(|m| m.name.eq_ignore_ascii_case(name)).map(|m| m.id)
}

fn strftype(mode: u32) -> &'static str {
    match lsfd_file_type_bits(mode) {
        0o020000 => "CHR",
        0o060000 => "BLK",
        0o040000 => "DIR",
        0o010000 => "FIFO",
        0o120000 => "LINK",
        0o100000 => "REG",
        0o140000 => "SOCK",
        _ => "UNKN",
    }
}

fn errno_name(e: i32) -> Option<&'static str> {
    match e {
        1 => Some("EPERM"),
        2 => Some("ENOENT"),
        3 => Some("ESRCH"),
        4 => Some("EINTR"),
        5 => Some("EIO"),
        6 => Some("ENXIO"),
        9 => Some("EBADF"),
        12 => Some("ENOMEM"),
        13 => Some("EACCES"),
        14 => Some("EFAULT"),
        16 => Some("EBUSY"),
        17 => Some("EEXIST"),
        19 => Some("ENODEV"),
        20 => Some("ENOTDIR"),
        21 => Some("EISDIR"),
        22 => Some("EINVAL"),
        23 => Some("ENFILE"),
        24 => Some("EMFILE"),
        25 => Some("ENOTTY"),
        27 => Some("EFBIG"),
        28 => Some("ENOSPC"),
        30 => Some("EROFS"),
        32 => Some("EPIPE"),
        36 => Some("ENAMETOOLONG"),
        38 => Some("ENOSYS"),
        40 => Some("ELOOP"),
        75 => Some("EOVERFLOW"),
        95 => Some("EOPNOTSUPP"),
        _ => None,
    }
}

fn decode_file_flags(flags: u32) -> String {
    const TABLE: [(u32, &str); 18] = [
        (0o1, "wronly"),
        (0o2, "rdwr"),
        (0o100, "creat"),
        (0o200, "excl"),
        (0o400, "noctty"),
        (0o2000, "append"),
        (0o4000, "nonblock"),
        (0o10000, "dsync"),
        (0o20000, "fasync"),
        (0o40000, "direct"),
        (0o100000, "largefile"),
        (0o200000, "directory"),
        (0o400000, "nofollow"),
        (0o1000000, "noatime"),
        (0o2000000, "cloexec"),
        (0o4000000, "_sync"),
        (0o10000000, "path"),
        (0o20000000, "_tmpfile"),
    ];
    let mut parts = Vec::new();
    for (bit, label) in TABLE {
        if (flags & bit) != 0 {
            parts.push(label);
        }
    }
    parts.join(",")
}

fn format_inet4(ip_word: u32) -> String {
    let b = ip_word.to_le_bytes();
    format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])
}

fn format_inet6(words: [u32; 4]) -> String {
    let mut bytes = [0u8; 16];
    for i in 0..4 {
        let b = words[i].to_le_bytes();
        bytes[i * 4..i * 4 + 4].copy_from_slice(&b);
    }
    if bytes[..10] == [0; 10] && bytes[10] == 0xff && bytes[11] == 0xff {
        return format!("::ffff:{}.{}.{}.{}", bytes[12], bytes[13], bytes[14], bytes[15]);
    }
    String::from_utf8_lossy(&format_ipv6(bytes)).into_owned()
}

fn l4_decode_state(st: u8) -> &'static str {
    match st {
        1 => "established",
        2 => "syn-sent",
        3 => "syn-recv",
        4 => "fin-wait1",
        5 => "fin-wait2",
        6 => "time-wait",
        7 => "close",
        8 => "close-wait",
        9 => "last-ack",
        10 => "listen",
        11 => "closing",
        12 => "new-syn-recv",
        _ => "unknown",
    }
}

fn sock_decode_type(t: u16) -> &'static str {
    match t {
        1 => "stream",
        2 => "dgram",
        3 => "raw",
        4 => "rdm",
        5 => "seqpacket",
        6 => "dccp",
        10 => "packet",
        _ => "unknown",
    }
}

fn unix_decode_state(st: u8) -> &'static str {
    match st {
        0 => "free",
        1 => "unconnected",
        2 => "connecting",
        3 => "connected",
        4 => "disconnecting",
        _ => "unknown",
    }
}

fn netlink_decode_protocol(p: u16) -> &'static str {
    match p {
        0 => "route",
        1 => "unused",
        2 => "usersock",
        3 => "firewall",
        4 => "sock_diag",
        5 => "nflog",
        6 => "xfrm",
        7 => "selinux",
        8 => "iscsi",
        9 => "audit",
        10 => "fib_lookup",
        11 => "connector",
        12 => "netfilter",
        13 => "ip6_fw",
        14 => "dnrtmsg",
        15 => "kobject_uevent",
        16 => "generic",
        18 => "scsitransport",
        19 => "ecryptfs",
        20 => "rdma",
        21 => "crypto",
        22 => "smc",
        _ => "unknown",
    }
}

fn raw_decode_protocol(proto: u16, is_v6: bool, etc_protos: &BTreeMap<u16, String>) -> Option<String> {
    if proto == 0 {
        return Some(String::from(if is_v6 { "hopopts" } else { "ip" }));
    }
    let known = match proto {
        1 => Some("icmp"),
        2 => Some("igmp"),
        4 => Some("ipip"),
        6 => Some("tcp"),
        8 => Some("egp"),
        12 => Some("pup"),
        17 => Some("udp"),
        22 => Some("idp"),
        29 => Some("tp"),
        33 => Some("dccp"),
        41 => Some("ipv6"),
        43 => Some("routing"),
        44 => Some("fragment"),
        46 => Some("rsvp"),
        47 => Some("gre"),
        50 => Some("esp"),
        51 => Some("ah"),
        58 => Some("icmpv6"),
        59 => Some("none"),
        60 => Some("dstopts"),
        92 => Some("mtp"),
        94 => Some("beetph"),
        98 => Some("encap"),
        103 => Some("pim"),
        108 => Some("comp"),
        115 => Some("l2tp"),
        132 => Some("sctp"),
        135 => Some("mh"),
        136 => Some("udplite"),
        137 => Some("mpls"),
        143 => Some("ethernet"),
        255 => Some("raw"),
        262 => Some("mptcp"),
        _ => None,
    };
    if let Some(s) = known {
        return Some(String::from(s));
    }
    etc_protos.get(&proto).cloned()
}

fn packet_decode_protocol(proto: u16) -> Option<&'static str> {
    match proto {
        0x0001 => Some("802_3"),
        0x0002 => Some("ax25"),
        0x0003 => Some("all"),
        0x0004 => Some("802_2"),
        0x0005 => Some("snap"),
        0x0006 => Some("ddcmp"),
        0x0007 => Some("wan_ppp"),
        0x0008 => Some("ppp_mp"),
        0x0009 => Some("localtalk"),
        0x000C => Some("can"),
        0x000D => Some("canfd"),
        0x000E => Some("canxl"),
        0x0010 => Some("ppptalk"),
        0x0011 => Some("tr_802_2"),
        0x0015 => Some("mobitex"),
        0x0016 => Some("control"),
        0x0017 => Some("irda"),
        0x0018 => Some("econet"),
        0x0019 => Some("hdlc"),
        0x001A => Some("arcnet"),
        0x001B => Some("dsa"),
        0x001C => Some("trailer"),
        0x00F5 => Some("phonet"),
        0x00F6 => Some("ieee802154"),
        0x00F7 => Some("caif"),
        0x00F8 => Some("xdsa"),
        0x00F9 => Some("map"),
        0x00FA => Some("mctp"),
        0x0060 => Some("loop"),
        0x0200 => Some("pup"),
        0x0201 => Some("pupat"),
        0x22F0 => Some("tsn"),
        0x22EB => Some("erspan2"),
        0x0800 => Some("ip"),
        0x0805 => Some("x25"),
        0x0806 => Some("arp"),
        0x08FF => Some("bpq"),
        0x0a00 => Some("ieeepup"),
        0x0a01 => Some("ieeepupat"),
        0x4305 => Some("batman"),
        0x6000 => Some("dec"),
        0x6001 => Some("dna_dl"),
        0x6002 => Some("dna_rc"),
        0x6003 => Some("dna_rt"),
        0x6004 => Some("lat"),
        0x6005 => Some("diag"),
        0x6006 => Some("cust"),
        0x6007 => Some("sca"),
        0x6558 => Some("teb"),
        0x8035 => Some("rarp"),
        0x809B => Some("atalk"),
        0x80F3 => Some("aarp"),
        0x8100 => Some("8021q"),
        0x88BE => Some("erspan"),
        0x8137 => Some("ipx"),
        0x86DD => Some("ipv6"),
        0x8808 => Some("pause"),
        0x8809 => Some("slow"),
        0x883E => Some("wccp"),
        0x8847 => Some("mpls_uc"),
        0x8848 => Some("mpls_mc"),
        0x884c => Some("atmmpoa"),
        0x8863 => Some("ppp_disc"),
        0x8864 => Some("ppp_ses"),
        0x886c => Some("link_ctl"),
        0x8884 => Some("atmfate"),
        0x888E => Some("pae"),
        0x8892 => Some("profinet"),
        0x8899 => Some("realtek"),
        0x88A2 => Some("aoe"),
        0x88A4 => Some("ethercat"),
        0x88A8 => Some("8021ad"),
        0x88B5 => Some("802_ex1"),
        0x88C7 => Some("preauth"),
        0x88CA => Some("tipc"),
        0x88CC => Some("lldp"),
        0x88E3 => Some("mrp"),
        0x88E5 => Some("macsec"),
        0x88E7 => Some("8021ah"),
        0x88F5 => Some("mvrp"),
        0x88F7 => Some("1588"),
        0x88F8 => Some("ncsi"),
        0x88FB => Some("prp"),
        0x8902 => Some("cfm"),
        0x8906 => Some("fcoe"),
        0x8915 => Some("iboe"),
        0x890D => Some("tdls"),
        0x8914 => Some("fip"),
        0x8917 => Some("80221"),
        0x892F => Some("hsr"),
        0x894F => Some("nsh"),
        0x9000 => Some("loopback"),
        0x9100 => Some("qinq1"),
        0x9200 => Some("qinq2"),
        0x9300 => Some("qinq3"),
        0xDADA => Some("edsa"),
        0xDADB => Some("dsa_8021q"),
        0xE001 => Some("dsa_a5psw"),
        0xED3E => Some("ife"),
        0xFA50 => Some("af_iucv"),
        0x0600 => Some("802_3_min"),
        _ => None,
    }
}

fn signum_to_signame(signum: usize) -> Option<&'static str> {
    match signum {
        1 => Some("HUP"),
        2 => Some("INT"),
        3 => Some("QUIT"),
        4 => Some("ILL"),
        5 => Some("TRAP"),
        6 => Some("ABRT"),
        7 => Some("BUS"),
        8 => Some("FPE"),
        9 => Some("KILL"),
        10 => Some("USR1"),
        11 => Some("SEGV"),
        12 => Some("USR2"),
        13 => Some("PIPE"),
        14 => Some("ALRM"),
        15 => Some("TERM"),
        16 => Some("STKFLT"),
        17 => Some("CHLD"),
        18 => Some("CONT"),
        19 => Some("STOP"),
        20 => Some("TSTP"),
        21 => Some("TTIN"),
        22 => Some("TTOU"),
        23 => Some("URG"),
        24 => Some("XCPU"),
        25 => Some("XFSZ"),
        26 => Some("VTALRM"),
        27 => Some("PROF"),
        28 => Some("WINCH"),
        29 => Some("IO"),
        30 => Some("PWR"),
        31 => Some("SYS"),
        _ => None,
    }
}

fn decode_sigmask(sigmask: u64) -> String {
    let mut out = String::new();
    for i in 0..64usize {
        if ((sigmask >> i) & 1) != 0 {
            if !out.is_empty() {
                out.push(',');
            }
            if let Some(name) = signum_to_signame(i + 1) {
                out.push_str(name);
            } else {
                out.push_str(&format!("{}", i + 1));
            }
        }
    }
    out
}

fn decode_clockid(clockid: i32) -> &'static str {
    match clockid {
        0 => "realtime",
        1 => "monotonic",
        7 => "boottime",
        8 => "realtime-alarm",
        9 => "boottime-alarm",
        _ => "unknown",
    }
}

#[derive(Clone)]
struct TtyDrv {
    major: u32,
    minor_start: u32,
    minor_end: u32,
    name: String,
    is_ptmx: bool,
    is_pts: bool,
}

#[derive(Clone, Debug)]
enum SockKind {
    Unix {
        acceptcon: bool,
        sock_type: u16,
        st: u8,
        path: String,
        ipeer: Option<u64>,
        shutdown_mask: Option<u8>,
        maybe_oneway: bool,
        reverse_peers: Vec<u64>,
    },
    L4 {
        proto: L4Proto,
        is_v6: bool,
        laddr: String,
        raddr: String,
        lport: u16,
        rport: u16,
        st: u8,
        is_any_remote: bool,
    },
    Raw {
        is_v6: bool,
        is_ping: bool,
        protocol: u16,
        laddr: String,
        raddr: String,
        st: u8,
        is_any_remote: bool,
    },
    Netlink {
        protocol: u16,
        lportid: u32,
        groups: u32,
    },
    Packet {
        sock_type: u16,
        protocol: u16,
        iface: u32,
    },
    Vsock {
        sock_type: u8,
        st: u8,
        lcid: u32,
        rcid: u32,
        lport: u32,
        rport: u32,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum L4Proto {
    Tcp,
    Udp,
    Udplite,
}

#[derive(Clone, Debug)]
struct SockXinfo {
    #[allow(dead_code)]
    inode: u64,
    netns_inode: u64,
    kind: SockKind,
}

struct SysTables {
    users: BTreeMap<u32, String>,
    chrdrvs: BTreeMap<u32, String>,
    blkdrvs: BTreeMap<u32, String>,
    miscdevs: BTreeMap<u32, String>,
    ttydrvs: Vec<TtyDrv>,
    partitions: BTreeMap<u64, String>,
    nodevs: BTreeMap<u32, String>,
    read_mnt_ns: BTreeMap<u64, bool>,
    nsfs_dev: u64,
    ifaces: BTreeMap<u32, String>,
    etc_protos: BTreeMap<u16, String>,
    sock_xinfos: BTreeMap<u64, SockXinfo>,
}

impl SysTables {
    fn decode_source(&self, dev: u64, decode_filesys: bool, decode_part: bool) -> String {
        let maj = linux_major(dev);
        let min = linux_minor(dev);
        if decode_filesys && maj == 0 {
            if let Some(fs) = self.nodevs.get(&min) {
                return fs.clone();
            }
        }
        if decode_part {
            if let Some(part) = self.partitions.get(&dev) {
                return part.clone();
            }
        }
        format!("{maj}:{min}")
    }

    fn lookup_ttydrv(&self, maj: u32, min: u32) -> Option<&TtyDrv> {
        self.ttydrvs
            .iter()
            .find(|t| t.major == maj && t.minor_start <= min && min <= t.minor_end)
    }
}

fn read_passwd_users(sys: &dyn Sys) -> BTreeMap<u32, String> {
    let mut map = BTreeMap::new();
    let data = sys.read_file(b"/etc/passwd").unwrap_or_default();
    for line in data.split(|&b| b == b'\n') {
        let f: Vec<&[u8]> = line.split(|&b| b == b':').collect();
        if f.len() >= 3 {
            if let Some(uid) = core::str::from_utf8(f[2]).ok().and_then(|s| s.parse::<u32>().ok()) {
                map.entry(uid).or_insert_with(|| String::from_utf8_lossy(f[0]).into_owned());
            }
        }
    }
    map
}

fn read_proc_devices(sys: &dyn Sys) -> (BTreeMap<u32, String>, BTreeMap<u32, String>) {
    let mut chr = BTreeMap::new();
    let mut blk = BTreeMap::new();
    let Ok(data) = sys.read_file(b"/proc/devices") else {
        return (chr, blk);
    };
    let mut in_chr = false;
    let mut in_blk = false;
    for line in data.split(|&b| b == b'\n') {
        let s = String::from_utf8_lossy(line);
        let t = s.trim();
        if t.starts_with("Character devices:") {
            in_chr = true;
            in_blk = false;
            continue;
        }
        if t.starts_with("Block devices:") {
            in_blk = true;
            in_chr = false;
            continue;
        }
        if t.is_empty() {
            continue;
        }
        let mut toks = t.split_whitespace();
        if let (Some(maj_s), Some(name)) = (toks.next(), toks.next()) {
            if let Ok(maj) = maj_s.parse::<u32>() {
                if in_chr {
                    chr.entry(maj).or_insert_with(|| String::from(name));
                } else if in_blk {
                    blk.entry(maj).or_insert_with(|| String::from(name));
                }
            }
        }
    }
    (chr, blk)
}

fn read_proc_misc(sys: &dyn Sys) -> BTreeMap<u32, String> {
    let mut map = BTreeMap::new();
    let Ok(data) = sys.read_file(b"/proc/misc") else {
        return map;
    };
    for line in data.split(|&b| b == b'\n') {
        let s = String::from_utf8_lossy(line);
        let mut toks = s.split_whitespace();
        if let (Some(min_s), Some(name)) = (toks.next(), toks.next()) {
            if let Ok(min) = min_s.parse::<u32>() {
                map.entry(min).or_insert_with(|| String::from(name));
            }
        }
    }
    map
}

fn read_proc_tty_drivers(sys: &dyn Sys) -> Vec<TtyDrv> {
    let mut out = Vec::new();
    let Ok(data) = sys.read_file(b"/proc/tty/drivers") else {
        return out;
    };
    for line in data.split(|&b| b == b'\n') {
        let s = String::from_utf8_lossy(line);
        let Some(sp) = s.find(' ') else { continue };
        let Some(dev_pos) = s[sp..].find("/dev/") else { continue };
        let after_dev = &s[sp + dev_pos + 5..];
        let mut toks = after_dev.split_whitespace();
        let Some(name) = toks.next() else { continue };
        let Some(maj_s) = toks.next() else { continue };
        let Some(min_range_s) = toks.next() else { continue };
        let Ok(major) = maj_s.parse::<u32>() else { continue };
        let (minor_start, minor_end) = if let Some((a, b)) = min_range_s.split_once('-') {
            let (Ok(sa), Ok(sb)) = (a.parse::<u32>(), b.parse::<u32>()) else { continue };
            (sa, sb)
        } else if let Ok(sa) = min_range_s.parse::<u32>() {
            (sa, sa)
        } else {
            continue;
        };
        out.push(TtyDrv {
            major,
            minor_start,
            minor_end,
            name: String::from(name),
            is_ptmx: name == "ptmx",
            is_pts: name == "pts",
        });
    }
    out
}

fn read_proc_partitions(sys: &dyn Sys) -> BTreeMap<u64, String> {
    let mut map = BTreeMap::new();
    let Ok(data) = sys.read_file(b"/proc/partitions") else {
        return map;
    };
    for line in data.split(|&b| b == b'\n') {
        let s = String::from_utf8_lossy(line);
        let toks: Vec<&str> = s.split_whitespace().collect();
        if toks.len() >= 4 {
            if let (Ok(maj), Ok(min)) = (toks[0].parse::<u32>(), toks[1].parse::<u32>()) {
                map.entry(linux_makedev(maj, min)).or_insert_with(|| String::from(toks[3]));
            }
        }
    }
    map
}

fn read_etc_protocols(sys: &dyn Sys) -> BTreeMap<u16, String> {
    let mut map = BTreeMap::new();
    let Ok(data) = sys.read_file(b"/etc/protocols") else {
        return map;
    };
    for line in data.split(|&b| b == b'\n') {
        let s = String::from_utf8_lossy(line);
        let no_comment = s.split('#').next().unwrap_or("");
        let mut toks = no_comment.split_whitespace();
        if let (Some(name), Some(num_s)) = (toks.next(), toks.next()) {
            if let Ok(num) = num_s.parse::<u16>() {
                map.entry(num).or_insert_with(|| String::from(name));
            }
        }
    }
    map
}

fn load_mountinfo_into(sys: &dyn Sys, nodevs: &mut BTreeMap<u32, String>, path: &[u8]) {
    let Ok(data) = sys.read_file(path) else {
        return;
    };
    let mut cooked: BTreeMap<u64, (u64, String)> = BTreeMap::new();
    for line in data.split(|&b| b == b'\n') {
        let s = String::from_utf8_lossy(line);
        let toks: Vec<&str> = s.split_whitespace().collect();
        if toks.len() < 7 {
            continue;
        }
        let Some((maj_s, min_s)) = toks[2].split_once(':') else { continue };
        let (Ok(maj), Ok(min)) = (maj_s.parse::<u32>(), min_s.parse::<u32>()) else { continue };
        let mntpoint = toks[4];
        let Some(dash_idx) = toks[5..].iter().position(|&t| t == "-") else { continue };
        let Some(fs) = toks.get(5 + dash_idx + 1).copied() else { continue };

        if let Ok(st) = sys.stat(mntpoint.as_bytes(), true) {
            let raw = linux_makedev(maj, min);
            let label = if linux_major(st.dev) == 0 {
                format!("{fs}:{}", linux_minor(st.dev))
            } else {
                String::from(fs)
            };
            cooked.insert(st.dev, (raw, label));
        }
        if maj == 0 {
            nodevs.entry(min).or_insert_with(|| String::from(fs));
        }
    }
    for (cdev, (rdev, label)) in cooked {
        if cdev != rdev && linux_major(cdev) == 0 {
            nodevs.entry(linux_minor(cdev)).or_insert(label);
        }
    }
}

fn load_ifaces(sys: &dyn Sys) -> BTreeMap<u32, String> {
    let mut map = BTreeMap::new();
    if let Ok(ents) = sys.read_dir(b"/sys/class/net") {
        for (name, _) in ents {
            if name == b"." || name == b".." {
                continue;
            }
            let n = String::from_utf8_lossy(&name).into_owned();
            let p = format!("/sys/class/net/{n}/ifindex");
            if let Ok(raw) = sys.read_file(p.as_bytes()) {
                if let Ok(idx) = String::from_utf8_lossy(&raw).trim().parse::<u32>() {
                    map.entry(idx).or_insert(n);
                }
            }
        }
    }
    if map.is_empty() {
        if let Ok(ifaces) = sys.net_list_ifaces() {
            for iface in ifaces {
                if iface.index > 0 {
                    map.entry(iface.index as u32)
                        .or_insert_with(|| String::from_utf8_lossy(&iface.name).into_owned());
                }
            }
        }
    }
    map
}

fn load_proc_net_unix(sys: &dyn Sys, netns: u64, map: &mut BTreeMap<u64, SockXinfo>) {
    let Ok(data) = sys.read_file(b"/proc/net/unix") else {
        return;
    };
    let mut lines = data.split(|&b| b == b'\n');
    let Some(hdr) = lines.next() else { return };
    if !hdr.starts_with(b"Num") {
        return;
    }
    for line in lines {
        let s = String::from_utf8_lossy(line);
        let mut idx = 0usize;
        let bytes = s.as_bytes();
        let mut fields: [Option<&str>; 7] = [None; 7];
        let mut path_str = "";
        for f in 0..7usize {
            while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
                idx += 1;
            }
            if idx >= bytes.len() {
                break;
            }
            let start = idx;
            while idx < bytes.len() && !bytes[idx].is_ascii_whitespace() {
                idx += 1;
            }
            fields[f] = Some(&s[start..idx]);
        }
        if let (Some(flags_s), Some(type_s), Some(st_s), Some(ino_s)) =
            (fields[3], fields[4], fields[5], fields[6])
        {
            while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
                idx += 1;
            }
            if idx < bytes.len() {
                path_str = s[idx..].trim_end_matches(['\r', '\n']);
            }
            let (Ok(flags), Ok(sock_type), Ok(st), Ok(inode)) = (
                u64::from_str_radix(flags_s, 16),
                u16::from_str_radix(type_s, 16),
                u8::from_str_radix(st_s, 16),
                ino_s.parse::<u64>(),
            ) else {
                continue;
            };
            if inode == 0 {
                continue;
            }
            map.insert(
                inode,
                SockXinfo {
                    inode,
                    netns_inode: netns,
                    kind: SockKind::Unix {
                        acceptcon: flags != 0,
                        sock_type,
                        st,
                        path: String::from(path_str),
                        ipeer: None,
                        shutdown_mask: None,
                        maybe_oneway: false,
                        reverse_peers: Vec::new(),
                    },
                },
            );
        }
    }
}

fn parse_proc_net_l4_v4(
    sys: &dyn Sys,
    path: &[u8],
    netns: u64,
    proto: L4Proto,
    map: &mut BTreeMap<u64, SockXinfo>,
) {
    let Ok(data) = sys.read_file(path) else { return };
    let mut lines = data.split(|&b| b == b'\n');
    let Some(hdr) = lines.next() else { return };
    if !hdr.trim_ascii_start().starts_with(b"sl") {
        return;
    }
    for line in lines {
        let s = String::from_utf8_lossy(line);
        let toks: Vec<&str> = s.split_whitespace().collect();
        if toks.len() < 10 {
            continue;
        }
        let Some((la_s, lp_s)) = toks[1].split_once(':') else { continue };
        let Some((ra_s, rp_s)) = toks[2].split_once(':') else { continue };
        let (Ok(la), Ok(lp), Ok(ra), Ok(rp), Ok(st), Ok(inode)) = (
            u32::from_str_radix(la_s, 16),
            u16::from_str_radix(lp_s, 16),
            u32::from_str_radix(ra_s, 16),
            u16::from_str_radix(rp_s, 16),
            u8::from_str_radix(toks[3], 16),
            toks[9].parse::<u64>(),
        ) else {
            continue;
        };
        if inode == 0 {
            continue;
        }
        map.insert(
            inode,
            SockXinfo {
                inode,
                netns_inode: netns,
                kind: SockKind::L4 {
                    proto,
                    is_v6: false,
                    laddr: format_inet4(la),
                    raddr: format_inet4(ra),
                    lport: lp,
                    rport: rp,
                    st,
                    is_any_remote: ra == 0,
                },
            },
        );
    }
}

fn parse_v6_words(hex32: &str) -> Option<[u32; 4]> {
    if hex32.len() != 32 {
        return None;
    }
    Some([
        u32::from_str_radix(&hex32[0..8], 16).ok()?,
        u32::from_str_radix(&hex32[8..16], 16).ok()?,
        u32::from_str_radix(&hex32[16..24], 16).ok()?,
        u32::from_str_radix(&hex32[24..32], 16).ok()?,
    ])
}

fn parse_proc_net_l4_v6(
    sys: &dyn Sys,
    path: &[u8],
    netns: u64,
    proto: L4Proto,
    map: &mut BTreeMap<u64, SockXinfo>,
) {
    let Ok(data) = sys.read_file(path) else { return };
    let mut lines = data.split(|&b| b == b'\n');
    let Some(hdr) = lines.next() else { return };
    if !hdr.trim_ascii_start().starts_with(b"sl") {
        return;
    }
    for line in lines {
        let s = String::from_utf8_lossy(line);
        let toks: Vec<&str> = s.split_whitespace().collect();
        if toks.len() < 10 {
            continue;
        }
        let Some((la_s, lp_s)) = toks[1].split_once(':') else { continue };
        let Some((ra_s, rp_s)) = toks[2].split_once(':') else { continue };
        let (Some(law), Some(raw), Ok(lp), Ok(rp), Ok(st), Ok(inode)) = (
            parse_v6_words(la_s),
            parse_v6_words(ra_s),
            u16::from_str_radix(lp_s, 16),
            u16::from_str_radix(rp_s, 16),
            u8::from_str_radix(toks[3], 16),
            toks[9].parse::<u64>(),
        ) else {
            continue;
        };
        if inode == 0 {
            continue;
        }
        map.insert(
            inode,
            SockXinfo {
                inode,
                netns_inode: netns,
                kind: SockKind::L4 {
                    proto,
                    is_v6: true,
                    laddr: format_inet6(law),
                    raddr: format_inet6(raw),
                    lport: lp,
                    rport: rp,
                    st,
                    is_any_remote: raw == [0; 4],
                },
            },
        );
    }
}

fn parse_proc_net_raw(
    sys: &dyn Sys,
    path: &[u8],
    netns: u64,
    is_v6: bool,
    is_ping: bool,
    map: &mut BTreeMap<u64, SockXinfo>,
) {
    let Ok(data) = sys.read_file(path) else { return };
    let mut lines = data.split(|&b| b == b'\n');
    let Some(hdr) = lines.next() else { return };
    if !hdr.trim_ascii_start().starts_with(b"sl") {
        return;
    }
    for line in lines {
        let s = String::from_utf8_lossy(line);
        let toks: Vec<&str> = s.split_whitespace().collect();
        if toks.len() < 10 {
            continue;
        }
        let Some((la_s, proto_s)) = toks[1].split_once(':') else { continue };
        let Some((ra_s, _)) = toks[2].split_once(':') else { continue };
        let (Ok(protocol), Ok(st), Ok(inode)) = (
            u16::from_str_radix(proto_s, 16),
            u8::from_str_radix(toks[3], 16),
            toks[9].parse::<u64>(),
        ) else {
            continue;
        };
        if inode == 0 {
            continue;
        }
        let (laddr, raddr, is_any_remote) = if is_v6 {
            let (Some(law), Some(raw)) = (parse_v6_words(la_s), parse_v6_words(ra_s)) else {
                continue;
            };
            (format_inet6(law), format_inet6(raw), raw == [0; 4])
        } else {
            let (Ok(la), Ok(ra)) = (u32::from_str_radix(la_s, 16), u32::from_str_radix(ra_s, 16))
            else {
                continue;
            };
            (format_inet4(la), format_inet4(ra), ra == 0)
        };
        map.insert(
            inode,
            SockXinfo {
                inode,
                netns_inode: netns,
                kind: SockKind::Raw {
                    is_v6,
                    is_ping,
                    protocol,
                    laddr,
                    raddr,
                    st,
                    is_any_remote,
                },
            },
        );
    }
}

fn load_proc_net_netlink(sys: &dyn Sys, netns: u64, map: &mut BTreeMap<u64, SockXinfo>) {
    let Ok(data) = sys.read_file(b"/proc/net/netlink") else { return };
    let mut lines = data.split(|&b| b == b'\n');
    let Some(hdr) = lines.next() else { return };
    if !hdr.starts_with(b"sk") {
        return;
    }
    for line in lines {
        let s = String::from_utf8_lossy(line);
        let toks: Vec<&str> = s.split_whitespace().collect();
        if toks.len() < 10 {
            continue;
        }
        let (Ok(protocol), Ok(lportid), Ok(groups), Ok(inode)) = (
            toks[1].parse::<u16>(),
            toks[2].parse::<u32>(),
            u32::from_str_radix(toks[3], 16),
            toks[9].parse::<u64>(),
        ) else {
            continue;
        };
        if inode == 0 {
            continue;
        }
        map.insert(
            inode,
            SockXinfo {
                inode,
                netns_inode: netns,
                kind: SockKind::Netlink { protocol, lportid, groups },
            },
        );
    }
}

fn load_proc_net_packet(sys: &dyn Sys, netns: u64, map: &mut BTreeMap<u64, SockXinfo>) {
    let Ok(data) = sys.read_file(b"/proc/net/packet") else { return };
    let mut lines = data.split(|&b| b == b'\n');
    let Some(hdr) = lines.next() else { return };
    if !hdr.starts_with(b"sk") {
        return;
    }
    for line in lines {
        let s = String::from_utf8_lossy(line);
        let toks: Vec<&str> = s.split_whitespace().collect();
        if toks.len() < 9 {
            continue;
        }
        let (Ok(sock_type), Ok(protocol), Ok(iface), Ok(inode)) = (
            toks[2].parse::<u16>(),
            u16::from_str_radix(toks[3], 16),
            toks[4].parse::<u32>(),
            toks[8].parse::<u64>(),
        ) else {
            continue;
        };
        map.insert(
            inode,
            SockXinfo {
                inode,
                netns_inode: netns,
                kind: SockKind::Packet { sock_type, protocol, iface },
            },
        );
    }
}

fn load_diag_unix(sys: &mut dyn Sys, map: &mut BTreeMap<u64, SockXinfo>) {
    // nlmsghdr (16) + unix_diag_req (24) = 40 bytes
    let mut req = [0u8; 40];
    req[0..4].copy_from_slice(&40u32.to_ne_bytes()); // nlmsg_len
    req[4..6].copy_from_slice(&20u16.to_ne_bytes()); // SOCK_DIAG_BY_FAMILY
    req[6..8].copy_from_slice(&(0x0001u16 | 0x0300u16).to_ne_bytes()); // NLM_F_REQUEST | NLM_F_DUMP
    req[8..12].copy_from_slice(&1u32.to_ne_bytes()); // nlmsg_seq
    // unix_diag_req at offset 16:
    req[16] = 1; // AF_UNIX
    req[20..24].copy_from_slice(&u32::MAX.to_ne_bytes()); // udiag_states
    // UDIAG_SHOW_NAME (1) | UDIAG_SHOW_PEER (4) | UDIAG_SHOW_VFS (2) -> kernel also sends SHUTDOWN
    req[28..32].copy_from_slice(&7u32.to_ne_bytes());

    let Ok(resp) = sys.netlink_talk(4 /* NETLINK_SOCK_DIAG */, &req) else {
        return;
    };
    let mut off = 0usize;
    let mut peer_links: Vec<(u64, u64)> = Vec::new();
    while off + 16 <= resp.len() {
        let msg_len =
            u32::from_ne_bytes([resp[off], resp[off + 1], resp[off + 2], resp[off + 3]]) as usize;
        let msg_type = u16::from_ne_bytes([resp[off + 4], resp[off + 5]]);
        if msg_len < 16 || off + msg_len > resp.len() {
            break;
        }
        if msg_type == 20 && msg_len >= 16 + 16 {
            let p = &resp[off + 16..off + msg_len];
            if p[0] == 1 {
                // AF_UNIX
                let inode = u64::from(u32::from_ne_bytes([p[4], p[5], p[6], p[7]]));
                let mut rta_off = 16usize;
                let mut diag_name: Option<String> = None;
                let mut diag_peer: Option<u64> = None;
                let mut diag_shut: Option<u8> = None;
                while rta_off + 4 <= p.len() {
                    let rta_len = u16::from_ne_bytes([p[rta_off], p[rta_off + 1]]) as usize;
                    let rta_type = u16::from_ne_bytes([p[rta_off + 2], p[rta_off + 3]]);
                    if rta_len < 4 || rta_off + rta_len > p.len() {
                        break;
                    }
                    let payload = &p[rta_off + 4..rta_off + rta_len];
                    match rta_type {
                        0 if !payload.is_empty() => {
                            let mut s = String::new();
                            if payload[0] == 0 {
                                s.push('@');
                                let end = payload[1..]
                                    .iter()
                                    .position(|&b| b == 0)
                                    .map(|k| 1 + k)
                                    .unwrap_or(payload.len());
                                s.push_str(&String::from_utf8_lossy(&payload[1..end]));
                            } else {
                                let end = payload
                                    .iter()
                                    .position(|&b| b == 0)
                                    .unwrap_or(payload.len());
                                s.push_str(&String::from_utf8_lossy(&payload[..end]));
                            }
                            diag_name = Some(s);
                        }
                        2 if payload.len() >= 4 => {
                            diag_peer = Some(u64::from(u32::from_ne_bytes([
                                payload[0], payload[1], payload[2], payload[3],
                            ])));
                        }
                        6 if !payload.is_empty() => {
                            diag_shut = Some(payload[0] & 0x03);
                        }
                        _ => {}
                    }
                    rta_off += (rta_len + 3) & !3;
                }
                if let Some(sx) = map.get_mut(&inode) {
                    if let SockKind::Unix {
                        path,
                        ipeer,
                        shutdown_mask,
                        maybe_oneway,
                        ..
                    } = &mut sx.kind
                    {
                        if let Some(nm) = diag_name {
                            *path = nm;
                            *maybe_oneway = true;
                        }
                        if let Some(sh) = diag_shut {
                            *shutdown_mask = Some(sh);
                        }
                        if let Some(pr) = diag_peer {
                            *ipeer = Some(pr);
                            if pr != 0 {
                                peer_links.push((inode, pr));
                            }
                        } else if *maybe_oneway {
                            *ipeer = Some(0);
                        }
                    }
                }
            }
        }
        let step = (msg_len + 3) & !3;
        if step == 0 {
            break;
        }
        off += step;
    }

    // Reverse one-way IPC linkage (dgram socket bound to path receives connect()s)
    for (sender_ino, target_ino) in peer_links {
        if let Some(target) = map.get_mut(&target_ino) {
            if let SockKind::Unix {
                ipeer: Some(0),
                maybe_oneway: true,
                reverse_peers,
                ..
            } = &mut target.kind
            {
                reverse_peers.push(sender_ino);
            }
        }
    }
}

fn load_diag_vsock(sys: &mut dyn Sys, netns: u64, map: &mut BTreeMap<u64, SockXinfo>) {
    let mut req = [0u8; 40];
    req[0..4].copy_from_slice(&40u32.to_ne_bytes());
    req[4..6].copy_from_slice(&20u16.to_ne_bytes());
    req[6..8].copy_from_slice(&(0x0001u16 | 0x0300u16).to_ne_bytes());
    req[8..12].copy_from_slice(&1u32.to_ne_bytes());
    req[16] = 40; // AF_VSOCK
    req[20..24].copy_from_slice(&u32::MAX.to_ne_bytes());

    let Ok(resp) = sys.netlink_talk(4, &req) else {
        return;
    };
    let mut off = 0usize;
    while off + 16 <= resp.len() {
        let msg_len =
            u32::from_ne_bytes([resp[off], resp[off + 1], resp[off + 2], resp[off + 3]]) as usize;
        let msg_type = u16::from_ne_bytes([resp[off + 4], resp[off + 5]]);
        if msg_len < 16 || off + msg_len > resp.len() {
            break;
        }
        if msg_type == 20 && msg_len >= 16 + 24 {
            let p = &resp[off + 16..off + msg_len];
            if p[0] == 40 {
                let sock_type = p[1];
                let st = p[2];
                let lcid = u32::from_ne_bytes([p[4], p[5], p[6], p[7]]);
                let lport = u32::from_ne_bytes([p[8], p[9], p[10], p[11]]);
                let rcid = u32::from_ne_bytes([p[12], p[13], p[14], p[15]]);
                let rport = u32::from_ne_bytes([p[16], p[17], p[18], p[19]]);
                let inode = u64::from(u32::from_ne_bytes([p[20], p[21], p[22], p[23]]));
                if inode != 0 {
                    map.entry(inode).or_insert(SockXinfo {
                        inode,
                        netns_inode: netns,
                        kind: SockKind::Vsock { sock_type, st, lcid, rcid, lport, rport },
                    });
                }
            }
        }
        let step = (msg_len + 3) & !3;
        if step == 0 {
            break;
        }
        off += step;
    }
}

#[derive(Clone, Copy)]
enum AnonClass {
    Pidfd,
    Eventfd,
    Eventpoll,
    Timerfd,
    Signalfd,
    Inotify,
    BpfProg,
    BpfMap,
    Generic,
}

#[derive(Clone)]
struct InotifyWatch {
    ino: u64,
    maj: u32,
    min: u32,
}

#[derive(Clone)]
enum FileSpecific {
    None,
    Error { syscall: &'static str, errno: i32, has_kname: bool },
    Nsfs { clone_type: &'static str },
    Pidfd { target_pid: i32, nspid: String },
    Eventfd { id: i32 },
    Eventpoll { tfds: Vec<i32> },
    Timerfd { clockid: i32, val_sec: u64, val_nsec: u64, int_sec: u64, int_nsec: u64 },
    Signalfd { sigmask: u64 },
    Inotify { watches: Vec<InotifyWatch> },
    BpfProg { id: i32, prog_type: i32, tag: String },
    BpfMap { id: i32, map_type: i32 },
    Tun { iff: Option<String>, devnetns: u64, socknetns: u64 },
    Ptmx { tty_index: i32 },
    Pts,
    Sock { protoname: String },
    Mqueue,
}

#[derive(Clone)]
struct LsfdRow {
    #[allow(dead_code)]
    row_id: usize,
    pid: i32,
    tid: i32,
    command: String,
    uid: u32,
    user: String,
    kthread: bool,
    fd_num: Option<i32>,
    assoc_str: String,
    is_mapped: bool,
    has_mnt_id: bool,
    kname: String,
    dev: u64,
    rdev: u64,
    ino: u64,
    mode: u32,
    nlink: u64,
    fuid: u32,
    size: i64,
    assoc_mode: u32,
    pos: u64,
    sys_flags: u32,
    mnt_id: u32,
    map_start: u64,
    map_end: u64,
    locked_read: bool,
    locked_write: bool,
    multiplexed: bool,
    anon_class: Option<(AnonClass, String)>,
    spec: FileSpecific,
    endpoints: String,
}

impl LsfdRow {
    fn is_error(&self) -> bool {
        matches!(self.spec, FileSpecific::Error { .. })
    }

    fn is_readlink_error(&self) -> bool {
        matches!(self.spec, FileSpecific::Error { has_kname: false, .. })
    }

    fn is_stat_error(&self) -> bool {
        matches!(self.spec, FileSpecific::Error { has_kname: true, .. })
    }

    fn does_have_fdinfo_alike(&self) -> bool {
        self.fd_num.is_some() || self.is_mapped
    }

    fn deleted(&self) -> bool {
        !self.is_error() && self.nlink == 0
    }

    fn cooked_name(&self, sys_tables: &SysTables, procs_comm: &BTreeMap<i32, String>) -> String {
        if self.is_readlink_error() {
            return String::new();
        }
        if self.is_stat_error() {
            return self.kname.clone();
        }
        if let Some(sx) = if matches!(self.spec, FileSpecific::Sock { .. }) {
            sys_tables.sock_xinfos.get(&self.ino)
        } else {
            None
        } {
            match &sx.kind {
                SockKind::Unix { acceptcon, sock_type, st, path, .. } => {
                    let protoname = match &self.spec {
                        FileSpecific::Sock { protoname } => protoname.as_str(),
                        _ => "",
                    };
                    let state_s = if *acceptcon { "listen" } else { unix_decode_state(*st) };
                    let path_part = if !path.is_empty() {
                        format!(" path={path}")
                    } else {
                        String::new()
                    };
                    if protoname == "UNIX-STREAM" {
                        return format!("state={state_s}{path_part}");
                    }
                    return format!(
                        "state={state_s}{path_part} type={}",
                        sock_decode_type(*sock_type)
                    );
                }
                SockKind::L4 { proto, laddr, raddr, lport, rport, st, is_any_remote, is_v6 } => {
                    let st_s = l4_decode_state(*st);
                    let (d0, d1) = if *is_v6 { ("[", "]") } else { ("", "") };
                    let omit_remote = match proto {
                        L4Proto::Tcp => *st == 10, // TCP_LISTEN
                        L4Proto::Udp | L4Proto::Udplite => *is_any_remote && *rport == 0,
                    };
                    if omit_remote {
                        return format!("state={st_s} laddr={d0}{laddr}{d1}:{lport}");
                    }
                    return format!(
                        "state={st_s} laddr={d0}{laddr}{d1}:{lport} raddr={d0}{raddr}{d1}:{rport}"
                    );
                }
                SockKind::Raw { is_v6, is_ping, protocol, laddr, raddr, st, is_any_remote } => {
                    let st_s = l4_decode_state(*st);
                    let label = if *is_ping { "id" } else { "protocol" };
                    let val_s = if *is_ping {
                        format!("{protocol}")
                    } else if let Some(pn) =
                        raw_decode_protocol(*protocol, *is_v6, &sys_tables.etc_protos)
                    {
                        pn
                    } else {
                        format!("unknown({protocol})")
                    };
                    if *is_any_remote {
                        return format!("state={st_s} {label}={val_s} laddr={laddr}");
                    }
                    return format!("state={st_s} {label}={val_s} laddr={laddr} raddr={raddr}");
                }
                SockKind::Netlink { protocol, lportid, groups } => {
                    let p_s = netlink_decode_protocol(*protocol);
                    if *groups != 0 {
                        return format!("protocol={p_s} lport={lportid} groups={groups}");
                    }
                    return format!("protocol={p_s} lport={lportid}");
                }
                SockKind::Packet { sock_type, protocol, iface } => {
                    let t_s = sock_decode_type(*sock_type);
                    let p_s = packet_decode_protocol(*protocol)
                        .map(String::from)
                        .unwrap_or_else(|| format!("unknown({protocol})"));
                    if let Some(ifname) = sys_tables.ifaces.get(iface) {
                        return format!("type={t_s} protocol={p_s} iface={ifname}");
                    }
                    return format!("type={t_s} protocol={p_s}");
                }
                SockKind::Vsock { sock_type, st, lcid, rcid, lport, rport } => {
                    let st_s = l4_decode_state(*st);
                    let t_s = sock_decode_type(u16::from(*sock_type));
                    let la = format_vsock_addr(*lcid, *lport);
                    if *st == 10 {
                        return format!("state={st_s} type={t_s} laddr={la}");
                    }
                    let ra = format_vsock_addr(*rcid, *rport);
                    return format!("state={st_s} type={t_s} laddr={la} raddr={ra}");
                }
            }
        }

        match &self.spec {
            FileSpecific::Pidfd { target_pid, nspid } => {
                let comm = procs_comm.get(target_pid).map(|s| s.as_str()).unwrap_or("");
                return format!("pid={target_pid} comm={comm} nspid={nspid}");
            }
            FileSpecific::Eventfd { id } => return format!("id={id}"),
            FileSpecific::Eventpoll { tfds } => {
                let list: Vec<String> = tfds.iter().map(|d| format!("{d}")).collect();
                return format!("tfds={}", list.join(","));
            }
            FileSpecific::Timerfd { clockid, val_sec, val_nsec, int_sec, int_nsec } => {
                let mut s = format!("clockid={}", decode_clockid(*clockid));
                if *val_sec != 0 || *val_nsec != 0 {
                    s.push_str(&format!(" remaining={val_sec}.{val_nsec:09}"));
                }
                if *int_sec != 0 || *int_nsec != 0 {
                    s.push_str(&format!(" interval={int_sec}.{int_nsec:09}"));
                }
                return s;
            }
            FileSpecific::Signalfd { sigmask } => {
                return format!("mask={}", decode_sigmask(*sigmask));
            }
            FileSpecific::Inotify { watches } => {
                let items: Vec<String> = watches
                    .iter()
                    .map(|w| {
                        let src = sys_tables.decode_source(linux_makedev(w.maj, w.min), true, true);
                        format!("{}@{src}", w.ino)
                    })
                    .collect();
                return format!("inodes={}", items.join(","));
            }
            FileSpecific::BpfProg { id, prog_type, tag } => {
                let t = bpf_prog_type_name(*prog_type)
                    .map(String::from)
                    .unwrap_or_else(|| format!("UNKNOWN({prog_type})"));
                let mut s = format!("id={id} type={t}");
                if !tag.is_empty() {
                    s.push_str(&format!(" tag={tag}"));
                }
                return s;
            }
            FileSpecific::BpfMap { id, map_type } => {
                let t = bpf_map_type_name(*map_type)
                    .map(String::from)
                    .unwrap_or_else(|| format!("UNKNOWN({map_type})"));
                return format!("id={id} type={t}");
            }
            FileSpecific::Tun { iff: Some(iff), devnetns, socknetns } => {
                let mut s = format!("iface={iff}");
                if *devnetns != 0 {
                    s.push_str(&format!(" devnetns={devnetns}"));
                }
                if *socknetns != 0 {
                    s.push_str(&format!(" socknetns={socknetns}"));
                }
                return s;
            }
            FileSpecific::Ptmx { tty_index } => {
                if *tty_index < 0 {
                    return String::from("tty-index=");
                }
                return format!("tty-index={tty_index}");
            }
            _ => {}
        }

        if self.nlink == 0 {
            if let Some(pos) = self.kname.rfind("(deleted)") {
                return String::from(&self.kname[..pos]);
            }
        }
        self.kname.clone()
    }

    fn cell_value(
        &self,
        col: ColId,
        sys_tables: &SysTables,
        procs_comm: &BTreeMap<i32, String>,
        page_size: usize,
    ) -> ScolsCell {
        let ftype_bits = lsfd_file_type_bits(self.mode);
        let is_chr = !self.is_error() && ftype_bits == 0o020000;
        let is_blk = !self.is_error() && ftype_bits == 0o060000;
        let is_fifo = !self.is_error() && ftype_bits == 0o010000;
        let is_sock = !self.is_error() && ftype_bits == 0o140000;
        let maj_dev = linux_major(self.dev);
        let min_dev = linux_minor(self.dev);
        let maj_rdev = linux_major(self.rdev);
        let min_rdev = linux_minor(self.rdev);
        let sock_x = if is_sock { sys_tables.sock_xinfos.get(&self.ino) } else { None };

        match col {
            ColId::Command => ScolsCell::Str(self.command.as_bytes().to_vec()),
            ColId::Pid => ScolsCell::U64(self.pid as u64),
            ColId::Tid => ScolsCell::U64(self.tid as u64),
            ColId::Uid => ScolsCell::U64(u64::from(self.uid)),
            ColId::User => ScolsCell::Str(self.user.as_bytes().to_vec()),
            ColId::Kthread => ScolsCell::Bool(self.kthread),
            ColId::Assoc => ScolsCell::Str(self.assoc_str.as_bytes().to_vec()),
            ColId::Fd => match self.fd_num {
                Some(fd) => ScolsCell::U64(fd as u64),
                None => ScolsCell::Empty(ScolsDataType::U64),
            },
            ColId::Kname => {
                if self.is_readlink_error() {
                    ScolsCell::Empty(ScolsDataType::String)
                } else {
                    ScolsCell::Str(self.kname.as_bytes().to_vec())
                }
            }
            ColId::Name => {
                let s = self.cooked_name(sys_tables, procs_comm);
                if s.is_empty() && self.is_readlink_error() {
                    ScolsCell::Empty(ScolsDataType::String)
                } else {
                    ScolsCell::Str(s.into_bytes())
                }
            }
            ColId::Devtype => {
                let dt = if is_blk {
                    "blk"
                } else if is_chr {
                    "char"
                } else {
                    "nodev"
                };
                ScolsCell::Str(dt.as_bytes().to_vec())
            }
            ColId::Mode => {
                if self.is_error() {
                    ScolsCell::Str(b"???".to_vec())
                } else if self.does_have_fdinfo_alike() {
                    let r = if (self.assoc_mode & 0o400) != 0 { b'r' } else { b'-' };
                    let w = if (self.assoc_mode & 0o200) != 0 { b'w' } else { b'-' };
                    let x = if self.is_mapped && (self.assoc_mode & 0o100) != 0 {
                        b'x'
                    } else {
                        b'-'
                    };
                    ScolsCell::Str(vec![r, w, x])
                } else {
                    ScolsCell::Str(b"---".to_vec())
                }
            }
            ColId::Xmode => {
                let (r, w, x, d) = if self.is_error() {
                    (b'?', b'?', b'?', b'?')
                } else if self.does_have_fdinfo_alike() {
                    (
                        if (self.assoc_mode & 0o400) != 0 { b'r' } else { b'-' },
                        if (self.assoc_mode & 0o200) != 0 { b'w' } else { b'-' },
                        if self.is_mapped && (self.assoc_mode & 0o100) != 0 { b'x' } else { b'-' },
                        if self.nlink == 0 { b'D' } else { b'-' },
                    )
                } else {
                    (b'-', b'-', b'-', if self.nlink == 0 { b'D' } else { b'-' })
                };
                let l = if self.locked_write {
                    b'L'
                } else if self.locked_read {
                    b'l'
                } else {
                    b'-'
                };
                let m = if self.multiplexed { b'm' } else { b'-' };
                ScolsCell::Str(vec![r, w, x, d, l, m])
            }
            ColId::Pos => {
                let v = if !self.is_error() && self.does_have_fdinfo_alike() { self.pos } else { 0 };
                ScolsCell::U64(v)
            }
            ColId::Flags => {
                if self.fd_num.is_none() || self.sys_flags == 0 {
                    ScolsCell::Empty(ScolsDataType::String)
                } else {
                    let s = decode_file_flags(self.sys_flags);
                    if s.is_empty() {
                        ScolsCell::Empty(ScolsDataType::String)
                    } else {
                        ScolsCell::Str(s.into_bytes())
                    }
                }
            }
            ColId::Maplen => {
                if !self.is_mapped || self.is_error() {
                    ScolsCell::Empty(ScolsDataType::U64)
                } else {
                    let pgsz = page_size.max(4096) as u64;
                    ScolsCell::U64(self.map_end.saturating_sub(self.map_start) / pgsz)
                }
            }
            ColId::Sttype => {
                if self.is_error() {
                    ScolsCell::Empty(ScolsDataType::String)
                } else {
                    ScolsCell::Str(strftype(self.mode).as_bytes().to_vec())
                }
            }
            ColId::Type => match &self.spec {
                FileSpecific::Error { .. } => ScolsCell::Str(b"ERROR".to_vec()),
                FileSpecific::Mqueue => ScolsCell::Str(b"mqueue".to_vec()),
                FileSpecific::Pidfd { .. } => ScolsCell::Str(b"pidfd".to_vec()),
                FileSpecific::Sock { protoname } if !protoname.is_empty() => {
                    ScolsCell::Str(protoname.as_bytes().to_vec())
                }
                _ => {
                    if let Some((_, cls_name)) = &self.anon_class {
                        ScolsCell::Str(cls_name.as_bytes().to_vec())
                    } else {
                        ScolsCell::Str(strftype(self.mode).as_bytes().to_vec())
                    }
                }
            },
            ColId::Ainodeclass => match &self.anon_class {
                Some((_, cls_name)) => ScolsCell::Str(cls_name.as_bytes().to_vec()),
                None => ScolsCell::Empty(ScolsDataType::String),
            },
            ColId::Inode => {
                if self.is_error() {
                    ScolsCell::Empty(ScolsDataType::U64)
                } else {
                    ScolsCell::U64(self.ino)
                }
            }
            ColId::Fuid => {
                if self.is_error() {
                    ScolsCell::Empty(ScolsDataType::U64)
                } else {
                    ScolsCell::U64(u64::from(self.fuid))
                }
            }
            ColId::Owner => ScolsCell::Empty(ScolsDataType::String),
            ColId::Size => {
                if self.is_error() {
                    ScolsCell::Empty(ScolsDataType::U64)
                } else {
                    ScolsCell::U64(self.size.max(0) as u64)
                }
            }
            ColId::Nlink => {
                if self.is_error() {
                    ScolsCell::Empty(ScolsDataType::U64)
                } else {
                    ScolsCell::U64(self.nlink)
                }
            }
            ColId::Deleted => {
                if self.is_error() {
                    ScolsCell::Empty(ScolsDataType::Bool)
                } else {
                    ScolsCell::Bool(self.deleted())
                }
            }
            ColId::Mntid => {
                if self.is_error() {
                    ScolsCell::Empty(ScolsDataType::U64)
                } else {
                    ScolsCell::U64(if self.has_mnt_id { u64::from(self.mnt_id) } else { 0 })
                }
            }
            ColId::Dev => {
                if self.is_error() {
                    ScolsCell::Empty(ScolsDataType::String)
                } else {
                    ScolsCell::Str(format!("{maj_dev}:{min_dev}").into_bytes())
                }
            }
            ColId::MajMin => {
                if self.is_error() {
                    ScolsCell::Empty(ScolsDataType::String)
                } else if is_blk || is_chr {
                    ScolsCell::Str(format!("{maj_rdev}:{min_rdev}").into_bytes())
                } else {
                    ScolsCell::Str(format!("{maj_dev}:{min_dev}").into_bytes())
                }
            }
            ColId::Rdev => {
                if self.is_error() {
                    ScolsCell::Empty(ScolsDataType::String)
                } else {
                    ScolsCell::Str(format!("{maj_rdev}:{min_rdev}").into_bytes())
                }
            }
            ColId::Blkdrv => {
                if is_blk {
                    let s = sys_tables
                        .blkdrvs
                        .get(&maj_rdev)
                        .cloned()
                        .unwrap_or_else(|| format!("{maj_rdev}"));
                    ScolsCell::Str(s.into_bytes())
                } else {
                    ScolsCell::Empty(ScolsDataType::String)
                }
            }
            ColId::Chrdrv => {
                if is_chr {
                    let s = sys_tables
                        .chrdrvs
                        .get(&maj_rdev)
                        .cloned()
                        .unwrap_or_else(|| format!("{maj_rdev}"));
                    ScolsCell::Str(s.into_bytes())
                } else {
                    ScolsCell::Empty(ScolsDataType::String)
                }
            }
            ColId::Miscdev => {
                if is_chr && sys_tables.chrdrvs.get(&maj_rdev).map(|s| s.as_str()) == Some("misc")
                {
                    let s = sys_tables
                        .miscdevs
                        .get(&min_rdev)
                        .cloned()
                        .unwrap_or_else(|| format!("{min_rdev}"));
                    ScolsCell::Str(s.into_bytes())
                } else {
                    ScolsCell::Empty(ScolsDataType::String)
                }
            }
            ColId::Partition => {
                if self.is_error() {
                    ScolsCell::Empty(ScolsDataType::String)
                } else if is_blk {
                    if let Some(p) = sys_tables.partitions.get(&self.rdev) {
                        ScolsCell::Str(p.as_bytes().to_vec())
                    } else if let Some(d) = sys_tables.blkdrvs.get(&maj_rdev) {
                        ScolsCell::Str(format!("{d}:{min_rdev}").into_bytes())
                    } else {
                        ScolsCell::Str(format!("{maj_rdev}:{min_rdev}").into_bytes())
                    }
                } else {
                    ScolsCell::Str(sys_tables.decode_source(self.dev, false, true).into_bytes())
                }
            }
            ColId::Source => match &self.spec {
                FileSpecific::Error { syscall, errno, .. } => {
                    let s = match errno_name(*errno) {
                        Some(en) => format!("{syscall}:{en}"),
                        None => format!("{syscall}:unknown({errno})"),
                    };
                    ScolsCell::Str(s.into_bytes())
                }
                _ => {
                    if is_blk {
                        return self.cell_value(ColId::Partition, sys_tables, procs_comm, page_size);
                    }
                    if is_chr {
                        if let Some(tty) = sys_tables.lookup_ttydrv(maj_rdev, min_rdev) {
                            let s = if tty.minor_start == tty.minor_end {
                                tty.name.clone()
                            } else {
                                format!("{}:{min_rdev}", tty.name)
                            };
                            return ScolsCell::Str(s.into_bytes());
                        }
                        if let Some(drv) = sys_tables.chrdrvs.get(&maj_rdev) {
                            if drv == "misc" {
                                let ms = sys_tables
                                    .miscdevs
                                    .get(&min_rdev)
                                    .cloned()
                                    .unwrap_or_else(|| format!("{min_rdev}"));
                                return ScolsCell::Str(format!("misc:{ms}").into_bytes());
                            }
                            return ScolsCell::Str(format!("{drv}:{min_rdev}").into_bytes());
                        }
                        return ScolsCell::Str(format!("{maj_rdev}:{min_rdev}").into_bytes());
                    }
                    if self.anon_class.is_some() {
                        return ScolsCell::Str(b"anon_inodefs".to_vec());
                    }
                    if is_fifo && maj_dev == 0 && self.kname.starts_with("pipe:") {
                        return ScolsCell::Str(b"pipefs".to_vec());
                    }
                    if is_sock && maj_dev == 0 && self.kname.starts_with("socket:") {
                        return ScolsCell::Str(b"sockfs".to_vec());
                    }
                    ScolsCell::Str(sys_tables.decode_source(self.dev, true, true).into_bytes())
                }
            },
            ColId::NsName => match &self.spec {
                FileSpecific::Nsfs { clone_type } if *clone_type != "unknown" => {
                    ScolsCell::Str(format!("{clone_type}:[{}]", self.ino).into_bytes())
                }
                FileSpecific::Nsfs { clone_type } => {
                    ScolsCell::Str(format!("{clone_type}:[{}]", self.ino).into_bytes())
                }
                _ => ScolsCell::Empty(ScolsDataType::String),
            },
            ColId::NsType => match &self.spec {
                FileSpecific::Nsfs { clone_type } => {
                    ScolsCell::Str(clone_type.as_bytes().to_vec())
                }
                _ => ScolsCell::Empty(ScolsDataType::String),
            },
            ColId::PidfdComm => match &self.spec {
                FileSpecific::Pidfd { target_pid, .. } => match procs_comm.get(target_pid) {
                    Some(c) => ScolsCell::Str(c.as_bytes().to_vec()),
                    None => ScolsCell::Empty(ScolsDataType::String),
                },
                _ => ScolsCell::Empty(ScolsDataType::String),
            },
            ColId::PidfdNspid => match &self.spec {
                FileSpecific::Pidfd { nspid, .. } if !nspid.is_empty() => {
                    ScolsCell::Str(nspid.as_bytes().to_vec())
                }
                _ => ScolsCell::Empty(ScolsDataType::String),
            },
            ColId::PidfdPid => match &self.spec {
                FileSpecific::Pidfd { target_pid, .. } => ScolsCell::U64(*target_pid as u64),
                _ => ScolsCell::Empty(ScolsDataType::U64),
            },
            ColId::EventfdId => match &self.spec {
                FileSpecific::Eventfd { id } => ScolsCell::U64(*id as u64),
                _ => ScolsCell::Empty(ScolsDataType::U64),
            },
            ColId::EventpollTfds => match &self.spec {
                FileSpecific::Eventpoll { tfds } if !tfds.is_empty() => {
                    let s: Vec<String> = tfds.iter().map(|d| format!("{d}")).collect();
                    ScolsCell::Str(s.join("\n").into_bytes())
                }
                _ => ScolsCell::Empty(ScolsDataType::String),
            },
            ColId::TimerfdClockid => match &self.spec {
                FileSpecific::Timerfd { clockid, .. } => {
                    ScolsCell::Str(decode_clockid(*clockid).as_bytes().to_vec())
                }
                _ => ScolsCell::Empty(ScolsDataType::String),
            },
            ColId::TimerfdInterval => match &self.spec {
                FileSpecific::Timerfd { int_sec, int_nsec, .. } => {
                    let s = format!("{int_sec}.{int_nsec:09}");
                    ScolsCell::Str(s.into_bytes())
                }
                _ => ScolsCell::Empty(ScolsDataType::Float),
            },
            ColId::TimerfdRemaining => match &self.spec {
                FileSpecific::Timerfd { val_sec, val_nsec, .. } => {
                    let s = format!("{val_sec}.{val_nsec:09}");
                    ScolsCell::Str(s.into_bytes())
                }
                _ => ScolsCell::Empty(ScolsDataType::Float),
            },
            ColId::SignalfdMask => match &self.spec {
                FileSpecific::Signalfd { sigmask } => {
                    ScolsCell::Str(decode_sigmask(*sigmask).into_bytes())
                }
                _ => ScolsCell::Empty(ScolsDataType::String),
            },
            ColId::InotifyInodes => match &self.spec {
                FileSpecific::Inotify { watches } if !watches.is_empty() => {
                    let s: Vec<String> = watches
                        .iter()
                        .map(|w| {
                            let src = sys_tables.decode_source(linux_makedev(w.maj, w.min), true, true);
                            format!("{}@{src}", w.ino)
                        })
                        .collect();
                    ScolsCell::Str(s.join("\n").into_bytes())
                }
                _ => ScolsCell::Empty(ScolsDataType::String),
            },
            ColId::InotifyInodesRaw => match &self.spec {
                FileSpecific::Inotify { watches } if !watches.is_empty() => {
                    let s: Vec<String> = watches
                        .iter()
                        .map(|w| {
                            let src = sys_tables.decode_source(linux_makedev(w.maj, w.min), false, false);
                            format!("{}@{src}", w.ino)
                        })
                        .collect();
                    ScolsCell::Str(s.join("\n").into_bytes())
                }
                _ => ScolsCell::Empty(ScolsDataType::String),
            },
            ColId::BpfProgId => match &self.spec {
                FileSpecific::BpfProg { id, .. } => ScolsCell::U64(*id as u64),
                _ => ScolsCell::Empty(ScolsDataType::U64),
            },
            ColId::BpfProgTag => match &self.spec {
                FileSpecific::BpfProg { tag, .. } => ScolsCell::Str(tag.as_bytes().to_vec()),
                _ => ScolsCell::Empty(ScolsDataType::String),
            },
            ColId::BpfProgType => match &self.spec {
                FileSpecific::BpfProg { prog_type, .. } => {
                    let s = bpf_prog_type_name(*prog_type)
                        .map(String::from)
                        .unwrap_or_else(|| format!("UNKNOWN({prog_type})"));
                    ScolsCell::Str(s.into_bytes())
                }
                _ => ScolsCell::Empty(ScolsDataType::String),
            },
            ColId::BpfProgTypeRaw => match &self.spec {
                FileSpecific::BpfProg { prog_type, .. } => ScolsCell::U64(*prog_type as u64),
                _ => ScolsCell::Empty(ScolsDataType::U64),
            },
            ColId::BpfMapId => match &self.spec {
                FileSpecific::BpfMap { id, .. } => ScolsCell::U64(*id as u64),
                _ => ScolsCell::Empty(ScolsDataType::U64),
            },
            ColId::BpfMapType => match &self.spec {
                FileSpecific::BpfMap { map_type, .. } => {
                    let s = bpf_map_type_name(*map_type)
                        .map(String::from)
                        .unwrap_or_else(|| format!("UNKNOWN({map_type})"));
                    ScolsCell::Str(s.into_bytes())
                }
                _ => ScolsCell::Empty(ScolsDataType::String),
            },
            ColId::BpfMapTypeRaw => match &self.spec {
                FileSpecific::BpfMap { map_type, .. } => ScolsCell::U64(*map_type as u64),
                _ => ScolsCell::Empty(ScolsDataType::U64),
            },
            ColId::BpfName => match &self.spec {
                FileSpecific::BpfProg { .. } | FileSpecific::BpfMap { .. } => {
                    ScolsCell::Str(Vec::new())
                }
                _ => ScolsCell::Empty(ScolsDataType::String),
            },
            ColId::TunDevnetns => match &self.spec {
                FileSpecific::Tun { devnetns, .. } if *devnetns != 0 => ScolsCell::U64(*devnetns),
                _ => ScolsCell::Empty(ScolsDataType::U64),
            },
            ColId::TunIface => match &self.spec {
                FileSpecific::Tun { iff: Some(iff), .. } => ScolsCell::Str(iff.as_bytes().to_vec()),
                _ => ScolsCell::Empty(ScolsDataType::String),
            },
            ColId::PtmxTtyIndex => match &self.spec {
                FileSpecific::Ptmx { tty_index } => ScolsCell::Str(format!("{tty_index}").into_bytes()),
                _ => ScolsCell::Empty(ScolsDataType::U64),
            },
            ColId::Endpoints => {
                if self.endpoints.is_empty() {
                    ScolsCell::Empty(ScolsDataType::String)
                } else {
                    ScolsCell::Str(self.endpoints.as_bytes().to_vec())
                }
            }
            ColId::SockProtoname => match &self.spec {
                FileSpecific::Sock { protoname } if !protoname.is_empty() => {
                    ScolsCell::Str(protoname.as_bytes().to_vec())
                }
                _ => ScolsCell::Empty(ScolsDataType::String),
            },
            ColId::SockNetns => {
                if let FileSpecific::Tun { socknetns, .. } = &self.spec {
                    if *socknetns != 0 {
                        return ScolsCell::U64(*socknetns);
                    }
                }
                if let Some(sx) = sock_x {
                    if sx.netns_inode != 0 {
                        return ScolsCell::U64(sx.netns_inode);
                    }
                }
                ScolsCell::Empty(ScolsDataType::U64)
            }
            ColId::SockType => {
                if let Some(sx) = sock_x {
                    let s = match &sx.kind {
                        SockKind::Unix { sock_type, .. } => sock_decode_type(*sock_type),
                        SockKind::L4 { proto: L4Proto::Tcp, .. } => "stream",
                        SockKind::L4 { proto: L4Proto::Udp | L4Proto::Udplite, .. } => "dgram",
                        SockKind::Raw { is_ping: true, .. } => "dgram",
                        SockKind::Raw { is_ping: false, .. } => "raw",
                        SockKind::Netlink { .. } => "raw",
                        SockKind::Packet { sock_type, .. } => sock_decode_type(*sock_type),
                        SockKind::Vsock { sock_type, .. } => sock_decode_type(u16::from(*sock_type)),
                    };
                    ScolsCell::Str(s.as_bytes().to_vec())
                } else {
                    ScolsCell::Empty(ScolsDataType::String)
                }
            }
            ColId::SockState => {
                if let Some(sx) = sock_x {
                    match &sx.kind {
                        SockKind::Unix { acceptcon, st, .. } => {
                            let s = if *acceptcon { "listen" } else { unix_decode_state(*st) };
                            ScolsCell::Str(s.as_bytes().to_vec())
                        }
                        SockKind::L4 { st, .. }
                        | SockKind::Raw { st, .. }
                        | SockKind::Vsock { st, .. } => {
                            ScolsCell::Str(l4_decode_state(*st).as_bytes().to_vec())
                        }
                        SockKind::Netlink { .. } | SockKind::Packet { .. } => {
                            ScolsCell::Empty(ScolsDataType::String)
                        }
                    }
                } else {
                    ScolsCell::Empty(ScolsDataType::String)
                }
            }
            ColId::SockListening => {
                if is_sock {
                    let listening = sock_x.is_some_and(|sx| match &sx.kind {
                        SockKind::Unix { acceptcon, .. } => *acceptcon,
                        SockKind::L4 { proto: L4Proto::Tcp, st, .. } => *st == 10,
                        SockKind::Vsock { st, .. } => *st == 10,
                        _ => false,
                    });
                    ScolsCell::Bool(listening)
                } else {
                    ScolsCell::Empty(ScolsDataType::Bool)
                }
            }
            ColId::SockShutdown => {
                if is_sock {
                    if let Some(sx) = sock_x {
                        if let SockKind::Unix { shutdown_mask: Some(mask), .. } = &sx.kind {
                            let r = if (mask & 1) != 0 { b'-' } else { b'r' };
                            let w = if (mask & 2) != 0 { b'-' } else { b'w' };
                            return ScolsCell::Str(vec![r, w]);
                        }
                    }
                    ScolsCell::Str(b"??".to_vec())
                } else {
                    ScolsCell::Empty(ScolsDataType::String)
                }
            }
            ColId::InetLaddr => match sock_x.map(|sx| &sx.kind) {
                Some(SockKind::L4 { is_v6: false, laddr, .. })
                | Some(SockKind::Raw { is_v6: false, laddr, .. }) => {
                    ScolsCell::Str(laddr.as_bytes().to_vec())
                }
                _ => ScolsCell::Empty(ScolsDataType::String),
            },
            ColId::InetRaddr => match sock_x.map(|sx| &sx.kind) {
                Some(SockKind::L4 { is_v6: false, raddr, .. })
                | Some(SockKind::Raw { is_v6: false, raddr, .. }) => {
                    ScolsCell::Str(raddr.as_bytes().to_vec())
                }
                _ => ScolsCell::Empty(ScolsDataType::String),
            },
            ColId::Inet6Laddr => match sock_x.map(|sx| &sx.kind) {
                Some(SockKind::L4 { is_v6: true, laddr, .. })
                | Some(SockKind::Raw { is_v6: true, laddr, .. }) => {
                    ScolsCell::Str(laddr.as_bytes().to_vec())
                }
                _ => ScolsCell::Empty(ScolsDataType::String),
            },
            ColId::Inet6Raddr => match sock_x.map(|sx| &sx.kind) {
                Some(SockKind::L4 { is_v6: true, raddr, .. })
                | Some(SockKind::Raw { is_v6: true, raddr, .. }) => {
                    ScolsCell::Str(raddr.as_bytes().to_vec())
                }
                _ => ScolsCell::Empty(ScolsDataType::String),
            },
            ColId::TcpLaddr => l4_addr_cell(sock_x, L4Proto::Tcp, true),
            ColId::TcpRaddr => l4_addr_cell(sock_x, L4Proto::Tcp, false),
            ColId::TcpLport => l4_port_cell(sock_x, L4Proto::Tcp, true),
            ColId::TcpRport => l4_port_cell(sock_x, L4Proto::Tcp, false),
            ColId::UdpLaddr => l4_addr_cell(sock_x, L4Proto::Udp, true),
            ColId::UdpRaddr => l4_addr_cell(sock_x, L4Proto::Udp, false),
            ColId::UdpLport => l4_port_cell(sock_x, L4Proto::Udp, true),
            ColId::UdpRport => l4_port_cell(sock_x, L4Proto::Udp, false),
            ColId::UdpliteLaddr => l4_addr_cell(sock_x, L4Proto::Udplite, true),
            ColId::UdpliteRaddr => l4_addr_cell(sock_x, L4Proto::Udplite, false),
            ColId::UdpliteLport => l4_port_cell(sock_x, L4Proto::Udplite, true),
            ColId::UdpliteRport => l4_port_cell(sock_x, L4Proto::Udplite, false),
            ColId::RawProtocol => match sock_x.map(|sx| &sx.kind) {
                Some(SockKind::Raw { is_v6, is_ping: false, protocol, .. }) => {
                    let s = raw_decode_protocol(*protocol, *is_v6, &sys_tables.etc_protos)
                        .unwrap_or_else(|| format!("{protocol}"));
                    ScolsCell::Str(s.into_bytes())
                }
                _ => ScolsCell::Empty(ScolsDataType::String),
            },
            ColId::RawProtocolRaw => match sock_x.map(|sx| &sx.kind) {
                Some(SockKind::Raw { is_ping: false, protocol, .. }) => {
                    ScolsCell::U64(u64::from(*protocol))
                }
                _ => ScolsCell::Empty(ScolsDataType::U64),
            },
            ColId::PingId => match sock_x.map(|sx| &sx.kind) {
                Some(SockKind::Raw { is_ping: true, protocol, .. }) => {
                    ScolsCell::U64(u64::from(*protocol))
                }
                _ => ScolsCell::Empty(ScolsDataType::U64),
            },
            ColId::NetlinkGroups => match sock_x.map(|sx| &sx.kind) {
                Some(SockKind::Netlink { groups, .. }) => ScolsCell::U64(u64::from(*groups)),
                _ => ScolsCell::Empty(ScolsDataType::U64),
            },
            ColId::NetlinkLport => match sock_x.map(|sx| &sx.kind) {
                Some(SockKind::Netlink { lportid, .. }) => ScolsCell::U64(u64::from(*lportid)),
                _ => ScolsCell::Empty(ScolsDataType::U64),
            },
            ColId::NetlinkProtocol => match sock_x.map(|sx| &sx.kind) {
                Some(SockKind::Netlink { protocol, .. }) => {
                    ScolsCell::Str(netlink_decode_protocol(*protocol).as_bytes().to_vec())
                }
                _ => ScolsCell::Empty(ScolsDataType::String),
            },
            ColId::PacketIface => match sock_x.map(|sx| &sx.kind) {
                Some(SockKind::Packet { iface, .. }) => match sys_tables.ifaces.get(iface) {
                    Some(name) => ScolsCell::Str(name.as_bytes().to_vec()),
                    None => ScolsCell::Empty(ScolsDataType::String),
                },
                _ => ScolsCell::Empty(ScolsDataType::String),
            },
            ColId::PacketProtocol => match sock_x.map(|sx| &sx.kind) {
                Some(SockKind::Packet { protocol, .. }) => {
                    let s = packet_decode_protocol(*protocol)
                        .map(String::from)
                        .unwrap_or_else(|| format!("unknown({protocol})"));
                    ScolsCell::Str(s.into_bytes())
                }
                _ => ScolsCell::Empty(ScolsDataType::String),
            },
            ColId::PacketProtocolRaw => match sock_x.map(|sx| &sx.kind) {
                Some(SockKind::Packet { protocol, .. }) => ScolsCell::U64(u64::from(*protocol)),
                _ => ScolsCell::Empty(ScolsDataType::U64),
            },
            ColId::UnixPath => match sock_x.map(|sx| &sx.kind) {
                Some(SockKind::Unix { path, .. }) if !path.is_empty() => {
                    ScolsCell::Str(path.as_bytes().to_vec())
                }
                _ => ScolsCell::Empty(ScolsDataType::String),
            },
            ColId::UnixIpeer => match sock_x.map(|sx| &sx.kind) {
                Some(SockKind::Unix { ipeer: Some(p), .. }) => ScolsCell::U64(*p),
                _ => ScolsCell::Empty(ScolsDataType::U64),
            },
            ColId::VsockLaddr => match sock_x.map(|sx| &sx.kind) {
                Some(SockKind::Vsock { lcid, lport, .. }) => {
                    ScolsCell::Str(format_vsock_addr(*lcid, *lport).into_bytes())
                }
                _ => ScolsCell::Empty(ScolsDataType::String),
            },
            ColId::VsockRaddr => match sock_x.map(|sx| &sx.kind) {
                Some(SockKind::Vsock { rcid, rport, .. }) => {
                    ScolsCell::Str(format_vsock_addr(*rcid, *rport).into_bytes())
                }
                _ => ScolsCell::Empty(ScolsDataType::String),
            },
            ColId::VsockLcid => match sock_x.map(|sx| &sx.kind) {
                Some(SockKind::Vsock { lcid, .. }) => ScolsCell::U64(u64::from(*lcid)),
                _ => ScolsCell::Empty(ScolsDataType::U64),
            },
            ColId::VsockRcid => match sock_x.map(|sx| &sx.kind) {
                Some(SockKind::Vsock { rcid, .. }) => ScolsCell::U64(u64::from(*rcid)),
                _ => ScolsCell::Empty(ScolsDataType::U64),
            },
            ColId::VsockLport => match sock_x.map(|sx| &sx.kind) {
                Some(SockKind::Vsock { lport, .. }) => ScolsCell::U64(u64::from(*lport)),
                _ => ScolsCell::Empty(ScolsDataType::U64),
            },
            ColId::VsockRport => match sock_x.map(|sx| &sx.kind) {
                Some(SockKind::Vsock { rport, .. }) => ScolsCell::U64(u64::from(*rport)),
                _ => ScolsCell::Empty(ScolsDataType::U64),
            },
        }
    }
}

fn l4_addr_cell(sock_x: Option<&SockXinfo>, target_proto: L4Proto, local: bool) -> ScolsCell {
    match sock_x.map(|sx| &sx.kind) {
        Some(SockKind::L4 { proto, is_v6, laddr, raddr, lport, rport, .. })
            if *proto == target_proto =>
        {
            let (d0, d1) = if *is_v6 { ("[", "]") } else { ("", "") };
            let s = if local {
                format!("{d0}{laddr}{d1}:{lport}")
            } else {
                format!("{d0}{raddr}{d1}:{rport}")
            };
            ScolsCell::Str(s.into_bytes())
        }
        _ => ScolsCell::Empty(ScolsDataType::String),
    }
}

fn l4_port_cell(sock_x: Option<&SockXinfo>, target_proto: L4Proto, local: bool) -> ScolsCell {
    match sock_x.map(|sx| &sx.kind) {
        Some(SockKind::L4 { proto, lport, rport, .. }) if *proto == target_proto => {
            ScolsCell::U64(u64::from(if local { *lport } else { *rport }))
        }
        _ => ScolsCell::Empty(ScolsDataType::U64),
    }
}

fn format_vsock_addr(cid: u32, port: u32) -> String {
    let c = match cid {
        u32::MAX => String::from("*"),
        0 => String::from("hypervisor"),
        1 => String::from("local"),
        2 => String::from("host"),
        _ => format!("{cid}"),
    };
    let p = if port == u32::MAX { String::from("*") } else { format!("{port}") };
    format!("{c}:{p}")
}

fn bpf_prog_type_name(t: i32) -> Option<&'static str> {
    const TABLE: [&str; 33] = [
        "unspec",
        "socket_filter",
        "kprobe",
        "sched_cls",
        "sched_act",
        "tracepoint",
        "xdp",
        "perf_event",
        "cgroup_skb",
        "cgroup_sock",
        "lwt_in",
        "lwt_out",
        "lwt_xmit",
        "sock_ops",
        "sk_skb",
        "cgroup_device",
        "sk_msg",
        "raw_tracepoint",
        "cgroup_sock_addr",
        "lwt_seg6local",
        "lirc_mode2",
        "sk_reuseport",
        "flow_dissector",
        "cgroup_sysctl",
        "raw_tracepoint_writable",
        "cgroup_sockopt",
        "tracing",
        "struct_ops",
        "ext",
        "lsm",
        "sk_lookup",
        "syscall",
        "netfilter",
    ];
    usize::try_from(t).ok().and_then(|i| TABLE.get(i).copied())
}

fn bpf_map_type_name(t: i32) -> Option<&'static str> {
    const TABLE: [&str; 34] = [
        "unspec",
        "hash",
        "array",
        "prog-array",
        "perf-event-array",
        "percpu-hash",
        "percpu-array",
        "stack-trace",
        "cgroup-array",
        "lru-hash",
        "lru-percpu-hash",
        "lpm-trie",
        "array-of-maps",
        "hash-of-maps",
        "devmap",
        "sockmap",
        "cpumap",
        "xskmap",
        "sockhash",
        "cgroup-storage",
        "reuseport-sockarray",
        "percpu-cgroup-storage",
        "queue",
        "stack",
        "sk-storage",
        "devmap-hash",
        "struct-ops",
        "ringbuf",
        "inode-storage",
        "task-storage",
        "bloom-filter",
        "user-ringbuf",
        "cgrp-storage",
        "arena",
    ];
    usize::try_from(t).ok().and_then(|i| TABLE.get(i).copied())
}

fn cell_display_str(cell: &ScolsCell) -> String {
    match cell {
        ScolsCell::Empty(_) => String::new(),
        ScolsCell::Str(b) => String::from_utf8_lossy(b).into_owned(),
        ScolsCell::U64(n) => format!("{n}"),
        ScolsCell::Float(f) => format!("{f}"),
        ScolsCell::Bool(b) => String::from(if *b { "1" } else { "0" }),
    }
}

fn cell_for_filter(
    row: &LsfdRow,
    col: ColId,
    sys_tables: &SysTables,
    procs_comm: &BTreeMap<i32, String>,
    page_size: usize,
) -> ScolsCell {
    let cell = row.cell_value(col, sys_tables, procs_comm, page_size);
    let target = COL_METAS[col as usize].filter_type();
    if target == ScolsDataType::Float {
        if let ScolsCell::Str(b) = &cell {
            if let Ok(f) = core::str::from_utf8(b).unwrap_or("").parse::<f64>() {
                return ScolsCell::Float(f);
            }
        }
    }
    if target == ScolsDataType::U64 {
        if let ScolsCell::Str(b) = &cell {
            if let Ok(u) = core::str::from_utf8(b).unwrap_or("").parse::<u64>() {
                return ScolsCell::U64(u);
            }
        }
    }
    cell
}

fn classify_anon_inode(kname: &str, sys_tables: &SysTables, dev: u64) -> Option<(AnonClass, String)> {
    if linux_major(dev) != 0 {
        return None;
    }
    let rest = kname.strip_prefix("anon_inode:")?;
    if rest.starts_with("[pidfd]") {
        return Some((AnonClass::Pidfd, String::from("pidfd")));
    }
    if rest.starts_with("[eventfd]") {
        return Some((AnonClass::Eventfd, String::from("eventfd")));
    }
    if rest.starts_with("[eventpoll]") {
        return Some((AnonClass::Eventpoll, String::from("eventpoll")));
    }
    if rest.starts_with("[timerfd]") {
        return Some((AnonClass::Timerfd, String::from("timerfd")));
    }
    if rest.starts_with("[signalfd]") {
        return Some((AnonClass::Signalfd, String::from("signalfd")));
    }
    if rest.starts_with("inotify") {
        return Some((AnonClass::Inotify, String::from("inotify")));
    }
    if rest.starts_with("bpf-prog") {
        return Some((AnonClass::BpfProg, String::from("bpf-prog")));
    }
    if rest.starts_with("bpf-map") {
        return Some((AnonClass::BpfMap, String::from("bpf-map")));
    }
    let _ = sys_tables;
    let cls = if let Some(inner) = rest.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        inner
    } else {
        rest
    };
    Some((AnonClass::Generic, String::from(cls)))
}

fn parse_fdinfo(sys: &dyn Sys, row: &mut LsfdRow, path: &[u8]) {
    let Ok(data) = sys.read_file(path) else { return };
    for line in data.split(|&b| b == b'\n') {
        let s = String::from_utf8_lossy(line);
        let Some((key, val_raw)) = s.split_once(':') else { continue };
        let val = val_raw.trim();

        match key {
            "pos" => {
                if let Ok(v) = val.parse::<u64>() {
                    row.pos = v;
                }
            }
            "flags" => {
                if let Ok(v) = u32::from_str_radix(val, 8) {
                    row.sys_flags = v;
                }
            }
            "mnt_id" => {
                if let Ok(v) = val.parse::<u32>() {
                    row.mnt_id = v;
                }
            }
            "lock" => {
                if let Some(mode) = val.split_whitespace().nth(3) {
                    if mode == "READ" {
                        row.locked_read = true;
                    } else if mode == "WRITE" {
                        row.locked_write = true;
                    }
                }
            }
            _ => {}
        }

        match &mut row.spec {
            FileSpecific::Pidfd { target_pid, nspid } => {
                if key == "Pid" {
                    if let Ok(v) = val.parse::<i32>() {
                        *target_pid = v;
                    }
                } else if key == "NSpid" {
                    *nspid = String::from(val);
                }
            }
            FileSpecific::Eventfd { id } => {
                if key == "eventfd-id" {
                    if let Ok(v) = val.parse::<i32>() {
                        *id = v;
                    }
                }
            }
            FileSpecific::Eventpoll { tfds } => {
                if key == "tfd" {
                    if let Some(tok) = val.split_whitespace().next() {
                        if let Ok(fd) = tok.parse::<i32>() {
                            tfds.push(fd);
                        }
                    }
                }
            }
            FileSpecific::Timerfd { clockid, val_sec, val_nsec, int_sec, int_nsec } => {
                if key == "clockid" {
                    if let Ok(c) = val.parse::<i32>() {
                        *clockid = c;
                    }
                } else if key == "it_value" || key == "it_interval" {
                    if let Some(inner) = val.strip_prefix('(').and_then(|x| x.strip_suffix(')')) {
                        if let Some((sec_s, nsec_s)) = inner.split_once(',') {
                            if let (Ok(sec), Ok(nsec)) =
                                (sec_s.trim().parse::<u64>(), nsec_s.trim().parse::<u64>())
                            {
                                if key == "it_value" {
                                    *val_sec = sec;
                                    *val_nsec = nsec;
                                } else {
                                    *int_sec = sec;
                                    *int_nsec = nsec;
                                }
                            }
                        }
                    }
                }
            }
            FileSpecific::Signalfd { sigmask } => {
                if key == "sigmask" {
                    if let Ok(m) = u64::from_str_radix(val, 16) {
                        *sigmask = m;
                    }
                }
            }
            FileSpecific::Inotify { watches } => {
                if key == "inotify wd" {
                    let mut ino_v = None;
                    let mut sdev_v = None;
                    for tok in val.split_whitespace() {
                        if let Some(h) = tok.strip_prefix("ino:") {
                            ino_v = u64::from_str_radix(h, 16).ok();
                        } else if let Some(h) = tok.strip_prefix("sdev:") {
                            sdev_v = u64::from_str_radix(h, 16).ok();
                        }
                    }
                    if let (Some(ino), Some(sdev)) = (ino_v, sdev_v) {
                        watches.push(InotifyWatch {
                            ino,
                            maj: (sdev >> 20) as u32,
                            min: (sdev & 0xfffff) as u32,
                        });
                    }
                }
            }
            FileSpecific::BpfProg { id, prog_type, tag } => {
                if key == "prog_id" {
                    if let Ok(v) = val.parse::<i32>() {
                        *id = v;
                    }
                } else if key == "prog_type" {
                    if let Ok(v) = val.parse::<i32>() {
                        *prog_type = v;
                    }
                } else if key == "prog_tag" {
                    *tag = String::from(val);
                }
            }
            FileSpecific::BpfMap { id, map_type } => {
                if key == "map_id" {
                    if let Ok(v) = val.parse::<i32>() {
                        *id = v;
                    }
                } else if key == "map_type" {
                    if let Ok(v) = val.parse::<i32>() {
                        *map_type = v;
                    }
                }
            }
            FileSpecific::Tun { iff, .. } => {
                if key == "iff" && iff.is_none() {
                    *iff = Some(String::from(val));
                }
            }
            FileSpecific::Ptmx { tty_index } => {
                if key == "tty-index" {
                    if let Ok(v) = val.parse::<i32>() {
                        *tty_index = v;
                    }
                }
            }
            _ => {}
        }
    }
    if let FileSpecific::Eventpoll { tfds } = &mut row.spec {
        tfds.sort_unstable();
    }
}

fn read_uid_kthread(sys: &dyn Sys, pid: i32) -> (u32, bool) {
    let mut uid = 0u32;
    if let Ok(st_data) = sys.read_file(format!("/proc/{pid}/status").as_bytes()) {
        for line in st_data.split(|&b| b == b'\n') {
            let s = String::from_utf8_lossy(line);
            if let Some(rest) = s.strip_prefix("Uid:") {
                if let Some(v) = rest.split_whitespace().next().and_then(|x| x.parse::<u32>().ok()) {
                    uid = v;
                    break;
                }
            }
        }
    }
    let mut kthread = false;
    if let Ok(stat_data) = sys.read_file(format!("/proc/{pid}/stat").as_bytes()) {
        let s = String::from_utf8_lossy(&stat_data);
        if let Some(rparen) = s.rfind(')') {
            let mut toks = s[rparen + 1..].split_whitespace();
            if let Some(flags_s) = toks.nth(6) {
                if let Ok(flags) = flags_s.parse::<u32>() {
                    kthread = (flags & 0x0020_0000) != 0;
                }
            }
        }
    }
    (uid, kthread)
}

fn build_file_row_from_stat(
    row_id: usize,
    pid: i32,
    tid: i32,
    command: &str,
    uid: u32,
    user: &str,
    kthread: bool,
    fd_num: Option<i32>,
    assoc_str: String,
    is_mapped: bool,
    has_mnt_id: bool,
    kname: String,
    st: rustbox_sys::FileStat,
    assoc_mode: u32,
    clone_type_opt: Option<&'static str>,
    sys_tables: &SysTables,
    sys: &dyn Sys,
    protoname_path: Option<&[u8]>,
) -> LsfdRow {
    let ftype_bits = lsfd_file_type_bits(st.mode);
    let maj_dev = linux_major(st.dev);
    let min_dev = linux_minor(st.dev);
    let maj_rdev = linux_major(st.rdev);
    let min_rdev = linux_minor(st.rdev);
    let nodev_fs = if maj_dev == 0 { sys_tables.nodevs.get(&min_dev).map(|s| s.as_str()) } else { None };

    let mut anon_class = None;
    let mut spec = FileSpecific::None;

    match ftype_bits {
        0o020000 => {
            if let Some(tty) = sys_tables.lookup_ttydrv(maj_rdev, min_rdev) {
                if tty.is_ptmx {
                    spec = FileSpecific::Ptmx { tty_index: -1 };
                } else if tty.is_pts {
                    spec = FileSpecific::Pts;
                }
            } else if sys_tables.chrdrvs.get(&maj_rdev).map(|s| s.as_str()) == Some("misc")
                && sys_tables.miscdevs.get(&min_rdev).map(|s| s.as_str()) == Some("tun")
            {
                spec = FileSpecific::Tun { iff: None, devnetns: 0, socknetns: 0 };
            }
        }
        0o140000 => {
            let protoname = protoname_path
                .and_then(|p| sys.xattr_get(p, b"system.sockprotoname", true).ok())
                .map(|b| {
                    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
                    String::from_utf8_lossy(&b[..end]).into_owned()
                })
                .unwrap_or_default();
            spec = FileSpecific::Sock { protoname };
        }
        0o100000 if maj_dev == 0 => {
            if let Some(ct) = clone_type_opt {
                spec = FileSpecific::Nsfs { clone_type: ct };
            } else if st.dev == sys_tables.nsfs_dev {
                spec = FileSpecific::Nsfs { clone_type: "unknown" };
            } else if nodev_fs == Some("mqueue") {
                spec = FileSpecific::Mqueue;
            } else if nodev_fs == Some("pidfs") {
                spec = FileSpecific::Pidfd { target_pid: 0, nspid: String::new() };
            }
        }
        0o100000 | 0o040000 | 0o120000 | 0o060000 | 0o010000 => {}
        _ => {
            if let Some((ac, cls_name)) = classify_anon_inode(&kname, sys_tables, st.dev) {
                spec = match ac {
                    AnonClass::Pidfd => {
                        FileSpecific::Pidfd { target_pid: 0, nspid: String::new() }
                    }
                    AnonClass::Eventfd => FileSpecific::Eventfd { id: 0 },
                    AnonClass::Eventpoll => FileSpecific::Eventpoll { tfds: Vec::new() },
                    AnonClass::Timerfd => FileSpecific::Timerfd {
                        clockid: 0,
                        val_sec: 0,
                        val_nsec: 0,
                        int_sec: 0,
                        int_nsec: 0,
                    },
                    AnonClass::Signalfd => FileSpecific::Signalfd { sigmask: 0 },
                    AnonClass::Inotify => FileSpecific::Inotify { watches: Vec::new() },
                    AnonClass::BpfProg => {
                        FileSpecific::BpfProg { id: -1, prog_type: -1, tag: String::new() }
                    }
                    AnonClass::BpfMap => FileSpecific::BpfMap { id: -1, map_type: -1 },
                    AnonClass::Generic => FileSpecific::None,
                };
                anon_class = Some((ac, cls_name));
            }
        }
    }

    LsfdRow {
        row_id,
        pid,
        tid,
        command: String::from(command),
        uid,
        user: String::from(user),
        kthread,
        fd_num,
        assoc_str,
        is_mapped,
        has_mnt_id,
        kname,
        dev: st.dev,
        rdev: st.rdev,
        ino: st.ino,
        mode: st.mode,
        nlink: st.nlink,
        fuid: st.uid,
        size: st.size,
        assoc_mode,
        pos: 0,
        sys_flags: 0,
        mnt_id: 0,
        map_start: 0,
        map_end: 0,
        locked_read: false,
        locked_write: false,
        multiplexed: false,
        anon_class,
        spec,
        endpoints: String::new(),
    }
}

fn collect_symlink_row(
    row_id: usize,
    pid: i32,
    tid: i32,
    command: &str,
    uid: u32,
    user: &str,
    kthread: bool,
    fd_num: Option<i32>,
    assoc_str: String,
    has_mnt_id: bool,
    path_str: &str,
    clone_type_opt: Option<&'static str>,
    sockets_only: bool,
    sys_tables: &SysTables,
    sys: &dyn Sys,
) -> Option<LsfdRow> {
    let p_bytes = path_str.as_bytes();
    let sym = match sys.readlink(p_bytes) {
        Ok(b) => String::from_utf8_lossy(&b).into_owned(),
        Err(e) => {
            if sockets_only {
                return None;
            }
            return Some(LsfdRow {
                row_id,
                pid,
                tid,
                command: String::from(command),
                uid,
                user: String::from(user),
                kthread,
                fd_num,
                assoc_str,
                is_mapped: false,
                has_mnt_id,
                kname: String::new(),
                dev: 0,
                rdev: 0,
                ino: 0,
                mode: 0,
                nlink: 1,
                fuid: 0,
                size: 0,
                assoc_mode: 0,
                pos: 0,
                sys_flags: 0,
                mnt_id: 0,
                map_start: 0,
                map_end: 0,
                locked_read: false,
                locked_write: false,
                multiplexed: false,
                anon_class: None,
                spec: FileSpecific::Error { syscall: "readlink", errno: e, has_kname: false },
                endpoints: String::new(),
            });
        }
    };

    let st = match sys.stat(p_bytes, true) {
        Ok(st) => st,
        Err(e) => {
            if sockets_only {
                return None;
            }
            return Some(LsfdRow {
                row_id,
                pid,
                tid,
                command: String::from(command),
                uid,
                user: String::from(user),
                kthread,
                fd_num,
                assoc_str,
                is_mapped: false,
                has_mnt_id,
                kname: sym,
                dev: 0,
                rdev: 0,
                ino: 0,
                mode: 0,
                nlink: 1,
                fuid: 0,
                size: 0,
                assoc_mode: 0,
                pos: 0,
                sys_flags: 0,
                mnt_id: 0,
                map_start: 0,
                map_end: 0,
                locked_read: false,
                locked_write: false,
                multiplexed: false,
                anon_class: None,
                spec: FileSpecific::Error { syscall: "stat", errno: e, has_kname: true },
                endpoints: String::new(),
            });
        }
    };

    let is_sock = lsfd_file_type_bits(st.mode) == 0o140000;
    let is_nsfs = clone_type_opt.is_some()
        || (lsfd_file_type_bits(st.mode) == 0o100000 && st.dev == sys_tables.nsfs_dev);
    if sockets_only && !is_sock && !is_nsfs {
        return None;
    }

    let assoc_mode = if fd_num.is_some() {
        sys.stat(p_bytes, false).map(|ls| ls.mode).unwrap_or(0)
    } else {
        0
    };

    let mut row = build_file_row_from_stat(
        row_id,
        pid,
        tid,
        command,
        uid,
        user,
        kthread,
        fd_num,
        assoc_str,
        false,
        has_mnt_id,
        sym,
        st,
        assoc_mode,
        clone_type_opt,
        sys_tables,
        sys,
        Some(p_bytes),
    );
    if let Some(fd) = fd_num {
        let fdinfo_path = format!("/proc/{tid}/fdinfo/{fd}");
        parse_fdinfo(sys, &mut row, fdinfo_path.as_bytes());
    }
    Some(row)
}

fn collect_proc_rows(
    proc_base: i32,
    tid: i32,
    is_leader: bool,
    sockets_only: bool,
    sys_tables: &mut SysTables,
    sys: &mut dyn Sys,
    rows: &mut Vec<LsfdRow>,
    procs_comm: &mut BTreeMap<i32, String>,
) {
    let (uid, kthread) = read_uid_kthread(sys, tid);
    if kthread && proc_base == tid && is_leader {
        // Handled by caller depending on --threads; still keep guard clean.
    }
    let command = sys
        .read_file(format!("/proc/{tid}/comm").as_bytes())
        .map(|d| String::from(String::from_utf8_lossy(&d).trim()))
        .unwrap_or_else(|_| String::from("(unknown)"));
    if is_leader {
        procs_comm.insert(proc_base, command.clone());
    }
    let user = sys_tables.users.get(&uid).cloned().unwrap_or_else(|| format!("{uid}"));
    let prefix = if is_leader {
        format!("/proc/{proc_base}")
    } else {
        format!("/proc/{proc_base}/task/{tid}")
    };

    // 1. exe
    if let Some(r) = collect_symlink_row(
        rows.len(),
        proc_base,
        tid,
        &command,
        uid,
        &user,
        kthread,
        None,
        String::from("exe"),
        true,
        &format!("{prefix}/exe"),
        None,
        sockets_only,
        sys_tables,
        sys,
    ) {
        rows.push(r);
    }

    // 2. cwd, rtd
    for (rel, assoc) in [("cwd", "cwd"), ("root", "rtd")] {
        if let Some(r) = collect_symlink_row(
            rows.len(),
            proc_base,
            tid,
            &command,
            uid,
            &user,
            kthread,
            None,
            String::from(assoc),
            true,
            &format!("{prefix}/{rel}"),
            None,
            sockets_only,
            sys_tables,
            sys,
        ) {
            rows.push(r);
        }
    }

    // 3. pidfs
    if !sockets_only {
        if let Ok(pfd) = sys.pidfd_open_pid(tid) {
            if let Ok(st) = sys.fstat_fd(pfd) {
                let is_reg = lsfd_file_type_bits(st.mode) == 0o100000;
                let kname = if is_reg {
                    format!("pidfd:[{}]", st.ino)
                } else {
                    String::from("anon_inode:[pidfd]")
                };
                let mut row = build_file_row_from_stat(
                    rows.len(),
                    proc_base,
                    tid,
                    &command,
                    uid,
                    &user,
                    kthread,
                    None,
                    String::from("pidfs"),
                    false,
                    true,
                    kname,
                    st,
                    0,
                    None,
                    sys_tables,
                    sys,
                    None,
                );
                let self_pid = sys.getpid();
                let fdinfo = format!("/proc/{self_pid}/fdinfo/{pfd}");
                parse_fdinfo(sys, &mut row, fdinfo.as_bytes());
                rows.push(row);
            }
            let _ = sys.close_fd(pfd);
        }
    }

    // 4. ns/* tophalf (cgroup, ipc, mnt)
    let mut mnt_ns_ino = 0u64;
    for (rel, assoc, ct) in NS_TOP {
        if let Some(r) = collect_symlink_row(
            rows.len(),
            proc_base,
            tid,
            &command,
            uid,
            &user,
            kthread,
            None,
            String::from(assoc),
            false,
            &format!("{prefix}/{rel}"),
            Some(ct),
            false,
            sys_tables,
            sys,
        ) {
            if rel == "ns/mnt" && !r.is_error() {
                mnt_ns_ino = r.ino;
            }
            rows.push(r);
        }
    }

    // Load /proc/<pid>/mountinfo if unseen mnt namespace
    if mnt_ns_ino == 0 || !sys_tables.read_mnt_ns.contains_key(&mnt_ns_ino) {
        let mi_path = format!("{prefix}/mountinfo");
        let mut new_nodevs = core::mem::take(&mut sys_tables.nodevs);
        load_mountinfo_into(sys, &mut new_nodevs, mi_path.as_bytes());
        sys_tables.nodevs = new_nodevs;
        if mnt_ns_ino != 0 {
            sys_tables.read_mnt_ns.insert(mnt_ns_ino, true);
        }
    }

    // ns/* bottomhalf
    for (rel, assoc, ct) in NS_BOTTOM {
        if let Some(r) = collect_symlink_row(
            rows.len(),
            proc_base,
            tid,
            &command,
            uid,
            &user,
            kthread,
            None,
            String::from(assoc),
            false,
            &format!("{prefix}/{rel}"),
            Some(ct),
            false,
            sys_tables,
            sys,
        ) {
            rows.push(r);
        }
    }

    // 5. maps
    if !sockets_only {
        if let Ok(maps_data) = sys.read_file(format!("{prefix}/maps").as_bytes()) {
            let mut prev_row: Option<LsfdRow> = None;
            for line in maps_data.split(|&b| b == b'\n') {
                let s = String::from_utf8_lossy(line);
                let toks: Vec<&str> = s.split_whitespace().collect();
                if toks.len() < 5 {
                    continue;
                }
                let Some((start_s, end_s)) = toks[0].split_once('-') else { continue };
                let (Ok(map_start), Ok(map_end)) =
                    (u64::from_str_radix(start_s, 16), u64::from_str_radix(end_s, 16))
                else {
                    continue;
                };
                let Ok(offset) = u64::from_str_radix(toks[2], 16) else { continue };
                let Some((maj_s, min_s)) = toks[3].split_once(':') else { continue };
                let (Ok(maj), Ok(min)) =
                    (u32::from_str_radix(maj_s, 16), u32::from_str_radix(min_s, 16))
                else {
                    continue;
                };
                let Ok(ino) = toks[4].parse::<u64>() else { continue };
                if maj == 0 && min == 0 && ino == 0 {
                    continue;
                }
                let devno = linux_makedev(maj, min);
                let assoc = if toks[1].ends_with('s') { "shm" } else { "mem" };
                let mut assoc_mode = 0u32;
                let mb = toks[1].as_bytes();
                if mb.first() == Some(&b'r') {
                    assoc_mode |= 0o400;
                }
                if mb.get(1) == Some(&b'w') {
                    assoc_mode |= 0o200;
                }
                if mb.get(2) == Some(&b'x') {
                    assoc_mode |= 0o100;
                }

                let mut row_opt: Option<LsfdRow> = None;
                if let Some(prev) = &prev_row {
                    if !prev.is_error() && prev.dev == devno && prev.ino == ino {
                        let mut cloned = prev.clone();
                        cloned.row_id = rows.len();
                        cloned.assoc_str = String::from(assoc);
                        cloned.assoc_mode = assoc_mode;
                        cloned.pos = offset;
                        cloned.map_start = map_start;
                        cloned.map_end = map_end;
                        row_opt = Some(cloned);
                    }
                }

                if row_opt.is_none() {
                    let path_part = toks.get(5).copied().filter(|p| p.starts_with('/'));
                    let path_stat = path_part
                        .and_then(|p| sys.stat(p.as_bytes(), true).ok())
                        .filter(|st| st.dev == devno && st.ino == ino);

                    if let (Some(p), Some(st)) = (path_part, path_stat) {
                        let mut r = build_file_row_from_stat(
                            rows.len(),
                            proc_base,
                            tid,
                            &command,
                            uid,
                            &user,
                            kthread,
                            None,
                            String::from(assoc),
                            true,
                            true,
                            String::from(p),
                            st,
                            assoc_mode,
                            None,
                            sys_tables,
                            sys,
                            None,
                        );
                        r.pos = offset;
                        r.map_start = map_start;
                        r.map_end = map_end;
                        row_opt = Some(r);
                    } else {
                        let mf = format!("{prefix}/map_files/{start_s}-{end_s}");
                        if let Some(mut r) = collect_symlink_row(
                            rows.len(),
                            proc_base,
                            tid,
                            &command,
                            uid,
                            &user,
                            kthread,
                            None,
                            String::from(assoc),
                            true,
                            &mf,
                            None,
                            false,
                            sys_tables,
                            sys,
                        ) {
                            r.is_mapped = true;
                            r.assoc_mode = assoc_mode;
                            r.pos = offset;
                            r.map_start = map_start;
                            r.map_end = map_end;
                            row_opt = Some(r);
                        }
                    }
                }

                if let Some(r) = row_opt {
                    prev_row = Some(r.clone());
                    rows.push(r);
                }
            }
        }
    }

    // 6. fd/*
    let proc_rows_start = rows.len();
    let mut epolls: Vec<Vec<i32>> = Vec::new();
    if let Ok(fd_entries) = sys.read_dir(format!("{prefix}/fd").as_bytes()) {
        let mut fds: Vec<i32> = fd_entries
            .iter()
            .filter_map(|(name, _)| core::str::from_utf8(name).ok()?.parse::<i32>().ok())
            .collect();
        fds.sort_unstable();
        for fd_num in fds {
            let p = format!("{prefix}/fd/{fd_num}");
            if let Some(r) = collect_symlink_row(
                rows.len(),
                proc_base,
                tid,
                &command,
                uid,
                &user,
                kthread,
                Some(fd_num),
                format!("{fd_num}"),
                true,
                &p,
                None,
                sockets_only,
                sys_tables,
                sys,
            ) {
                if let FileSpecific::Eventpoll { tfds } = &r.spec {
                    if !tfds.is_empty() {
                        epolls.push(tfds.clone());
                    }
                }
                rows.push(r);
            }
        }
    }

    if !epolls.is_empty() {
        for r in &mut rows[proc_rows_start..] {
            if let Some(fd) = r.fd_num {
                if epolls.iter().any(|list| list.binary_search(&fd).is_ok()) {
                    r.multiplexed = true;
                }
            }
        }
    }
}

fn link_ipc_endpoints(rows: &mut [LsfdRow], sys_tables: &SysTables) {
    let mut fifo_groups: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
    let mut mqueue_groups: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
    let mut evfd_groups: BTreeMap<i32, Vec<usize>> = BTreeMap::new();
    let mut pty_ptmx: BTreeMap<i32, Vec<usize>> = BTreeMap::new();
    let mut pty_pts: BTreeMap<i32, Vec<usize>> = BTreeMap::new();
    let mut unix_by_ino: BTreeMap<u64, Vec<usize>> = BTreeMap::new();

    for (idx, r) in rows.iter().enumerate() {
        if r.is_error() || r.fd_num.is_none() {
            continue;
        }
        let ft = lsfd_file_type_bits(r.mode);
        if ft == 0o010000 {
            fifo_groups.entry(r.ino).or_default().push(idx);
        }
        match &r.spec {
            FileSpecific::Mqueue => mqueue_groups.entry(r.ino).or_default().push(idx),
            FileSpecific::Eventfd { id } => evfd_groups.entry(*id).or_default().push(idx),
            FileSpecific::Ptmx { tty_index } if *tty_index >= 0 => {
                pty_ptmx.entry(*tty_index).or_default().push(idx);
            }
            FileSpecific::Pts => {
                let min_rdev = linux_minor(r.rdev) as i32;
                pty_pts.entry(min_rdev).or_default().push(idx);
            }
            FileSpecific::Sock { .. } => {
                if let Some(sx) = sys_tables.sock_xinfos.get(&r.ino) {
                    if matches!(sx.kind, SockKind::Unix { .. }) {
                        unix_by_ino.entry(r.ino).or_default().push(idx);
                    }
                }
            }
            _ => {}
        }
    }

    let fmt_rw = |r: &LsfdRow| -> String {
        let fd = r.fd_num.unwrap_or(0);
        let rc = if (r.assoc_mode & 0o400) != 0 { 'r' } else { '-' };
        let wc = if (r.assoc_mode & 0o200) != 0 { 'w' } else { '-' };
        format!("{},{},{}{rc}{wc}", r.pid, r.command, fd)
    };

    let mut assigned: Vec<(usize, String)> = Vec::new();

    for group in fifo_groups.values().chain(mqueue_groups.values()) {
        if group.len() < 2 {
            continue;
        }
        for &i in group {
            let mut parts = Vec::new();
            for &j in group {
                if j != i {
                    parts.push(fmt_rw(&rows[j]));
                }
            }
            if !parts.is_empty() {
                assigned.push((i, parts.join("\n")));
            }
        }
    }

    for group in evfd_groups.values() {
        if group.len() < 2 {
            continue;
        }
        for &i in group {
            let mut parts = Vec::new();
            for &j in group {
                if j != i {
                    let r = &rows[j];
                    parts.push(format!("{},{},{}", r.pid, r.command, r.fd_num.unwrap_or(0)));
                }
            }
            if !parts.is_empty() {
                assigned.push((i, parts.join("\n")));
            }
        }
    }

    for (tty_idx, masters) in &pty_ptmx {
        let Some(slaves) = pty_pts.get(tty_idx) else { continue };
        for &mi in masters {
            let parts: Vec<String> = slaves.iter().map(|&si| fmt_rw(&rows[si])).collect();
            if !parts.is_empty() {
                assigned.push((mi, parts.join("\n")));
            }
        }
        for &si in slaves {
            let parts: Vec<String> = masters.iter().map(|&mi| fmt_rw(&rows[mi])).collect();
            if !parts.is_empty() {
                assigned.push((si, parts.join("\n")));
            }
        }
    }

    for (&ino, idxs) in &unix_by_ino {
        let Some(sx) = sys_tables.sock_xinfos.get(&ino) else { continue };
        let SockKind::Unix { ipeer, reverse_peers, .. } = &sx.kind else { continue };
        let mut peer_inos: Vec<u64> = Vec::new();
        if let Some(p) = ipeer {
            if *p != 0 {
                peer_inos.push(*p);
            } else {
                peer_inos.extend_from_slice(reverse_peers);
            }
        }
        if peer_inos.is_empty() {
            continue;
        }
        let mut parts = Vec::new();
        for p_ino in peer_inos {
            let shut = sys_tables
                .sock_xinfos
                .get(&p_ino)
                .and_then(|psx| match &psx.kind {
                    SockKind::Unix { shutdown_mask: Some(m), .. } => {
                        let r = if (m & 1) != 0 { '-' } else { 'r' };
                        let w = if (m & 2) != 0 { '-' } else { 'w' };
                        Some([r, w])
                    }
                    _ => None,
                })
                .unwrap_or(['?', '?']);
            if let Some(p_rows) = unix_by_ino.get(&p_ino) {
                for &j in p_rows {
                    let r = &rows[j];
                    parts.push(format!(
                        "{},{},{}{}{}",
                        r.pid,
                        r.command,
                        r.fd_num.unwrap_or(0),
                        shut[0],
                        shut[1]
                    ));
                }
            }
        }
        if !parts.is_empty() {
            let joined = parts.join("\n");
            for &i in idxs {
                assigned.push((i, joined.clone()));
            }
        }
    }

    for (idx, ep) in assigned {
        rows[idx].endpoints = ep;
    }
}

fn encode_raw(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b == b' ' || b == b'\t' || b == b'\\' || b < 0x20 || b >= 0x7f {
            out.push_str(&format!("\\x{:02x}", b));
        } else {
            out.push(b as char);
        }
    }
    out
}

fn encode_safe(s: &str, keep_newline: bool) -> String {
    let mut out = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if keep_newline && b == b'\n' {
            out.push('\n');
            i += 1;
            continue;
        }
        if (b == b'\\' && bytes.get(i + 1) == Some(&b'x')) || b < 0x20 || b == 0x7f {
            out.push_str(&format!("\\x{:02x}", b));
        } else if b < 0x80 {
            out.push(b as char);
        } else {
            // Preserve valid UTF-8 sequences verbatim or hex-escape invalid bytes
            let tail = &bytes[i..];
            let s_lossy = core::str::from_utf8(tail);
            match s_lossy {
                Ok(valid) => {
                    out.push_str(valid);
                    break;
                }
                Err(e) => {
                    let good = e.valid_up_to();
                    if good > 0 {
                        out.push_str(core::str::from_utf8(&tail[..good]).unwrap_or(""));
                        i += good;
                        continue;
                    }
                    out.push_str(&format!("\\x{:02x}", b));
                }
            }
        }
        i += 1;
    }
    out
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for b in s.bytes() {
        match b {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            0x08 => out.push_str("\\b"),
            b'\t' => out.push_str("\\t"),
            b'\n' => out.push_str("\\n"),
            0x0c => out.push_str("\\f"),
            b'\r' => out.push_str("\\r"),
            c if c < 0x20 || c == 0x7f => out.push_str(&format!("\\u00{:02x}", c)),
            c => out.push(c as char),
        }
    }
    out.push('"');
    out
}

fn should_hyperlink(row: &LsfdRow, host_uri: Option<&str>, col: ColId) -> Option<String> {
    let uri = host_uri?;
    if !COL_METAS[col as usize].hyperlink || row.is_error() || row.nlink == 0 {
        return None;
    }
    let ft = lsfd_file_type_bits(row.mode);
    if !row.kname.starts_with('/') || !matches!(ft, 0o100000 | 0o040000) {
        return None;
    }
    Some(String::from(uri))
}

fn format_table_json(
    table_name: &str,
    cols: &[&str],
    json_types: &[JsonType],
    rows_raw: &[Vec<String>],
) -> String {
    let mut out = format!("{{\n   \"{table_name}\": [");
    if rows_raw.is_empty() {
        out.push_str("\n   ]\n}\n");
        return out;
    }
    out.push('\n');
    for (ri, r) in rows_raw.iter().enumerate() {
        if ri == 0 {
            out.push_str("      {\n");
        } else {
            out.push_str(",{\n");
        }
        for (ci, (col_name, cell)) in cols.iter().zip(r.iter()).enumerate() {
            let key = col_name.to_ascii_lowercase();
            let comma = if ci + 1 < cols.len() { "," } else { "" };
            let line = match json_types[ci] {
                JsonType::String => {
                    if cell.is_empty() {
                        format!("         \"{key}\": null{comma}\n")
                    } else {
                        format!("         \"{key}\": {}{comma}\n", json_escape(cell))
                    }
                }
                JsonType::Number | JsonType::Float => {
                    if cell.is_empty() {
                        format!("         \"{key}\": null{comma}\n")
                    } else {
                        format!("         \"{key}\": {cell}{comma}\n")
                    }
                }
                JsonType::Boolean => {
                    let b = !cell.is_empty() && !cell.starts_with('0') && !cell.starts_with(['n', 'N']);
                    format!("         \"{key}\": {}{comma}\n", if b { "true" } else { "false" })
                }
                JsonType::ArrayString | JsonType::ArrayNumber => {
                    let items: Vec<&str> = cell.split('\n').filter(|s| !s.is_empty()).collect();
                    if items.is_empty() {
                        format!("         \"{key}\": []{comma}\n")
                    } else {
                        let rendered: Vec<String> = items
                            .iter()
                            .map(|it| {
                                if json_types[ci] == JsonType::ArrayString {
                                    json_escape(it)
                                } else {
                                    String::from(*it)
                                }
                            })
                            .collect();
                        format!(
                            "         \"{key}\": [\n             {}\n         ]{comma}\n",
                            rendered.join(", ")
                        )
                    }
                }
            };
            out.push_str(&line);
        }
        out.push_str("      }");
    }
    out.push_str("\n   ]\n}\n");
    out
}

fn format_table_text(
    cols: &[&str],
    align_right: &[bool],
    is_wrap: &[bool],
    raw: bool,
    noheadings: bool,
    rows_raw: &[Vec<String>],
    row_uris: Option<&[Vec<Option<String>>]>,
) -> String {
    let mut out = String::new();
    if raw {
        if !noheadings {
            out.push_str(&cols.join(" "));
            out.push('\n');
        }
        for row in rows_raw {
            let encoded: Vec<String> = row.iter().map(|c| encode_raw(c)).collect();
            out.push_str(&encoded.join(" "));
            out.push('\n');
        }
        return out;
    }

    if rows_raw.is_empty() {
        return out;
    }

    let safe_chunks: Vec<Vec<Vec<String>>> = rows_raw
        .iter()
        .map(|row| {
            row.iter()
                .enumerate()
                .map(|(ci, cell)| {
                    let safe = encode_safe(cell, is_wrap[ci]);
                    if is_wrap[ci] {
                        if safe.is_empty() {
                            vec![String::new()]
                        } else {
                            safe.split('\n').map(String::from).collect()
                        }
                    } else {
                        vec![safe]
                    }
                })
                .collect()
        })
        .collect();

    let widths: Vec<usize> = (0..cols.len())
        .map(|ci| {
            let wmax = safe_chunks
                .iter()
                .flat_map(|r| r[ci].iter())
                .map(|s| s.len())
                .max()
                .unwrap_or(0);
            scols_column_width(wmax, cols[ci].len(), 0, noheadings)
        })
        .collect();

    if !noheadings {
        for (ci, h) in cols.iter().enumerate() {
            if ci > 0 {
                out.push(' ');
            }
            if ci + 1 == cols.len() && !align_right[ci] {
                out.push_str(h);
            } else if align_right[ci] {
                out.push_str(&format!("{h:>w$}", w = widths[ci]));
            } else {
                out.push_str(&format!("{h:<w$}", w = widths[ci]));
            }
        }
        out.push('\n');
    }

    for (ri, row) in safe_chunks.iter().enumerate() {
        let nlines = row.iter().map(|c| c.len()).max().unwrap_or(1).max(1);
        for li in 0..nlines {
            for (ci, chunks) in row.iter().enumerate() {
                if ci > 0 {
                    out.push(' ');
                }
                let text = chunks.get(li).map(|s| s.as_str()).unwrap_or("");
                let uri_opt = if li == 0 && !text.is_empty() {
                    row_uris.and_then(|u| u[ri][ci].as_deref())
                } else {
                    None
                };
                let pad = widths[ci].saturating_sub(text.len());
                let is_last = ci + 1 == cols.len();
                if !text.is_empty() {
                    if align_right[ci] {
                        for _ in 0..pad {
                            out.push(' ');
                        }
                    }
                    if let Some(host_uri) = uri_opt {
                        out.push_str(&format!(
                            "\x1b]8;;{host_uri}{text}\x1b\\{text}\x1b]8;;\x1b\\"
                        ));
                    } else {
                        out.push_str(text);
                    }
                    if !align_right[ci] && !is_last {
                        for _ in 0..pad {
                            out.push(' ');
                        }
                    }
                } else if !is_last {
                    for _ in 0..pad {
                        out.push(' ');
                    }
                }
            }
            out.push('\n');
        }
    }
    out
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let prog = short_program_name(program_name);
    let prog_s = String::from_utf8_lossy(prog).into_owned();
    let parsed = match parse_getopt_long(
        prog,
        args,
        &SPECS,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        current_locale(sys),
    ) {
        Ok(p) => p,
        Err(e) => {
            let _ = emit_stderr(sys, &e.stderr);
            return 1;
        }
    };

    let mut threads = false;
    let mut json = false;
    let mut raw = false;
    let mut noheadings = false;
    let mut list_cols = false;
    let mut debug_filter = false;
    let mut dump_counters = false;
    let mut sockets_only = false;
    let mut show_main = true;
    let mut show_summary = false;
    let mut hyperlink_wanted = false;
    let mut pid_filter: Vec<i32> = Vec::new();
    let mut out_arg: Option<String> = None;
    let mut output_all = false;
    let mut filter_expr: Option<String> = None;
    let mut counter_specs: Vec<(String, String)> = Vec::new();

    for ev in parsed.events {
        match ev {
            OptEvent::Help => {
                let h = format_help(prog);
                return emit_out(sys, prog, &h);
            }
            OptEvent::Version => {
                let v = format_ul_version(prog);
                return emit_out(sys, prog, &v);
            }
            OptEvent::Option { val, arg } => match val {
                72 => list_cols = true,
                104 => {
                    let h = format_help(prog);
                    return emit_out(sys, prog, &h);
                }
                86 => {
                    let v = format_ul_version(prog);
                    return emit_out(sys, prog, &v);
                }
                108 => threads = true,
                74 => json = true,
                114 => raw = true,
                110 => noheadings = true,
                117 => {} // notruncate: formatting never truncates columns on non-tty
                79 => output_all = true,
                256 => debug_filter = true,
                257 => dump_counters = true,
                258 => {
                    let mode = arg.map(|b| String::from_utf8_lossy(b).into_owned());
                    match mode.as_deref() {
                        Some("never") => hyperlink_wanted = false,
                        Some("always") => hyperlink_wanted = true,
                        None | Some("auto") => hyperlink_wanted = sys.is_tty(1),
                        Some(other) => {
                            let msg = format!("{prog_s}: invalid argument of --hyperlink: {other}\n");
                            let _ = emit_stderr(sys, msg.as_bytes());
                            return 1;
                        }
                    }
                }
                259 => match arg.map(|b| String::from_utf8_lossy(b).into_owned()).as_deref() {
                    Some("never") => {
                        show_summary = false;
                        show_main = true;
                    }
                    None | Some("only") => {
                        show_summary = true;
                        show_main = false;
                    }
                    Some("append") => {
                        show_summary = true;
                        show_main = true;
                    }
                    Some(_) => {
                        let msg = format!("{prog_s}: unsupported --summary argument\n");
                        let _ = emit_stderr(sys, msg.as_bytes());
                        return 1;
                    }
                },
                260 => {
                    if let Err(e) = sys.setuid(1) {
                        let msg = format!("{prog_s}: failed to drop privilege: {e}\n");
                        let _ = emit_stderr(sys, msg.as_bytes());
                        return 1;
                    }
                }
                111 => out_arg = Some(String::from_utf8_lossy(arg.unwrap_or(b"")).into_owned()),
                112 => {
                    let s = String::from_utf8_lossy(arg.unwrap_or(b""));
                    for tok in s.split(|c: char| c == ',' || c.is_whitespace()) {
                        if tok.is_empty() {
                            continue;
                        }
                        match tok.parse::<i32>() {
                            Ok(p) if p >= 0 => pid_filter.push(p),
                            _ => {
                                let msg = format!(
                                    "{prog_s}: unexpected value for pid specification: {tok}\n"
                                );
                                let _ = emit_stderr(sys, msg.as_bytes());
                                return 1;
                            }
                        }
                    }
                }
                105 => {
                    sockets_only = true;
                    let raw_a = arg.map(|b| String::from_utf8_lossy(b).into_owned());
                    let trimmed = raw_a.as_deref().map(|s| s.strip_prefix('=').unwrap_or(s));
                    let sub = match trimmed {
                        None | Some("") => format!("(SOCK.PROTONAME =~ \"^({INET4_REG}|{INET6_REG})$\")"),
                        Some("4") => format!("(SOCK.PROTONAME =~ \"^({INET4_REG})$\")"),
                        Some("6") => format!("(SOCK.PROTONAME =~ \"^({INET6_REG})$\")"),
                        Some(other) => {
                            let msg = format!("{prog_s}: unknown -i/--inet argument: {other}\n");
                            let _ = emit_stderr(sys, msg.as_bytes());
                            return 1;
                        }
                    };
                    filter_expr = Some(match filter_expr {
                        Some(prev) => format!("({prev})and({sub})"),
                        None => sub,
                    });
                }
                81 => {
                    let ex = String::from_utf8_lossy(arg.unwrap_or(b"")).into_owned();
                    filter_expr = Some(match filter_expr {
                        Some(prev) => format!("({prev})and({ex})"),
                        None => ex,
                    });
                }
                67 => {
                    let spec = String::from_utf8_lossy(arg.unwrap_or(b"")).into_owned();
                    if spec.is_empty() {
                        let _ = emit_stderr(
                            sys,
                            format!("{prog_s}: too short counter specification: -C/--counter {spec}\n")
                                .as_bytes(),
                        );
                        return 1;
                    }
                    let Some((cname, cexpr)) = spec.split_once(':') else {
                        let _ = emit_stderr(
                            sys,
                            format!("{prog_s}: no name for counter: -C/--counter {spec}\n")
                                .as_bytes(),
                        );
                        return 1;
                    };
                    if cname.is_empty() {
                        let _ = emit_stderr(
                            sys,
                            format!("{prog_s}: no name for counter: -C/--counter {spec}\n")
                                .as_bytes(),
                        );
                        return 1;
                    }
                    if cexpr.is_empty() {
                        let _ = emit_stderr(
                            sys,
                            format!(
                                "{prog_s}: empty counter expression given: -C/--counter {spec}\n"
                            )
                            .as_bytes(),
                        );
                        return 1;
                    }
                    if cname.contains('{') {
                        let _ = emit_stderr(
                            sys,
                            format!("{prog_s}: don't use `{{' in the name of a counter: {cname}\n")
                                .as_bytes(),
                        );
                        return 1;
                    }
                    counter_specs.push((String::from(cname), String::from(cexpr)));
                }
                115 => {
                    let _ = emit_stderr(sys, &format_ul_try_help(prog));
                    return 1;
                }
                _ => {}
            },
        }
    }

    if list_cols {
        return emit_out(sys, prog, LIST_COLUMNS_TEXT);
    }

    if !parsed.operands.is_empty() {
        let _ = emit_stderr(sys, &format_ul_try_help(prog));
        return 1;
    }

    // Resolve output columns
    let mut cols: Vec<ColId> = if output_all {
        COL_METAS.iter().map(|m| m.id).collect()
    } else if let Some(ref arg) = out_arg {
        let mut out = if arg.starts_with('+') {
            if threads {
                DEFAULT_THREADS_COLUMNS.to_vec()
            } else {
                DEFAULT_COLUMNS.to_vec()
            }
        } else {
            Vec::new()
        };
        let list_s = arg.strip_prefix('+').unwrap_or(arg);
        for tok in list_s.split(',').filter(|s| !s.is_empty()) {
            match column_name_to_id(tok) {
                Some(id) => out.push(id),
                None => {
                    let msg = format!("{prog_s}: unknown column: {tok}\n");
                    let _ = emit_stderr(sys, msg.as_bytes());
                    return 1;
                }
            }
        }
        out
    } else if threads {
        DEFAULT_THREADS_COLUMNS.to_vec()
    } else {
        DEFAULT_COLUMNS.to_vec()
    };

    if cols.contains(&ColId::Tid) {
        threads = true;
    }

    let parse_validate_filter = |expr: &str, sys: &mut dyn Sys, thr: &mut bool| -> Result<Filter, i32> {
        let flt = match Filter::parse(expr.as_bytes()) {
            Ok(f) => f,
            Err(err) => {
                let msg = format!("{prog_s}: failed to parse \"{expr}\": {err}\n");
                let _ = emit_stderr(sys, msg.as_bytes());
                return Err(1);
            }
        };
        let mut unknown = 0usize;
        for h in flt.holders() {
            match column_name_to_id(h) {
                Some(ColId::Tid) => *thr = true,
                Some(_) => {}
                None => {
                    let msg = format!("{prog_s}: unknown column: {h}\n");
                    let _ = emit_stderr(sys, msg.as_bytes());
                    unknown += 1;
                }
            }
        }
        if unknown > 0 {
            return Err(1);
        }
        Ok(flt)
    };

    let main_filter = if let Some(ref expr) = filter_expr {
        let f = match parse_validate_filter(expr, sys, &mut threads) {
            Ok(f) => f,
            Err(rc) => return rc,
        };
        if debug_filter {
            let dump = format!("filter: {expr}\nholders: {:?}\n", f.holders());
            return emit_out(sys, prog, dump.as_bytes());
        }
        Some(f)
    } else {
        None
    };

    if dump_counters {
        let mut out = String::new();
        if counter_specs.is_empty() {
            out.push_str("default counter specs:\n");
            for (name, expr) in DEFAULT_COUNTERS {
                out.push_str(&format!("\t{name}:{expr}\n"));
            }
        } else {
            out.push_str("custom counter specs:\n");
            for (name, expr) in &counter_specs {
                out.push_str(&format!("\t{name}:{expr}\n"));
            }
        }
        return emit_out(sys, prog, out.as_bytes());
    }

    let mut compiled_counters: Vec<(String, Filter, u64)> = Vec::new();
    if show_summary {
        let specs: Vec<(String, String)> = if counter_specs.is_empty() {
            DEFAULT_COUNTERS.iter().map(|(n, e)| (String::from(*n), String::from(*e))).collect()
        } else {
            counter_specs
        };
        for (name, expr) in specs {
            let f = match parse_validate_filter(&expr, sys, &mut threads) {
                Ok(f) => f,
                Err(rc) => return rc,
            };
            compiled_counters.push((name, f, 0));
        }
    }

    // Re-evaluate default columns if TID in filter toggled `threads` and -o was not given
    if out_arg.is_none() && !output_all && threads {
        cols = DEFAULT_THREADS_COLUMNS.to_vec();
    }

    let host_uri = if hyperlink_wanted {
        let host = sys
            .uname()
            .map(|u| {
                let end = u.nodename.iter().position(|&b| b == 0).unwrap_or(u.nodename.len());
                String::from_utf8_lossy(&u.nodename[..end]).into_owned()
            })
            .unwrap_or_default();
        Some(format!("file://{host}"))
    } else {
        None
    };

    // Initialize system lookup tables
    let users = read_passwd_users(sys);
    let (chrdrvs, blkdrvs) = read_proc_devices(sys);
    let miscdevs = read_proc_misc(sys);
    let ttydrvs = read_proc_tty_drivers(sys);
    let partitions = read_proc_partitions(sys);
    let etc_protos = read_etc_protocols(sys);
    let ifaces = load_ifaces(sys);

    let mut nodevs = BTreeMap::new();
    let self_ns_st = sys.stat(b"/proc/self/ns/net", true).ok();
    let (nsfs_dev, self_netns_ino) = self_ns_st.map_or((0, 0), |st| (st.dev, st.ino));
    if let Some(st) = self_ns_st {
        if linux_major(st.dev) == 0 {
            nodevs.entry(linux_minor(st.dev)).or_insert_with(|| String::from("nsfs"));
        }
    }
    if let Ok(pfd) = sys.pidfd_open_pid(sys.getpid()) {
        if let Ok(st) = sys.fstat_fd(pfd) {
            if lsfd_file_type_bits(st.mode) == 0o100000 && linux_major(st.dev) == 0 {
                nodevs.entry(linux_minor(st.dev)).or_insert_with(|| String::from("pidfs"));
            }
        }
        let _ = sys.close_fd(pfd);
    }
    load_mountinfo_into(sys, &mut nodevs, b"/proc/self/mountinfo");

    let mut sock_xinfos = BTreeMap::new();
    load_proc_net_unix(sys, self_netns_ino, &mut sock_xinfos);
    parse_proc_net_l4_v4(sys, b"/proc/net/tcp", self_netns_ino, L4Proto::Tcp, &mut sock_xinfos);
    parse_proc_net_l4_v4(sys, b"/proc/net/udp", self_netns_ino, L4Proto::Udp, &mut sock_xinfos);
    parse_proc_net_l4_v4(
        sys,
        b"/proc/net/udplite",
        self_netns_ino,
        L4Proto::Udplite,
        &mut sock_xinfos,
    );
    parse_proc_net_raw(sys, b"/proc/net/raw", self_netns_ino, false, false, &mut sock_xinfos);
    parse_proc_net_l4_v6(sys, b"/proc/net/tcp6", self_netns_ino, L4Proto::Tcp, &mut sock_xinfos);
    parse_proc_net_l4_v6(sys, b"/proc/net/udp6", self_netns_ino, L4Proto::Udp, &mut sock_xinfos);
    parse_proc_net_l4_v6(
        sys,
        b"/proc/net/udplite6",
        self_netns_ino,
        L4Proto::Udplite,
        &mut sock_xinfos,
    );
    parse_proc_net_raw(sys, b"/proc/net/raw6", self_netns_ino, true, false, &mut sock_xinfos);
    parse_proc_net_raw(sys, b"/proc/net/icmp", self_netns_ino, false, true, &mut sock_xinfos);
    parse_proc_net_raw(sys, b"/proc/net/icmp6", self_netns_ino, true, true, &mut sock_xinfos);
    load_proc_net_netlink(sys, self_netns_ino, &mut sock_xinfos);
    load_proc_net_packet(sys, self_netns_ino, &mut sock_xinfos);
    load_diag_unix(sys, &mut sock_xinfos);
    load_diag_vsock(sys, self_netns_ino, &mut sock_xinfos);

    let mut read_mnt_ns = BTreeMap::new();
    if let Ok(st) = sys.stat(b"/proc/self/ns/mnt", true) {
        read_mnt_ns.insert(st.ino, true);
    }

    let mut sys_tables = SysTables {
        users,
        chrdrvs,
        blkdrvs,
        miscdevs,
        ttydrvs,
        partitions,
        nodevs,
        read_mnt_ns,
        nsfs_dev,
        ifaces,
        etc_protos,
        sock_xinfos,
    };

    let mut pids: Vec<i32> = Vec::new();
    if let Ok(entries) = sys.read_dir(b"/proc") {
        for (name, _) in entries {
            if !name.is_empty() && name.iter().all(|b| b.is_ascii_digit()) {
                if let Ok(pid) = core::str::from_utf8(&name).unwrap_or("").parse::<i32>() {
                    if pid > 0 && (pid_filter.is_empty() || pid_filter.contains(&pid)) {
                        pids.push(pid);
                    }
                }
            }
        }
    }
    pids.sort_unstable();

    let mut rows: Vec<LsfdRow> = Vec::new();
    let mut procs_comm: BTreeMap<i32, String> = BTreeMap::new();

    for pid in pids {
        let (_, kthread) = read_uid_kthread(sys, pid);
        if kthread && !threads {
            continue;
        }
        collect_proc_rows(
            pid,
            pid,
            true,
            sockets_only,
            &mut sys_tables,
            sys,
            &mut rows,
            &mut procs_comm,
        );
        if threads {
            if let Ok(task_ents) = sys.read_dir(format!("/proc/{pid}/task").as_bytes()) {
                let mut tids: Vec<i32> = task_ents
                    .iter()
                    .filter_map(|(n, _)| core::str::from_utf8(n).ok()?.parse::<i32>().ok())
                    .filter(|&t| t != pid && t > 0)
                    .collect();
                tids.sort_unstable();
                for tid in tids {
                    collect_proc_rows(
                        pid,
                        tid,
                        false,
                        sockets_only,
                        &mut sys_tables,
                        sys,
                        &mut rows,
                        &mut procs_comm,
                    );
                }
            }
        }
    }

    link_ipc_endpoints(&mut rows, &sys_tables);

    let page_size = sys.page_size();
    let mut filtered_indices: Vec<usize> = Vec::new();
    for (idx, row) in rows.iter().enumerate() {
        let pass = if let Some(ref flt) = main_filter {
            match flt.eval(|holder| match column_name_to_id(holder) {
                Some(cid) => cell_for_filter(row, cid, &sys_tables, &procs_comm, page_size),
                None => ScolsCell::Empty(ScolsDataType::String),
            }) {
                Ok(b) => b,
                Err(e) => {
                    let msg = format!("{prog_s}: failed to apply filter: {e}\n");
                    let _ = emit_stderr(sys, msg.as_bytes());
                    return 1;
                }
            }
        } else {
            true
        };
        if !pass {
            continue;
        }
        filtered_indices.push(idx);
        for (_, cflt, cnt) in &mut compiled_counters {
            if let Ok(true) = cflt.eval(|holder| match column_name_to_id(holder) {
                Some(cid) => cell_for_filter(row, cid, &sys_tables, &procs_comm, page_size),
                None => ScolsCell::Empty(ScolsDataType::String),
            }) {
                *cnt += 1;
            }
        }
    }

    let mut out_bytes = String::new();
    if show_main {
        let col_names: Vec<&str> = cols.iter().map(|c| COL_METAS[*c as usize].name).collect();
        let align_right: Vec<bool> =
            cols.iter().map(|c| COL_METAS[*c as usize].align_right).collect();
        let is_wrap: Vec<bool> = cols.iter().map(|c| COL_METAS[*c as usize].is_wrap).collect();
        let json_types: Vec<JsonType> =
            cols.iter().map(|c| COL_METAS[*c as usize].json_type).collect();

        let rows_raw: Vec<Vec<String>> = filtered_indices
            .iter()
            .map(|&idx| {
                let row = &rows[idx];
                cols.iter()
                    .map(|&c| {
                        cell_display_str(&row.cell_value(c, &sys_tables, &procs_comm, page_size))
                    })
                    .collect()
            })
            .collect();

        if json {
            out_bytes.push_str(&format_table_json("lsfd", &col_names, &json_types, &rows_raw));
        } else {
            let row_uris: Vec<Vec<Option<String>>> = filtered_indices
                .iter()
                .map(|&idx| {
                    let row = &rows[idx];
                    cols.iter()
                        .map(|&c| should_hyperlink(row, host_uri.as_deref(), c))
                        .collect()
                })
                .collect();
            out_bytes.push_str(&format_table_text(
                &col_names,
                &align_right,
                &is_wrap,
                raw,
                noheadings,
                &rows_raw,
                Some(&row_uris),
            ));
        }
    }

    if show_summary {
        let sum_cols = ["VALUE", "COUNTER"];
        let sum_align = [true, false];
        let sum_wrap = [false, false];
        let sum_json = [JsonType::Number, JsonType::String];
        let sum_rows: Vec<Vec<String>> =
            compiled_counters.iter().map(|(n, _, cnt)| vec![format!("{cnt}"), n.clone()]).collect();
        if json {
            out_bytes
                .push_str(&format_table_json("lsfd-summary", &sum_cols, &sum_json, &sum_rows));
        } else {
            out_bytes.push_str(&format_table_text(
                &sum_cols, &sum_align, &sum_wrap, raw, noheadings, &sum_rows, None,
            ));
        }
    }

    emit_out(sys, prog, out_bytes.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn col_metas_indices_match_enum() {
        for (i, meta) in COL_METAS.iter().enumerate() {
            assert_eq!(meta.id as usize, i);
        }
    }

    #[test]
    fn flags_and_ipv6_decode() {
        assert_eq!(decode_file_flags(0), "");
        assert_eq!(decode_file_flags(0o1 | 0o4000 | 0o100000), "wronly,nonblock,largefile");
        assert_eq!(decode_file_flags(0o400000 | 0o10000000), "nofollow,path");
        assert_eq!(
            format_inet6([0, 0, 0xffff0000, u32::from_le_bytes([127, 0, 0, 1])]),
            "::ffff:127.0.0.1"
        );
        assert_eq!(format_inet4(u32::from_le_bytes([127, 0, 0, 1])), "127.0.0.1");
    }

    #[test]
    fn raw_and_json_array_formatting() {
        assert_eq!(encode_raw("state=connected path=@a\\b\nc"), r"state=connected\x20path=@a\x5cb\x0ac");
        assert_eq!(encode_safe("a\nb c", false), r"a\x0ab c");
        assert_eq!(encode_safe("a\nb c", true), "a\nb c");
        let j = format_table_json(
            "lsfd",
            &["ASSOC", "EVENTPOLL.TFDS"],
            &[JsonType::String, JsonType::ArrayNumber],
            &[vec![String::from("3"), String::from("5\n7")]],
        );
        assert!(j.contains("\"eventpoll.tfds\": [\n             5, 7\n         ]"));
    }

    #[test]
    fn summary_text_formatting() {
        let s = format_table_text(
            &["VALUE", "COUNTER"],
            &[true, false],
            &[false, false],
            false,
            true,
            &[
                vec![String::from("10"), String::from("GROUP")],
                vec![String::from("3"), String::from("PASSWD")],
            ],
            None,
        );
        assert_eq!(s, "10 GROUP\n 3 PASSWD\n");
    }

    #[test]
    fn right_aligned_empty_last_col_omits_trailing_padding() {
        let s = format_table_text(
            &["ASSOC", "MODE", "TYPE", "SOURCE", "FLAGS"],
            &[true, true, true, true, true],
            &[false, false, false, false, false],
            false,
            true,
            &[
                vec![
                    String::from("3"),
                    String::from("r--"),
                    String::from("FIFO"),
                    String::from("pipefs"),
                    String::new(),
                ],
                vec![
                    String::from("4"),
                    String::from("-w-"),
                    String::from("FIFO"),
                    String::from("pipefs"),
                    String::from("wronly,nonblock"),
                ],
            ],
            None,
        );
        assert_eq!(s, "3 r-- FIFO pipefs \n4 -w- FIFO pipefs wronly,nonblock\n");
    }
}
