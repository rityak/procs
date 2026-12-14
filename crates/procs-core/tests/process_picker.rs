use procs_core::{tcp_connections_by_pid, ProcsMonitor, SnapshotOptions};
use std::net::{TcpListener, TcpStream, UdpSocket};

#[test]
fn process_picker_keeps_individual_pids_without_cpu_sampling() {
    let snap = ProcsMonitor::new()
        .snapshot(SnapshotOptions::process_picker())
        .unwrap();
    let pid = std::process::id();
    let own = snap
        .apps
        .iter()
        .find(|app| app.pids.contains(&pid))
        .unwrap();
    assert_eq!(own.pids, [pid]);
    assert_eq!(own.processes.len(), 1);
    assert_eq!(own.processes[0].pid, pid);
    assert!(own.stats.is_none());
}

#[test]
fn counts_both_ends_of_loopback_but_not_listeners_or_udp() {
    let pid = std::process::id();
    assert!(tcp_connections_by_pid(&[]).unwrap().is_empty());
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let _udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    assert!(tcp_connections_by_pid(&[pid]).unwrap().is_empty());
    let _client = TcpStream::connect(tcp.local_addr().unwrap()).unwrap();
    let _server = tcp.accept().unwrap();
    let count = || tcp_connections_by_pid(&[pid, pid, 0]).unwrap();
    assert_eq!(count().get(&pid), Some(&2));
    assert!(tcp_connections_by_pid(&[0]).unwrap().is_empty());
    if let Ok(tcp6) = TcpListener::bind("[::1]:0") {
        let _client6 = TcpStream::connect(tcp6.local_addr().unwrap()).unwrap();
        let _server6 = tcp6.accept().unwrap();
        assert_eq!(count().get(&pid), Some(&4));
    }
}
