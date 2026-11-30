#![cfg(target_os = "linux")]

use perekat_linux_io::send_segmented_to;
use std::net::UdpSocket;
use std::time::Duration;

#[test]
fn sealed_records_have_distinct_udp_boundaries_and_sources() {
    for addr in ["127.0.0.1:0", "[::1]:0"] {
        let rx = UdpSocket::bind(addr).unwrap();
        let tx = UdpSocket::bind(addr).unwrap();
        rx.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        let dst = rx.local_addr().unwrap();
        let records = [[1; 1232], [2; 1232], [3; 1232], [4; 1232]];
        let batch = records.each_ref().map(|part| part.as_slice());
        assert_eq!(send_segmented_to(&tx, &batch[..1], dst).unwrap(), None);
        assert_eq!(
            send_segmented_to(&tx, &batch[..2], dst).unwrap(),
            Some(2 * 1232)
        );
        let unequal = [batch[0], &batch[1][..1231], batch[2]];
        assert_eq!(send_segmented_to(&tx, &unequal, dst).unwrap(), None);
        assert_eq!(send_segmented_to(&tx, &batch, dst).unwrap(), Some(4 * 1232));
        for &expected in batch[..2].iter().chain(&batch) {
            let mut packet = [0u8; 1600];
            let (n, src) = rx.recv_from(&mut packet).unwrap();
            assert_eq!(&packet[..n], expected);
            assert_eq!(src, tx.local_addr().unwrap());
        }
        rx.set_nonblocking(true).unwrap();
        assert_eq!(
            rx.recv(&mut [0; 16]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}
