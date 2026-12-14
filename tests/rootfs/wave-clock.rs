// Reference SNTP responder in the guest. Mismatch the last origin timestamp.
use std::net::UdpSocket;
fn main() {
    let socket = UdpSocket::bind("127.0.0.1:39123").unwrap();
    std::fs::write("/tmp/clock.ready", "").unwrap();
    for i in 0..3 {
        let mut buf = [0; 512];
        let (len, peer) = socket.recv_from(&mut buf).unwrap();
        assert_eq!(len, 48);
        assert_eq!(buf[0] & 7, 3);
        buf[0] = 0x24;
        buf[1] = 2;
        buf[3] = (-20i8) as u8;
        for start in [16, 24, 32] {
            buf.copy_within(40..48, start);
        }
        if i == 2 {
            buf[24] ^= 1;
        }
        socket.send_to(&buf[..48], peer).unwrap();
    }
}
