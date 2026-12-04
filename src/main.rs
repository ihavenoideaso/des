mod des;
mod structs;

use std::time::Instant;
use std::time::Duration;

fn main() {
    let mut plaintext: u64 = 0b0000_0001_0010_0011_0100_0101_0110_0111_1000_1001_1010_1011_1100_1101_1110_1111;
    let mut key: u64 = 0b00010011_00110100_01010111_01111001_10011011_10111100_11011111_11110001;
    //let exp: u64 = 0b10000101_11101000_00010011_01010100_00001111_00001010_10110100_00000101;
    let des = des::DES::new();

    let mut times = Duration::ZERO;
    let n = 1_000_000_00;
    for _ in 0..n {
        let s = Instant::now();
        let _ = des.encrypt(& mut plaintext, &mut key, 16);
        let n = Instant::now();
        times += n.duration_since(s); 
    }
    println!("{:?}", times.div_f64(n as f64));
}
