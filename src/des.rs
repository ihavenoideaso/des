use std::{mem::swap};

use crate::structs::*;

#[derive(Debug)]
pub struct DES {}

impl DES {
    pub fn new() -> Self {
        Self {}
    }

    pub fn encrypt(&self, plaintext: &mut u64, key: &mut u64, n: u32) {
        let mut ks: [u64; 17] = [0u64; 17];
        Self::key_schedule(key, &mut ks);
        
        let mut original = *plaintext;
        *plaintext = 0;
        for i in 0..IP.len() {
            *plaintext = (*plaintext << 1) | ((original >> 64 - IP[i] - 1) & 1);
        }

        let mut l = (*plaintext >> 32) & 0xFFFF_FFFF;
        let mut r = *plaintext & 0xFFFF_FFFF;
        let mut tmp: u64;
        for i in 0..n as usize {
            tmp = r;
            Self::feistel(&mut tmp, &ks[i+1]);

            swap(&mut l, &mut r);
            r ^= tmp;
        }

        *plaintext = (r << 32) | l;
        original = *plaintext;
        *plaintext = 0;
        for i in 0..64 {
            *plaintext = (*plaintext << 1) | ((original >> 64 - INV_IP[i] - 1) & 1);
        }
    }

    fn feistel(r: &mut u64, key: &u64) {
        //do_e
        let mut original = *r;
        *r = 0;
        for i in 0..48 {
            *r = (*r << 1) | ((original >> 32 - EXPANSION_TABLE[i] - 1) & 1);
        }

        *r ^= key;

        let e = *r;
        *r = 0;
        for i in 0..8 {
            let v = e >> (48 - (i+1)*6) & 0x3F;
            let row = ((v >> 4) & 0b10) | (v & 1);
            let col = (v >> 1) & 0xF;
            *r = (*r << 4)  | S_BOXES[i][row as usize][col as usize] as u64;
        }

        // do permutation
        original = *r;
        *r = 0;
        for i in 0..PERMUTATION_P.len() {
            *r = (*r << 1) | ((original >> 32 - PERMUTATION_P[i] - 1) & 1);
        }
    }

    fn key_schedule(key: &mut u64, ks: &mut [u64; 17]) {
        //do pc1
        for i in 0..56 {
            ks[0] = (ks[0] << 1) | (*key >> (64 - PC_1[i] - 1) & 1);
        }
        for i in 0..ks.len()-1 {
            let mut c = (ks[i] >> 28) & 0xFFFF_FFF;
            let mut d = ks[i] & 0xFFFF_FFF;
            
            c = ((c << SHIFTS[i]) | (c >> 28 - SHIFTS[i])) & 0xFFFF_FFF;
            d = ((d << SHIFTS[i]) | (d >> 28 - SHIFTS[i])) & 0xFFFF_FFF;
            ks[i + 1] = (c << 28) | d;
        }
        //do pc2
        ks.iter_mut().enumerate().for_each(|(_, u)| {
            let original = *u;
            *u = 0;
            for i in 0..48 {
                *u = (*u << 1) | ((original >> (56 - PC_2[i] - 1)) & 1);
            }
        });
    }

}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_key_schedule() {
        let mut key: u64 = 0b00010011_00110100_01010111_01111001_10011011_10111100_11011111_11110001;
        let mut ks: [u64; 17] = [0u64; 17];
        DES::key_schedule(&mut key, &mut ks);

        let expected_ks: [u64; 16] = [
            0b000110_110000_001011_101111_111111_000111_000001_110010,
            0b011110_011010_111011_011001_110110_111100_100111_100101,
            0b010101_011111_110010_001010_010000_101100_111110_011001,
            0b011100_101010_110111_010110_110110_110011_010100_011101,
            0b011111_001110_110000_000111_111010_110101_001110_101000,
            0b011000_111010_010100_111110_010100_000111_101100_101111,
            0b111011_001000_010010_110111_111101_100001_100010_111100,
            0b111101_111000_101000_111010_110000_010011_101111_111011,
            0b111000_001101_101111_101011_111011_011110_011110_000001,
            0b101100_011111_001101_000111_101110_100100_011001_001111,
            0b001000_010101_111111_010011_110111_101101_001110_000110,
            0b011101_010111_000111_110101_100101_000110_011111_101001,
            0b100101_111100_010111_010001_111110_101011_101001_000001,
            0b010111_110100_001110_110111_111100_101110_011100_111010,
            0b101111_111001_000110_001101_001111_010011_111100_001010,
            0b110010_110011_110110_001011_000011_100001_011111_110101
        ];

        for i in 0..16 {
            assert_eq!(ks[i+1], expected_ks[i]);
        }
    }
}