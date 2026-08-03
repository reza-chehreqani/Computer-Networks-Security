#!/usr/bin/env python

### hw1_starter.py

from os.path import splitext
from random import seed, randint
from BitVector import BitVector
from get_encryption_key import get_encryption_key
from generate_round_keys import generate_round_keys
from illustrate_des_substitution import expansion_permutation, s_boxes, substitute

seed(810101401)

initial_permutation = [
    57, 49, 41, 33, 25, 17,  9,  1,
    59, 51, 43, 35, 27, 19, 11,  3,
    61, 53, 45, 37, 29, 21, 13,  5,
    63, 55, 47, 39, 31, 23, 15,  7,
    56, 48, 40, 32, 24, 16,  8,  0,
    58, 50, 42, 34, 26, 18, 10,  2,
    60, 52, 44, 36, 28, 20, 12,  4,
    62, 54, 46, 38, 30, 22, 14,  6
]

p_box_permutation = [
    15, 6, 19, 20,
    28, 11, 27, 16,
    0, 14, 22, 25,
    4, 17, 30, 9,
    1, 7, 23, 13,
    31, 26, 2, 8,
    18, 12, 29, 5,
    21, 10, 3, 24
]

def round(bitvec, round_key):
    [LE, RE] = bitvec.divide_into_two()
    newRE = RE.permute( expansion_permutation )
    out_xor = newRE ^ round_key
    out_sub = substitute( out_xor )
    RE_modified = out_sub.permute( p_box_permutation )
    return RE + ( RE_modified ^ LE )

def block(bitvec, round_keys):
    bitvec = bitvec.permute( initial_permutation )
    for round_key in round_keys:
        bitvec = round( bitvec, round_key )

    [LE, RE] = bitvec.divide_into_two()
    bitvec = RE + LE
    bitvec = bitvec.unpermute( initial_permutation )
    return bitvec

def encrypt(filename, round_keys):
    bv = BitVector( filename = filename )
    final_string = BitVector( size = 0 )

    while (bv.more_to_read):
        bitvec = bv.read_bits_from_file( 64 )
        bitvec.pad_from_right(64 - len(bitvec))
        print(splitext(filename)[0], bitvec.get_bitvector_in_hex(), sep=': ', end=' -> ')

        bitvec = block(bitvec, round_keys)
        print(bitvec.get_bitvector_in_hex())

        final_string += bitvec

    return final_string
    
def avalanche_effect(filename, round_keys):
    bv = BitVector( filename = filename )
    P = bv.read_bits_from_file( 64 )

    total_changed = 0
    for bit in range(64):
        P_flip = P ^ (BitVector(intVal = 1, size = 64) << bit)

        C = block(P, round_keys)
        Cp = block(P_flip, round_keys)

        total_changed += C.hamming_distance(Cp)

    avg_changed = total_changed / 64
    print(f"Average avalanche: {avg_changed:.4f} (bits changed per 64-bit block)")

if __name__ == '__main__':
    key = get_encryption_key()
    round_keys = generate_round_keys( key )

    for i in range(8):
        s_boxes[i] = [[randint(0, 15) for _ in range(16)] for _ in range(4)]

    ciphertext = encrypt( 'plaintext.txt', round_keys )

    FILEOUT = open( 'ciphertext.txt' , 'wb' )
    ciphertext.write_to_file( FILEOUT )
    FILEOUT.close()

    decrypted = encrypt( 'ciphertext.txt', round_keys[::-1] )
    print('Decrypted:', decrypted.get_bitvector_in_ascii())

    avalanche_effect('plaintext.txt', round_keys)