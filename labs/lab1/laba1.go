package main

// import "fmt"


func permuteBits(data []byte, pBlock []int, big_endian bool, start_ind int) []byte {

    result := make([]byte, (len(pBlock)+7)/8)
    len_data := len(data) - 1
    len_result := len(result) - 1

    for i, elem := range pBlock {
        g := elem - start_ind

        var cur_byte, cur_bit, when_byte, when_bit int

        if big_endian {
            cur_byte = g / 8
            cur_bit = 7 - g%8
            when_byte = i / 8
            when_bit = 7 - i%8
        } else {
            cur_byte = len_data - g/8
            cur_bit = g % 8
            when_byte = len_result - i/8
            when_bit = i % 8
        }

        bit := (data[cur_byte] >> cur_bit) & 1

        if bit == 1 {
            result[when_byte] |= 1 << when_bit
        } else {
            result[when_byte] &^= 1 << when_bit
        }
    }

    return result
}

// func main() {
//     data := []byte{0x0A}
//     pBlock := []int{7, 6, 5, 4, 3, 2, 1}

//     fmt.Printf("data:   %08b\n", data[0])
//     result := permuteBits(data, pBlock, false, 0)
//     fmt.Printf("result: %08b\n", result[0])
// }