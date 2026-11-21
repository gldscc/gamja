use std::array::from_fn;

type Word = [u32; 4];

#[inline(always)]
fn step<const ROUND: u8, const ADD: u32, const SHIFT: u32>(
    a: Word,
    b: Word,
    c: Word,
    d: Word,
    m: Word,
) -> Word {
    from_fn(|i| {
        let f = match ROUND {
            0 => d[i] ^ (b[i] & (c[i] ^ d[i])),
            1 => c[i] ^ (d[i] & (b[i] ^ c[i])),
            2 => b[i] ^ c[i] ^ d[i],
            _ => c[i] ^ (b[i] | !d[i]),
        };
        b[i].wrapping_add(
            m[i].wrapping_add(ADD)
                .wrapping_add(a[i])
                .wrapping_add(f)
                .rotate_left(SHIFT),
        )
    })
}

pub(super) fn block(state: &mut [Word; 4], input: [&[u8; 64]; 4]) {
    let data: [Word; 16] = from_fn(|j| {
        from_fn(|i| {
            let b = input[i].as_chunks::<4>().0[j];
            u32::from_le_bytes(b)
        })
    });
    let [mut a, mut b, mut c, mut d] = *state;

    a = step::<0, 0xd76a_a478, 7>(a, b, c, d, data[0]);
    d = step::<0, 0xe8c7_b756, 12>(d, a, b, c, data[1]);
    c = step::<0, 0x2420_70db, 17>(c, d, a, b, data[2]);
    b = step::<0, 0xc1bd_ceee, 22>(b, c, d, a, data[3]);
    a = step::<0, 0xf57c_0faf, 7>(a, b, c, d, data[4]);
    d = step::<0, 0x4787_c62a, 12>(d, a, b, c, data[5]);
    c = step::<0, 0xa830_4613, 17>(c, d, a, b, data[6]);
    b = step::<0, 0xfd46_9501, 22>(b, c, d, a, data[7]);
    a = step::<0, 0x6980_98d8, 7>(a, b, c, d, data[8]);
    d = step::<0, 0x8b44_f7af, 12>(d, a, b, c, data[9]);
    c = step::<0, 0xffff_5bb1, 17>(c, d, a, b, data[10]);
    b = step::<0, 0x895c_d7be, 22>(b, c, d, a, data[11]);
    a = step::<0, 0x6b90_1122, 7>(a, b, c, d, data[12]);
    d = step::<0, 0xfd98_7193, 12>(d, a, b, c, data[13]);
    c = step::<0, 0xa679_438e, 17>(c, d, a, b, data[14]);
    b = step::<0, 0x49b4_0821, 22>(b, c, d, a, data[15]);
    a = step::<1, 0xf61e_2562, 5>(a, b, c, d, data[1]);
    d = step::<1, 0xc040_b340, 9>(d, a, b, c, data[6]);
    c = step::<1, 0x265e_5a51, 14>(c, d, a, b, data[11]);
    b = step::<1, 0xe9b6_c7aa, 20>(b, c, d, a, data[0]);
    a = step::<1, 0xd62f_105d, 5>(a, b, c, d, data[5]);
    d = step::<1, 0x0244_1453, 9>(d, a, b, c, data[10]);
    c = step::<1, 0xd8a1_e681, 14>(c, d, a, b, data[15]);
    b = step::<1, 0xe7d3_fbc8, 20>(b, c, d, a, data[4]);
    a = step::<1, 0x21e1_cde6, 5>(a, b, c, d, data[9]);
    d = step::<1, 0xc337_07d6, 9>(d, a, b, c, data[14]);
    c = step::<1, 0xf4d5_0d87, 14>(c, d, a, b, data[3]);
    b = step::<1, 0x455a_14ed, 20>(b, c, d, a, data[8]);
    a = step::<1, 0xa9e3_e905, 5>(a, b, c, d, data[13]);
    d = step::<1, 0xfcef_a3f8, 9>(d, a, b, c, data[2]);
    c = step::<1, 0x676f_02d9, 14>(c, d, a, b, data[7]);
    b = step::<1, 0x8d2a_4c8a, 20>(b, c, d, a, data[12]);
    a = step::<2, 0xfffa_3942, 4>(a, b, c, d, data[5]);
    d = step::<2, 0x8771_f681, 11>(d, a, b, c, data[8]);
    c = step::<2, 0x6d9d_6122, 16>(c, d, a, b, data[11]);
    b = step::<2, 0xfde5_380c, 23>(b, c, d, a, data[14]);
    a = step::<2, 0xa4be_ea44, 4>(a, b, c, d, data[1]);
    d = step::<2, 0x4bde_cfa9, 11>(d, a, b, c, data[4]);
    c = step::<2, 0xf6bb_4b60, 16>(c, d, a, b, data[7]);
    b = step::<2, 0xbebf_bc70, 23>(b, c, d, a, data[10]);
    a = step::<2, 0x289b_7ec6, 4>(a, b, c, d, data[13]);
    d = step::<2, 0xeaa1_27fa, 11>(d, a, b, c, data[0]);
    c = step::<2, 0xd4ef_3085, 16>(c, d, a, b, data[3]);
    b = step::<2, 0x0488_1d05, 23>(b, c, d, a, data[6]);
    a = step::<2, 0xd9d4_d039, 4>(a, b, c, d, data[9]);
    d = step::<2, 0xe6db_99e5, 11>(d, a, b, c, data[12]);
    c = step::<2, 0x1fa2_7cf8, 16>(c, d, a, b, data[15]);
    b = step::<2, 0xc4ac_5665, 23>(b, c, d, a, data[2]);
    a = step::<3, 0xf429_2244, 6>(a, b, c, d, data[0]);
    d = step::<3, 0x432a_ff97, 10>(d, a, b, c, data[7]);
    c = step::<3, 0xab94_23a7, 15>(c, d, a, b, data[14]);
    b = step::<3, 0xfc93_a039, 21>(b, c, d, a, data[5]);
    a = step::<3, 0x655b_59c3, 6>(a, b, c, d, data[12]);
    d = step::<3, 0x8f0c_cc92, 10>(d, a, b, c, data[3]);
    c = step::<3, 0xffef_f47d, 15>(c, d, a, b, data[10]);
    b = step::<3, 0x8584_5dd1, 21>(b, c, d, a, data[1]);
    a = step::<3, 0x6fa8_7e4f, 6>(a, b, c, d, data[8]);
    d = step::<3, 0xfe2c_e6e0, 10>(d, a, b, c, data[15]);
    c = step::<3, 0xa301_4314, 15>(c, d, a, b, data[6]);
    b = step::<3, 0x4e08_11a1, 21>(b, c, d, a, data[13]);
    a = step::<3, 0xf753_7e82, 6>(a, b, c, d, data[4]);
    d = step::<3, 0xbd3a_f235, 10>(d, a, b, c, data[11]);
    c = step::<3, 0x2ad7_d2bb, 15>(c, d, a, b, data[2]);
    b = step::<3, 0xeb86_d391, 21>(b, c, d, a, data[9]);

    for (slot, result) in state.iter_mut().zip([a, b, c, d]) {
        *slot = from_fn(|i| slot[i].wrapping_add(result[i]));
    }
}
