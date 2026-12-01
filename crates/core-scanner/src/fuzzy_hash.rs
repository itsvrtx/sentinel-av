/// Pure-Rust Imphash (MD5 over lowercase PE import sequence) and CTPH/ssdeep-style Fuzzy Hashing.

const MD5_S: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
    5,  9, 14, 20, 5,  9, 14, 20, 5,  9, 14, 20, 5,  9, 14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

const MD5_K: [u32; 64] = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
];

/// Compact pure-Rust RFC 1321 MD5 digest (used exclusively for standard PE Imphash compatibility).
pub fn md5_hex(input: &[u8]) -> String {
    let mut msg = input.to_vec();
    let bit_len = (input.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let (mut a0, mut b0, mut c0, mut d0) = (0x67452301u32, 0xefcdab89u32, 0x98badcfeu32, 0x10325476u32);
    for chunk in msg.chunks_exact(64) {
        let mut m = [0u32; 16];
        for (i, w) in chunk.chunks_exact(4).enumerate() {
            m[i] = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let temp = d;
            d = c;
            c = b;
            let sum = a.wrapping_add(f).wrapping_add(MD5_K[i]).wrapping_add(m[g]);
            b = b.wrapping_add(sum.rotate_left(MD5_S[i]));
            a = temp;
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut out = String::with_capacity(32);
    for word in [a0, b0, c0, d0] {
        for byte in word.to_le_bytes() {
            use std::fmt::Write;
            let _ = write!(&mut out, "{byte:02x}");
        }
    }
    out
}

/// Computes Mandiant-compatible Import Hash (`imphash`) over `(dll_name, function_name)` pairs.
pub fn compute_imphash(imports: &[(String, String)]) -> Option<String> {
    if imports.is_empty() {
        return None;
    }
    let normalized: Vec<String> = imports
        .iter()
        .map(|(dll, func)| {
            let dll_lower = dll.to_lowercase();
            let dll_stem = dll_lower
                .strip_suffix(".dll")
                .or_else(|| dll_lower.strip_suffix(".ocx"))
                .or_else(|| dll_lower.strip_suffix(".sys"))
                .unwrap_or(&dll_lower);
            format!("{dll_stem}.{}", func.to_lowercase())
        })
        .collect();
    Some(md5_hex(normalized.join(",").as_bytes()))
}

const B64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Computes a Context-Triggered Piecewise Hash (CTPH / ssdeep-style `block:sig1:sig2`).
pub fn compute_fuzzy_hash(data: &[u8]) -> String {
    if data.is_empty() {
        return "3::".into();
    }
    let mut block_size = 3usize;
    while block_size * 64 < data.len() && block_size < 16384 {
        block_size *= 2;
    }

    loop {
        let sig1 = ctph_pass(data, block_size);
        let sig2 = ctph_pass(data, block_size * 2);
        if sig1.len() >= 16 || block_size <= 3 {
            return format!("{block_size}:{sig1}:{sig2}");
        }
        block_size = (block_size / 2).max(3);
    }
}

fn ctph_pass(data: &[u8], block_size: usize) -> String {
    let mut out = String::with_capacity(64);
    let mut win = [0u8; 7];
    let mut w_idx = 0usize;
    let mut r_x = 0u32;
    let mut r_y = 0u32;
    let mut r_z = 0u32;
    let mut fnv = 0x2802_1967u32;

    for (i, &byte) in data.iter().enumerate() {
        let b = byte as u32;
        r_y = r_y.wrapping_sub(r_x).wrapping_add(7u32.wrapping_mul(b));
        r_x = r_x.wrapping_add(b).wrapping_sub(win[w_idx] as u32);
        win[w_idx] = byte;
        w_idx = (w_idx + 1) % 7;
        r_z = (r_z << 5) ^ b;
        let roll = r_x.wrapping_add(r_y).wrapping_add(r_z);

        fnv = (fnv ^ b).wrapping_mul(0x0100_0193);

        if (roll % (block_size as u32)) == ((block_size as u32) - 1) || i == data.len() - 1 {
            out.push(B64_ALPHABET[(fnv & 63) as usize] as char);
            fnv = 0x2802_1967;
            if out.len() >= 64 {
                break;
            }
        }
    }
    out
}

fn levenshtein_distance(a: &[u8], b: &[u8]) -> usize {
    if a.is_empty() {
        return b.len();
    }
    if b.is_empty() {
        return a.len();
    }
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut curr = vec![0usize; b.len() + 1];
    for (i, &ca) in a.iter().enumerate() {
        curr[0] = i + 1;
        for (j, &cb) in b.iter().enumerate() {
            let cost = usize::from(ca != cb);
            curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[b.len()]
}

/// Compares two CTPH fuzzy hashes and returns a similarity score in `0..=100`.
pub fn fuzzy_similarity(h1: &str, h2: &str) -> u8 {
    let p1: Vec<&str> = h1.split(':').collect();
    let p2: Vec<&str> = h2.split(':').collect();
    if p1.len() != 3 || p2.len() != 3 {
        return 0;
    }
    let Ok(b1) = p1[0].parse::<usize>() else { return 0 };
    let Ok(b2) = p2[0].parse::<usize>() else { return 0 };

    let (s1, s2) = if b1 == b2 {
        (p1[1], p2[1])
    } else if b1 * 2 == b2 {
        (p1[2], p2[1])
    } else if b2 * 2 == b1 {
        (p1[1], p2[2])
    } else {
        return 0;
    };

    if s1.is_empty() || s2.is_empty() {
        return 0;
    }
    let dist = levenshtein_distance(s1.as_bytes(), s2.as_bytes());
    let max_len = s1.len().max(s2.len());
    let sim = 100usize.saturating_sub((dist * 100) / max_len);
    sim as u8
}

#[derive(Debug, Clone)]
pub struct FuzzyClusterMatch {
    pub family: String,
    pub match_kind: String,
    pub similarity: u8,
}

/// Matches an Imphash against known offensive loader API import sequences.
pub fn match_known_imphash(imphash: &str) -> Option<FuzzyClusterMatch> {
    // Imphash of `kernel32.virtualalloc,kernel32.writeprocessmemory,kernel32.createremotethread`
    let classic_inject = md5_hex(b"kernel32.virtualalloc,kernel32.writeprocessmemory,kernel32.createremotethread");
    let hollow_inject = md5_hex(b"ntdll.ntunmapviewofsection,kernel32.virtualallocex,kernel32.writeprocessmemory,kernel32.resumethread");

    if imphash == classic_inject {
        return Some(FuzzyClusterMatch {
            family: "Loader_Classic_Process_Injection_Cluster".into(),
            match_kind: "Imphash".into(),
            similarity: 100,
        });
    }
    if imphash == hollow_inject {
        return Some(FuzzyClusterMatch {
            family: "Loader_Process_Hollowing_Cluster".into(),
            match_kind: "Imphash".into(),
            similarity: 100,
        });
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_imphash_consistency_and_cluster_match() {
        let imports_a = vec![
            ("KERNEL32.dll".into(), "VirtualAlloc".into()),
            ("kernel32.DLL".into(), "WriteProcessMemory".into()),
            ("kernel32.dll".into(), "CreateRemoteThread".into()),
        ];
        let imp = compute_imphash(&imports_a).unwrap();
        assert_eq!(imp.len(), 32);
        let cluster = match_known_imphash(&imp).expect("Should match injection imphash cluster");
        assert_eq!(cluster.similarity, 100);
    }

    #[test]
    fn test_fuzzy_hash_polymorphic_similarity() {
        let mut base = vec![0x41u8; 2048];
        for (i, b) in base.iter_mut().enumerate() {
            *b = ((i * 37 + 11) % 251) as u8;
        }
        let mut mutated = base.clone();
        // Mutate ~5% of bytes to simulate polymorphic key/stub variation
        for i in (100..200).step_by(4) {
            mutated[i] ^= 0x55;
        }

        let h1 = compute_fuzzy_hash(&base);
        let h2 = compute_fuzzy_hash(&mutated);
        let sim = fuzzy_similarity(&h1, &h2);
        assert!(sim >= 60, "Expected high fuzzy similarity for mutated variant, got {sim}");
    }
}
