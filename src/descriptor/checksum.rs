// SPDX-License-Identifier: CC0-1.0

//! Descriptor checksum
//!
//! Re-exports the rust-miniscript [checksum module](bitcoin_miniscript::descriptor::checksum),
//! which implements the descriptor checksum of Bitcoin Core and [BIP-380]. Elements descriptors
//! use the same checksum.
//!
//! [BIP-380]: <https://github.com/bitcoin/bips/blob/master/bip-0380.mediawiki>

pub use bitcoin_miniscript::descriptor::checksum::{verify_checksum, Engine, Error, Formatter};

#[cfg(test)]
mod test {
    use std::str::FromStr;

    use super::*;
    use crate::Descriptor;

    fn checksum(desc: &str) -> String {
        let mut eng = Engine::new();
        eng.input(desc).unwrap();
        eng.checksum()
    }

    #[test]
    fn test_valid_descriptor_checksum() {
        for (desc, expected) in [
            (
                "elwpkh(tprv8ZgxMBicQKsPdpkqS7Eair4YxjcuuvDPNYmKX3sCniCf16tHEVrjjiSXEkFRnUH77yXc6ZcwHHcLNfjdi5qUvw3VDfgYiH5mNsj5izuiu2N/1/2/*)",
                "hkvr2vkj",
            ),
            (
                "elpkh(tpubD6NzVbkrYhZ4XHndKkuB8FifXm8r5FQHwrN6oZuWCz13qb93rtgKvD4PQsqC4HP4yhV3tA2fqr2RbY5mNXfM7RxXUoeABoDtsFUq2zJq6YK/44'/1'/0'/0/*)",
                "g7zpd3we",
            ),
            // https://github.com/bitcoin/bitcoin/blob/7ae86b3c6845873ca96650fc69beb4ae5285c801/src/test/descriptor_tests.cpp#L352-L354
            (
                "elsh(multi(2,[00000000/111'/222]xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc,xprv9uPDJpEQgRQfDcW7BkF7eTya6RPxXeJCqCJGHuCJ4GiRVLzkTXBAJMu2qaMWPrS7AANYqdq6vcBcBUdJCVVFceUvJFjaPdGZ2y9WACViL4L/0))",
                "9s2ngs7u",
            ),
            (
                "elsh(multi(2,[00000000/111'/222]xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL,xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y/0))",
                "uklept69",
            ),
        ] {
            assert_eq!(checksum(desc), expected);
            assert_eq!(verify_checksum(&format!("{}#{}", desc, expected)).unwrap(), desc);
        }
    }

    #[test]
    fn engine_rejects_invalid_character() {
        let invalid_desc = "elwpkh(tprv8ZgxMBicQKsPdpkqS7Eair4YxjcuuvDPNYmKX3sCniCf16tHEVrjjiSXEkFRnUH77yXc6ZcwHHcL💖fjdi5qUvw3VDfgYiH5mNsj5izuiu2N/1/2/*)";
        assert_eq!(
            Engine::new().input(invalid_desc),
            Err(Error::InvalidCharacter {
                ch: '💖', pos: 87
            })
        );
    }

    #[test]
    fn roundtrip_key_with_hash() {
        let s = "elpkh(A#B)#xr8af9ec";
        let desc = Descriptor::<String>::from_str(s).unwrap();
        assert_eq!(format!("{:#}", desc), "elpkh(A#B)");
        assert_eq!(desc.to_string(), s);
    }

    #[test]
    fn roundtrip_taproot_with_extensions() {
        let s = "eltr(A#B,and_v(v:pk(C),is_exp_asset(out_asset(0))))#69vflggu";
        let desc = Descriptor::<String>::from_str(s).unwrap();
        assert!(matches!(desc, Descriptor::TrExt(_)));
        assert_eq!(desc.to_string(), s);
    }
}
