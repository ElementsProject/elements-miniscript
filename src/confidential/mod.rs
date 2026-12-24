// Miniscript
// Written in 2022 by
//     Andrew Poelstra <apoelstra@wpsoftware.net>
//
// To the extent possible under law, the author(s) have dedicated all
// copyright and related and neighboring rights to this software to
// the public domain worldwide. This software is distributed without
// any warranty.
//
// You should have received a copy of the CC0 Public Domain Dedication
// along with this software.
// If not, see <http://creativecommons.org/publicdomain/zero/1.0/>.
//

//! Confidential Descriptors
//!
//! Implements ELIP ????, described at `URL`
//!

pub mod bare;
pub mod elip151;
pub mod slip77;

use std::fmt;
use std::str::FromStr;

use bitcoin::bip32;
use bitcoin::hex::FromHex;
use elements::secp256k1_zkp;

use crate::descriptor::checksum::{self, verify_checksum};
use crate::descriptor::{
    NonDefiniteKeyError, DefiniteDescriptorKey, DescriptorSecretKey, DescriptorPublicKey,
    DescriptorXKey, Wildcard
};
use crate::expression::FromTree;
use crate::extensions::{CovExtArgs, CovenantExt, Extension, ParseableExt};
use crate::{expression, Error, ForEachKey, MiniscriptKey, ToPublicKey, TranslatePk, Translator};

/// Writes the fingerprint of the origin, if there is one.
fn maybe_fmt_master_id(
    f: &mut fmt::Formatter<'_>,
    origin: &Option<(bip32::Fingerprint, bip32::DerivationPath)>,
) -> fmt::Result {
    if let Some((ref master_id, ref master_deriv)) = *origin {
        fmt::Formatter::write_str(f, "[")?;
        for byte in master_id.as_bytes() {
            write!(f, "{:02x}", byte)?;
        }
        fmt_derivation_path(f, master_deriv)?;
        fmt::Formatter::write_str(f, "]")?;
    }

    Ok(())
}

/// Writes a derivation path to the formatter, no leading 'm'
fn fmt_derivation_path(f: &mut fmt::Formatter<'_>, path: &bip32::DerivationPath) -> fmt::Result {
    for child in path {
        write!(f, "/{}", child)?;
    }
    Ok(())
}

/// Parses the view key of a `ct()` descriptor.
///
/// A view key is a 64-character hex secret key or an extended private key, either with an optional key origin.
/// A WIF secret key is not accepted.
fn parse_view_key(s: &str) -> Result<DescriptorSecretKey, Error> {
    // rust-miniscript does not export `parse_key_origin`, so only find where the key starts
    let key_start = if s.starts_with('[') { s.find(']').map_or(0, |end| end + 1) } else { 0 };
    let (origin_part, key_part) = s.split_at(key_start);

    if key_part.len() == 64 {
        let bytes = Vec::<u8>::from_hex(key_part)
            .map_err(|_| Error::Unexpected("Error while parsing a HEX private key".to_owned()))?;
        let network = bitcoin::network::Network::Bitcoin; // any key works here
        let sk = bitcoin::PrivateKey::from_slice(&bytes, network)
            .map_err(|_| Error::Unexpected("Error while parsing a HEX private key".to_owned()))?;
        // rust-miniscript parses a single key as WIF, so hand it the key in that form and let it parse the origin
        DescriptorSecretKey::from_str(&format!("{}{}", origin_part, sk.to_wif()))
            .map_err(|e| Error::Unexpected(e.to_string()))
    } else {
        match DescriptorSecretKey::from_str(s) {
            Ok(DescriptorSecretKey::Single(_)) => {
                Err(Error::Unexpected("a WIF secret key cannot be a view key".to_owned()))
            }
            Ok(sk) => Ok(sk),
            Err(e) => Err(Error::Unexpected(e.to_string())),
        }
    }
}

/// A description of a blinding key
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Key {
    /// Blinding key is computed using SLIP77 with the given master key
    Slip77(slip77::MasterBlindingKey),
    /// Blinding key is given directly
    Bare(DescriptorPublicKey),
    /// Blinding key is given directly, as a secret key
    View(DescriptorSecretKey),
}

impl fmt::Display for Key {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Key::Slip77(data) => write!(f, "slip77({})", data),
            Key::Bare(pk) => fmt::Display::fmt(pk, f),
            Key::View(sk) => {
                if let DescriptorSecretKey::Single(sk) = sk {
                    maybe_fmt_master_id(f, &sk.origin)?;
                    for byte in &sk.key.inner.secret_bytes() {
                        write!(f, "{:02x}", byte)?;
                    }
                    Ok(())
                } else {
                    fmt::Display::fmt(sk, f)
                }
            }
        }
    }
}

impl Key {
    fn to_public_key<C: secp256k1_zkp::Signing + secp256k1_zkp::Verification>(
        &self,
        secp: &secp256k1_zkp::Secp256k1<C>,
        spk: &elements::Script,
    ) -> Result<secp256k1_zkp::PublicKey, Error> {
        match *self {
            Key::Slip77(ref mbk) => Ok(mbk.blinding_key(secp, spk)),
            Key::Bare(ref pk) => {
                if pk.is_multipath() {
                    Err(Error::Unexpected("multipath blinding key".into()))
                } else if pk.has_wildcard() {
                    Err(Error::Unexpected("wildcard blinding key".into()))
                } else {
                    // Convert into a DefiniteDescriptorKey, note that we are deriving the xpub
                    // since there is not wildcard. This fails for a hardened derivation step.
                    // Consider adding DescriptorPublicKey::to_definite_descriptor
                    let pk = pk.clone().at_derivation_index(0)?;
                    let pk = pk.derive_public_key(secp);
                    Ok(bare::tweak_key(secp, spk, &pk))
                }
            },
            Key::View(ref sk) => {
                if sk.is_multipath() {
                    Err(Error::Unexpected("multipath blinding key".into()))
                } else {
                    // This fails for an xprv built without parsing whose hardened steps go
                    // deeper than BIP32 allows.
                    let pk = sk
                        .to_public(secp)
                        .map_err(|e| Error::Unexpected(e.to_string()))?;
                    if pk.has_wildcard() {
                        Err(Error::Unexpected("wildcard blinding key".into()))
                    } else {
                        let pk = pk.at_derivation_index(0)?;
                        Ok(bare::tweak_key(secp, spk, &pk))
                    }
                }
            },
        }
    }
}

/// A confidential descriptor
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Descriptor<Pk: MiniscriptKey, T: Extension = CovenantExt<CovExtArgs>> {
    /// The blinding key
    pub key: Key,
    /// The script descriptor
    pub descriptor: crate::Descriptor<Pk, T>,
}

impl<Pk: MiniscriptKey, T: Extension> Descriptor<Pk, T> {
    fn check_parsed_multipath_lengths(&self) -> Result<(), Error> {
        let mut len = match &self.key {
            Key::Bare(DescriptorPublicKey::MultiXPub(k)) => Some(k.derivation_paths.paths().len()),
            Key::View(DescriptorSecretKey::MultiXPrv(k)) => Some(k.derivation_paths.paths().len()),
            _ => None,
        };
        let same_len = self.descriptor.for_each_key(|pk| match pk.num_der_paths() {
            0 | 1 => true, // shared by all paths
            n => *len.get_or_insert(n) == n,
        });
        if same_len {
            Ok(())
        } else {
            Err(Error::MultipathDescLenMismatch)
        }
    }

    /// Sanity checks for the underlying descriptor.
    pub fn sanity_check(&self) -> Result<(), Error> {
        self.descriptor.sanity_check()?;
        Ok(())
    }
}

impl<T: Extension + ParseableExt> Descriptor<DescriptorPublicKey, T> {
    /// Replaces all wildcards (i.e. `/*`) in the descriptor and the descriptor blinding key
    /// with a particular derivation index, turning it into a *definite* descriptor.
    ///
    /// # Errors
    /// - If index ≥ 2^31
    /// - If the descriptor or the blinding key contains multi-path derivations
    /// - If deriving a key would go deeper than BIP32's maximum depth of 255
    /// - If the blinding key is an xpub with a hardened derivation step or a hardened wildcard
    pub fn at_derivation_index(&self, index: u32) -> Result<Descriptor<DefiniteDescriptorKey, T>, NonDefiniteKeyError> {
        let definite_key = match self.key.clone() {
            Key::Slip77(k) => Key::Slip77(k),
            Key::Bare(k) => Key::Bare(k.at_derivation_index(index)?.into_descriptor_public_key()),
            Key::View(k) => Key::View(match k {
                // Consider implementing DescriptorSecretKey::at_derivation_index
                DescriptorSecretKey::Single(_) => k,
                DescriptorSecretKey::XPrv(xprv) => {
                    let derivation_path = match xprv.wildcard {
                        Wildcard::None => xprv.derivation_path,
                        Wildcard::Unhardened => xprv.derivation_path.into_child(
                            bip32::ChildNumber::from_normal_idx(index)
                                .ok()
                                .ok_or(NonDefiniteKeyError::HardenedStep)?,
                        ),
                        Wildcard::Hardened => xprv.derivation_path.into_child(
                            bip32::ChildNumber::from_hardened_idx(index)
                                .ok()
                                .ok_or(NonDefiniteKeyError::HardenedStep)?,
                        ),
                    };
                    DescriptorSecretKey::XPrv(DescriptorXKey {
                        origin: xprv.origin,
                        xkey: xprv.xkey,
                        derivation_path,
                        wildcard: Wildcard::None,
                    })
                },
                DescriptorSecretKey::MultiXPrv(_) => return Err(NonDefiniteKeyError::Multipath),
            }),
        };
        let definite_descriptor = self.descriptor.at_derivation_index(index)?;
        Ok(Descriptor{
            key: definite_key,
            descriptor: definite_descriptor,
        })
    }
}

impl<Pk: MiniscriptKey, Ext: Extension> Descriptor<Pk, Ext> {
    /// Converts a descriptor using one kind of keys to another kind of key.
    ///
    /// The blinding [`Key`] is preserved as-is; only the inner script descriptor's
    /// keys are translated via the supplied [`Translator`].
    pub fn translate_pk<Q, E, Tr>(&self, t: &mut Tr) -> Result<Descriptor<Q, Ext>, E>
    where
        Q: MiniscriptKey,
        Tr: Translator<Pk, Q, E>,
    {
        Ok(Descriptor {
            key: self.key.clone(),
            descriptor: self.descriptor.translate_pk(t)?,
        })
    }
}

impl<Pk: MiniscriptKey + ToPublicKey, T: Extension + ParseableExt> Descriptor<Pk, T> {
    /// Obtains the unblinded address for this descriptor.
    pub fn unconfidential_address(
        &self,
        params: &'static elements::AddressParams,
    ) -> Result<elements::Address, Error> {
        self.descriptor.address(params)
    }

    /// Obtains the blinded address for this descriptor.
    pub fn address<C: secp256k1_zkp::Signing + secp256k1_zkp::Verification>(
        &self,
        secp: &secp256k1_zkp::Secp256k1<C>,
        params: &'static elements::AddressParams,
    ) -> Result<elements::Address, Error> {
        let spk = self.descriptor.script_pubkey();
        self.descriptor
            .blinded_address(self.key.to_public_key(secp, &spk)?, params)
    }
}

impl<Pk: MiniscriptKey, T: Extension> fmt::Display for Descriptor<Pk, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use fmt::Write;
        let mut wrapped_f = checksum::Formatter::new(f);
        write!(wrapped_f, "ct({},{:#})", self.key, self.descriptor)?;
        wrapped_f.write_checksum_if_not_alt()
    }
}

impl_from_str!(
    ;T; Extension,
    Descriptor<Pk, T>,
    type Err = Error;,
    fn from_str(s: &str) -> Result<Descriptor<Pk, T>, Error> {
        let desc_str = verify_checksum(s)?;
        let tree = expression::Tree::from_str(desc_str)?;
        let top = tree.root();

        if top.name() != "ct" {
            return Err(Error::BadDescriptor(String::from(
                "Not a CT Descriptor",
            )));
        }
        expression::verify_round_parens(top)?;
        let mut args = top.children();
        let (Some(keyexpr), Some(desc), None) = (args.next(), args.next(), args.next()) else {
            return Err(Error::BadDescriptor(
                format!("CT descriptor had {} arguments rather than 2", top.n_children())
            ));
        };

        expression::verify_round_parens(keyexpr)?;
        let mut keyargs = keyexpr.children();
        let ct_desc = Descriptor {
            key: match (keyexpr.name(), keyargs.next(), keyargs.next()) {
                ("elip151", None, None) => {
                    let d = crate::Descriptor::<DescriptorPublicKey>::from_tree(desc)?;
                    Key::from_elip151(&d)?
                }
                ("slip77", Some(key), None) => Key::Slip77(expression::terminal(key, slip77::MasterBlindingKey::from_str)?),
                ("slip77", _, _) => return Err(Error::BadDescriptor(
                    "slip77() must have exactly one argument".to_owned()
                )),
                _ => expression::terminal(keyexpr, parse_view_key).map(Key::View)
                .or_else(|_| expression::terminal(keyexpr, DescriptorPublicKey::from_str).map(Key::Bare))?,
            },
            descriptor: crate::Descriptor::from_tree(desc)?,
        };

        // `from_tree` skips the BIP389 check done by `crate::Descriptor::from_str`.
        ct_desc.check_parsed_multipath_lengths()?;

        Ok(ct_desc)
    }
);

#[cfg(test)]
mod tests {
    use std::str::FromStr;
    use bitcoin::hex::DisplayHex;
    use elements::Address;

    use super::*;
    use crate::{DefiniteDescriptorKey, NoExt};

    #[test]
    fn bare_addr_to_confidential() {
        let secp = secp256k1_zkp::Secp256k1::new();

        // taken from libwally src/test/test_confidential_addr.py
        let mut addr = Address::from_str("Q7qcjTLsYGoMA7TjUp97R6E6AM5VKqBik6").unwrap();
        let key = Key::Bare(
            DescriptorPublicKey::from_str(
                "02dce16018bbbb8e36de7b394df5b5166e9adb7498be7d881a85a09aeecf76b623",
            )
            .unwrap(),
        );
        addr.blinding_pubkey = Some(key.to_public_key(&secp, &addr.script_pubkey()).unwrap());
        assert_eq!(
            addr.to_string(),
            "VTpt7krqRQPJwqe3XQXPg2cVdEKYVFbuprTr7es7pNRMe8mndnq2iYWddxJWYowhLAwoDF8QrZ1v2EXv"
        );
    }

    struct ConfidentialTest {
        key: Key,
        descriptor: crate::Descriptor<DefiniteDescriptorKey, NoExt>,
        descriptor_str: String,
        conf_addr: &'static str,
        unconf_addr: &'static str,
    }

    impl ConfidentialTest {
        fn check<C: secp256k1_zkp::Signing + secp256k1_zkp::Verification>(
            &self,
            secp: &secp256k1_zkp::Secp256k1<C>,
        ) {
            let desc: Descriptor<DefiniteDescriptorKey, NoExt> = Descriptor {
                key: self.key.clone(),
                descriptor: self.descriptor.clone(),
            };
            assert_eq!(self.descriptor_str, desc.to_string());
            assert_eq!(desc, Descriptor::from_str(&desc.to_string()).unwrap());
            assert_eq!(
                self.conf_addr,
                desc.address(secp, &elements::AddressParams::LIQUID)
                    .unwrap()
                    .to_string(),
            );
            assert_eq!(
                self.unconf_addr,
                desc.unconfidential_address(&elements::AddressParams::LIQUID)
                    .unwrap()
                    .to_string(),
            );
        }

        #[allow(dead_code)]
        fn output_elip_test_vector(&self, index: usize) {
            println!(
                "* Valid Descriptor {}: <code>{}</code>",
                index, self.descriptor_str
            );
            match self.key {
                Key::Bare(ref pk) => println!("** Blinding public key: <code>{}</code>", pk),
                Key::View(ref sk) => println!("** Blinding private key: <code>{}</code>", sk),
                Key::Slip77(mbk) => println!("** SLIP77 master blinding key: <code>{}</code>", mbk),
            }
            println!("** Confidential address: <code>{}</code>", self.conf_addr);
            println!(
                "** Unconfidential address: <code>{}</code>",
                self.unconf_addr
            );
            println!();
        }
    }

    #[test]
    fn confidential_descriptor() {
        let secp = secp256k1_zkp::Secp256k1::new();

        // CT key used for bare keys
        let ct_key = DescriptorPublicKey::from_str(
            "xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL",
        )
        .unwrap();
        // Auxiliary key to create scriptpubkeys from
        let spk_key = DefiniteDescriptorKey::from_str(
            "xpub69H7F5d8KSRgmmdJg2KhpAK8SR3DjMwAdkxj3ZuxV27CprR9LgpeyGmXUbC6wb7ERfvrnKZjXoUmmDznezpbZb7ap6r1D3tgFxHmwMkQTPH",
        )
        .unwrap();

        let single_ct_key = DescriptorPublicKey::from_str(
            "02dce16018bbbb8e36de7b394df5b5166e9adb7498be7d881a85a09aeecf76b623",
        )
        .unwrap();
        let single_spk_key = DefiniteDescriptorKey::from_str(
            "03774eec7a3d550d18e9f89414152025b3b0ad6a342b19481f702d843cff06dfc4",
        )
        .unwrap();

        let tests = vec![
            // Bare key, P2PKH
            ConfidentialTest {
                key: Key::Bare(ct_key.clone()),
                descriptor: crate::Descriptor::new_pkh(spk_key.clone()),
                descriptor_str: format!("ct({},elpkh({}))#y0lg3d5y", ct_key, spk_key),
                conf_addr: "VTpvZZYdbhbyVF3Wa99eMjgXhfvu4LS26dR2FwMfNXq7FDX73HZEsZr3VvgH9EDgQnYK7sP6ACKSuMGw",
                unconf_addr: "Q5WHLVd78iAspUNvzuULvi2F8u693pzAqe",
            },
            // Bare key, P2WPKH
            ConfidentialTest {
                key: Key::Bare(ct_key.clone()),
                descriptor: crate::Descriptor::new_wpkh(spk_key.clone()).unwrap(),
                descriptor_str: format!("ct({},elwpkh({}))#kt4e25qt", ct_key, spk_key),
                conf_addr: "lq1qqg5s7xj7upzl7h4q2k2wj4vq63nvaktn0egqu09nqcr6d44p4evaqknpl78t02k2xqgdh9ltmfmpy9ssk7qfvghdsfr4mvr9c",
                unconf_addr: "ex1qtfsllr4h4t9rqyxmjl4a5asjzcgt0qyktcafre",
            },
            // Bare key, P2SH-WPKH
            ConfidentialTest {
                key: Key::Bare(ct_key.clone()),
                descriptor: crate::Descriptor::new_sh_wpkh(spk_key.clone()).unwrap(),
                descriptor_str: format!("ct({},elsh(wpkh({})))#xg9r4jej", ct_key, spk_key),
                conf_addr: "VJL8znN4XjXEUKzDaYsqdzRASGLY2KHxC4N6g5b5QvrNjXfeKp83Ci9AW2a8QzbZjpEffoy4PEywpLAZ",
                unconf_addr: "Gq6kpy2HiNgsyQVpBsuBKAPRFiir23qKro",
            },
            // Bare key, P2TR
            ConfidentialTest {
                key: Key::Bare(ct_key.clone()),
                descriptor: crate::Descriptor::new_tr(spk_key.clone(), None).unwrap(),
                descriptor_str: format!("ct({},eltr({}))#c0pjjxyw", ct_key, spk_key),
                conf_addr: "lq1pq0nsl8du3gsuk7r90sgm78259mmv6mt9d4yvj30zr3u052ufs5meuc2tuvwx7k7g9kvhhpux07vqpm3qjj8uwdj94650265ustv0xy8zrdxdfgp8g9pl",
                unconf_addr: "ex1pv997x8r0t0yzmxtms7r8lxqqacsffr78xez6a284d2wg9k8nzr3qxa9kvf",
            },
            // SLIP77, P2PKH
            ConfidentialTest {
                key: Key::Slip77(slip77::MasterBlindingKey::from_seed(b"abcd")),
                descriptor: crate::Descriptor::new_pkh(spk_key.clone()),
                descriptor_str: format!("ct(slip77(b2396b3ee20509cdb64fe24180a14a72dbd671728eaa49bac69d2bdecb5f5a04),elpkh({}))#hw2glz99", spk_key),
                conf_addr: "VTq585ahVjWarEwg2nKQ9yYirmYs5F5j74CeYYA9cq1EZD9obm7hwpx6xqq3J1AY9YRaSavEMzYfr6t7",
                unconf_addr: "Q5WHLVd78iAspUNvzuULvi2F8u693pzAqe",
            },
            // SLIP77, P2WPKH
            ConfidentialTest {
                key: Key::Slip77(slip77::MasterBlindingKey::from_seed(b"abcd")),
                descriptor: crate::Descriptor::new_wpkh(spk_key.clone()).unwrap(),
                descriptor_str: format!("ct(slip77(b2396b3ee20509cdb64fe24180a14a72dbd671728eaa49bac69d2bdecb5f5a04),elwpkh({}))#545pl285", spk_key),
                conf_addr: "lq1qqdx5wnttttzulcs6ujlg9pfts6mp3r4sdwg5ekdej566n5wxzk88vknpl78t02k2xqgdh9ltmfmpy9ssk7qfvr33xa22hpw23",
                unconf_addr: "ex1qtfsllr4h4t9rqyxmjl4a5asjzcgt0qyktcafre",
            },
            // SLIP77, P2SH
            ConfidentialTest {
                key: Key::Slip77(slip77::MasterBlindingKey::from_seed(b"abcd")),
                descriptor: crate::Descriptor::new_sh_wpkh(spk_key.clone()).unwrap(),
                descriptor_str: format!("ct(slip77(b2396b3ee20509cdb64fe24180a14a72dbd671728eaa49bac69d2bdecb5f5a04),elsh(wpkh({})))#m30vswxr", spk_key),
                conf_addr: "VJLFGQ17aGa3WSVEVyxzDktD9SFixJjfSmqVq8xaWmR9X6gFbiF95KFwKA41PBhu3jNTxJFKTUphHL8J",
                unconf_addr: "Gq6kpy2HiNgsyQVpBsuBKAPRFiir23qKro",
            },
            // SLIP77, P2TR
            ConfidentialTest {
                key: Key::Slip77(slip77::MasterBlindingKey::from_seed(b"abcd")),
                descriptor: crate::Descriptor::new_tr(spk_key.clone(), None).unwrap(),
                descriptor_str: format!("ct(slip77(b2396b3ee20509cdb64fe24180a14a72dbd671728eaa49bac69d2bdecb5f5a04),eltr({}))#n3v4t5cs", spk_key),
                conf_addr: "lq1pq26fndnz8ef6umlz6e2755sm6j5jwxv3tdt2295mr4mx6ux0uf8vcc2tuvwx7k7g9kvhhpux07vqpm3qjj8uwdj94650265ustv0xy8z8wfacw9e5a5t",
                unconf_addr: "ex1pv997x8r0t0yzmxtms7r8lxqqacsffr78xez6a284d2wg9k8nzr3qxa9kvf",
            },
            // Bare, P2WPKH
            ConfidentialTest {
                key: Key::Bare(single_ct_key.clone()),
                descriptor: crate::Descriptor::new_wpkh(single_spk_key).unwrap(),
                descriptor_str: "ct(02dce16018bbbb8e36de7b394df5b5166e9adb7498be7d881a85a09aeecf76b623,elwpkh(03774eec7a3d550d18e9f89414152025b3b0ad6a342b19481f702d843cff06dfc4))#h5e0p6m9".to_string(),
                conf_addr: "lq1qq0r6pegudzm0tzpszelc34qjln4fdxawgwmgnza63wwpzdy6jrm0grmqvvk2ce5ksnxcs9ecgtnryt7xg3406y5ccl0k2glns",
                unconf_addr: "ex1qpasxxt9vv6tgfnvgzuuy9e3j9lryg6hawrval4",
            },
            // Bare, P2WPKH xpub
            ConfidentialTest {
                key: Key::Bare(single_ct_key),
                descriptor: crate::Descriptor::new_wpkh(spk_key.clone()).unwrap(),
                descriptor_str: format!("ct(02dce16018bbbb8e36de7b394df5b5166e9adb7498be7d881a85a09aeecf76b623,elwpkh({}))#x6sc2de2", spk_key),
                conf_addr: "lq1qqwkeuelr466ue5u8e0lz3a27q4yk93qnupry5h3q4h9pjpf8vrrzvknpl78t02k2xqgdh9ltmfmpy9ssk7qfvwt93dvuvssha",
                unconf_addr: "ex1qtfsllr4h4t9rqyxmjl4a5asjzcgt0qyktcafre",
            },
        ];

        for test in &tests {
            test.check(&secp);
        }
        // Uncomment to regenerate test vectors; to see the output, run
        // cargo test confidential::tests::confidential_descriptor -- --nocapture
        /*
        for (n, test) in tests.iter().enumerate() {
            test.output_elip_test_vector(n + 1);
        }
        */
    }

    #[test]
    fn confidential_descriptor_invalid() {
        let bad_strs = vec![
            (
                "ct(slip77(b2396b3ee20509cdb64fe24180a14a72dbd671728eaa49bac69d2bdecb5f5a04),elsh(wpkh(03774eec7a3d550d18e9f89414152025b3b0ad6a342b19481f702d843cff06dfc4)))#xxxxxxxx",
                "Invalid descriptor: Invalid checksum 'xxxxxxxx', expected 'qgjmm4as'",
            ),
            (
                "ct(slip77(b2396b3ee20509cdb64fe24180a14a72dbd671728eaa49bac69d2bdecb5f5a04,b2396b3ee20509cdb64fe24180a14a72dbd671728eaa49bac69d2bdecb5f5a04),elsh(wpkh(03774eec7a3d550d18e9f89414152025b3b0ad6a342b19481f702d843cff06dfc4)))#qs64ccxw",
                "Invalid descriptor: slip77() must have exactly one argument",
            ),
            (
                "ct(slip77,elsh(wpkh(03774eec7a3d550d18e9f89414152025b3b0ad6a342b19481f702d843cff06dfc4)))#8p3zmumf",
                "Invalid descriptor: slip77() must have exactly one argument",
            ),
            (
                "ct(elsh(wpkh(03774eec7a3d550d18e9f89414152025b3b0ad6a342b19481f702d843cff06dfc4)))#u9cwz9f3",
                "Invalid descriptor: CT descriptor had 1 arguments rather than 2",
            ),
            (
                "ct(02dce16018bbbb8e36de7b394df5b5166e9adb7498be7d881a85a09aeecf76b623,02dce16018bbbb8e36de7b394df5b5166e9adb7498be7d881a85a09aeecf76b623,elwpkh(03774eec7a3d550d18e9f89414152025b3b0ad6a342b19481f702d843cff06dfc4))#cnsp2qsc",
                "Invalid descriptor: CT descriptor had 3 arguments rather than 2",
            ),
            (
                "ct(pk(02dce16018bbbb8e36de7b394df5b5166e9adb7498be7d881a85a09aeecf76b623),elwpkh(03774eec7a3d550d18e9f89414152025b3b0ad6a342b19481f702d843cff06dfc4))#nvax6rau",
                "unexpected «pk»",
            ),
            (
                "ct(L3jXxwef3fpB7hcrFozcWgHeJCPSAFiZ1Ji2YJMPxceaGvy3PC1q,elwpkh(03774eec7a3d550d18e9f89414152025b3b0ad6a342b19481f702d843cff06dfc4))#gcy6hcfz",
                "unexpected «key too short»",
            ),
        ];

        /*
        for (n, bad_str) in bad_strs.iter().enumerate() {
            println!("* Invalid Descriptor {}", n + 1);
            println!("** <code>{}</code>", bad_str.0);
            println!("** Reason:");
        }
        */

        for bad_str in bad_strs {
            let err = Descriptor::<DefiniteDescriptorKey>::from_str(bad_str.0).unwrap_err();
            assert_eq!(bad_str.1, err.to_string());
        }
    }

    #[test]
    fn view_descriptor() {
        let secp = secp256k1_zkp::Secp256k1::new();

        let view_key = DescriptorSecretKey::from_str(
            "xprv9s21ZrQH143K28NgQ7bHCF61hy9VzwquBZvpzTwXLsbmQLRJ6iV9k2hUBRt5qzmBaSpeMj5LdcsHaXJvM7iFEivPryRcL8irN7Na9p65UUb",
        ).unwrap();
        let ct_key = view_key.to_public(&secp).unwrap();
        let spk_key = DefiniteDescriptorKey::from_str(
            "xpub69H7F5d8KSRgmmdJg2KhpAK8SR3DjMwAdkxj3ZuxV27CprR9LgpeyGmXUbC6wb7ERfvrnKZjXoUmmDznezpbZb7ap6r1D3tgFxHmwMkQTPH",
        )
        .unwrap();

        // View key, P2PKH
        let test = ConfidentialTest {
            key: Key::View(view_key.clone()),
            descriptor: crate::Descriptor::new_wpkh(spk_key.clone()).unwrap(),
            descriptor_str: format!("ct({},elwpkh({}))#j95xktq7", view_key, spk_key),
            conf_addr: "lq1qq2r0pdvcknjpwev96qu9975alzqs78cvsut5ju82t7tv8d645dgmwknpl78t02k2xqgdh9ltmfmpy9ssk7qfvtk83xqzx62q4",
            unconf_addr: "ex1qtfsllr4h4t9rqyxmjl4a5asjzcgt0qyktcafre",
        };
        test.check(&secp);

        // View key converted to Bare (note that addresses are the same)
        let test = ConfidentialTest {
            key: Key::Bare(ct_key.clone()),
            descriptor: crate::Descriptor::new_wpkh(spk_key.clone()).unwrap(),
            descriptor_str: format!("ct({},elwpkh({}))#elmfpmp9", ct_key, spk_key),
            conf_addr: "lq1qq2r0pdvcknjpwev96qu9975alzqs78cvsut5ju82t7tv8d645dgmwknpl78t02k2xqgdh9ltmfmpy9ssk7qfvtk83xqzx62q4",
            unconf_addr: "ex1qtfsllr4h4t9rqyxmjl4a5asjzcgt0qyktcafre",
        };
        test.check(&secp);
    }

    #[test]
    fn view_single_key_descriptor() {
        let secp = secp256k1_zkp::Secp256k1::new();
        let view_key = "c25deb86fa11e49d651d7eae27c220ef930fbd86ea023eebfa73e54875647963";
        let ct_key = "0286fc9a38e765d955e9b0bcc18fa9ae81b0c893e2dd1ef5542a9c73780a086b90";
        let pk = "021a8fb6bd5a653b021b98a2a785725b8ddacfe3687bc043aa7f4d25d3a48d40b5";
        let addr_conf = "lq1qq265u4g3k3m3qpyxjwpdrtnm293wuxgvs9xzmzcs2ck0mv5rx23w4d7xfsednsmmxrszfe7s9rs0c6cvf3dfytxax3utlmm46";
        let addr_unconf = "ex1qklrycvkecdanpcpyulgz3c8udvxyck5jvsv4j5";

        for desc_str in [
            format!("ct({view_key},elwpkh({pk}))#c2kx9zll"),
            format!("ct({ct_key},elwpkh({pk}))#m5mvyh29"),
        ] {
            let desc = Descriptor::<DefiniteDescriptorKey>::from_str(&desc_str).unwrap();
            assert_eq!(desc.to_string(), desc_str);
            assert_eq!(addr_conf, &desc.address(&secp, &elements::AddressParams::LIQUID).unwrap().to_string());
            assert_eq!(addr_unconf, &desc.unconfidential_address(&elements::AddressParams::LIQUID).unwrap().to_string());
        }
    }

    #[test]
    fn view_key_forms() {
        let pk = "021a8fb6bd5a653b021b98a2a785725b8ddacfe3687bc043aa7f4d25d3a48d40b5";
        let parse = |key: &str| {
            Descriptor::<DescriptorPublicKey>::from_str(&format!("ct({key},elwpkh({pk}))"))
        };

        // A hex secret key and an extended private key are view keys
        let hex = "ab16855a17319477d4283fe5c29cc7d047f81e8ffb199e20d9be1bc31a751c4c";
        assert!(matches!(parse(hex).unwrap().key, Key::View(DescriptorSecretKey::Single(_))));
        let xprv = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi/0";
        assert!(matches!(parse(xprv).unwrap().key, Key::View(DescriptorSecretKey::XPrv(_))));

        // A WIF secret key is not a view key, and it is not a public key either, with or without an origin
        let wif = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn";
        assert!(parse(wif).is_err());
        assert!(parse(&format!("[d34db33f/0h]{wif}")).is_err());

        // The origin of a hex view key is kept and displayed
        let with_origin = format!("[d34db33f/0h]{hex}");
        let desc = parse(&with_origin).unwrap();
        assert!(matches!(
            desc.key,
            Key::View(DescriptorSecretKey::Single(ref sk)) if sk.origin.is_some()
        ));
        assert!(desc.to_string().starts_with(&format!("ct([d34db33f/0']{hex},")));

        // An ELIP-151 view key is the same key as its hex form, with the same flags
        let xpub = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8";
        let elip151 = Descriptor::<DescriptorPublicKey>::from_str(&format!("ct(elip151,elwpkh({xpub}/*))")).unwrap();
        let Key::View(DescriptorSecretKey::Single(ref sk)) = elip151.key else { panic!("view key") };
        let hex = sk.key.inner.secret_bytes().to_lower_hex_string();
        assert_eq!(parse(&hex).unwrap().key, elip151.key);
    }

    #[test]
    fn view_xonly_pubkey_descriptor() {
        // View keys are 64 hex chars, but also x-only public keys are 64 hex chars
        let view_key = "ab16855a17319477d4283fe5c29cc7d047f81e8ffb199e20d9be1bc31a751c4c";
        // This view key can also be interpreted as a public key
        let _public_key = DescriptorPublicKey::from_str(view_key).unwrap();
        // But since compressed public keys are disallowed, it must be interpreted as a view key
        let pk = "021a8fb6bd5a653b021b98a2a785725b8ddacfe3687bc043aa7f4d25d3a48d40b5";
        let desc_str = format!("ct({view_key},elwpkh({pk}))#n9uc7tzt");
        let desc = Descriptor::<DefiniteDescriptorKey>::from_str(&desc_str).unwrap();
        assert!(matches!(desc.key, Key::View(_)));
    }

    // A blinding key with a hardened derivation step cannot be derived from an xpub, so it
    // cannot become a `DefiniteDescriptorKey`.
    // Computing the address must report this as an error rather than panic.
    #[test]
    fn descriptor_hardened_blinding_key() {
        let secp = secp256k1_zkp::Secp256k1::new();
        let params = &elements::AddressParams::LIQUID;

        let xpub = "xpub661MyMwAqRbcEcT9W98HZP2kFzyzQQZkYnrRnrM8uD8kH8kSeFoQHq1x2iihLgC6PXGy5LrjCL66uSNhJ8pwjfx2rMUTLWuRMns2EG9xnjs";

        let desc: Descriptor<DefiniteDescriptorKey, NoExt> = Descriptor {
            key: Key::Bare(DescriptorPublicKey::from_str(&format!("{}/0h", xpub)).unwrap()),
            descriptor: crate::Descriptor::new_wpkh(
                DefiniteDescriptorKey::from_str(xpub).unwrap(),
            )
            .unwrap(),
        };

        assert!(matches!(
            desc.address(&secp, params).unwrap_err(),
            Error::NonDefiniteKey(NonDefiniteKeyError::HardenedStep)
        ));
    }

    // Same case for a hardened wildcard blinding key.
    // `at_derivation_index` replaces the wildcard by a hardened child, which the xpub cannot derive, and reports the error.
    #[test]
    fn descriptor_hardened_wildcard_blinding_key() {
        let xpub = "xpub661MyMwAqRbcEcT9W98HZP2kFzyzQQZkYnrRnrM8uD8kH8kSeFoQHq1x2iihLgC6PXGy5LrjCL66uSNhJ8pwjfx2rMUTLWuRMns2EG9xnjs";
        let desc_str = format!("ct({}/*h,elwpkh({}/*))", xpub, xpub);

        let desc = Descriptor::<DescriptorPublicKey, NoExt>::from_str(&desc_str).unwrap();
        assert_eq!(
            desc.at_derivation_index(1).unwrap_err(),
            NonDefiniteKeyError::HardenedStep
        );
    }

    #[test]
    fn descriptor_too_deep_view_key() {
        let xprv = "xprv9s21ZrQH143K28NgQ7bHCF61hy9VzwquBZvpzTwXLsbmQLRJ6iV9k2hUBRt5qzmBaSpeMj5LdcsHaXJvM7iFEivPryRcL8irN7Na9p65UUb";
        let mut desc = Descriptor::<DefiniteDescriptorKey>::from_str(&format!(
            "ct({xprv}/0h,elwpkh(03774eec7a3d550d18e9f89414152025b3b0ad6a342b19481f702d843cff06dfc4))"
        ))
        .unwrap();
        let Key::View(DescriptorSecretKey::XPrv(ref mut key)) = desc.key else {
            panic!("expected an xprv view key");
        };
        key.xkey.depth = 255;

        assert!(matches!(
            desc.address(&secp256k1_zkp::Secp256k1::new(), &elements::AddressParams::LIQUID),
            Err(Error::Unexpected(_))
        ));
    }

    #[test]
    fn ct_multipath_length_mismatch() {
        let xprv = "xprv9s21ZrQH143K28NgQ7bHCF61hy9VzwquBZvpzTwXLsbmQLRJ6iV9k2hUBRt5qzmBaSpeMj5LdcsHaXJvM7iFEivPryRcL8irN7Na9p65UUb";
        let xpub = "xpub661MyMwAqRbcEcT9W98HZP2kFzyzQQZkYnrRnrM8uD8kH8kSeFoQHq1x2iihLgC6PXGy5LrjCL66uSNhJ8pwjfx2rMUTLWuRMns2EG9xnjs";
        let slip77 = "slip77(b2396b3ee20509cdb64fe24180a14a72dbd671728eaa49bac69d2bdecb5f5a04)";

        for (a, b) in [("<0;1>", "<0;1;2>"), ("<0;1;2>", "<0;1>")] {
            for desc in [
                format!("ct({slip77},elwsh(multi(2,{xpub}/{a}/*,{xpub}/0/{b}/*)))"),
                format!("ct({xpub}/{a}/*,elwpkh({xpub}/{b}/*))"),
                format!("ct({xprv}/{a}/*,elwpkh({xpub}/{b}/*))"),
            ] {
                assert!(matches!(
                    Descriptor::<DescriptorPublicKey>::from_str(&desc),
                    Err(Error::MultipathDescLenMismatch)
                ));
            }
        }
        assert!(Descriptor::<DescriptorPublicKey>::from_str(&format!(
            "ct({xpub}/<0;1>/*,elwpkh({xpub}/<2;3>/*))"
        ))
        .is_ok());
    }

    #[test]
    fn descriptor_wildcard() {
        let secp = secp256k1_zkp::Secp256k1::new();
        let params = &elements::AddressParams::LIQUID;

        let xprv = "xprv9s21ZrQH143K28NgQ7bHCF61hy9VzwquBZvpzTwXLsbmQLRJ6iV9k2hUBRt5qzmBaSpeMj5LdcsHaXJvM7iFEivPryRcL8irN7Na9p65UUb";
        let xpub = "xpub661MyMwAqRbcEcT9W98HZP2kFzyzQQZkYnrRnrM8uD8kH8kSeFoQHq1x2iihLgC6PXGy5LrjCL66uSNhJ8pwjfx2rMUTLWuRMns2EG9xnjs";
        let desc_view_str = format!("ct({}/*,elwpkh({}/*))#wk8ltq6h", xprv, xpub);
        let desc_bare_str = format!("ct({}/*,elwpkh({}/*))#zzac2dpf", xpub, xpub);
        let index = 1;
        let conf_addr = "lq1qqf6690fpw2y00hv5a84zsydjgztg2089d5xnll4k4cstzn63uvgudd907qpvlvvwd5ym9gx7j0v46elf23kfxhmutc58z4k24";
        let unconf_addr = "ex1qkjhlqqk0kx8x6zdj5r0f8k2avl54gmynyjcw4v";

        let desc_view = Descriptor::<DescriptorPublicKey>::from_str(&desc_view_str).unwrap();
        let desc_bare = Descriptor::<DescriptorPublicKey>::from_str(&desc_bare_str).unwrap();
        let definite_desc_view = desc_view.at_derivation_index(index).unwrap();
        let definite_desc_bare = desc_bare.at_derivation_index(index).unwrap();
        assert_eq!(definite_desc_view.address(&secp, params).unwrap().to_string(), conf_addr.to_string());
        assert_eq!(definite_desc_bare.address(&secp, params).unwrap().to_string(), conf_addr.to_string());
        assert_eq!(definite_desc_view.unconfidential_address(params).unwrap().to_string(), unconf_addr.to_string());
        assert_eq!(definite_desc_bare.unconfidential_address(params).unwrap().to_string(), unconf_addr.to_string());

        // It's not possible to get an address if the blinding key has a wildcard,
        // because the descriptor blinding key is not *definite*,
        // but we can't enforce this with the Descriptor generic.
        let desc_view_str = format!("ct({}/*,elwpkh({}))#ls6mx2ac", xprv, xpub);
        let desc_view = Descriptor::<DefiniteDescriptorKey>::from_str(&desc_view_str).unwrap();
        assert!(matches!(desc_view.address(&secp, params).unwrap_err(), Error::Unexpected(e) if e == "wildcard blinding key"));

        let desc_bare_str = format!("ct({}/*,elwpkh({}))#czkz0hwn", xpub, xpub);
        let desc_bare = Descriptor::<DefiniteDescriptorKey>::from_str(&desc_bare_str).unwrap();
        assert!(matches!(desc_bare.address(&secp, params).unwrap_err(), Error::Unexpected(e) if e == "wildcard blinding key"));
    }
}
