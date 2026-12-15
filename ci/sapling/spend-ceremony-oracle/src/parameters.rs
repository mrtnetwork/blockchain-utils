use std::{fs::File, io::Read, path::Path};

use anyhow::{anyhow, ensure, Context, Result};
use bls12_381::Bls12;
use bu_groth16::groth16::ZcashParameters;
#[cfg(feature = "published-loader")]
use bu_groth16::groth16::VerifyingKey;
#[cfg(not(feature = "published-loader"))]
use bu_zcash::sapling::load_parameters;
#[cfg(feature = "published-loader")]
use bu_zcash::sapling::{load_published_parameters, SaplingParameterKind};

const PARAMETER_BYTES: usize = 47_958_396;
#[cfg(not(feature = "published-loader"))]
const PARAMETER_BLAKE2B_512: &str = "8270785a1a0d0bc77196f000ee6d221c9c9894f55307bd9357c3f0105d31ca63991ab91324160d8f53e2bbd3c2633a6eb8bdf5205d822e7f3f73edac51b2b70c";
const G1_BYTES: usize = 96;
const G2_BYTES: usize = 192;
const VK_FIXED_BYTES: usize = 3 * G1_BYTES + 3 * G2_BYTES;

// IC includes One. H is 2^17 - 1 for the 98,785-row padded domain.
// The other lengths come from the indexed depth-32 synthesis comparison.
const TABLES: [(&str, usize, usize); 6] = [
    ("IC", 8, G1_BYTES),
    ("H", 131_071, G1_BYTES),
    ("L", 98_638, G1_BYTES),
    ("A", 85_390, G1_BYTES),
    ("B1", 61_300, G1_BYTES),
    ("B2", 61_300, G2_BYTES),
];

fn read_parameters(path: &Path) -> Result<Vec<u8>> {
    let mut bytes = Vec::with_capacity(PARAMETER_BYTES);
    File::open(path)
        .context("open Sapling Spend parameters")?
        .take(PARAMETER_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .context("read bounded Sapling Spend parameters")?;
    ensure!(
        bytes.len() == PARAMETER_BYTES,
        "Sapling Spend parameter length mismatch"
    );
    #[cfg(not(feature = "published-loader"))]
    ensure!(
        blake2b_simd::blake2b(&bytes).to_hex().as_str() == PARAMETER_BLAKE2B_512,
        "Sapling Spend parameter BLAKE2b-512 digest mismatch"
    );
    Ok(bytes)
}

fn check_header(bytes: &[u8]) -> Result<usize> {
    let mut remaining = bytes
        .get(VK_FIXED_BYTES..)
        .context("truncated Spend verifying key")?;
    for (table, expected, width) in TABLES {
        let (count, payload) = remaining
            .split_at_checked(4)
            .with_context(|| format!("truncated {table} query length"))?;
        let count = u32::from_be_bytes(count.try_into()?) as usize;
        ensure!(
            count == expected,
            "Spend parameter header {table}={count}, expected {expected}"
        );
        let length = expected
            .checked_mul(width)
            .context("Spend query table length overflow")?;
        remaining = payload
            .get(length..)
            .with_context(|| format!("truncated {table} query table"))?;
    }
    // The ceremony transcript follows these tables. Authentication covers it too.
    Ok(bytes.len() - remaining.len())
}

fn check_decoded_counts(side: &str, counts: [usize; 6]) -> Result<()> {
    for ((table, expected, _), actual) in TABLES.into_iter().zip(counts) {
        ensure!(
            actual == expected,
            "{side} decoded {table}={actual}, expected {expected}"
        );
    }
    Ok(())
}

pub(crate) struct Loaded {
    pub official: groth16::Parameters<Bls12>,
    pub product: ZcashParameters,
    #[cfg(feature = "published-loader")]
    pub lean_key: VerifyingKey,
    #[cfg(any(
        feature = "native-verify",
        feature = "wasm-verify",
        feature = "native-prove",
        feature = "published-bridges",
        feature = "wasm-prove-spend"
    ))]
    pub bytes: Vec<u8>,
}

pub(crate) fn load(path: &Path) -> Result<Loaded> {
    let bytes = read_parameters(path)?;
    #[cfg(feature = "published-loader")]
    let product = load_published_parameters(&bytes, SaplingParameterKind::Spend)
        .map_err(|error| anyhow!("published Sapling Spend parameter decode: {error:?}"))?;
    println!("Authenticated Sapling Spend ceremony parameters");
    let core_len = check_header(&bytes)?;
    let mut official_reader = bytes.as_slice();
    let official = groth16::Parameters::<Bls12>::read(&mut official_reader, true)
        .context("official checked Sapling Spend parameter decode")?;
    ensure!(
        bytes.len() - official_reader.len() == core_len,
        "official Sapling Spend parameter decode ended at the wrong offset"
    );
    check_decoded_counts(
        "official",
        [
            official.vk.ic.len(),
            official.h.len(),
            official.l.len(),
            official.a.len(),
            official.b_g1.len(),
            official.b_g2.len(),
        ],
    )?;

    #[cfg(not(feature = "published-loader"))]
    let product = load_parameters(&bytes, true)
        .map_err(|error| anyhow!("product checked Sapling Spend parameter decode: {error:?}"))?;
    check_decoded_counts(
        "product",
        [
            product.vk.ic.len(),
            product.h.len(),
            product.l.len(),
            product.a.len(),
            product.b_g1.len(),
            product.b_g2.len(),
        ],
    )?;
    println!("Matched Sapling Spend query tables IC=8 H=131071 L=98638 A=85390 B1=61300 B2=61300");
    #[cfg(feature = "published-loader")]
    let lean_key = crate::published_loader::lean_key(&bytes, SaplingParameterKind::Spend, &product)?;
    Ok(Loaded {
        official,
        product,
        #[cfg(feature = "published-loader")]
        lean_key,
        #[cfg(any(
            feature = "native-verify",
            feature = "wasm-verify",
            feature = "native-prove",
            feature = "published-bridges",
            feature = "wasm-prove-spend"
        ))]
        bytes,
    })
}
