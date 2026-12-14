use std::collections::{BTreeMap, BTreeSet};

use bls12_381::Scalar as ReferenceScalar;
use bu_core::{encoding::hex::encode, hash::sha256::Sha256};
use bu_curves::curve::bls::Scalar as ProductScalar;
use bu_groth16::groth16::{a_density, b_density, ConstraintBls, R1csBls};
use group::ff::Field;

use crate::capture::{Allocation, ReferenceRow};

type Terms = Vec<(Allocation, ReferenceScalar)>;

pub(crate) fn product_le(scalar: &ProductScalar) -> [u8; 32] {
    let mut bytes = [0; 32];
    scalar.to_bytes_le(&mut bytes);
    bytes
}

fn product_scalar(scalar: &ProductScalar) -> ReferenceScalar {
    Option::from(ReferenceScalar::from_bytes(&product_le(scalar))).expect("canonical BLS scalar")
}

fn allocation(global: usize, inputs: usize) -> Allocation {
    if global < inputs {
        Allocation::Input(global)
    } else {
        Allocation::Aux(global - inputs)
    }
}

fn normalize(terms: &Terms) -> Terms {
    let mut sums = BTreeMap::new();
    for &(variable, coefficient) in terms {
        *sums.entry(variable).or_insert(ReferenceScalar::ZERO) += coefficient;
    }
    sums.into_iter()
        .filter(|(_, coefficient)| *coefficient != ReferenceScalar::ZERO)
        .collect()
}

fn digest_side(digest: &mut Sha256, terms: &Terms) {
    digest.update(&u32::try_from(terms.len()).unwrap().to_le_bytes());
    for &(variable, coefficient) in terms {
        let (kind, index) = match variable {
            Allocation::Input(i) => (0, i),
            Allocation::Aux(i) => (1, i),
        };
        digest.update(&[kind]);
        digest.update(&u32::try_from(index).unwrap().to_le_bytes());
        digest.update(&coefficient.to_bytes());
    }
}

fn term_at(
    terms: &[(Allocation, ReferenceScalar)],
    position: usize,
) -> Option<(Allocation, String)> {
    terms
        .get(position)
        .map(|(variable, coefficient)| (*variable, encode(&coefficient.to_bytes())))
}

fn first_differing_term(reference: Option<&Terms>, native: Option<&Terms>) -> String {
    let left = reference.map_or(&[][..], Vec::as_slice);
    let right = native.map_or(&[][..], Vec::as_slice);
    let i = left
        .iter()
        .zip(right)
        .position(|(l, r)| l != r)
        .unwrap_or(left.len().min(right.len()));
    format!(
        "term {i}, reference={:?} of {:?}, product={:?} of {:?}",
        term_at(left, i),
        reference.map(Vec::len),
        term_at(right, i),
        native.map(Vec::len),
    )
}

pub(crate) fn split_density_tail(product: &R1csBls) -> (&[ConstraintBls], bool) {
    let inputs = product.num_public + 1;
    let Some(start) = product.constraints.len().checked_sub(inputs) else {
        eprintln!("Product R1CS has fewer rows than public allocations");
        return (&product.constraints, false);
    };
    let (body, padding) = product.constraints.split_at(start);
    for (i, row) in padding.iter().enumerate() {
        let valid = matches!(row.a.terms.as_slice(), [(index, coefficient)]
            if *index == i && product_scalar(coefficient) == ReferenceScalar::ONE)
            && row.b.terms.is_empty()
            && row.c.terms.is_empty();
        if !valid {
            eprintln!(
                "Product density tail differs at exported row {} for input {i}",
                start + i
            );
            return (&product.constraints, false);
        }
    }
    println!("Checked {inputs} ordered product Input(i) * 0 = 0 padding rows");
    (body, true)
}

fn show_support(name: &str, reference: BTreeSet<Allocation>, product: Vec<Allocation>) -> bool {
    let matched = reference.iter().copied().eq(product.iter().copied());
    println!(
        "{name} query support reference={} product={} equal={matched}",
        reference.len(),
        product.len()
    );
    if !matched {
        let first_different = reference
            .iter()
            .zip(&product)
            .position(|(left, right)| left != right)
            .unwrap_or(reference.len().min(product.len()));
        let product_set: BTreeSet<_> = product.into_iter().collect();
        eprintln!(
            "{name} first differing query slot={first_different}, reference-only={:?}, product-only={:?}",
            reference.difference(&product_set).next(),
            product_set.difference(&reference).next(),
        );
    }
    matched
}

pub(crate) fn compare_matrices(
    reference: &[ReferenceRow],
    native_body: &[ConstraintBls],
    native: &R1csBls,
    reference_inputs: usize,
) -> bool {
    let native_inputs = native.num_public + 1;
    let side_names = ["A", "B", "C"];
    let mut reference_a: BTreeSet<_> = (0..reference_inputs).map(Allocation::Input).collect();
    let mut reference_b = BTreeSet::new();
    let mut reference_raw_digest = Sha256::new();
    let mut native_raw_digest = Sha256::new();
    let mut reference_digest = Sha256::new();
    let mut native_digest = Sha256::new();
    let mut raw_side_differences = 0;
    let mut normalized_side_differences = 0;

    for index in 0..reference.len().max(native_body.len()) {
        let reference_row = reference.get(index);
        let reference_terms = reference_row.map(|row| {
            row.sides.each_ref().map(|lc| {
                lc.as_ref()
                    .iter()
                    .map(|&(var, coeff)| (Allocation::from(var.get_unchecked()), coeff))
                    .collect::<Terms>()
            })
        });
        let native_terms = native_body.get(index).map(|row| {
            [&row.a, &row.b, &row.c].map(|lc| {
                lc.terms
                    .iter()
                    .map(|(index, coefficient)| {
                        (
                            allocation(*index, native_inputs),
                            product_scalar(coefficient),
                        )
                    })
                    .collect::<Terms>()
            })
        });
        let label = reference_row.map_or("no reference row", |row| row.annotation.as_str());
        for (side, name) in side_names.iter().enumerate() {
            let reference_raw = reference_terms.as_ref().map(|row| &row[side]);
            let native_raw = native_terms.as_ref().map(|row| &row[side]);
            if reference_raw != native_raw {
                if raw_side_differences == 0 {
                    println!(
                        "First raw term difference at row {index}, side {name}, {label}: {}",
                        first_differing_term(reference_raw, native_raw),
                    );
                }
                raw_side_differences += 1;
            }
            if let Some(terms) = reference_raw {
                digest_side(&mut reference_raw_digest, terms);
                let support = terms
                    .iter()
                    .filter(|(_, coefficient)| *coefficient != ReferenceScalar::ZERO);
                match side {
                    0 => reference_a.extend(support.map(|&(var, _)| var)),
                    1 => reference_b.extend(support.map(|&(var, _)| var)),
                    _ => (),
                }
            }
            if let Some(terms) = native_raw {
                digest_side(&mut native_raw_digest, terms);
            }
            let reference_norm = reference_raw.map(normalize);
            let native_norm = native_raw.map(normalize);
            if let Some(terms) = &reference_norm {
                digest_side(&mut reference_digest, terms);
            }
            if let Some(terms) = &native_norm {
                digest_side(&mut native_digest, terms);
            }
            if reference_norm != native_norm {
                if normalized_side_differences == 0 {
                    eprintln!(
                        "First normalized matrix difference at row {index}, side {name}, {label}: {}",
                        first_differing_term(reference_norm.as_ref(), native_norm.as_ref()),
                    );
                }
                normalized_side_differences += 1;
            }
        }
    }

    println!(
        "Raw rows A/B/C SHA-256 reference={} product={} differing sides={raw_side_differences}",
        encode(&reference_raw_digest.finalize()),
        encode(&native_raw_digest.finalize()),
    );
    println!(
        "Normalized rows A/B/C SHA-256 reference={} product={} differing sides={normalized_side_differences}",
        encode(&reference_digest.finalize()), encode(&native_digest.finalize()),
    );
    let a = a_density(native)
        .into_iter()
        .map(|index| allocation(index, native_inputs))
        .collect();
    let b = b_density(native)
        .into_iter()
        .map(|index| allocation(index, native_inputs))
        .collect();
    let a_ok = show_support("A", reference_a, a);
    let b_ok = show_support("B", reference_b, b);
    normalized_side_differences == 0 && a_ok && b_ok
}
