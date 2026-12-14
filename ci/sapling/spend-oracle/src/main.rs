use anyhow::{ensure, Context, Result};
use bellman::Circuit;
use bu_core::encoding::hex::encode;
use bu_curves::curve::bls::Scalar as ProductScalar;
use bu_groth16::groth16::R1csBls;
use bu_zcash::sapling::synthesize_spend_depth;

mod capture;
mod compare;
mod fixture;

use capture::Capture;
use compare::{compare_matrices, product_le, split_density_tail};
use fixture::{Fixture, DEPTH, INPUT_LABELS};

const OFFICIAL_RAW_ROWS: usize = 98_777;

fn public_equal(
    expected: [bls12_381::Scalar; 8],
    official: &Capture,
    native: &[ProductScalar],
) -> bool {
    let mut ok = official.inputs.len() == expected.len() && native.len() == expected.len();
    for (i, (&label, value)) in INPUT_LABELS.iter().zip(expected).enumerate() {
        let want = value.to_bytes();
        let reference = official.inputs.get(i).map(|scalar| scalar.to_bytes());
        let product = native.get(i).map(product_le);
        println!(
            "Public {label} expected={} reference={:?} product={:?} ({})",
            encode(&want),
            reference.as_ref().map(|bytes| encode(bytes)),
            product.as_ref().map(|bytes| encode(bytes)),
            official
                .input_names
                .get(i)
                .map_or("missing input", String::as_str),
        );
        ok &= reference == Some(want) && product == Some(want);
    }
    ok
}

fn aux_equal(reference: &Capture, native: &[ProductScalar]) -> bool {
    let mut differences = reference.aux.len().abs_diff(native.len());
    let mut first = None;
    for (i, (left, right)) in reference.aux.iter().zip(native).enumerate() {
        let left = left.to_bytes();
        let right = product_le(right);
        if left != right {
            first.get_or_insert(i);
            differences += 1;
        }
    }
    if let Some(index) = first {
        eprintln!("First auxiliary assignment difference at index {index}");
    } else if reference.aux.len() != native.len() {
        eprintln!(
            "First absent auxiliary assignment at index {}",
            reference.aux.len().min(native.len())
        );
    }
    println!("Auxiliary assignments differing={differences}");
    differences == 0
}

fn ensure_native_layout(r1cs: &R1csBls, assignment: &[ProductScalar]) -> Result<usize> {
    let inputs = r1cs
        .num_public
        .checked_add(1)
        .context("native input count overflow")?;
    ensure!(
        assignment.len() == r1cs.num_variables && inputs <= assignment.len(),
        "invalid native assignment layout"
    );
    ensure!(
        r1cs.constraints
            .iter()
            .all(|row| [&row.a, &row.b, &row.c].into_iter().all(|lc| lc
                .terms
                .iter()
                .all(|(global, _)| *global < assignment.len()))),
        "native matrix has an out-of-range index"
    );
    Ok(inputs)
}

fn main() -> Result<()> {
    let Fixture {
        reference,
        product,
        public,
    } = fixture::build()?;
    let mut official = Capture::new();
    reference
        .synthesize(&mut official)
        .context("official Spend synthesis")?;
    ensure!(
        official.namespaces.is_empty(),
        "unbalanced reference namespaces"
    );

    let (native, assignment) = synthesize_spend_depth(&product, DEPTH);
    let native_inputs = ensure_native_layout(&native, &assignment)?;
    let (native_body, padding_ok) = split_density_tail(&native);
    println!(
        "Reference raw rows={} inputs={} aux={}",
        official.rows.len(),
        official.inputs.len(),
        official.aux.len()
    );
    println!(
        "Product circuit rows={} exported rows={} inputs={} aux={} padding_valid={padding_ok}",
        native_body.len(),
        native.constraints.len(),
        native_inputs,
        assignment.len() - native_inputs
    );
    let official_sat = official.first_unsatisfied();
    let native_sat = native.is_satisfied(&assignment);
    println!(
        "Satisfied reference={} product={native_sat}",
        official_sat.is_none()
    );
    if let Some((index, label)) = official_sat {
        eprintln!("Reference unsatisfied row {index}: {label}");
    }
    if !native_sat {
        let first_bad = native.constraints.iter().position(|row| {
            product_le(&row.a.eval(&assignment).mul(&row.b.eval(&assignment)))
                != product_le(&row.c.eval(&assignment))
        });
        eprintln!("Product first unsatisfied row={first_bad:?}");
    }

    let public_ok = public_equal(public, &official, &assignment[..native_inputs]);
    let aux_ok = aux_equal(&official, &assignment[native_inputs..]);
    let matrices_ok = compare_matrices(&official.rows, native_body, &native, official.inputs.len());
    ensure!(
        official.rows.len() == OFFICIAL_RAW_ROWS
            && official_sat.is_none()
            && native_sat
            && public_ok
            && aux_ok
            && padding_ok
            && matrices_ok,
        "Sapling Spend synthesis interoperability check failed"
    );
    println!("Matched official and product Sapling Spend depth-32 synthesis");
    Ok(())
}
