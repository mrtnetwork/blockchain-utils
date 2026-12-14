// Compare inclusion V1 with the published snarkVM reference circuit.
use anyhow::{ensure, Result};
use bu_curves::curve::bls12_377::Fr;
use bu_curves::curve::edwards_bls12::EdwardsBls12Point;
use bu_exec::{build_inclusion_v1, InclusionV1Inputs, StatePathValue};
use bu_varuna::aleo::r1cs::{Constraint, LinearCombination, R1cs};
use snarkvm_algorithms::r1cs::{
    errors::SynthesisError, ConstraintSynthesizer, ConstraintSystem, Index as AlgIndex,
    LinearCombination as AlgLC, Variable as AlgVariable,
};
use snarkvm_console_network::prelude::ToBits;
use snarkvm_console_network::{MainnetV0, Network};
use snarkvm_console_program::{
    BlockTree, Field, Group, HeaderLeaf, HeaderTree, Plaintext, Record, StatePath, TransactionLeaf,
    TransactionTree, TransactionsTree, TransitionLeaf, TransitionTree,
};
use snarkvm_synthesizer_process::InclusionAssignment;
use snarkvm_utilities::ToBytes;
use std::collections::BTreeMap;

type N = MainnetV0;
type A = snarkvm_circuit::AleoV0;

fn bu_fr(f: &impl ToBytes) -> Result<Fr> {
    let mut bytes = f.to_bytes_le()?;
    bytes.reverse();
    let bytes = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid field length"))?;
    Fr::from_bytes_be(&bytes).map_err(|err| anyhow::anyhow!("invalid field: {err:?}"))
}

// Algorithm R1CS numbering uses Public(0) as the constant one.
struct CaptureCS<F> {
    num_public_total: usize, // incl One; Private(i) -> this + i
    next_public: usize,      // starts at 1
    next_private: usize,
    constraints: Vec<[Vec<(usize, F)>; 3]>,
}
impl<F: snarkvm_fields::Field> CaptureCS<F> {
    fn map_var(&self, v: AlgVariable) -> usize {
        match v.get_unchecked() {
            AlgIndex::Public(i) => i,
            AlgIndex::Private(i) => self.num_public_total + i,
        }
    }
    fn conv(&self, lc: AlgLC<F>) -> Vec<(usize, F)> {
        lc.0.iter()
            .map(|(var, c)| (self.map_var(*var), *c))
            .collect()
    }
}
impl<F: snarkvm_fields::Field> ConstraintSystem<F> for CaptureCS<F> {
    type Root = Self;
    fn alloc<FN, AN, AR>(&mut self, _a: AN, _f: FN) -> Result<AlgVariable, SynthesisError>
    where
        FN: FnOnce() -> Result<F, SynthesisError>,
        AN: FnOnce() -> AR,
        AR: AsRef<str>,
    {
        let i = self.next_private;
        self.next_private += 1;
        Ok(AlgVariable::new_unchecked(AlgIndex::Private(i)))
    }
    fn alloc_input<FN, AN, AR>(&mut self, _a: AN, _f: FN) -> Result<AlgVariable, SynthesisError>
    where
        FN: FnOnce() -> Result<F, SynthesisError>,
        AN: FnOnce() -> AR,
        AR: AsRef<str>,
    {
        let i = self.next_public;
        self.next_public += 1;
        Ok(AlgVariable::new_unchecked(AlgIndex::Public(i)))
    }
    fn enforce<AN, AR, LA, LB, LC>(&mut self, _a: AN, la: LA, lb: LB, lc: LC)
    where
        AN: FnOnce() -> AR,
        AR: AsRef<str>,
        LA: FnOnce(AlgLC<F>) -> AlgLC<F>,
        LB: FnOnce(AlgLC<F>) -> AlgLC<F>,
        LC: FnOnce(AlgLC<F>) -> AlgLC<F>,
    {
        let a = self.conv(la(AlgLC::zero()));
        let b = self.conv(lb(AlgLC::zero()));
        let c = self.conv(lc(AlgLC::zero()));
        self.constraints.push([a, b, c]);
    }
    fn push_namespace<NR, NN>(&mut self, _n: NN)
    where
        NR: AsRef<str>,
        NN: FnOnce() -> NR,
    {
    }
    fn pop_namespace(&mut self) {}
    fn get_root(&mut self) -> &mut Self {
        self
    }
    fn num_constraints(&self) -> usize {
        self.constraints.len()
    }
    fn num_public_variables(&self) -> usize {
        self.next_public
    }
    fn num_private_variables(&self) -> usize {
        self.next_private
    }
    fn is_in_setup_mode(&self) -> bool {
        false
    }
}

fn state_path(commitment: Field<N>, is_global: bool) -> Result<StatePath<N>> {
    let tcm = Field::<N>::from_u64(23);
    let filler = Field::<N>::from_u64(29).to_bits_le();
    let transition_index = if is_global { 2 } else { 0 };
    let transition_leaf = TransitionLeaf::new(transition_index, 3, commitment);
    let transition_bits = transition_leaf.to_bits_le();
    let mut leaves = vec![filler.clone(); transition_index as usize];
    leaves.push(transition_bits.clone());
    let transition_tree: TransitionTree<N> = N::merkle_tree_bhp(&leaves)?;
    let transition_root = *transition_tree.root();
    let transition_path = transition_tree.prove(transition_index.into(), &transition_bits)?;

    let transition_id = N::hash_bhp512(&(transition_root, tcm).to_bits_le())?;
    let transaction_leaf = TransactionLeaf::new_execution(0, transition_id);
    let transaction_bits = transaction_leaf.to_bits_le();
    let transaction_tree: TransactionTree<N> =
        N::merkle_tree_bhp(std::slice::from_ref(&transaction_bits))?;
    let transaction_id = *transaction_tree.root();
    let transaction_path = transaction_tree.prove(0, &transaction_bits)?;
    if !is_global {
        return StatePath::new_local(
            Field::<N>::from_u64(31).into(),
            transaction_id.into(),
            transaction_path,
            transaction_leaf,
            transition_root,
            tcm,
            transition_path,
            transition_leaf,
        );
    }

    let transaction_id_bits = transaction_id.to_bits_le();
    let transactions_tree: TransactionsTree<N> =
        N::merkle_tree_bhp(&[filler.clone(), transaction_id_bits.clone()])?;
    let transactions_path = transactions_tree.prove(1, &transaction_id_bits)?;
    let header_leaf = HeaderLeaf::new(1, *transactions_tree.root());
    let header_bits = header_leaf.to_bits_le();
    let header_tree: HeaderTree<N> = N::merkle_tree_bhp(&[filler.clone(), header_bits.clone()])?;
    let header_path = header_tree.prove(1, &header_bits)?;
    let header_root = *header_tree.root();
    let previous_block_hash = Field::<N>::from_u64(37);
    let block_hash = N::hash_bhp1024(&(previous_block_hash, header_root).to_bits_le())?;
    let block_bits = block_hash.to_bits_le();
    let block_tree: BlockTree<N> =
        N::merkle_tree_bhp(&[filler.clone(), filler, block_bits.clone()])?;
    let block_path = block_tree.prove(2, &block_bits)?;

    Ok(StatePath::from(
        (*block_tree.root()).into(),
        block_path,
        block_hash.into(),
        previous_block_hash.into(),
        header_root,
        header_path,
        header_leaf,
        transactions_path,
        transaction_id.into(),
        transaction_path,
        transaction_leaf,
        transition_root,
        tcm,
        transition_path,
        transition_leaf,
    ))
}

fn main() -> Result<()> {
    for (name, is_global, upgrade_block_height) in [("local", false, 513), ("global", true, 2)] {
        let commitment = Field::<N>::from_u64(19);
        let gamma = Group::<N>::generator();
        let state_path = state_path(commitment, is_global)?;
        let local_state_root = if is_global {
            Field::<N>::from_u64(41).into()
        } else {
            *state_path.transaction_id()
        };
        // The global block index equals the upgrade height. The local fixture
        // intentionally uses a flag that would fail the height check globally.
        let is_record_block_height_reached = true;
        state_path.verify(is_global, *local_state_root)?;
        let serial_number =
            Record::<N, Plaintext<N>>::serial_number_from_gamma(&gamma, commitment)?;

        let bu_path = StatePathValue::from_string_path(&state_path.to_string())
            .map_err(|err| anyhow::anyhow!("{name} StatePath decode: {err:?}"))?;
        let candidate = build_inclusion_v1(&InclusionV1Inputs {
            state_path: &bu_path,
            commitment: bu_fr(&commitment)?,
            gamma: EdwardsBls12Point::from_affine_coords(
                bu_fr(&gamma.to_x_coordinate())?,
                bu_fr(&gamma.to_y_coordinate())?,
            ),
            serial_number: bu_fr(&serial_number)?,
            local_state_root: bu_fr(&*local_state_root)?,
            is_global,
            upgrade_block_height,
            is_record_block_height_reached,
        })
        .map_err(|err| anyhow::anyhow!("{name} inclusion builder: {err:?}"))?;
        let witness = InclusionAssignment::new(
            state_path,
            commitment,
            gamma,
            serial_number,
            is_record_block_height_reached,
            upgrade_block_height,
            local_state_root,
            is_global,
        )
        .to_circuit_assignment::<A>()?;

        let num_public_total = witness.public_inputs().len();
        let mut capture = CaptureCS {
            num_public_total,
            next_public: 1,
            next_private: 0,
            constraints: Vec::new(),
        };
        witness.generate_constraints(&mut capture)?;
        ensure!(
            num_public_total == 6 && capture.next_public == num_public_total,
            "unexpected public count"
        );
        ensure!(
            capture.next_private == witness.private_inputs().len(),
            "private count mismatch"
        );
        ensure!(
            capture.constraints.len() == witness.constraints().len(),
            "row count mismatch"
        );

        let assignment = witness
            .public_inputs()
            .iter()
            .chain(witness.private_inputs().iter())
            .map(|variable| bu_fr(&variable.index_value().1))
            .collect::<Result<Vec<_>>>()?;
        let to_lc = |terms: Vec<_>| -> Result<LinearCombination> {
            let terms = terms
                .into_iter()
                .map(|(index, coefficient)| Ok((index, bu_fr(&coefficient)?)))
                .collect::<Result<Vec<_>>>()?;
            Ok(LinearCombination { terms })
        };
        let constraints = capture
            .constraints
            .into_iter()
            .map(|[a, b, c]| {
                Ok(Constraint {
                    a: to_lc(a)?,
                    b: to_lc(b)?,
                    c: to_lc(c)?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let r1cs = R1cs {
            num_public: 5,
            num_variables: assignment.len(),
            constraints,
        };

        compare(
            name,
            &r1cs,
            &assignment,
            &candidate.r1cs,
            &candidate.assignment,
        )?;
    }
    Ok(())
}

fn normalized(lc: &LinearCombination) -> BTreeMap<usize, [u8; 32]> {
    let mut terms = BTreeMap::<usize, Fr>::new();
    for &(index, coefficient) in &lc.terms {
        let sum = terms.entry(index).or_insert_with(Fr::zero);
        *sum = sum.add(&coefficient);
    }
    terms.retain(|_, value| value.ct_eq(&Fr::zero()) == 0);
    terms
        .into_iter()
        .map(|(index, coefficient)| {
            let mut bytes = [0u8; 32];
            coefficient.to_bytes_be(&mut bytes);
            (index, bytes)
        })
        .collect()
}

fn compare(
    name: &str,
    reference: &R1cs,
    expected: &[Fr],
    candidate: &R1cs,
    actual: &[Fr],
) -> Result<()> {
    ensure!(
        reference.num_public == candidate.num_public,
        "{name}: public count {} != {}",
        reference.num_public,
        candidate.num_public
    );

    let assignment_mismatch = expected
        .iter()
        .zip(actual)
        .enumerate()
        .find(|(_, (want, got))| want.ct_eq(got) == 0);
    if let Some((idx, _)) = assignment_mismatch {
        eprintln!(
            "{name}: first assignment mismatch at index {idx}"
        );
    }
    for (index, (want, got)) in reference
        .constraints
        .iter()
        .zip(&candidate.constraints)
        .enumerate()
    {
        let want = [&want.a, &want.b, &want.c].map(normalized);
        let got = [&got.a, &got.b, &got.c].map(normalized);
        // A and B are distinct matrix sides. Preserve each and compare exact coefficients.
        ensure!(
            want == got,
            "{name}: first matrix mismatch at row {index}"
        );
    }
    ensure!(
        reference.num_variables == candidate.num_variables,
        "{name}: variable count {} != {}",
        reference.num_variables,
        candidate.num_variables
    );
    ensure!(
        reference.constraints.len() == candidate.constraints.len(),
        "{name}: row count {} != {}",
        reference.constraints.len(),
        candidate.constraints.len()
    );
    ensure!(
        expected.len() == actual.len() && assignment_mismatch.is_none(),
        "{name}: assignment differs"
    );
    ensure!(
        reference.is_satisfied(expected),
        "{name}: unsatisfied reference"
    );
    ensure!(
        candidate.is_satisfied(actual),
        "{name}: unsatisfied candidate"
    );

    println!(
        "{name}: matched {} rows, {} assignments, {} publics",
        reference.constraints.len(),
        expected.len(),
        reference.num_public
    );
    Ok(())
}
