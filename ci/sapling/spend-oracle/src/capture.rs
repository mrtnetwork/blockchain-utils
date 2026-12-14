use bellman::{ConstraintSystem, Index, LinearCombination, SynthesisError, Variable};
use bls12_381::Scalar as ReferenceScalar;
use group::ff::Field;

pub(crate) type ReferenceLc = LinearCombination<ReferenceScalar>;

pub(crate) struct ReferenceRow {
    pub(crate) annotation: String,
    pub(crate) sides: [ReferenceLc; 3],
}

pub(crate) struct Capture {
    pub(crate) inputs: Vec<ReferenceScalar>,
    pub(crate) input_names: Vec<String>,
    pub(crate) aux: Vec<ReferenceScalar>,
    pub(crate) rows: Vec<ReferenceRow>,
    pub(crate) namespaces: Vec<String>,
}

impl Capture {
    pub(crate) fn new() -> Self {
        Self {
            inputs: vec![ReferenceScalar::ONE],
            input_names: vec!["ONE".to_owned()],
            aux: Vec::new(),
            rows: Vec::new(),
            namespaces: Vec::new(),
        }
    }

    fn label(&self, annotation: String) -> String {
        if self.namespaces.is_empty() {
            return annotation;
        }
        let mut name = self.namespaces.join("/");
        name.push('/');
        name.push_str(&annotation);
        name
    }

    pub(crate) fn first_unsatisfied(&self) -> Option<(usize, &str)> {
        self.rows.iter().enumerate().find_map(|(index, row)| {
            let [a, b, c] = row.sides.each_ref().map(|terms| self.evaluate(terms));
            (a * b != c).then_some((index, row.annotation.as_str()))
        })
    }

    fn evaluate(&self, terms: &ReferenceLc) -> ReferenceScalar {
        terms
            .as_ref()
            .iter()
            .fold(ReferenceScalar::ZERO, |sum, &(variable, coefficient)| {
                let value = match variable.get_unchecked() {
                    Index::Input(index) => self.inputs[index],
                    Index::Aux(index) => self.aux[index],
                };
                sum + value * coefficient
            })
    }
}

impl ConstraintSystem<ReferenceScalar> for Capture {
    type Root = Self;

    fn alloc<F, A, AR>(&mut self, _: A, value: F) -> Result<Variable, SynthesisError>
    where
        F: FnOnce() -> Result<ReferenceScalar, SynthesisError>,
        A: FnOnce() -> AR,
        AR: Into<String>,
    {
        let index = self.aux.len();
        self.aux.push(value()?);
        Ok(Variable::new_unchecked(Index::Aux(index)))
    }

    fn alloc_input<F, A, AR>(&mut self, annotation: A, value: F) -> Result<Variable, SynthesisError>
    where
        F: FnOnce() -> Result<ReferenceScalar, SynthesisError>,
        A: FnOnce() -> AR,
        AR: Into<String>,
    {
        let index = self.inputs.len();
        self.inputs.push(value()?);
        self.input_names.push(self.label(annotation().into()));
        Ok(Variable::new_unchecked(Index::Input(index)))
    }

    fn enforce<A, AR, LA, LB, LC>(&mut self, annotation: A, a: LA, b: LB, c: LC)
    where
        A: FnOnce() -> AR,
        AR: Into<String>,
        LA: FnOnce(ReferenceLc) -> ReferenceLc,
        LB: FnOnce(ReferenceLc) -> ReferenceLc,
        LC: FnOnce(ReferenceLc) -> ReferenceLc,
    {
        self.rows.push(ReferenceRow {
            annotation: self.label(annotation().into()),
            sides: [
                a(ReferenceLc::zero()),
                b(ReferenceLc::zero()),
                c(ReferenceLc::zero()),
            ],
        });
    }

    fn push_namespace<NR, N>(&mut self, name: N)
    where
        NR: Into<String>,
        N: FnOnce() -> NR,
    {
        self.namespaces.push(name().into());
    }

    fn pop_namespace(&mut self) {
        self.namespaces.pop().expect("balanced namespaces");
    }

    fn get_root(&mut self) -> &mut Self {
        self
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum Allocation {
    Input(usize),
    Aux(usize),
}

impl From<Index> for Allocation {
    fn from(index: Index) -> Self {
        match index {
            Index::Input(i) => Self::Input(i),
            Index::Aux(i) => Self::Aux(i),
        }
    }
}
