

















































use bu_curves::curve::bls12_377::Fr;
use alloc::vec::Vec;


#[derive(Clone, Debug, Default)]
pub struct LinearCombination {

    pub terms: Vec<(usize, Fr)>,
}

impl LinearCombination {
    pub fn new() -> Self {
        Self { terms: Vec::new() }
    }
    pub fn add_term(&mut self, var: usize, coeff: Fr) {
        self.terms.push((var, coeff));
    }


    pub fn eval(&self, assignment: &[Fr]) -> Fr {
        let mut acc = Fr::zero();
        for &(i, ref c) in &self.terms {
            acc = acc.add(&c.mul(&assignment[i]));
        }
        acc
    }
}


#[derive(Clone, Debug)]
pub struct Constraint {
    pub a: LinearCombination,
    pub b: LinearCombination,
    pub c: LinearCombination,
}


#[derive(Clone, Debug)]
pub struct R1cs {

    pub num_public: usize,

    pub num_variables: usize,
    pub constraints: Vec<Constraint>,
}

impl R1cs {
    /// Compare dimensions and ordered rows, including each term's index and coefficient.
    pub fn structurally_eq(&self, other: &Self) -> bool {
        if self.num_public != other.num_public
            || self.num_variables != other.num_variables
            || self.constraints.len() != other.constraints.len()
        {
            return false;
        }
        for (left, right) in self.constraints.iter().zip(&other.constraints) {
            for (left, right) in [&left.a, &left.b, &left.c]
                .into_iter()
                .zip([&right.a, &right.b, &right.c])
            {
                if left.terms.len() != right.terms.len() {
                    return false;
                }
                for ((left_index, left_value), (right_index, right_value)) in
                    left.terms.iter().zip(&right.terms)
                {
                    if left_index != right_index || left_value.ct_eq(right_value) == 0 {
                        return false;
                    }
                }
            }
        }
        true
    }




    pub fn mult_circuit() -> Self {
        let mut a = LinearCombination::new();
        a.add_term(2, Fr::one());
        let mut b = LinearCombination::new();
        b.add_term(3, Fr::one());
        let mut c = LinearCombination::new();
        c.add_term(1, Fr::one());
        Self {
            num_public: 1,
            num_variables: 4,
            constraints: alloc::vec![Constraint { a, b, c }],
        }
    }





    pub fn is_satisfied(&self, assignment: &[Fr]) -> bool {
        if self.num_variables == 0 || assignment.len() != self.num_variables {
            return false;
        }


        match self.num_public.checked_add(1) {
            Some(end) if end <= self.num_variables => {}
            _ => return false,
        }

        if assignment[0].ct_eq(&Fr::one()) == 0 {
            return false;
        }
        for c in &self.constraints {


            for lc in [&c.a, &c.b, &c.c] {
                if lc.terms.iter().any(|&(i, _)| i >= self.num_variables) {
                    return false;
                }
            }
            let av = c.a.eval(assignment);
            let bv = c.b.eval(assignment);
            let cv = c.c.eval(assignment);
            if av.mul(&bv).ct_eq(&cv) == 0 {
                return false;
            }
        }
        true
    }
}
