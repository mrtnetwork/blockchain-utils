

















use alloc::vec::Vec;

use bu_curves::curve::bls12_377::Fr;
use bu_varuna::hash::aleo_poseidon_tables::{mds_matrix, round_constants};

use crate::builder::{Builder, CField, ExecError};
use crate::values::CScalar;


const R_F: usize = 8;

const R_P: usize = 31;





pub fn sbox17(b: &mut Builder, x: &CField) -> Result<CField, ExecError> {
    let x2 = b.square(x)?;
    let x4 = b.square(&x2)?;
    let x8 = b.square(&x4)?;
    let x16 = b.square(&x8)?;
    b.mul(&x16, x)
}



fn domain_fr_from_bytes(domain: &[u8]) -> Fr {
    let mut value = Fr::zero();
    let mut place = Fr::one();
    let base = Fr::from_u64(256);
    for &byte in domain {
        value = value.add(&Fr::from_u64(u64::from(byte)).mul(&place));
        place = place.mul(&base);
    }
    value
}





pub fn domain_separator_fr<const RATE: usize>() -> Fr {
    let domain: &[u8] = match RATE {
        2 => b"Poseidon2",
        4 => b"Poseidon4",
        8 => b"Poseidon8",
        _ => return Fr::zero(),
    };
    domain_fr_from_bytes(domain)
}





pub fn network_domain_separator_fr<const RATE: usize>() -> Fr {
    let domain: &[u8] = match RATE {
        2 => b"AleoPoseidon2",
        4 => b"AleoPoseidon4",
        8 => b"AleoPoseidon8",
        _ => return Fr::zero(),
    };
    domain_fr_from_bytes(domain)
}



pub struct CSponge<const RATE: usize> {
    state: Vec<CField>,
    pos: usize,
    squeezed: bool,
}

impl<const RATE: usize> CSponge<RATE> {

    pub fn new(b: &Builder) -> Self {
        Self {
            state: (0..RATE + 1).map(|_| b.constant(Fr::zero())).collect(),
            pos: 0,
            squeezed: false,
        }
    }




    pub fn absorb(&mut self, b: &mut Builder, input: &CField) -> Result<(), ExecError> {
        if self.squeezed {
            self.permute(b)?;
            self.squeezed = false;
            self.pos = 0;
        }
        self.state[self.pos + 1] = self.state[self.pos + 1].add(input);
        self.pos += 1;
        if self.pos == RATE {
            self.permute(b)?;
            self.pos = 0;
        }
        Ok(())
    }




    pub fn squeeze(&mut self, b: &mut Builder) -> Result<CField, ExecError> {
        if self.squeezed {
            self.permute(b)?;
            return Ok(self.state[1].clone());
        }
        if self.pos != 0 {
            self.permute(b)?;
            self.pos = 0;
        }
        self.squeezed = true;
        Ok(self.state[1].clone())
    }






    pub fn permute(&mut self, b: &mut Builder) -> Result<(), ExecError> {
        let t = RATE + 1;
        let rc = round_constants(t);
        let mds = mds_matrix(t);
        if rc.is_empty() || mds.is_empty() {
            return Err(ExecError::InvalidLength);
        }
        for round in 0..(R_F + R_P) {
            let full = round < R_F / 2 || round >= R_F / 2 + R_P;

            for i in 0..t {
                let shifted =
                    self.state[i].add(&b.constant(Fr::from_mont_limbs(rc[round * t + i])));
                self.state[i] = shifted;
            }


            if full {
                for i in 0..t {
                    let v = sbox17(b, &self.state[i])?;
                    self.state[i] = v;
                }
            } else {
                let v = sbox17(b, &self.state[0])?;
                self.state[0] = v;
            }


            let mut new_state: Vec<CField> = Vec::with_capacity(t);
            for i in 0..t {
                let mut acc = b.zero();
                for j in 0..t {
                    let term = self.state[j].scale(Fr::from_mont_limbs(mds[i * t + j]));
                    acc = acc.add(&term);
                }
                new_state.push(acc);
            }
            self.state = new_state;
        }
        Ok(())
    }





    pub fn hash(b: &mut Builder, inputs: &[CField]) -> Result<CField, ExecError> {
        let domain = b.constant(domain_separator_fr::<RATE>());
        Self::hash_with_domain(b, &domain, inputs)
    }





    pub fn hash_with_domain(
        b: &mut Builder,
        domain: &CField,
        inputs: &[CField],
    ) -> Result<CField, ExecError> {
        if round_constants(RATE + 1).is_empty() {
            return Err(ExecError::InvalidLength);
        }
        let mut sponge = Self::new(b);
        sponge.absorb(b, domain)?;
        let len_field = b.constant(Fr::from_u64(inputs.len() as u64));
        sponge.absorb(b, &len_field)?;
        let zero = b.constant(Fr::zero());
        while sponge.pos != 0 {
            sponge.absorb(b, &zero)?;
        }
        for input in inputs {
            sponge.absorb(b, input)?;
        }
        sponge.squeeze(b)
    }
}





pub fn hash_psd2(b: &mut Builder, inputs: &[CField]) -> Result<CField, ExecError> {
    let domain = b.constant(network_domain_separator_fr::<2>());
    CSponge::<2>::hash_with_domain(b, &domain, inputs)
}



pub fn hash_psd4(b: &mut Builder, inputs: &[CField]) -> Result<CField, ExecError> {
    let domain = b.constant(network_domain_separator_fr::<4>());
    CSponge::<4>::hash_with_domain(b, &domain, inputs)
}



pub fn hash_psd8(b: &mut Builder, inputs: &[CField]) -> Result<CField, ExecError> {
    let domain = b.constant(network_domain_separator_fr::<8>());
    CSponge::<8>::hash_with_domain(b, &domain, inputs)
}




pub fn hash_to_scalar_psd2(b: &mut Builder, inputs: &[CField]) -> Result<CScalar, ExecError> {
    let f = hash_psd2(b, inputs)?;
    CScalar::from_field_lossy(b, &f)
}


pub fn hash_to_scalar_psd4(b: &mut Builder, inputs: &[CField]) -> Result<CScalar, ExecError> {
    let f = hash_psd4(b, inputs)?;
    CScalar::from_field_lossy(b, &f)
}


pub fn hash_to_scalar_psd8(b: &mut Builder, inputs: &[CField]) -> Result<CScalar, ExecError> {
    let f = hash_psd8(b, inputs)?;
    CScalar::from_field_lossy(b, &f)
}
