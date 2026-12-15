use zcash_primitives::transaction::{
    sighash::{PrecomputedSighashData, SignableInput},
    Authorization, Authorized, Transaction, TxVersion,
};
use zcash_protocol::{consensus::BranchId, value::Zatoshis};
use zcash_transparent::{
    address::Script,
    bundle::{self as transparent, Bundle, TxIn},
    sighash::TransparentAuthorizingContext,
};

use crate::transaction::{v5_shielded_signature_digest, V5PreviousOutput};

#[derive(Debug)]
struct FixtureTransparentAuth {
    amounts: Vec<Zatoshis>,
    scripts: Vec<Script>,
}

impl transparent::Authorization for FixtureTransparentAuth {
    type ScriptSig = Script;
}

impl TransparentAuthorizingContext for FixtureTransparentAuth {
    fn input_amounts(&self) -> Vec<Zatoshis> {
        self.amounts.clone()
    }

    fn input_scriptpubkeys(&self) -> Vec<Script> {
        self.scripts.clone()
    }
}

struct FixtureAuth;

impl Authorization for FixtureAuth {
    type TransparentAuth = FixtureTransparentAuth;
    type SaplingAuth = <Authorized as Authorization>::SaplingAuth;
    type OrchardAuth = <Authorized as Authorization>::OrchardAuth;
}

// This parser reads the fields of the authenticated published fixture source.
struct Fixture {
    wire: Vec<u8>,
    amounts: Vec<u64>,
    scripts: Vec<Vec<u8>>,
    expected: [u8; 32],
}

fn hex_bytes(literals: &str) -> Result<Vec<u8>, &'static str> {
    literals
        .trim()
        .split_terminator(',')
        .map(|literal| {
            let digits = literal
                .trim()
                .strip_prefix("0x")
                .filter(|digits| digits.len() == 2)
                .ok_or("shielded fixture literal")?;
            u8::from_str_radix(digits, 16).map_err(|_| "shielded fixture literal")
        })
        .collect()
}

fn after<'a>(source: &'a str, marker: &str) -> Result<&'a str, &'static str> {
    source
        .split_once(marker)
        .map(|(_, tail)| tail)
        .ok_or("shielded fixture field")
}

fn before(source: &str, delimiter: char) -> Result<&str, &'static str> {
    source
        .split_once(delimiter)
        .map(|(field, _)| field)
        .ok_or("shielded fixture field")
}

fn scripts(mut source: &str) -> Result<Vec<Vec<u8>>, &'static str> {
    let mut scripts = Vec::new();
    while !source.trim_start().starts_with(']') {
        let payload = source
            .trim_start()
            .strip_prefix("vec![")
            .ok_or("shielded fixture script")?;
        let (bytes, tail) = payload.split_once(']').ok_or("shielded fixture script")?;
        scripts.push(hex_bytes(bytes)?);
        let tail = tail.trim_start();
        source = if tail.starts_with(']') {
            tail
        } else {
            tail.strip_prefix(',')
                .ok_or("shielded fixture script separator")?
        };
    }
    Ok(scripts)
}

fn parse_fixture(source: &str) -> Result<Fixture, &'static str> {
    let wire = hex_bytes(before(source, ']')?)?;
    let amounts = before(after(source, "amounts: vec![")?, ']')?
        .trim()
        .split_terminator(',')
        .map(|value| {
            value
                .trim()
                .parse::<u64>()
                .map_err(|_| "shielded fixture value")
        })
        .collect::<Result<Vec<_>, _>>()?;
    let scripts = scripts(after(source, "script_pubkeys: vec![")?)?;
    let expected = hex_bytes(before(after(source, "sighash_shielded: [")?, ']')?)?
        .try_into()
        .map_err(|_| "shielded fixture digest")?;
    if amounts.len() != scripts.len() {
        return Err("shielded fixture input context");
    }
    Ok(Fixture {
        wire,
        amounts,
        scripts,
        expected,
    })
}

fn reference_script(raw: &[u8]) -> Result<Script, &'static str> {
    // All authenticated fixture scripts use a single-byte CompactSize prefix.
    let length = u8::try_from(raw.len())
        .ok()
        .filter(|&n| n <= 0xfc)
        .ok_or("shielded fixture script width")?;
    let mut encoded = Vec::with_capacity(raw.len() + 1);
    encoded.push(length);
    encoded.extend_from_slice(raw);
    let mut cursor = encoded.as_slice();
    let script = Script::read(&mut cursor).map_err(|_| "shielded reference script")?;
    if !cursor.is_empty() {
        return Err("shielded reference script framing");
    }
    Ok(script)
}

fn compare(fixture: Fixture) -> Result<(), &'static str> {
    let mut remaining = fixture.wire.as_slice();
    let tx =
        Transaction::read(&mut remaining, BranchId::Nu5).map_err(|_| "shielded reference read")?;
    if !remaining.is_empty()
        || tx.version() != TxVersion::V5
        || tx.consensus_branch_id() != BranchId::Nu5
    {
        return Err("shielded reference framing");
    }
    let inputs = tx.transparent_bundle().map_or(&[][..], |bundle| {
        if bundle.is_coinbase() {
            &[]
        } else {
            bundle.vin.as_slice()
        }
    });
    if inputs.len() != fixture.amounts.len() {
        return Err("shielded fixture input count");
    }

    let product_inputs = inputs
        .iter()
        .zip(&fixture.amounts)
        .zip(&fixture.scripts)
        .map(|((input, &amount), script)| {
            let mut outpoint = [0; 36];
            let mut writer = outpoint.as_mut_slice();
            input
                .prevout()
                .write(&mut writer)
                .map_err(|_| "shielded reference outpoint")?;
            if !writer.is_empty() {
                return Err("shielded reference outpoint framing");
            }
            Ok(V5PreviousOutput {
                outpoint,
                amount_zatoshis: amount,
                script_pubkey: script,
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let product = v5_shielded_signature_digest(&fixture.wire, &product_inputs)
        .map_err(|_| "shielded product read")?;
    let reference_scripts = fixture
        .scripts
        .iter()
        .map(|script| reference_script(script))
        .collect::<Result<Vec<_>, _>>()?;
    let reference_amounts = fixture
        .amounts
        .into_iter()
        .map(|amount| Zatoshis::from_u64(amount).map_err(|_| "shielded reference value"))
        .collect::<Result<Vec<_>, _>>()?;
    let authorization = FixtureTransparentAuth {
        amounts: reference_amounts,
        scripts: reference_scripts,
    };
    let data = tx.into_data().map_bundles::<FixtureAuth>(
        |bundle| {
            bundle.map(|bundle| Bundle {
                vin: bundle
                    .vin
                    .iter()
                    .map(|input| {
                        TxIn::from_parts(
                            input.prevout().clone(),
                            input.script_sig().clone(),
                            input.sequence(),
                        )
                    })
                    .collect(),
                vout: bundle.vout,
                authorization,
            })
        },
        |bundle| bundle,
        |bundle| bundle,
    );
    let precomputed =
        PrecomputedSighashData::new_zip244(data).map_err(|_| "shielded reference version")?;
    let reference = precomputed.signature_hash(&SignableInput::Shielded);
    if product != *reference.as_ref() || product != fixture.expected {
        return Err("shielded signature digest mismatch");
    }
    Ok(())
}

pub(super) fn compare_all<'a>(cases: impl Iterator<Item = &'a str>) -> Result<(), &'static str> {
    for source in cases {
        compare(parse_fixture(source)?)?;
    }
    Ok(())
}
