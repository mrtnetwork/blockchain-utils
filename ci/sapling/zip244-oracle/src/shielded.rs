use zcash_primitives::transaction::{
    sighash::{PrecomputedSighashData, SignableInput},
    Authorization, Authorized, Transaction, TxVersion,
};
use zcash_protocol::{consensus::BranchId, value::Zatoshis};
use zcash_transparent::{
    address::Script,
    bundle::{self as transparent, Bundle, TxIn},
    sighash::{
        SighashType, SignableInput as TransparentSignableInput, TransparentAuthorizingContext,
    },
};

use bu_core::error::Error;

use crate::transaction::{
    v5_shielded_signature_digest, v5_transparent_signature_digest, V5PreviousOutput,
    V5TransparentPrevouts::{AllOrdered, Selected},
    V5TransparentSighashType as Mode,
};

const TRANSPARENT_CASES: [(SighashType, Mode, &str); 6] = [
    (SighashType::ALL, Mode::All, "sighash_all: "),
    (SighashType::NONE, Mode::None, "sighash_none: "),
    (SighashType::SINGLE, Mode::Single, "sighash_single: "),
    (
        SighashType::ALL_ANYONECANPAY,
        Mode::AllAnyoneCanPay,
        "sighash_all_anyone: ",
    ),
    (
        SighashType::NONE_ANYONECANPAY,
        Mode::NoneAnyoneCanPay,
        "sighash_none_anyone: ",
    ),
    (
        SighashType::SINGLE_ANYONECANPAY,
        Mode::SingleAnyoneCanPay,
        "sighash_single_anyone: ",
    ),
];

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
    transparent: Option<TransparentFixture>,
}

struct TransparentFixture {
    target: Option<usize>,
    expected: [Option<[u8; 32]>; TRANSPARENT_CASES.len()],
}

#[derive(Default, PartialEq, Eq)]
struct TransparentCounts {
    published: usize,
    selected_only: usize,
    unmatched_single: usize,
    no_target: usize,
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

fn parse_transparent_fixture(source: &str) -> Result<TransparentFixture, &'static str> {
    let target = after(source, "transparent_input: ")?;
    let target = if let Some(index) = target.strip_prefix("Some(") {
        Some(
            before(index, ')')?
                .parse()
                .map_err(|_| "transparent fixture input index")?,
        )
    } else if target.starts_with("None,") {
        None
    } else {
        return Err("transparent fixture input option");
    };

    let mut expected = [None; TRANSPARENT_CASES.len()];
    for (digest, (_, _, field)) in expected.iter_mut().zip(TRANSPARENT_CASES) {
        let value = after(source, field)?;
        if let Some(bytes) = value.strip_prefix("Some([") {
            *digest = Some(
                hex_bytes(before(bytes, ']')?)?
                    .try_into()
                    .map_err(|_| "transparent fixture digest width")?,
            );
        } else if !value.starts_with("None,") {
            return Err("transparent fixture digest option");
        }
    }
    Ok(TransparentFixture { target, expected })
}

fn parse_fixture(source: &str, check_transparent: bool) -> Result<Fixture, &'static str> {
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
        transparent: check_transparent
            .then(|| parse_transparent_fixture(source))
            .transpose()?,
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

fn compare(
    fixture: Fixture,
    check_shielded: bool,
    counts: &mut TransparentCounts,
) -> Result<(), &'static str> {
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
    if check_shielded {
        let product = v5_shielded_signature_digest(&fixture.wire, &product_inputs)
            .map_err(|_| "shielded product read")?;
        let reference = precomputed.signature_hash(&SignableInput::Shielded);
        if product != *reference.as_ref() || product != fixture.expected {
            return Err("shielded signature digest mismatch");
        }
    }
    if let Some(transparent) = fixture.transparent {
        compare_transparent(
            &fixture.wire,
            &product_inputs,
            &precomputed,
            transparent,
            counts,
        )?;
    }
    Ok(())
}

fn compare_transparent(
    wire: &[u8],
    previous: &[V5PreviousOutput<'_>],
    precomputed: &PrecomputedSighashData<FixtureAuth>,
    fixture: TransparentFixture,
    counts: &mut TransparentCounts,
) -> Result<(), &'static str> {
    let bundle = precomputed.tx().transparent_bundle();
    let Some(index) = fixture.target else {
        let coinbase = bundle.is_some_and(|bundle| bundle.is_coinbase());
        if bundle.is_some_and(|bundle| !coinbase && !bundle.vin.is_empty())
            || fixture.expected.iter().any(Option::is_some)
        {
            return Err("transparent fixture missing a target");
        }
        let expected = if coinbase {
            Error::InvalidEncoding
        } else {
            Error::InvalidLength
        };
        if v5_transparent_signature_digest(wire, 0, Mode::All, AllOrdered(previous))
            != Err(expected)
        {
            return Err("transparent product accepted a transaction without a signable input");
        }
        counts.no_target += 1;
        return Ok(());
    };

    let bundle = bundle.ok_or("transparent reference bundle")?;
    let target = previous.get(index).ok_or("transparent fixture target")?;
    let value = *bundle
        .authorization
        .amounts
        .get(index)
        .ok_or("transparent reference amount")?;
    let script = bundle
        .authorization
        .scripts
        .get(index)
        .ok_or("transparent reference script")?;
    for ((reference_type, mode, _), expected) in TRANSPARENT_CASES.into_iter().zip(fixture.expected)
    {
        if mode as u8 != reference_type.encode() {
            return Err("transparent signature hash type mismatch");
        }
        let anyone_can_pay = matches!(
            mode,
            Mode::AllAnyoneCanPay | Mode::NoneAnyoneCanPay | Mode::SingleAnyoneCanPay
        );
        let product = v5_transparent_signature_digest(wire, index, mode, AllOrdered(previous));
        let selected = anyone_can_pay
            .then(|| v5_transparent_signature_digest(wire, index, mode, Selected(target)));

        if matches!(mode, Mode::Single | Mode::SingleAnyoneCanPay) && index >= bundle.vout.len() {
            // The published fixture omits this hash. The low-level reference digest
            // can hash an empty outputs domain here, so check the product policy directly.
            if expected.is_some()
                || product != Err(Error::InvalidEncoding)
                || selected.is_some_and(|digest| digest != Err(Error::InvalidEncoding))
            {
                return Err("transparent unmatched SINGLE result mismatch");
            }
            counts.unmatched_single += 1;
            continue;
        }

        let expected = expected.ok_or("transparent fixture missing a signature digest")?;
        let input = TransparentSignableInput::from_parts(
            bundle,
            reference_type,
            index,
            script,
            script,
            value,
        )
        .map_err(|_| "transparent reference input")?;
        let reference = precomputed.signature_hash(&SignableInput::Transparent(input));
        if product != Ok(expected) || *reference.as_ref() != expected {
            return Err("transparent signature digest mismatch");
        }
        counts.published += 1;
        if let Some(selected) = selected {
            if selected != Ok(expected) {
                return Err("transparent selected prevout signature digest mismatch");
            }
            counts.selected_only += 1;
        }
    }
    Ok(())
}

pub(super) fn compare_all<'a>(
    cases: impl Iterator<Item = &'a str>,
    check_shielded: bool,
    check_transparent: bool,
) -> Result<(), &'static str> {
    let mut counts = TransparentCounts::default();
    for source in cases {
        compare(
            parse_fixture(source, check_transparent)?,
            check_shielded,
            &mut counts,
        )?;
    }
    if check_transparent
        && counts
            != (TransparentCounts {
                published: 30,
                selected_only: 15,
                unmatched_single: 6,
                no_target: 4,
            })
    {
        return Err("transparent fixture coverage mismatch");
    }
    Ok(())
}
