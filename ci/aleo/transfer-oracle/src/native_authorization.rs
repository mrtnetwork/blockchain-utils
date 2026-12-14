use super::*;

pub(super) fn credits_call(
    transfer: Transfer,
    records: &[CreditsPlaintextRecord],
    recipient: EdwardsBls12Point,
) -> Result<CreditsCall> {
    let call = match (transfer, records) {
        (Transfer::PrivateToPublic, [record]) => CreditsCall::TransferPrivateToPublic {
            record: record.clone(),
            recipient,
            amount: AMOUNT,
        },
        (Transfer::PublicToPrivate, []) => CreditsCall::TransferPublicToPrivate {
            recipient,
            amount: AMOUNT,
        },
        (Transfer::Private, [record]) => CreditsCall::TransferPrivate {
            record: record.clone(),
            recipient,
            amount: AMOUNT,
        },
        (Transfer::Join, [first, second]) => CreditsCall::Join {
            first: first.clone(),
            second: second.clone(),
        },
        (Transfer::Split, [record]) => CreditsCall::Split {
            record: record.clone(),
            amount: AMOUNT,
        },
        (Transfer::FeePrivate, [record]) => CreditsCall::FeePrivate {
            record: record.clone(),
            base_fee: AMOUNT,
            priority_fee: PRIORITY_FEE,
            deployment_or_execution_id: Fr::from_u64(TARGET_ID),
        },
        _ => anyhow::bail!("unsupported input shape for native credits authorization"),
    };
    Ok(call)
}

pub(super) fn assert_authorization_matches(
    actual: &CreditsRequestInputs,
    reference: &CreditsRequestInputs,
) -> Result<()> {
    let a = &actual.authorization;
    let b = &reference.authorization;
    for (name, actual, reference) in [
        ("signer", &a.signer, &b.signer),
        ("parent", &a.parent, &b.parent),
        ("transition public key", &a.tpk, &b.tpk),
        ("signature key", &a.pk_sig, &b.pk_sig),
        ("signature randomizer key", &a.pr_sig, &b.pr_sig),
    ] {
        ensure!(point_matches(actual, reference)?, "{name} differs");
    }
    for (name, actual, reference) in [
        ("graph key", &a.sk_tag, &b.sk_tag),
        ("transition view key", &a.tvk, &b.tvk),
        ("transition commitment", &a.tcm, &b.tcm),
        ("signer commitment", &a.scm, &b.scm),
        ("function ID", &a.function_id, &b.function_id),
    ] {
        ensure!(actual.ct_eq(reference) == 1, "{name} differs");
    }
    ensure!(
        a.challenge.ct_eq(&b.challenge) == 1,
        "signature challenge differs"
    );
    ensure!(
        a.response.ct_eq(&b.response) == 1,
        "signature response differs"
    );
    ensure!(a.is_root == b.is_root, "root flag differs");
    ensure!(
        actual.inputs.len() == reference.inputs.len(),
        "input count differs"
    );

    for (index, (actual, reference)) in actual.inputs.iter().zip(&reference.inputs).enumerate() {
        assert_input_matches(actual, reference)
            .with_context(|| format!("input {index} differs"))?;
    }
    Ok(())
}

fn assert_input_matches(
    actual: &CreditsRequestInput,
    reference: &CreditsRequestInput,
) -> Result<()> {
    match (actual, reference) {
        (CreditsRequestInput::Record(a), CreditsRequestInput::Record(b)) => {
            ensure!(point_matches(&a.owner, &b.owner)?, "record owner differs");
            ensure!(point_matches(&a.nonce, &b.nonce)?, "record nonce differs");
            ensure!(a.version == b.version, "record version differs");
            ensure!(a.microcredits == b.microcredits, "record amount differs");
            ensure!(
                point_matches(&a.id.gamma, &b.id.gamma)?,
                "record gamma differs"
            );
            for (name, actual, reference) in [
                ("record commitment", a.id.commitment, b.id.commitment),
                (
                    "record view key",
                    a.id.record_view_key,
                    b.id.record_view_key,
                ),
                (
                    "record serial number",
                    a.id.serial_number,
                    b.id.serial_number,
                ),
                ("record tag", a.id.tag, b.id.tag),
            ] {
                ensure!(actual.ct_eq(&reference) == 1, "{name} differs");
            }
        }
        (
            CreditsRequestInput::Public { value: a, id: a_id },
            CreditsRequestInput::Public { value: b, id: b_id },
        )
        | (
            CreditsRequestInput::Private { value: a, id: a_id },
            CreditsRequestInput::Private { value: b, id: b_id },
        ) => {
            ensure!(a_id.ct_eq(b_id) == 1, "plaintext ID differs");
            let equal = match (a, b) {
                (CInputValue::Address(a), CInputValue::Address(b)) => point_matches(a, b)?,
                (CInputValue::U64(a), CInputValue::U64(b)) => a == b,
                (CInputValue::Field(a), CInputValue::Field(b)) => a.ct_eq(b) == 1,
                _ => false,
            };
            ensure!(equal, "plaintext value differs");
        }
        _ => anyhow::bail!("input kind differs"),
    }
    Ok(())
}

fn point_matches(a: &EdwardsBls12Point, b: &EdwardsBls12Point) -> Result<bool> {
    let (ax, ay) = a.affine_xy().map_err(|_| anyhow!("invalid native point"))?;
    let (bx, by) = b
        .affine_xy()
        .map_err(|_| anyhow!("invalid reference point"))?;
    Ok((ax.ct_eq(&bx) & ay.ct_eq(&by)) == 1)
}
