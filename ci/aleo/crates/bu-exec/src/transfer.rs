//! Full `transfer_public` execution assembly: the request
//! segment, then the function's single `async` instruction
//! (constraint free), then the response future output id. For
//! the fixture this reaches the full oracle circuit: 12,325
//! constraints, 12,318 privates, 10 publics excluding the
//! constant-1 slot (the response segment is the final 998
//! constraints).

use alloc::vec::Vec;

use crate::builder::{Builder, CField, ExecError};
use crate::interpreter::{execute_function_body, CValue};
use crate::program::{Function, Program};
use crate::request::{build_request, InjectedInput, RequestCircuit, RequestInputs};
use crate::response::{response_future_output_id, CFuture};
use crate::values::CAddress;

/// The assembled transfer-public circuit values.
pub struct TransferPublicCircuit {
    pub segment_constraints: [usize; 3],
    pub request: RequestCircuit,
    pub future: CFuture,
    pub output_id: CField,
}

/// Build the full transfer-public program: the request segment
/// for the named function, its instruction execution (the
/// function must have exactly one output, a future), and the
/// future output id at index 0.
pub fn build_transfer_public(
    b: &mut Builder,
    program: &Program,
    inp: &RequestInputs,
) -> Result<TransferPublicCircuit, ExecError> {
    let func: &Function = program
        .function("transfer_public")
        .ok_or(ExecError::InvalidLength)?;
    if func.outputs.len() != 1 {
        return Err(ExecError::InvalidLength);
    }
    let request_start = b.num_constraints();
    let req = build_request(b, inp)?;
    let function_start = b.num_constraints();

    // Store the injected inputs into their registers.
    let mut regs: Vec<Option<CValue>> = Vec::with_capacity(req.inputs.len());
    for input in &req.inputs {
        regs.push(Some(match input {
            InjectedInput::Address(a) => CValue::Address(a.clone()),
            InjectedInput::U64(u) => CValue::U64(u.clone()),
            InjectedInput::Field(f) => CValue::Field(f.clone()),
        }));
    }
    let caller = CAddress::from_group(req.caller.clone());
    execute_function_body(b, func, &mut regs, &program.id, &caller, &req.signer)?;

    // Load the single output, which must be the future.
    let (out_operand, _out_ty) = &func.outputs[0];
    let future = match out_operand {
        crate::program::Operand::Register(n) => match regs.get(*n as usize).cloned().flatten() {
            Some(CValue::Future(f)) => f,
            _ => return Err(ExecError::Unsupported),
        },
        _ => return Err(ExecError::Unsupported),
    };
    let response_start = b.num_constraints();
    let output_id =
        response_future_output_id(b, &req.function_id, &future, &req.tcm, req.inputs.len(), 0)?;
    Ok(TransferPublicCircuit {
        segment_constraints: [
            function_start - request_start,
            response_start - function_start,
            b.num_constraints() - response_start,
        ],
        request: req,
        future,
        output_id,
    })
}
